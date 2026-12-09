//! Libraries (docs/import.md): `import { A } from "./lib/x.infra"` reads the `export interface`s
//! of a file the model does not hold as a member. The files a test has are a table, which the
//! core reads through the function `load_reading` is given.

use infracle_core::check::check;
use infracle_core::presets::Module;
use infracle_core::{load_reading, Model};

const FX: Module = Module {
    name: "fx",
    source: "module fx\nexport interface Vm extends Component {\n  label = \"vm\"\n  type = \"vm\"\n  sla = 99\n}\n",
};

const BODY: &str = r#"const Z: Zone = { label: "z" }
const R: Role = { label: "r", needs: 1 }
const S: Service = { label: "s", requires: [R] }
"#;

/// A library with one interface, `Name`, that extends `Component`.
fn lib(name: &str) -> String {
    format!("export interface {name} extends Component {{\n  type = \"vm\"\n}}\n")
}

/// The diagnostics of the model made of `members` (`path`, `text`), as `Code path:line:col`,
/// with the libraries of `files` readable by path.
fn load(members: &[(&str, &str)], files: &[(&str, &str)]) -> (Model, Vec<String>) {
    let read = |path: &str| {
        files
            .iter()
            .find(|(p, _)| *p == path)
            .map(|(_, t)| t.to_string())
    };
    let sources = members
        .iter()
        .map(|(p, t)| (p.to_string(), t.to_string()))
        .collect();
    let (model, mut diags) = load_reading(sources, &[FX], &read);
    diags.extend(check(&model));
    let out = diags
        .iter()
        .map(|d| {
            let at = model.sources.location(d.span);
            format!("{} {}:{}:{}", d.code, at.path, at.line, at.col)
        })
        .collect();
    (model, out)
}

/// One member `shop.infra`: `imports`, then a component of type `ty` placed in the zone.
fn shop(imports: &str, ty: &str) -> String {
    format!("{imports}\n{BODY}const C: {ty} = {{ label: \"c\", in: Z, fulfils: R }}\n")
}

fn messages(members: &[(&str, &str)], files: &[(&str, &str)]) -> Vec<String> {
    let read = |path: &str| {
        files
            .iter()
            .find(|(p, _)| *p == path)
            .map(|(_, t)| t.to_string())
    };
    let sources = members
        .iter()
        .map(|(p, t)| (p.to_string(), t.to_string()))
        .collect();
    let (_, diags) = load_reading(sources, &[FX], &read);
    diags.into_iter().map(|d| d.message).collect()
}

#[test]
fn a_library_gives_its_interface_to_the_importing_file() {
    let a = lib("A");
    let text = shop("import { A } from \"./lib/a.infra\"", "A");
    let (model, out) = load(&[("m/shop.infra", &text)], &[("m/lib/a.infra", &a)]);
    assert_eq!(out, Vec::<String>::new());
    let Some(infracle_core::model::Node::Component(c)) = model.lookup("C") else {
        panic!("no component C")
    };
    assert_eq!(model.component(c).ty.as_deref(), Some("vm"));
}

#[test]
fn a_path_is_folded_lexically_from_the_importing_file() {
    let a = lib("A");
    let text = shop("import { A } from \"../lib/./a.infra\"", "A");
    let (_, out) = load(
        &[("./m/../m/sub/shop.infra", &text)],
        &[("m/lib/a.infra", &a)],
    );
    assert_eq!(out, Vec::<String>::new());
}

#[test]
fn a_library_extends_what_it_imports_from_a_built_in_module() {
    let a = "import { Vm } from \"fx\"\nexport interface A extends Vm {\n  mtbf = 720h\n}\n";
    let text = shop("import { A } from \"./a.infra\"", "A");
    let (model, out) = load(&[("shop.infra", &text)], &[("a.infra", a)]);
    assert_eq!(out, Vec::<String>::new());
    let Some(infracle_core::model::Node::Component(c)) = model.lookup("C") else {
        panic!("no component C")
    };
    assert_eq!(model.component(c).ty.as_deref(), Some("vm"));
}

#[test]
fn what_a_library_imports_is_not_imported_by_the_model() {
    let a = "import { Vm } from \"fx\"\nexport interface A extends Vm {}\n";
    let text = format!(
        "{}const E: Vm = {{ label: \"e\", in: Z }}\n",
        shop("import { A } from \"./a.infra\"", "A")
    );
    let (_, out) = load(&[("shop.infra", &text)], &[("a.infra", a)]);
    assert_eq!(out, ["UnknownReference shop.infra:6:10"]);
}

#[test]
fn a_library_does_not_see_the_names_of_the_model() {
    let a = "export interface A extends Mine {}\n";
    let text = format!(
        "import {{ A }} from \"./a.infra\"\ninterface Mine extends Component {{ type = \"vm\" }}\n{}",
        shop("", "A")
    );
    let (_, out) = load(&[("shop.infra", &text)], &[("a.infra", a)]);
    assert!(
        out.iter()
            .any(|o| o.starts_with("UnknownReference a.infra:1:")),
        "{out:?}"
    );
}

#[test]
fn a_missing_file_is_an_unknown_module() {
    let text = shop("import { A } from \"./nope.infra\"", "Component");
    let (_, out) = load(&[("shop.infra", &text)], &[]);
    assert_eq!(out, ["UnknownModule shop.infra:1:19"]);
    let said = messages(&[("shop.infra", &text)], &[]);
    assert!(said[0].starts_with("cannot read `nope.infra`"), "{said:?}");
}

#[test]
fn an_absolute_path_is_an_unknown_module() {
    let a = lib("A");
    let text = shop("import { A } from \"/lib/a.infra\"", "Component");
    let (_, out) = load(&[("shop.infra", &text)], &[("/lib/a.infra", &a)]);
    assert_eq!(out, ["UnknownModule shop.infra:1:19"]);
    let said = messages(&[("shop.infra", &text)], &[("/lib/a.infra", &a)]);
    assert!(said[0].contains("absolute path"), "{said:?}");
}

#[test]
fn a_file_with_no_export_is_not_a_library() {
    let plain = "interface A extends Component { type = \"vm\" }\n";
    let text = shop("import { A } from \"./plain.infra\"", "Component");
    let (_, out) = load(&[("shop.infra", &text)], &[("plain.infra", plain)]);
    assert_eq!(out, ["UnknownModule shop.infra:1:19"]);
    let said = messages(&[("shop.infra", &text)], &[("plain.infra", plain)]);
    assert!(said[0].contains("not a library"), "{said:?}");
}

#[test]
fn a_member_of_the_model_is_not_a_library() {
    let other = "interface A extends Component { type = \"vm\" }\n";
    let text = shop("import { A } from \"./other.infra\"", "Component");
    let (_, out) = load(
        &[("shop.infra", &text), ("other.infra", other)],
        &[("other.infra", other)],
    );
    assert_eq!(out[0], "UnknownModule shop.infra:1:19");
}

#[test]
fn a_name_the_library_does_not_export_is_an_unknown_reference() {
    let a = lib("A");
    let text = shop("import { B } from \"./a.infra\"", "Component");
    let (_, out) = load(&[("shop.infra", &text)], &[("a.infra", &a)]);
    assert_eq!(out, ["UnknownReference shop.infra:1:10"]);
}

#[test]
fn an_import_that_comes_back_to_the_file_is_a_cycle() {
    let a = "import { B } from \"./b.infra\"\nexport interface A extends B {}\n";
    let b = "import { A } from \"./a.infra\"\nexport interface B extends A {}\n";
    let text = shop("import { A } from \"./a.infra\"", "Component");
    let (_, out) = load(&[("shop.infra", &text)], &[("a.infra", a), ("b.infra", b)]);
    assert_eq!(out, ["ImportCycle b.infra:1:19"]);
}

#[test]
fn the_same_name_from_two_libraries_overlaps() {
    let a = lib("Same");
    let b = lib("Same");
    let text = shop(
        "import { Same } from \"./a.infra\"\nimport { Same } from \"./b.infra\"",
        "Same",
    );
    let (_, out) = load(
        &[("shop.infra", &text)],
        &[("a.infra", &a), ("b.infra", &b)],
    );
    assert_eq!(out, ["NameOverlap shop.infra:2:10"]);
}

#[test]
fn the_same_library_imported_twice_is_the_same_type() {
    let a = lib("A");
    let text = shop("import { A } from \"./a.infra\"", "A");
    let second =
        "import { A } from \"./a.infra\"\nconst D: A = { label: \"d\", in: Z, fulfils: R }\n";
    let (_, out) = load(
        &[("shop.infra", &text), ("more.infra", second)],
        &[("a.infra", &a)],
    );
    assert_eq!(out, Vec::<String>::new());
}

#[test]
fn a_library_reached_by_two_paths_is_loaded_once() {
    let base = lib("Base");
    let left = "import { Base } from \"./base.infra\"\nexport interface Left extends Base {}\n";
    let right = "import { Base } from \"./base.infra\"\nexport interface Right extends Base {}\n";
    let text = format!(
        "{}const D: Right = {{ label: \"d\", in: Z, fulfils: R }}\n",
        shop(
            "import { Left } from \"./left.infra\"\nimport { Right } from \"./right.infra\"",
            "Left"
        )
    );
    let (_, out) = load(
        &[("shop.infra", &text)],
        &[
            ("base.infra", &base),
            ("left.infra", left),
            ("right.infra", right),
        ],
    );
    assert_eq!(out, Vec::<String>::new());
}

/// A file that exports and also declares is not a library (the audit's A7): importing it is
/// `UnknownModule` at the import, whether it is read for the import or given as a member.
#[test]
fn a_file_that_exports_and_declares_is_not_a_library() {
    let a = format!("{}const X: Zone = {{ label: \"x\" }}\n", lib("A"));
    let text = shop("import { A } from \"./a.infra\"", "A");
    let said = messages(&[("shop.infra", &text)], &[("a.infra", &a)]);
    assert!(
        said[0].contains("`a.infra` is not a library")
            && said[0].contains("declares and checks nothing"),
        "{said:?}"
    );
    let (_, out) = load(&[("shop.infra", &text)], &[("a.infra", &a)]);
    assert_eq!(out[0], "UnknownModule shop.infra:1:19");
}

#[test]
fn a_file_that_declares_is_a_member_whatever_it_exports() {
    let a = format!("{}const X: Zone = {{ label: \"x\" }}\n", lib("A"));
    let text = shop("", "Component");
    let (model, out) = load(&[("shop.infra", &text), ("lib/a.infra", &a)], &[]);
    assert!(model.lookup("X").is_some());
    // `A` is the model's own interface now, and nothing uses it.
    assert_eq!(out, ["UnusedInterface lib/a.infra:1:18"]);
}

#[test]
fn an_unimported_library_is_checked_for_syntax_only() {
    let a = format!("{}const X: Zone = {{ label: \"x\"\n", lib("A"));
    let text = shop("", "Component");
    let (_, out) = load(&[("shop.infra", &text), ("lib/a.infra", &a)], &[]);
    assert!(!out.is_empty());
    assert!(
        out.iter().all(|o| o.starts_with("Syntax lib/a.infra")),
        "{out:?}"
    );
}

#[test]
fn a_library_given_alone_is_resolved_with_what_it_imports() {
    let a = "import { Vm, Nope } from \"fx\"\nexport interface A extends Vm {}\n";
    let (model, out) = load(&[("a.infra", a)], &[]);
    assert_eq!(out, ["UnknownReference a.infra:1:14"]);
    assert_eq!(model.service_ids().count(), 0);
}

#[test]
fn a_file_given_alone_that_exports_and_declares_is_a_model() {
    // The declaration makes it a member: its `export interface` is the model's own type.
    let text = "export interface Vm extends Component {\n  sla = 99.9\n}\nconst Z: Zone = { label: \"z\" }\nconst R: Role = { label: \"r\", needs: 1 }\nconst C: Vm = { label: \"c\", in: Z, fulfils: R }\nconst S: Service = { label: \"s\", requires: [R] }\n";
    let (model, out) = load(&[("m.infra", text)], &[]);
    assert_eq!(out, Vec::<String>::new());
    assert_eq!(model.service_ids().count(), 1);
}
