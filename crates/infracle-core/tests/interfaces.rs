//! Interfaces and the diagnostics of the typed notation (docs/ts-syntax.md): what a constraint
//! asks of a declaration, how `extends` chains merge, and one diagnostic for each new mistake.
//!
//! A model here is `BASE` and the text under test. `BASE` leaves nothing else to report, so a
//! mistake that is one diagnostic shows up as exactly one entry, warnings included.

use infracle_core::check::check;
use infracle_core::model::Node;
use infracle_core::num::percent;
use infracle_core::presets::Module;
use infracle_core::{load_with, Model};

const FX: Module = Module {
    name: "fx",
    source:
        "module fx\nexport interface Vm extends Component {\n  label = \"vm\"\n  type = \"vm\"\n}\n",
};

const GX: Module = Module {
    name: "gx",
    source: "module gx\nexport interface Vm extends Component {\n  label = \"vm too\"\n}\n",
};

/// A zone, a role with its one member and a service that needs the role. A component of a
/// test is `in: Z, fulfils: R`.
const BASE: &str = r#"const Z: Zone = { label: "z" }
const R: Role = { label: "r", needs: 1 }
const M: Component = { label: "m", in: Z, fulfils: R }
const S: Service = { label: "s", requires: [R] }
"#;

/// A component of the right place and role, of type `ty`, with `more` after its fields.
fn component(name: &str, ty: &str, more: &str) -> String {
    format!("const {name}: {ty} = {{ label: \"{name}\", in: Z, fulfils: R{more} }}\n")
}

fn load_text(text: &str) -> (Model, Vec<String>) {
    let (model, mut diags) =
        load_with(vec![("t.infra".into(), format!("{BASE}{text}"))], &[FX, GX]);
    diags.extend(check(&model));
    let base_lines = BASE.lines().count();
    let out = diags
        .iter()
        .map(|d| {
            let at = model.sources.location(d.span);
            format!("{}@{}:{}", d.code, at.line - base_lines, at.col)
        })
        .collect();
    (model, out)
}

/// `Code@line:col` of every diagnostic of the model, lines counted from `text`.
fn diagnostics(text: &str) -> Vec<String> {
    load_text(text).1
}

fn component_of(model: &Model, name: &str) -> infracle_core::model::Component {
    let Some(Node::Component(c)) = model.lookup(name) else {
        panic!("no component {name}")
    };
    model.component(c).clone()
}

// ---- what a constraint asks ---------------------------------------------------------------

#[test]
fn a_literal_constraint_gives_an_omitted_field_its_value() {
    let (model, out) = load_text(&format!(
        "interface Rdbms extends Component {{ type: \"rdbms\" }}\n{}",
        component("A", "Rdbms", "")
    ));
    assert_eq!(out, Vec::<String>::new());
    assert_eq!(component_of(&model, "A").ty.as_deref(), Some("rdbms"));
}

#[test]
fn a_written_value_equal_to_the_literal_is_fine() {
    let out = diagnostics(&format!(
        "interface Rdbms extends Component {{ type: \"rdbms\" }}\n{}",
        component("A", "Rdbms", ", type: \"rdbms\"")
    ));
    assert_eq!(out, Vec::<String>::new());
}

#[test]
fn numbers_and_durations_meet_a_literal_by_value() {
    // Audit P4: `1d` is `24h` and `99.900` is `99.9`, in a declaration, a default and a
    // narrowing interface; `25h` and `99.91` are not.
    let head = "interface Fixed extends Component { mtbf: 24h | 48h  sla: 99.9 }\n\
        interface Tight extends Fixed { mtbf: 1d  sla = 99.90 }\n";
    let out = diagnostics(&format!(
        "{head}{}{}",
        component("A", "Fixed", ", mtbf: 1d, sla: 99.900"),
        component("B", "Tight", "")
    ));
    assert_eq!(out, Vec::<String>::new());
    let out = diagnostics(&format!(
        "{head}{}",
        component("A", "Fixed", ", mtbf: 25h, sla: 99.91")
    ));
    assert_eq!(
        out.iter()
            .filter(|d| d.starts_with("ConstraintViolation"))
            .count(),
        2,
        "{out:?}"
    );
}

#[test]
fn a_value_that_breaks_a_literal_constraint_is_one_diagnostic() {
    let out = diagnostics(&format!(
        "interface Rdbms extends Component {{ type: \"rdbms\" }}\n{}",
        component("A", "Rdbms", ", type: \"vm\"")
    ));
    assert_eq!(out, ["ConstraintViolation@2:57"]);
}

#[test]
fn a_union_takes_any_of_its_literals_and_nothing_else() {
    let head = "interface Machine extends Component { type: \"vm\" | \"db\" }\n";
    for ok in ["vm", "db"] {
        let out = diagnostics(&format!(
            "{head}{}",
            component("A", "Machine", &format!(", type: \"{ok}\""))
        ));
        assert_eq!(out, Vec::<String>::new(), "{ok}");
    }
    let out = diagnostics(&format!(
        "{head}{}",
        component("A", "Machine", ", type: \"lb\"")
    ));
    assert_eq!(out, ["ConstraintViolation@2:59"]);
}

#[test]
fn a_named_type_constraint_takes_the_type_and_the_types_that_extend_it() {
    let head = "interface Placed extends Component { in: Zone }\ninterface Az extends Zone { label = \"az\" }\nconst Z2: Az = { label: \"z2\" }\n";
    for place in ["Z", "Z2"] {
        let out = diagnostics(&format!(
            "{head}const A: Placed = {{ label: \"a\", in: {place}, fulfils: R }}\n"
        ));
        assert_eq!(out, Vec::<String>::new(), "{place}");
    }
}

/// The audit's A5: `in: Zone` stopped a wrong place but not a missing one, and `scope: "global"`
/// put the part in no zone at all, so a zone outage passed it by.
#[test]
fn a_named_type_constraint_also_asks_for_the_field() {
    let head = "interface Placed extends Component { in: Zone }\n";
    let unplaced = diagnostics(&format!(
        "{head}const A: Placed = {{ label: \"a\", fulfils: R }}\n"
    ));
    assert_eq!(
        unplaced,
        ["ConstraintViolation@2:7", "UnplacedComponent@2:7"]
    );
    let global = diagnostics(&format!(
        "{head}const A: Placed = {{ label: \"a\", fulfils: R, scope: \"global\" }}\n"
    ));
    assert_eq!(global, ["ConstraintViolation@2:7"]);
}

#[test]
fn a_reference_to_another_type_is_one_diagnostic() {
    let out = diagnostics(
        "interface Placed extends Component { in: Zone }\nconst Reg: Region = { label: \"r\" }\nconst A: Placed = { label: \"a\", in: Reg, fulfils: R }\n",
    );
    assert_eq!(out, ["TypeMismatch@3:37"]);
}

#[test]
fn a_required_kind_is_given_in_the_declaration() {
    let head = "interface Timed extends Component { mtbf: Duration }\n";
    let out = diagnostics(&format!(
        "{head}{}",
        component("A", "Timed", ", mtbf: 100h")
    ));
    assert_eq!(out, Vec::<String>::new());
}

#[test]
fn a_missing_required_field_is_one_diagnostic() {
    let out = diagnostics(&format!(
        "interface Timed extends Component {{ mtbf: Duration }}\n{}",
        component("A", "Timed", "")
    ));
    assert_eq!(out, ["MissingField@2:7"]);
}

#[test]
fn a_required_field_of_the_wrong_kind_is_one_diagnostic() {
    let out = diagnostics(&format!(
        "interface Timed extends Component {{ mtbf: Duration }}\n{}",
        component("A", "Timed", ", mtbf: \"soon\"")
    ));
    assert_eq!(out, ["ConstraintViolation@2:57"]);
}

#[test]
fn a_field_takes_a_default_or_a_constraint_not_both() {
    let out = diagnostics(&format!(
        "interface Both extends Component {{ sla = 99  sla: number }}\n{}",
        component("A", "Both", "")
    ));
    assert_eq!(out, ["InvalidClause@1:46"]);
}

// ---- extends ------------------------------------------------------------------------------

#[test]
fn a_child_default_replaces_its_parents_and_the_rest_is_inherited() {
    let (model, out) = load_text(&format!(
        "interface Base extends Component {{ type = \"vm\"  sla = 99.5  mtbf = 720h }}\ninterface Mid extends Base {{ sla = 99.9 }}\ninterface Leaf extends Mid {{ mtbf = 100h }}\n{}",
        component("A", "Leaf", "")
    ));
    assert_eq!(out, Vec::<String>::new());
    let a = component_of(&model, "A");
    assert_eq!(a.ty.as_deref(), Some("vm"));
    assert_eq!(percent(&a.figures.sla.unwrap()), "99.90000%");
    assert_eq!(
        a.figures.mtbf_hours,
        Some(infracle_core::num::Ratio::from_integer(100.into()))
    );
}

#[test]
fn a_declaration_overrides_every_default() {
    let (model, out) = load_text(&format!(
        "interface Base extends Component {{ type = \"vm\"  sla = 99.5 }}\n{}",
        component("A", "Base", ", sla: 99")
    ));
    assert_eq!(out, Vec::<String>::new());
    let sla = component_of(&model, "A").figures.sla.unwrap();
    assert_eq!(percent(&sla), "99.00000%");
}

#[test]
fn a_child_may_narrow_a_constraint_of_its_parent() {
    let (model, out) = load_text(&format!(
        "interface Machine extends Component {{ type: \"vm\" | \"db\" }}\ninterface Database extends Machine {{ type: \"db\" }}\n{}",
        component("A", "Database", "")
    ));
    assert_eq!(out, Vec::<String>::new());
    assert_eq!(component_of(&model, "A").ty.as_deref(), Some("db"));
}

#[test]
fn a_child_that_loosens_a_constraint_of_its_parent_is_one_diagnostic() {
    let out = diagnostics(&format!(
        "interface Machine extends Component {{ type: \"vm\" | \"db\" }}\ninterface Any extends Machine {{ type: \"vm\" | \"db\" | \"lb\" }}\n{}",
        component("A", "Any", "")
    ));
    assert_eq!(out, ["ConstraintViolation@2:39"]);
}

#[test]
fn a_child_default_that_breaks_a_constraint_of_its_parent_is_one_diagnostic() {
    let out = diagnostics(&format!(
        "interface Machine extends Component {{ type: \"vm\" | \"db\" }}\ninterface Edge extends Machine {{ type = \"lb\" }}\n{}",
        component("A", "Edge", "")
    ));
    assert_eq!(out, ["ConstraintViolation@2:41"]);
}

#[test]
fn a_constraint_of_the_parent_holds_for_the_child_of_a_default() {
    let out = diagnostics(&format!(
        "interface Machine extends Component {{ type: \"vm\" | \"db\" }}\ninterface Mid extends Machine {{ sla = 99 }}\n{}",
        component("A", "Mid", ", type: \"lb\"")
    ));
    assert_eq!(out, ["ConstraintViolation@3:55"]);
}

#[test]
fn an_unused_interface_is_one_warning() {
    let out = diagnostics("interface Spare extends Component { label = \"s\" }\n");
    assert_eq!(out, ["UnusedInterface@1:11"]);
}

// ---- the new diagnostics, one each --------------------------------------------------------

#[test]
fn extends_cycles_are_one_diagnostic_each() {
    for text in [
        "interface A extends A { label = \"a\" }\n",
        "interface A extends B { label = \"a\" }\ninterface B extends A { label = \"b\" }\n",
        "interface A extends B { label = \"a\" }\ninterface B extends C { label = \"b\" }\ninterface C extends A { label = \"c\" }\n",
    ] {
        let out = diagnostics(text);
        assert_eq!(out, ["ExtendsCycle@1:11"], "{text}");
    }
}

#[test]
fn a_parent_that_is_not_a_type_is_one_diagnostic() {
    let out = diagnostics("interface A extends Nope { label = \"a\" }\n");
    assert_eq!(out, ["UnknownReference@1:21"]);
}

#[test]
fn an_import_that_overlaps_an_interface_is_one_diagnostic() {
    let out = diagnostics(&format!(
        "import {{ Vm }} from \"fx\"\ninterface Vm extends Component {{ label = \"mine\" }}\n{}",
        component("A", "Vm", "")
    ));
    assert_eq!(out, ["NameOverlap@1:10"]);
}

#[test]
fn an_import_that_overlaps_a_declaration_is_one_diagnostic() {
    let out = diagnostics(&format!(
        "import {{ Vm }} from \"fx\"\nconst Vm: Component = {{ label: \"v\", in: Z, fulfils: R }}\n{}",
        component("A", "Component", "")
    ));
    assert_eq!(out, ["NameOverlap@1:10"]);
}

#[test]
fn two_imports_of_one_name_are_one_diagnostic() {
    let out = diagnostics(&format!(
        "import {{ Vm }} from \"fx\"\nimport {{ Vm }} from \"gx\"\n{}",
        component("A", "Vm", "")
    ));
    assert_eq!(out, ["NameOverlap@2:10"]);
}

#[test]
fn a_field_the_base_type_lacks_is_one_diagnostic_in_an_interface_and_in_a_declaration() {
    let out = diagnostics(&format!(
        "interface Wide extends Component {{ needs = 2 }}\n{}",
        component("A", "Wide", "")
    ));
    assert_eq!(out, ["UnknownClause@1:36"]);
    let out = diagnostics(&component("A", "Component", ", needs: 2"));
    assert_eq!(out, ["UnknownClause@1:55"]);
}

#[test]
fn an_interface_constraint_on_a_field_the_base_type_lacks_is_one_diagnostic() {
    let out = diagnostics(&format!(
        "interface Wide extends Component {{ needs: number }}\n{}",
        component("A", "Wide", "")
    ));
    assert_eq!(out, ["UnknownClause@1:36"]);
}

// ---- the earlier forms, one diagnostic each -----------------------------------------------

#[test]
fn an_earlier_declaration_word_is_one_diagnostic_that_shows_the_new_form() {
    for (text, word) in [
        ("domain D \"d\" level zone\n", "const D: Domain"),
        (
            "component A \"a\" type vm  in Z  fulfils R\n",
            "const A: Component",
        ),
        ("role Q \"q\" needs 1\n", "const Q: Role"),
        ("service T \"t\"  requires R\n", "const T: Service"),
        ("scenario X \"x\"  fails Z\n", "const X: Scenario"),
        (
            "profile P \"p\" of component  type vm\n",
            "interface P extends Component",
        ),
        ("property P \"p\"\n  recovers(S)\n", "const P: Property"),
    ] {
        let (model, diags) = load_with(vec![("t.infra".into(), format!("{BASE}{text}"))], &[]);
        let old: Vec<_> = diags
            .iter()
            .filter(|d| d.code.to_string() == "OldForm")
            .collect();
        assert_eq!(old.len(), 1, "{text}: {diags:?}");
        assert_eq!(diags.len(), 1, "{text}: {diags:?}");
        let at = model.sources.location(old[0].span);
        assert_eq!((at.line, at.col), (BASE.lines().count() + 1, 1), "{text}");
        assert!(old[0].message.contains(word), "{text}: {}", old[0].message);
    }
}

#[test]
fn an_earlier_import_is_one_diagnostic() {
    let out = diagnostics("import aws\n");
    assert_eq!(out, ["OldForm@1:1"]);
}

#[test]
fn an_earlier_check_name_is_one_diagnostic_that_shows_the_new_one() {
    let (_, out) = load_text("meets_rto(S, G)\nconst G: Scenario = { label: \"g\", fails: [Z] }\n");
    assert_eq!(out, ["OldForm@1:1"]);
    let (_, out) = load_text("const P: Property = { label: \"p\", holds: single_active(R) }\n");
    assert_eq!(out, ["OldForm@1:42"]);
}

#[test]
fn an_earlier_field_name_is_one_diagnostic_that_shows_the_new_one() {
    let out = diagnostics(&component("A", "Component", ", max_repair: 1h"));
    assert_eq!(out, ["OldForm@1:55"]);
    let out = diagnostics(&format!(
        "interface Slow extends Component {{ max_repair = 1h }}\n{}",
        component("A", "Slow", "")
    ));
    assert_eq!(out, ["OldForm@1:36"]);
}

#[test]
fn an_earlier_level_argument_is_one_diagnostic() {
    let out = diagnostics("tolerates(S, 1).over(zone)\n");
    assert_eq!(out, ["OldForm@1:22"]);
}

#[test]
fn an_earlier_from_field_is_one_diagnostic() {
    let out = diagnostics(&component("A", "Component", ", from: Vm"));
    assert_eq!(out, ["OldForm@1:55"]);
}
