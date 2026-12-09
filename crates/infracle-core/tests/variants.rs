//! Variants (docs/variants.md): `extends`, `override const` and `delete`. The files a test has
//! are a table, which the core reads through the function `load_reading` is given.

use infracle_core::presets::Module;
use infracle_core::{load_reading, Code, Diagnostic, Model};

const FX: Module = Module {
    name: "fx",
    source: "module fx\nexport interface Vm extends Component {\n  label = \"vm\"\n  type = \"vm\"\n  sla = 99\n}\n",
};

/// A model with two roles, two components, a service, a scenario and a check.
const BASE: &str = r#"module base.m
const Z: Zone = { label: "z" }
const R: Role = { label: "r", needs: 1 }
const Q: Role = { label: "q", needs: 1 }
const C1: Component = { label: "c1", type: "vm", in: Z, fulfils: R }
const C2: Component = { label: "c2", type: "vm", in: Z, fulfils: Q, requires: [R] }
const S: Service = { label: "s", requires: [R, Q] }
const Lose: Scenario = { label: "lose", fails: [Z] }
survives(S, Lose)
"#;

const VARIANT_PATH: &str = "m/v.infra";
const BASE_PATH: &str = "m/base.infra";

/// The model of `members` (path, text), with the files of `files` readable by path.
fn load(members: &[(&str, &str)], files: &[(&str, &str)]) -> (Model, Vec<Diagnostic>) {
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
    load_reading(sources, &[FX], &read)
}

/// A variant at `m/v.infra` of `BASE` at `m/base.infra`.
fn variant(text: &str) -> (Model, Vec<Diagnostic>) {
    load(
        &[(VARIANT_PATH, &format!("extends \"./base.infra\"\n{text}"))],
        &[(BASE_PATH, BASE)],
    )
}

/// `Code path:line:col`, as `infracle check` places each diagnostic.
fn places(model: &Model, diags: &[Diagnostic]) -> Vec<String> {
    diags
        .iter()
        .map(|d| {
            let at = model.sources.location(d.span);
            format!("{} {}:{}:{}", d.code, at.path, at.line, at.col)
        })
        .collect()
}

fn codes(diags: &[Diagnostic]) -> Vec<Code> {
    diags.iter().map(|d| d.code).collect()
}

fn names(model: &Model) -> Vec<&str> {
    model.components.iter().map(|c| c.name.as_str()).collect()
}

#[test]
fn the_base_alone_has_no_diagnostic() {
    let (_, diags) = load(&[(BASE_PATH, BASE)], &[]);
    assert!(diags.is_empty(), "{diags:?}");
}

#[test]
fn an_empty_variant_is_its_base() {
    let (model, diags) = variant("");
    assert!(diags.is_empty(), "{diags:?}");
    assert_eq!(names(&model), ["C1", "C2"]);
    assert_eq!(model.assertions.len(), 1);
}

#[test]
fn override_replaces_in_place_and_an_addition_goes_last() {
    let (model, diags) = variant(
        "const C3: Component = { label: \"c3\", type: \"vm\", in: Z, fulfils: R }\n\
         override const C1: Component = { label: \"new c1\", type: \"vm\", in: Z, fulfils: Q }\n",
    );
    assert!(diags.is_empty(), "{diags:?}");
    assert_eq!(names(&model), ["C1", "C2", "C3"]);
    let c1 = model.components.iter().find(|c| c.name == "C1").unwrap();
    assert_eq!(c1.label, "new c1", "the body is the new one whole");
    assert_eq!(
        model.sources.path(c1.span.file),
        VARIANT_PATH,
        "an item keeps the file it was written in"
    );
}

#[test]
fn override_may_change_the_type() {
    let (model, diags) = variant(
        "override const C1: Role = { label: \"c1 is a role now\", needs: 1 }\n\
         override const C2: Component = { label: \"c2\", type: \"vm\", in: Z, fulfils: Q }\n",
    );
    assert!(diags.is_empty(), "{diags:?}");
    assert_eq!(names(&model), ["C2"]);
    assert_eq!(model.roles.len(), 3);
}

#[test]
fn delete_removes_a_declaration_and_the_ones_that_stay_are_in_base_order() {
    let (model, diags) = variant(
        "delete C2\ndelete Lose\ndelete survives(S, Lose)\n\
         override const S: Service = { label: \"s\", requires: [R] }\n",
    );
    assert!(diags.is_empty(), "{diags:?}");
    assert_eq!(names(&model), ["C1"]);
    assert!(model.assertions.is_empty());
    assert!(model.lookup("Lose").is_none());
}

#[test]
fn an_override_that_is_not_in_the_base_is_not_in_base() {
    let (model, diags) = variant("override const Nope: Role = { label: \"n\", needs: 1 }\n");
    assert_eq!(places(&model, &diags), ["NotInBase m/v.infra:2:16"]);
}

#[test]
fn a_delete_that_is_not_in_the_base_is_not_in_base() {
    let (model, diags) = variant("delete Nope\ndelete survives(S, Nope)\n");
    assert_eq!(
        places(&model, &diags),
        ["NotInBase m/v.infra:2:8", "NotInBase m/v.infra:3:8"]
    );
}

#[test]
fn only_a_const_can_be_overridden_or_deleted() {
    let base = "interface Big extends Component { type = \"vm\" }\n";
    let read = [(BASE_PATH, &format!("{base}{BASE}")[..])];
    let (model, diags) = load(
        &[(VARIANT_PATH, "extends \"./base.infra\"\ndelete Big\n")],
        &read,
    );
    assert!(codes(&diags).contains(&Code::NotInBase), "{diags:?}");
    let found = diags.iter().find(|d| d.code == Code::NotInBase).unwrap();
    assert!(found.message.contains("interface"), "{diags:?}");
    assert_eq!(model.sources.location(found.span).line, 2);
}

#[test]
fn override_and_delete_without_extends_are_not_in_base() {
    let (model, diags) = load(
        &[(
            VARIANT_PATH,
            "const Z: Zone = { label: \"z\" }\n\
             override const Z: Zone = { label: \"y\" }\n\
             delete Z\ndelete survives(S, Lose)\n",
        )],
        &[],
    );
    let found = places(&model, &diags);
    assert_eq!(
        found.iter().filter(|p| p.starts_with("NotInBase")).count(),
        3,
        "{found:?}"
    );
}

#[test]
fn a_repeated_override_or_delete_is_an_invalid_clause_at_the_second() {
    let (model, diags) = variant(
        "override const C1: Component = { label: \"a\", type: \"vm\", in: Z, fulfils: R }\n\
         override const C1: Component = { label: \"b\", type: \"vm\", in: Z, fulfils: R }\n\
         delete C2\ndelete C2\n\
         override const Q: Role = { label: \"q2\", needs: 1 }\ndelete Q\n\
         delete survives(S, Lose)\ndelete survives(S,   Lose)\n",
    );
    assert_eq!(
        places(&model, &diags),
        [
            "InvalidClause m/v.infra:3:16",
            "InvalidClause m/v.infra:5:8",
            "InvalidClause m/v.infra:7:8",
            "InvalidClause m/v.infra:9:8",
        ]
    );
    let c1 = model.components.iter().find(|c| c.name == "C1").unwrap();
    assert_eq!(c1.label, "a", "the first clause stands");
}

#[test]
fn a_const_with_a_base_name_wants_override() {
    let (model, diags) =
        variant("const C1: Component = { label: \"a\", type: \"vm\", in: Z, fulfils: R }\n");
    assert_eq!(
        places(&model, &diags),
        ["DuplicateDeclaration m/v.infra:2:7"]
    );
    assert!(diags[0].message.contains("override const C1"), "{diags:?}");
    let c1 = model.components.iter().find(|c| c.name == "C1").unwrap();
    assert_eq!(c1.label, "c1", "the base's stands");
}

#[test]
fn a_const_after_delete_of_its_name_wants_override_too() {
    let (model, diags) = variant(
        "delete C1\nconst C1: Component = { label: \"a\", type: \"vm\", in: Z, fulfils: R }\n",
    );
    assert_eq!(
        places(&model, &diags),
        ["DuplicateDeclaration m/v.infra:3:7"]
    );
    assert!(diags[0].message.contains("override const C1"), "{diags:?}");
    assert!(names(&model) == ["C2"], "{:?}", names(&model));
}

#[test]
fn a_deleted_name_that_is_still_used_is_one_diagnostic_listing_every_referrer() {
    // `R` is used by `C1`, by `C2` and by `S` (declarations), and by a check of the variant.
    let (model, diags) = variant(
        "delete R\n\
         const Lose2: Scenario = { label: \"l2\", fails: [R] }\n\
         survives(S, Lose2)\n",
    );
    let in_use: Vec<_> = diags
        .iter()
        .filter(|d| d.code == Code::DeletedInUse)
        .collect();
    assert_eq!(in_use.len(), 1, "one per deleted name: {diags:?}");
    let at = model.sources.location(in_use[0].span);
    assert_eq!((at.path.as_str(), at.line, at.col), (VARIANT_PATH, 2, 8));
    let message = &in_use[0].message;
    // The base places, with the name of what refers.
    for referrer in [
        "m/base.infra:5:",
        "(`C1`)",
        "m/base.infra:6:",
        "(`C2`)",
        "(`S`)",
        "m/v.infra:3:",
        "(`Lose2`)",
    ] {
        assert!(message.contains(referrer), "{referrer} in {message}");
    }
    assert!(
        !diags.iter().any(|d| d.code == Code::UnknownReference),
        "the use of a deleted name is not an unknown reference: {diags:?}"
    );
}

#[test]
fn a_check_that_names_a_deleted_name_is_a_referrer() {
    let (model, diags) = variant("delete Lose\n");
    assert_eq!(codes(&diags), [Code::DeletedInUse], "{diags:?}");
    assert!(
        diags[0].message.contains("check `survives`"),
        "{}",
        diags[0].message
    );
    assert_eq!(places(&model, &diags), ["DeletedInUse m/v.infra:2:8"]);
}

#[test]
fn deleting_the_users_with_the_name_is_clean() {
    let (_, diags) = variant("delete Lose\ndelete survives(S, Lose)\n");
    assert!(diags.is_empty(), "{diags:?}");
}

#[test]
fn a_check_is_matched_by_tokens_not_by_spaces_or_comments_and_every_copy_goes() {
    let base = "module b\nconst Z: Zone = { label: \"z\" }\n\
         const R: Role = { label: \"r\", needs: 1 }\n\
         const C: Component = { label: \"c\", type: \"vm\", in: Z, fulfils: R }\n\
         const S: Service = { label: \"s\", requires: [R] }\n\
         const L: Scenario = { label: \"l\", fails: [Z] }\n\
         survives(S, L)\n\
         survives( S,  // the scenario\n   L )\n\
         tolerates(S, 1).over(\"zone\")\n\
         tolerates(S, 1)\n";
    let run = |text: &str| {
        let read = [(BASE_PATH, base)];
        load(
            &[(VARIANT_PATH, &format!("extends \"./base.infra\"\n{text}"))],
            &read,
        )
    };
    let (model, diags) = run("");
    assert!(diags.is_empty(), "{diags:?}");
    assert_eq!(model.assertions.len(), 4, "the base has four checks");
    // Written differently from both copies: no space, a trailing comment.
    let (model, diags) = run("delete survives(S,L) // either\n");
    assert!(diags.is_empty(), "{diags:?}");
    assert_eq!(
        model.assertions.len(),
        2,
        "both copies of `survives(S, L)` are gone, the other two stay"
    );
    // A different call is another check.
    let (_, diags) = run("delete tolerates(S, 1).over(\"region\")\n");
    assert_eq!(codes(&diags), [Code::NotInBase], "{diags:?}");
}

#[test]
fn a_variant_check_that_equals_a_base_check_is_an_addition_not_a_match() {
    let (model, diags) = variant("survives(S, Lose)\n");
    assert!(diags.is_empty(), "{diags:?}");
    assert_eq!(model.assertions.len(), 2);
}

#[test]
fn a_missing_base_is_unknown_module_at_the_string() {
    let (model, diags) = load(
        &[(VARIANT_PATH, "extends \"./gone.infra\"\n")],
        &[(BASE_PATH, BASE)],
    );
    assert_eq!(places(&model, &diags), ["UnknownModule m/v.infra:1:9"]);
    assert!(diags[0].message.contains("cannot read"), "{diags:?}");
}

#[test]
fn an_absolute_or_bare_base_is_unknown_module() {
    for path in ["/etc/base.infra", "base.infra", "aws"] {
        let (model, diags) = load(
            &[(VARIANT_PATH, &format!("extends \"{path}\"\n"))],
            &[(BASE_PATH, BASE)],
        );
        assert_eq!(
            places(&model, &diags),
            ["UnknownModule m/v.infra:1:9"],
            "{path}"
        );
    }
}

#[test]
fn a_library_is_not_a_base() {
    let (model, diags) = load(
        &[(VARIANT_PATH, "extends \"./lib.infra\"\n")],
        &[(
            "m/lib.infra",
            "export interface A extends Component { type = \"vm\" }\n",
        )],
    );
    assert_eq!(places(&model, &diags), ["UnknownModule m/v.infra:1:9"]);
    assert!(diags[0].message.contains("library"), "{diags:?}");
}

#[test]
fn a_cycle_of_extends_is_import_cycle_at_the_string_that_closes_it() {
    let (model, diags) = load(
        &[(VARIANT_PATH, "extends \"./b.infra\"\n")],
        &[
            ("m/b.infra", "extends \"./c.infra\"\n"),
            ("m/c.infra", "extends \"./b.infra\"\n"),
        ],
    );
    assert_eq!(places(&model, &diags), ["ImportCycle m/c.infra:1:9"]);
    let (model, diags) = load(
        &[(VARIANT_PATH, "extends \"./v.infra\"\n")],
        &[("m/v.infra", "extends \"./v.infra\"\n")],
    );
    assert_eq!(places(&model, &diags), ["ImportCycle m/v.infra:1:9"]);
}

#[test]
fn a_member_of_a_model_of_several_files_cannot_extend() {
    let (model, diags) = load(
        &[
            ("d/a.infra", "extends \"./base.infra\"\n"),
            ("d/b.infra", "const Z: Zone = { label: \"z\" }\n"),
        ],
        &[("d/base.infra", BASE)],
    );
    assert_eq!(places(&model, &diags), ["InvalidClause d/a.infra:1:9"]);
}

#[test]
fn a_chain_applies_each_level_to_the_one_below() {
    let mid = "extends \"./base.infra\"\n\
               delete C2\n\
               override const C1: Component = { label: \"mid c1\", type: \"vm\", in: Z, fulfils: R }\n\
               const C3: Component = { label: \"c3\", type: \"vm\", in: Z, fulfils: Q }\n\
               delete survives(S, Lose)\n";
    let top = "extends \"./mid.infra\"\n\
               override const C3: Component = { label: \"top c3\", type: \"vm\", in: Z, fulfils: Q }\n\
               const C4: Component = { label: \"c4\", type: \"vm\", in: Z, fulfils: R }\n";
    let files = [(BASE_PATH, BASE), ("m/mid.infra", mid)];
    let (model, diags) = load(&[(VARIANT_PATH, top)], &files);
    assert!(diags.is_empty(), "{diags:?}");
    assert_eq!(names(&model), ["C1", "C3", "C4"]);
    let label = |n: &str| {
        model
            .components
            .iter()
            .find(|c| c.name == n)
            .unwrap()
            .label
            .clone()
    };
    assert_eq!(
        (label("C1").as_str(), label("C3").as_str()),
        ("mid c1", "top c3")
    );
    assert!(
        model.assertions.is_empty(),
        "the base check went at the middle"
    );
    // A name the middle deleted is not in the base of the top.
    let top = "extends \"./mid.infra\"\ndelete C2\n";
    let (model, diags) = load(&[(VARIANT_PATH, top)], &files);
    assert_eq!(places(&model, &diags), ["NotInBase m/v.infra:2:8"]);
    // A check of the lowest file can be deleted from the top.
    let mid_keeps = "extends \"./base.infra\"\n";
    let top = "extends \"./mid.infra\"\ndelete survives(S, Lose)\n";
    let (model, diags) = load(
        &[(VARIANT_PATH, top)],
        &[(BASE_PATH, BASE), ("m/mid.infra", mid_keeps)],
    );
    assert!(diags.is_empty(), "{diags:?}");
    assert!(model.assertions.is_empty());
}

#[test]
fn a_base_with_its_own_module_interface_and_import_comes_along() {
    let base = "module base.m\nimport { Vm } from \"fx\"\n\
         interface Big extends Vm {\n  sla = 99.9\n}\n\
         const Z: Zone = { label: \"z\" }\n\
         const R: Role = { label: \"r\", needs: 1 }\n\
         const C: Big = { label: \"c\", in: Z, fulfils: R }\n";
    // The variant has another `module`, and names the base's `Vm` and `Big` without importing.
    let variant = "module other.v\nextends \"./base.infra\"\n\
         const D: Big = { label: \"d\", in: Z, fulfils: R }\n\
         const E: Vm = { label: \"e\", in: Z, fulfils: R }\n";
    let (model, diags) = load(&[(VARIANT_PATH, variant)], &[(BASE_PATH, base)]);
    assert!(diags.is_empty(), "{diags:?}");
    assert_eq!(names(&model), ["C", "D", "E"]);
}

#[test]
fn the_variants_own_import_works_beside_the_base() {
    let variant = "import { Vm } from \"fx\"\nextends \"./base.infra\"\n\
         const D: Vm = { label: \"d\", in: Z, fulfils: R }\n";
    let (_, diags) = load(&[(VARIANT_PATH, variant)], &[(BASE_PATH, BASE)]);
    assert!(diags.is_empty(), "{diags:?}");
}

#[test]
fn a_base_file_is_read_once_with_its_own_parse_errors_reported_in_it() {
    let (model, diags) = load(
        &[(VARIANT_PATH, "extends \"./base.infra\"\n")],
        &[(BASE_PATH, "const A: = oops\n")],
    );
    let found = places(&model, &diags);
    assert!(
        found.iter().all(|p| p.contains("m/base.infra")),
        "{found:?}"
    );
    assert!(!found.is_empty());
}

// Field overrides: `override X { ... }` (docs/variants.md, "Overriding fields").

fn component<'a>(model: &'a Model, name: &str) -> &'a infracle_core::model::Component {
    model.components.iter().find(|c| c.name == name).unwrap()
}

#[test]
fn a_field_override_replaces_the_fields_it_writes_and_keeps_the_rest() {
    let (model, diags) = variant(
        "const Z2: Zone = { label: \"z2\" }\n\
         override C1 { label: \"new c1\", estimate: 99.9, in: Z2 }\n",
    );
    assert!(diags.is_empty(), "{diags:?}");
    assert_eq!(names(&model), ["C1", "C2"], "it stays at the base place");
    let c1 = component(&model, "C1");
    assert_eq!(c1.label, "new c1", "a field the base has is replaced");
    assert!(c1.figures.estimate.is_some(), "a field it has not is added");
    assert_eq!(c1.ty.as_deref(), component(&model, "C2").ty.as_deref());
    let z2 = model.domains.iter().position(|d| d.name == "Z2").unwrap();
    assert_eq!(
        c1.placed,
        [infracle_core::ids::DomainId(z2 as u32)],
        "`in` is the new zone"
    );
    let roles: Vec<_> = model.roles.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(roles, ["R", "Q"], "`fulfils` stays: R still has its member");
    assert_eq!(
        model.sources.path(c1.span.file),
        BASE_PATH,
        "it is still the base declaration"
    );
}

#[test]
fn a_field_override_replaces_a_list_whole() {
    let (model, diags) = variant(
        "const R2: Role = { label: \"r2\", needs: 1 }\n\
         const C3: Component = { label: \"c3\", type: \"vm\", in: Z, fulfils: R2 }\n\
         override C2 { requires: [R2] }\n",
    );
    assert!(diags.is_empty(), "{diags:?}");
    let c2 = component(&model, "C2");
    assert_eq!(c2.requires.len(), 1, "the base's `[R]` is not appended to");
    let r2 = model.roles.iter().position(|r| r.name == "R2").unwrap();
    assert_eq!(
        c2.requires[0].target,
        infracle_core::model::Target::Role(infracle_core::ids::RoleId(r2 as u32))
    );
}

#[test]
fn a_field_override_keeps_the_type_and_the_type_judges_its_fields() {
    // `needs` is a field of `Role`, not of `Component`: the type stays `Component`.
    let (model, diags) = variant("override C1 { needs: 2 }\n");
    assert_eq!(places(&model, &diags), ["UnknownClause m/v.infra:2:15"]);
}

#[test]
fn a_field_override_is_one_clause_for_its_name() {
    let (model, diags) = variant(
        "override C1 { label: \"a\" }\n\
         override C1 { label: \"b\" }\n\
         override const C2: Component = { label: \"x\", type: \"vm\", in: Z, fulfils: Q }\n\
         override C2 { label: \"y\" }\n\
         override Q { label: \"q2\" }\n\
         delete Q\n\
         delete R\n\
         override R { label: \"r2\" }\n",
    );
    let found = places(&model, &diags);
    // The `delete R` leaves its users in use, which is its own diagnostic and not tested here.
    let clauses: Vec<_> = found.iter().filter(|p| p.starts_with("Invalid")).collect();
    assert_eq!(
        clauses,
        [
            "InvalidClause m/v.infra:3:10",
            "InvalidClause m/v.infra:5:10",
            "InvalidClause m/v.infra:7:8",
            "InvalidClause m/v.infra:9:10",
        ]
    );
    assert_eq!(
        component(&model, "C1").label,
        "a",
        "the first clause stands"
    );
    assert_eq!(component(&model, "C2").label, "x");
}

#[test]
fn a_field_override_of_a_name_the_base_lacks_or_an_interface_is_not_in_base() {
    let (model, diags) = variant("override Nope { label: \"n\" }\n");
    assert_eq!(places(&model, &diags), ["NotInBase m/v.infra:2:10"]);
    assert!(diags[0].message.contains("no `Nope`"), "{diags:?}");
    assert!(
        !names(&model).contains(&"Nope"),
        "nothing is declared in its place"
    );

    let base = format!("interface Big extends Component {{ type = \"vm\" }}\n{BASE}");
    let (model, diags) = load(
        &[(
            VARIANT_PATH,
            "extends \"./base.infra\"\noverride Big { sla: 1 }\n",
        )],
        &[(BASE_PATH, &base)],
    );
    let found: Vec<_> = diags.iter().filter(|d| d.code == Code::NotInBase).collect();
    assert_eq!(found.len(), 1, "{diags:?}");
    assert_eq!(model.sources.location(found[0].span).col, 10);
    assert!(found[0].message.contains("interface"), "{diags:?}");
}

#[test]
fn a_field_override_without_extends_is_not_in_base() {
    let (model, diags) = load(
        &[(
            VARIANT_PATH,
            "const Z: Zone = { label: \"z\" }\noverride Z { label: \"y\" }\n",
        )],
        &[],
    );
    assert_eq!(places(&model, &diags), ["NotInBase m/v.infra:2:10"]);
}

#[test]
fn a_field_written_twice_is_an_invalid_clause_at_the_second() {
    // `label` is replaced at the base place, so the second one is a duplicate; `estimate` is
    // not in the base, so its second is a duplicate of the first.
    let (model, diags) =
        variant("override C1 { label: \"a\", estimate: 99, label: \"b\", estimate: 98 }\n");
    assert_eq!(
        places(&model, &diags),
        [
            "InvalidClause m/v.infra:2:41",
            "InvalidClause m/v.infra:2:53"
        ]
    );
    assert!(
        diags[0].message.contains("`label` is given twice"),
        "{diags:?}"
    );
    assert_eq!(component(&model, "C1").label, "a", "the first stands");
}

#[test]
fn a_field_override_when_the_base_cannot_be_built_is_dropped() {
    let (model, diags) = load(
        &[(
            VARIANT_PATH,
            "extends \"./gone.infra\"\noverride C1 { label: \"a\" }\n",
        )],
        &[(BASE_PATH, BASE)],
    );
    assert_eq!(places(&model, &diags), ["UnknownModule m/v.infra:1:9"]);
}

#[test]
fn a_field_override_in_a_member_of_a_model_directory_is_dropped_with_the_extends_error() {
    let (model, diags) = load(
        &[
            (
                "d/a.infra",
                "extends \"./base.infra\"\noverride Z { label: \"a\" }\n",
            ),
            ("d/b.infra", "const Z: Zone = { label: \"z\" }\n"),
        ],
        &[("d/base.infra", BASE)],
    );
    assert_eq!(places(&model, &diags), ["InvalidClause d/a.infra:1:9"]);
}

#[test]
fn a_file_with_a_field_override_is_no_library() {
    let (model, diags) = load(
        &[
            (
                "m/lib.infra",
                "export interface A extends Component { type = \"vm\" }\noverride X { label: \"a\" }\n",
            ),
            (VARIANT_PATH, "import { A } from \"./lib.infra\"\n"),
        ],
        &[],
    );
    assert_eq!(
        places(&model, &diags),
        [
            "NotInBase m/lib.infra:2:10",
            "UnknownModule m/v.infra:1:19",
            "UnusedInterface m/lib.infra:1:18"
        ]
    );
}

#[test]
fn the_name_in_a_field_override_refers_to_the_base_declaration() {
    use infracle_core::model::RefTarget;
    let (model, diags) = variant("override C1 { label: \"a\" }\n");
    assert!(diags.is_empty(), "{diags:?}");
    let base_name = component(&model, "C1").span;
    let at = model
        .refs
        .iter()
        .find(|r| model.sources.path(r.at.file) == VARIANT_PATH)
        .expect("the name in `override C1` has a reference");
    assert_eq!(at.to, RefTarget::Decl(base_name));
    let overrides = &model.field_overrides[&base_name].clauses;
    assert_eq!(overrides.len(), 1);
    assert_eq!(overrides[0].at, at.at);
    assert_eq!(overrides[0].fields, ["label"]);
}

#[test]
fn a_chain_applies_a_field_override_to_what_the_files_before_it_left() {
    let mid = "extends \"./base.infra\"\n\
               override const C1: Component = { label: \"mid c1\", type: \"vm\", in: Z, fulfils: R }\n\
               override C2 { label: \"mid c2\" }\n";
    let files = [(BASE_PATH, BASE), ("m/mid.infra", mid)];
    // After an `override const`, a field override changes the replacement.
    let top =
        "extends \"./mid.infra\"\noverride C1 { estimate: 99.9 }\noverride C2 { estimate: 99 }\n";
    let (model, diags) = load(&[(VARIANT_PATH, top)], &files);
    assert!(diags.is_empty(), "{diags:?}");
    let c1 = component(&model, "C1");
    assert_eq!(c1.label, "mid c1");
    assert!(c1.figures.estimate.is_some());
    let c2 = component(&model, "C2");
    assert_eq!(c2.label, "mid c2", "the middle's field override stands");
    assert!(c2.figures.estimate.is_some());
    // Each file may write one clause for a name: the top may replace what the middle patched.
    let top = "extends \"./mid.infra\"\noverride const C2: Component = { label: \"top c2\", type: \"vm\", in: Z, fulfils: Q }\n";
    let (model, diags) = load(&[(VARIANT_PATH, top)], &files);
    assert!(diags.is_empty(), "{diags:?}");
    assert_eq!(component(&model, "C2").label, "top c2");
    // The field overrides of a declaration are kept base first.
    let top = "extends \"./mid.infra\"\noverride C2 { estimate: 99 }\n";
    let (model, diags) = load(&[(VARIANT_PATH, top)], &files);
    assert!(diags.is_empty(), "{diags:?}");
    let c2 = component(&model, "C2");
    let overrides = &model.field_overrides[&c2.span].clauses;
    let files: Vec<_> = overrides
        .iter()
        .map(|o| (model.sources.path(o.at.file), o.fields.clone()))
        .collect();
    assert_eq!(
        files,
        [
            ("m/mid.infra", vec!["label".to_string()]),
            (VARIANT_PATH, vec!["estimate".to_string()])
        ]
    );
}

/// A base whose two components carry `terraform` addresses.
const TRACKED: &str = r#"module base.m
const Z: Zone = { label: "z" }
const R: Role = { label: "r", needs: 1 }
const C1: Component = { label: "c1", type: "vm", in: Z, fulfils: R, terraform: "aws_instance.a" }
const C2: Component = { label: "c2", type: "vm", in: Z, fulfils: R, terraform: "aws_instance.b" }
"#;

fn tracked_variant(text: &str) -> (Model, Vec<Diagnostic>) {
    load(
        &[(VARIANT_PATH, &format!("extends \"./base.infra\"\n{text}"))],
        &[(BASE_PATH, TRACKED)],
    )
}

#[test]
fn a_terraform_address_a_variant_repeats_is_reported_in_the_variant() {
    // `C1` keeps its place ahead of `C2`, so the variant's address is read first; the error still
    // goes to the variant, the file that has to change.
    for text in [
        "override C1 { terraform: \"aws_instance.b\" }",
        "override const C1: Component = { label: \"c1\", type: \"vm\", in: Z, fulfils: R, terraform: \"aws_instance.b\" }",
    ] {
        let (model, diags) = tracked_variant(text);
        assert_eq!(
            places(&model, &diags),
            ["InvalidClause m/v.infra:2:".to_string() + &col_of(text, "\"aws_instance.b\"")],
            "{text}"
        );
        assert!(diags[0].message.contains("`C2`"), "{:?}", diags[0].message);
    }
    // An added declaration comes after the base, and is reported where it was before.
    let text = "const C3: Component = { label: \"c3\", type: \"vm\", in: Z, fulfils: R, terraform: \"aws_instance.a\" }";
    let (model, diags) = tracked_variant(text);
    assert_eq!(
        places(&model, &diags),
        ["InvalidClause m/v.infra:2:".to_string() + &col_of(text, "\"aws_instance.a\"")]
    );
    assert!(diags[0].message.contains("`C1`"), "{:?}", diags[0].message);
}

#[test]
fn a_terraform_address_repeated_in_one_file_is_reported_at_the_second() {
    let text = TRACKED.replace("aws_instance.b", "aws_instance.a");
    let (model, diags) = load(&[(BASE_PATH, &text)], &[]);
    let line = text.lines().nth(4).unwrap();
    assert_eq!(
        places(&model, &diags),
        ["InvalidClause m/base.infra:5:".to_string() + &col_of(line, "\"aws_instance.a\"")]
    );
}

/// The 1-based column of `needle` in `line`.
fn col_of(line: &str, needle: &str) -> String {
    (line.find(needle).unwrap() + 1).to_string()
}
