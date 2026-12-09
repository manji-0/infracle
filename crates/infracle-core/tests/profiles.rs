//! Interfaces and built-in modules: a declared type expands to the same model as writing the
//! values out.

use infracle_core::check::check;
use infracle_core::presets::{self, Module};
use infracle_core::temporal::{Config, Temporal};
use infracle_core::{load_with, Analysis, Basis, Bounds, Checked, Diagnostic};

/// A test-only built-in module, so the tests do not depend on what `presets/` holds.
const FX: Module = Module {
    name: "fx",
    source: r#"module fx
export interface Vm extends Component {
  label = "plain vm"
  type = "vm"
  sla = 99.5
  estimate = 99
  mtbf = 720h
  mttr = 45m
  source = "https://example.invalid/sla"
  asOf = "2026-12-03"
}
export interface Pair extends Role {
  label = "failover pair"
  needs = 1
  mode = "failover"
  switchover = 60s
  sla = 99.9
  source = "https://example.invalid/sla"
  asOf = "2026-03-01"
}
"#,
};

fn diagnostics(text: &str) -> Vec<String> {
    let (model, mut diags) = load_with(vec![("t.infra".into(), text.into())], &[FX]);
    diags.extend(check(&model));
    diags
        .iter()
        .map(|d| {
            let at = model.sources.location(d.span);
            format!("{}@{}:{}", d.code, at.line, at.col)
        })
        .collect()
}

/// Everything the commands print, as one string, for both bases.
fn outputs(text: &str) -> String {
    let (model, diags) = load_with(vec![("t.infra".into(), text.into())], &[FX]);
    let checked = Checked::new(&model, diags).unwrap_or_else(|d| panic!("{}", render(&model, &d)));
    let temporal = Temporal::new(&checked);
    let mut out = String::new();
    for basis in [Basis::Estimate, Basis::Sla] {
        let a = Analysis::new(&checked, basis, Bounds::default());
        for s in model.service_ids() {
            out += &format!("{:?}\n{:?}\n", a.avail(s), a.cuts(s));
        }
        for i in 0..model.assertions.len() {
            out += &format!("{:?}\n", a.assertion(i));
        }
    }
    for i in 0..model.properties.len() {
        out += &format!("{:?}\n", temporal.verify(i, Config::default()));
    }
    out
}

fn render(model: &infracle_core::Model, diags: &[Diagnostic]) -> String {
    diags
        .iter()
        .map(|d| d.render(&model.sources))
        .collect::<Vec<_>>()
        .join("\n")
}

const SHAPE: &str = r#"
const Web: Role = { label: "web", needs: 1, sla: 99.9, requires: [Database] }
const Orders: Service = { label: "orders", slo: 99.9, requires: [Web] }
const LoseAz1: Scenario = { label: "az1 down", fails: [Az1] }
survives(Orders, LoseAz1)
tolerates(Orders, 1).over("zone")
const NoSplitBrain: Property = { label: "one primary", holds: singleActive(Database) }
const DbHeals: Property = { label: "db recovers", holds: recovers(Orders).faults(1) }
"#;

#[test]
fn a_type_expands_to_the_values_written_out() {
    let with_profiles = format!(
        r#"import {{ Vm, Pair }} from "fx"
interface ZoneProfile extends Zone {{
  label = "zone"
  estimate = 99.95
}}
interface Own extends Component {{
  label = "own vm"
  type = "vm"
  estimate = 98
}}
const Az1: ZoneProfile = {{ label: "a" }}
const Az2: ZoneProfile = {{ label: "b", estimate: 99.5 }}
const Db1: Vm = {{ label: "d1", mtbf: 2000h, in: Az1, fulfils: primary(Database) }}
const Db2: Vm = {{ label: "d2", estimate: 98, in: Az2, fulfils: Database }}
const App: Own = {{ label: "app", sla: 99.5, in: Az1, fulfils: Web }}
const Database: Pair = {{ label: "db", fencing: true }}
{SHAPE}"#
    );
    // A declaration that writes any of `estimate`, `mtbf` and `mttr` takes none of the three
    // from its type: Db1 keeps only its `mtbf`, Db2 only its `estimate`.
    let written_out = format!(
        r#"const Az1: Zone = {{ label: "a", estimate: 99.95 }}
const Az2: Zone = {{ label: "b", estimate: 99.5 }}
const Db1: Component = {{ label: "d1", type: "vm", sla: 99.5, mtbf: 2000h,
  in: Az1, fulfils: primary(Database) }}
const Db2: Component = {{ label: "d2", type: "vm", sla: 99.5, estimate: 98,
  in: Az2, fulfils: Database }}
const App: Component = {{ label: "app", type: "vm", estimate: 98, sla: 99.5, in: Az1, fulfils: Web }}
const Database: Role = {{ label: "db", needs: 1, mode: "failover", switchover: 60s, sla: 99.9,
  fencing: true }}
{SHAPE}"#
    );
    let got = outputs(&with_profiles);
    assert!(got.contains("NotDecided") || got.contains("Met") || got.contains("Unmet"));
    assert_eq!(got, outputs(&written_out));
}

#[test]
fn interfaces_are_not_nodes() {
    // An interface nobody uses is a warning, and it adds no component or role to the model.
    let out = diagnostics(
        "import {} from \"fx\"\ninterface Own extends Component {\n  label = \"own\"\n  type = \"vm\"\n  sla = 99\n}\ninterface R extends Role {\n  label = \"r\"\n  needs = 1\n}\n",
    );
    assert_eq!(out, ["UnusedInterface@2:11", "UnusedInterface@7:11"]);
    let (model, _) = load_with(
        vec![(
            "t.infra".into(),
            "interface Own extends Component {\n  label = \"own\"\n  type = \"vm\"\n}\n".into(),
        )],
        &[FX],
    );
    assert!(model.components.is_empty());
}

#[test]
fn one_diagnostic_for_each_mistake() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "an unknown type",
            "const A: Missing = { label: \"a\" }\n",
            "UnknownReference@1:10",
        ),
        (
            "a type of a module that is not imported",
            "const A: Vm = { label: \"a\" }\n",
            "UnknownReference@1:10",
        ),
        (
            "a name the module does not export",
            "import { Nope } from \"fx\"\nconst A: Nope = { label: \"a\" }\n",
            "UnknownReference@1:10",
        ),
        (
            "an unknown module",
            "import { Vm } from \"nope\"\n",
            "UnknownModule@1:20",
        ),
        (
            "a component where a role belongs",
            "import { Vm } from \"fx\"\nconst A: Vm = { label: \"a\" }\nconst S: Service = { label: \"s\", requires: [A] }\n",
            "WrongKind@3:45",
        ),
        (
            "an interface without a parent",
            "interface P {\n  label = \"p\"\n}\n",
            "Syntax@1:13",
        ),
        (
            "a field the base type lacks",
            "interface Q extends Component {\n  label = \"q\"\n  from = P\n}\n",
            "UnknownClause@3:3",
        ),
        (
            "an inherited value of the wrong type",
            "interface P extends Component {\n  label = \"p\"\n  sla = \"high\"\n}\nconst A: P = { label: \"a\", type: \"vm\" }\n",
            "InvalidClause@5:10",
        ),
        (
            "a value of the wrong type, no other use",
            "interface P extends Component {\n  label = \"p\"\n  sla = \"high\"\n}\n",
            "InvalidClause@3:9",
        ),
        (
            "a date that does not exist",
            "interface P extends Component {\n  label = \"p\"\n  type = \"vm\"\n  asOf = \"2026-02-30\"\n}\n",
            "InvalidClause@4:10",
        ),
        (
            "an asOf that is not a date",
            "interface P extends Component {\n  label = \"p\"\n  type = \"vm\"\n  asOf = \"last week\"\n}\n",
            "InvalidClause@4:10",
        ),
        (
            "an interface and a declaration with one name",
            "interface P extends Component {\n  label = \"p\"\n}\nconst P: Component = { label: \"c\", type: \"vm\" }\n",
            "DuplicateDeclaration@4:7",
        ),
        (
            "a relation set as a default on an interface",
            "interface P extends Component {\n  label = \"p\"\n  in = Az1\n}\n",
            "InvalidClause@3:3",
        ),
        (
            "a field the interface's base type lacks",
            "interface P extends Component {\n  label = \"p\"\n  needs = 2\n}\n",
            "UnknownClause@3:3",
        ),
    ];
    for (what, text, want) in cases {
        let mut got = diagnostics(text);
        got.retain(|d| {
            !d.starts_with("OrphanComponent")
                && !d.starts_with("UnplacedComponent")
                && !d.starts_with("UnusedInterface")
        });
        assert_eq!(got, vec![want.to_string()], "{what}");
    }
}

#[test]
fn an_error_inherited_from_an_interface_points_at_the_annotation() {
    let (model, diags) = load_with(
        vec![(
            "t.infra".into(),
            "interface P extends Component {\n  label = \"p\"\n  sla = \"high\"\n}\nconst A: P = { label: \"a\" }\n".into(),
        )],
        &[FX],
    );
    assert_eq!(diags.len(), 1);
    let at = model.sources.location(diags[0].span);
    assert_eq!((at.line, at.col), (5, 10));
    assert!(diags[0].message.contains("inherited from `P`"));
}

#[test]
fn a_built_in_module_holds_only_interfaces() {
    let bad = Module {
        name: "bad",
        source: "module bad\nconst C: Component = { label: \"c\", type: \"vm\" }\n",
    };
    let (_, diags) = load_with(
        vec![("t.infra".into(), "import {} from \"bad\"\n".into())],
        &[bad],
    );
    assert_eq!(diags.len(), 1, "{diags:?}");
    assert_eq!(format!("{}", diags[0].code), "UnknownKind");
}

#[test]
fn built_in_types_are_reachable_only_by_import() {
    let out = diagnostics("import {} from \"fx\"\nconst A: Vm = { label: \"a\" }\n");
    assert!(
        out.contains(&"UnknownReference@2:10".to_string()),
        "{out:?}"
    );
}

#[test]
fn every_built_in_module_loads_clean_and_cites_its_source() {
    for m in presets::MODULES {
        let (model, mut diags) = load_with(
            vec![(
                "t.infra".into(),
                format!("import {{}} from \"{}\"\n", m.name),
            )],
            presets::MODULES,
        );
        diags.extend(check(&model));
        assert!(diags.is_empty(), "{}: {}", m.name, render(&model, &diags));
    }
    for p in presets::list(presets::MODULES) {
        assert!(
            p.source.as_deref().is_some_and(|s| !s.is_empty()),
            "{} has no source",
            p.name
        );
        assert!(p.as_of.is_some(), "{} has no asOf", p.name);
    }
}

#[test]
fn a_model_without_import_loads_no_built_in_file() {
    let (model, _) = load_with(vec![("t.infra".into(), "".into())], presets::MODULES);
    assert!(!model.sources.has_path("<builtin>/aws.infra"));
    let (model, _) = load_with(
        vec![("t.infra".into(), "import {} from \"aws\"\n".into())],
        presets::MODULES,
    );
    assert!(model.sources.has_path("<builtin>/aws.infra"));
}
