//! Profiles and built-in modules: `from` expands to the same model as writing the values out.

use infracle_core::check::check;
use infracle_core::presets::{self, Module};
use infracle_core::temporal::{Config, Temporal};
use infracle_core::{load_with, Analysis, Basis, Bounds, Checked, Diagnostic};

/// A test-only built-in module, so the tests do not depend on what `presets/` holds.
const FX: Module = Module {
    name: "fx",
    source: r#"module fx
profile Vm "plain vm" of component
  type vm  sla 99.5  estimate 99  mtbf 720h  mttr 45m
  source "https://example.invalid/sla"  as_of "2026-12-03"
profile Pair "failover pair" of role
  needs 1  mode failover  switchover 60s  sla 99.9
  source "https://example.invalid/sla"  as_of "2026-03-01"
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
role Web "web" needs 1 sla 99.9  requires Database
service Orders "orders" slo 99.9  requires Web
scenario LoseAz1 "az1 down"  fails Az1
survives(Orders, LoseAz1)
tolerates(Orders, 1).over(zone)
property NoSplitBrain "one primary"
  single_active(Database)
property DbHeals "db recovers"
  recovers(Orders).faults(1)
"#;

#[test]
fn from_expands_to_the_values_written_out() {
    let with_profiles = format!(
        r#"import fx
profile Zone "zone" of domain level zone estimate 99.95
profile Own "own vm" of component type vm estimate 98
domain Az1 "a" from Zone
domain Az2 "b" from Zone  estimate 99.5
component Db1 "d1" from fx.Vm  mtbf 2000h  in Az1  fulfils Database primary
component Db2 "d2" from fx.Vm  estimate 98  in Az2  fulfils Database
component App "app" from Own  sla 99.5  in Az1  fulfils Web
role Database "db" from fx.Pair  fencing on
{SHAPE}"#
    );
    let written_out = format!(
        r#"domain Az1 "a" level zone estimate 99.95
domain Az2 "b" level zone estimate 99.5
component Db1 "d1" type vm sla 99.5 estimate 99 mtbf 2000h mttr 45m  in Az1  fulfils Database primary
component Db2 "d2" type vm sla 99.5 estimate 98 mtbf 720h mttr 45m  in Az2  fulfils Database
component App "app" type vm estimate 98 sla 99.5  in Az1  fulfils Web
role Database "db" needs 1 mode failover switchover 60s sla 99.9 fencing on
{SHAPE}"#
    );
    let got = outputs(&with_profiles);
    assert!(got.contains("NotDecided") || got.contains("Met") || got.contains("Unmet"));
    assert_eq!(got, outputs(&written_out));
}

#[test]
fn profiles_are_not_nodes() {
    let out = diagnostics(
        "import fx\nprofile Own \"own\" of component type vm sla 99\nprofile R \"r\" of role needs 1\n",
    );
    assert_eq!(out, Vec::<String>::new());
    let (model, _) = load_with(
        vec![(
            "t.infra".into(),
            "profile Own \"own\" of component type vm\n".into(),
        )],
        &[FX],
    );
    assert!(model.components.is_empty());
}

#[test]
fn one_diagnostic_for_each_mistake() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "an unknown profile",
            "component A \"a\" from Missing\n",
            "UnknownReference@1:22",
        ),
        (
            "a qualified name whose module is not imported",
            "component A \"a\" from fx.Vm\n",
            "UnknownReference@1:22",
        ),
        (
            "a profile the module does not have",
            "import fx\ncomponent A \"a\" from fx.Nope\n",
            "UnknownReference@2:22",
        ),
        ("an unknown module", "import nope\n", "UnknownModule@1:1"),
        (
            "a profile of another kind",
            "import fx\ncomponent A \"a\" from fx.Pair\n",
            "WrongKind@2:22",
        ),
        (
            "from on a profile",
            "profile P \"p\" of component type vm\nprofile Q \"q\" of component from P\n",
            "UnknownClause@2:28",
        ),
        (
            "an inherited value of the wrong type",
            "profile P \"p\" of component sla \"high\"\ncomponent A \"a\" type vm from P\n",
            "InvalidClause@2:30",
        ),
        (
            "an inherited value of the wrong type, no other use",
            "profile P \"p\" of component sla \"high\"\n",
            "InvalidClause@1:32",
        ),
        (
            "a date that does not exist",
            "profile P \"p\" of component type vm as_of \"2026-02-30\"\n",
            "InvalidClause@1:42",
        ),
        (
            "an as_of that is not a date",
            "profile P \"p\" of component type vm as_of \"last week\"\n",
            "InvalidClause@1:42",
        ),
        (
            "a profile without of",
            "profile P \"p\" type vm\n",
            "InvalidClause@1:9",
        ),
        (
            "a profile id used twice",
            "profile P \"p\" of component\ncomponent P \"c\" type vm\n",
            "DuplicateDeclaration@2:11",
        ),
        (
            "a relation clause on a profile",
            "profile P \"p\" of component in Az1\n",
            "UnknownClause@1:28",
        ),
        (
            "a clause the profile's kind lacks",
            "profile P \"p\" of component needs 2\n",
            "UnknownClause@1:28",
        ),
    ];
    for (what, text, want) in cases {
        let mut got = diagnostics(text);
        got.retain(|d| !d.starts_with("OrphanComponent") && !d.starts_with("UnplacedComponent"));
        assert_eq!(got, vec![want.to_string()], "{what}");
    }
}

#[test]
fn an_error_inherited_from_a_profile_points_at_from() {
    let (model, diags) = load_with(
        vec![(
            "t.infra".into(),
            "profile P \"p\" of component sla \"high\"\ncomponent A \"a\" from P\n".into(),
        )],
        &[FX],
    );
    assert_eq!(diags.len(), 1);
    let at = model.sources.location(diags[0].span);
    assert_eq!((at.line, at.col), (2, 22));
    assert!(diags[0].message.contains("inherited from `P`"));
}

#[test]
fn a_built_in_module_holds_only_profiles() {
    let bad = Module {
        name: "bad",
        source: "module bad\ncomponent C \"c\" type vm\n",
    };
    let (_, diags) = load_with(vec![("t.infra".into(), "import bad\n".into())], &[bad]);
    assert_eq!(diags.len(), 1, "{diags:?}");
    assert_eq!(format!("{}", diags[0].code), "UnknownKind");
}

#[test]
fn built_in_ids_are_reachable_only_by_qualified_name() {
    let out = diagnostics("import fx\ncomponent A \"a\" from Vm\n");
    assert!(
        out.contains(&"UnknownReference@2:22".to_string()),
        "{out:?}"
    );
}

#[test]
fn every_built_in_module_loads_clean_and_cites_its_source() {
    for m in presets::MODULES {
        let (model, mut diags) = load_with(
            vec![("t.infra".into(), format!("import {}\n", m.name))],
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
        assert!(p.as_of.is_some(), "{} has no as_of", p.name);
    }
}

#[test]
fn a_model_without_import_loads_no_built_in_file() {
    let (model, _) = load_with(vec![("t.infra".into(), "".into())], presets::MODULES);
    assert!(!model.sources.has_path("<builtin>/aws.infra"));
    let (model, _) = load_with(
        vec![("t.infra".into(), "import aws\n".into())],
        presets::MODULES,
    );
    assert!(model.sources.has_path("<builtin>/aws.infra"));
}
