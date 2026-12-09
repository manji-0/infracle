//! The repair figures of a declaration (docs/language-reference.md): how a type's defaults, the
//! declaration's own fields and its `override`s combine, and the warnings for figures that
//! contradict each other. The files a test has are a table, which the core reads through the
//! function `load_reading` is given.

use infracle_core::{load_reading, Diagnostic, Model};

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
    load_reading(sources, &[], &read)
}

fn one(text: &str) -> (Model, Vec<Diagnostic>) {
    load(&[("m.infra", text)], &[])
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

const SERVICE: &str = "const R: Role = { label: \"r\", needs: 1 }\n\
const S: Service = { label: \"s\", requires: [R] }\n";

#[test]
fn max_repair_below_the_mean_repair_is_a_warning_at_max_repair() {
    let text = format!(
        "const C: Component = {{ label: \"c\", mtbf: 100h, mttr: 8h, maxRepair: 10m, scope: \"global\", fulfils: R }}\n{SERVICE}"
    );
    let (model, diags) = one(&text);
    assert_eq!(places(&model, &diags), ["MaxRepairBelowMttr m.infra:1:58"]);
    assert!(
        diags[0]
            .message
            .contains("`maxRepair` 10m is below `mttr` 8h"),
        "{}",
        diags[0].message
    );
}

#[test]
fn max_repair_equal_to_or_above_the_mean_repair_is_silent() {
    for max_repair in ["8h", "9h"] {
        let text = format!(
            "const C: Component = {{ label: \"c\", mtbf: 100h, mttr: 8h, maxRepair: {max_repair}, scope: \"global\", fulfils: R }}\n{SERVICE}"
        );
        let (_, diags) = one(&text);
        assert!(diags.is_empty(), "{max_repair}: {diags:?}");
    }
}

#[test]
fn a_domain_is_compared_too() {
    let text = format!(
        "const Z: Zone = {{ label: \"z\", mtbf: 1000h, mttr: 4h, maxRepair: 1h }}\n\
const C: Component = {{ label: \"c\", mtbf: 100h, mttr: 1h, in: Z, fulfils: R }}\n{SERVICE}"
    );
    let (model, diags) = one(&text);
    assert_eq!(places(&model, &diags), ["MaxRepairBelowMttr m.infra:1:54"]);
}

#[test]
fn the_comparison_reads_the_figures_after_type_defaults() {
    // The type gives the whole repair group; the declaration writes only `maxRepair`. A
    // `maxRepair` from the type is shown at the annotation, as every inherited value is.
    let slow = "interface Slow extends Component {\n  mtbf = 100h\n  mttr = 8h\n}\n";
    let text = format!(
        "{slow}const C: Slow = {{ label: \"c\", maxRepair: 10m, scope: \"global\", fulfils: R }}\n{SERVICE}"
    );
    let (model, diags) = one(&text);
    assert_eq!(places(&model, &diags), ["MaxRepairBelowMttr m.infra:5:31"]);

    let bounded = "interface Bounded extends Component {\n  maxRepair = 10m\n}\n";
    let text = format!(
        "{bounded}const C: Bounded = {{ label: \"c\", mtbf: 100h, mttr: 8h, scope: \"global\", fulfils: R }}\n{SERVICE}"
    );
    let (model, diags) = one(&text);
    assert_eq!(places(&model, &diags), ["MaxRepairBelowMttr m.infra:4:10"]);
    assert!(
        diags[0].message.contains("(inherited from `Bounded`)"),
        "{}",
        diags[0].message
    );
}

#[test]
fn the_comparison_reads_the_figures_after_an_override() {
    let base = format!(
        "const C: Component = {{ label: \"c\", mtbf: 100h, mttr: 8h, maxRepair: 9h, scope: \"global\", fulfils: R }}\n{SERVICE}"
    );
    let (_, diags) = load(&[("m/base.infra", &base)], &[]);
    assert!(diags.is_empty(), "{diags:?}");
    let variant = "extends \"./base.infra\"\noverride C { maxRepair: 10m }\n";
    let (model, diags) = load(&[("m/v.infra", variant)], &[("m/base.infra", &base)]);
    assert_eq!(
        places(&model, &diags),
        ["MaxRepairBelowMttr m/v.infra:2:14"]
    );
    // An override that raises `mttr` over the base's `maxRepair` is the same contradiction.
    let variant = "extends \"./base.infra\"\noverride C { mttr: 10h }\n";
    let (model, diags) = load(&[("m/v.infra", variant)], &[("m/base.infra", &base)]);
    assert_eq!(
        places(&model, &diags),
        ["MaxRepairBelowMttr m/base.infra:1:58"]
    );
}
