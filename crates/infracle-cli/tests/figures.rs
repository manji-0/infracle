//! The figures of a declaration (docs/language-reference.md): `estimate`, `mtbf` and `mttr` are
//! one group, and a declaration that writes any of them, itself or through an `override`, takes
//! none of the group's defaults from its type; a literal constraint stays. `sla` is not in the
//! group.

mod common;
use common::*;
use std::fs;

/// A type that estimates its parts at 99.9% and prices them, as the audit's A4 library does.
const LIB: &str =
    "export interface AppVm extends Component { type = \"vm\"  estimate = 99.9  monthlyCost = 100 }\n";

/// A one-part model whose part `V` is an `AppVm` with `fields` written.
fn base(fields: &str) -> String {
    format!(
        "import {{ AppVm }} from \"./lib.infra\"
const V: AppVm = {{ label: \"v\", scope: \"global\", {fields}fulfils: W }}
const W: Role = {{ label: \"w\" }}
const S: Service = {{ label: \"s\", slo: 99, requires: [W] }}
"
    )
}

/// Writes `files` (name, text) to a temporary directory and runs `avail` on `target`.
fn avail(files: &[(&str, &str)], target: &str, basis: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in files {
        fs::write(dir.path().join(name), text).unwrap();
    }
    let path = dir.path().join(target).display().to_string();
    let run = infracle(&["avail", "--basis", basis, &path]);
    format!("{}{}", run.stdout, run.stderr)
}

fn line<'a>(out: &'a str, head: &str) -> &'a str {
    out.lines()
        .find(|l| l.trim_start().starts_with(head))
        .unwrap_or_else(|| panic!("no `{head}` in:\n{out}"))
        .trim_start()
}

#[test]
fn a_declaration_that_writes_mtbf_and_mttr_takes_no_estimate_from_its_type() {
    // The audit's A4: 100h up, 100h down is 50%, not the type's 99.9%.
    let text = base("mtbf: 100h, mttr: 100h, ");
    let out = avail(
        &[("lib.infra", LIB), ("m.infra", &text)],
        "m.infra",
        "estimate",
    );
    assert_eq!(
        line(&out, "availability (exact):"),
        "availability (exact):    50.00000%"
    );
}

#[test]
fn an_override_of_mtbf_and_mttr_replaces_the_type_estimate_too() {
    let text = base("");
    let variant = "extends \"./m.infra\"\noverride V { mtbf: 10h, mttr: 990h }\n";
    let files = [("lib.infra", LIB), ("m.infra", &text), ("v.infra", variant)];
    let out = avail(&files, "m.infra", "estimate");
    assert_eq!(
        line(&out, "availability (exact):"),
        "availability (exact):    99.90000%"
    );
    let out = avail(&files, "v.infra", "estimate");
    assert_eq!(
        line(&out, "availability (exact):"),
        "availability (exact):    1.00000%"
    );
}

#[test]
fn writing_only_mtbf_leaves_the_event_without_a_figure() {
    // The type's mttr is not taken either, so the event has the figures a declaration with no
    // type would have: none.
    let lib = "export interface Repaired extends Component { estimate = 99.9  mttr = 1h }\n";
    let text = base("mtbf: 100h, ").replace("AppVm", "Repaired");
    let out = avail(
        &[("lib.infra", lib), ("m.infra", &text)],
        "m.infra",
        "estimate",
    );
    assert_eq!(
        line(&out, "availability (exact):"),
        "availability (exact):    not decided (no figure for V)"
    );
    assert_eq!(
        line(&out, "outages:"),
        "outages:                 not decided (RateMissing: V)"
    );
}

#[test]
fn a_declaration_that_writes_estimate_takes_no_rate_from_its_type() {
    // The type's mtbf and mttr would give an outage rate the declaration's own figure has not.
    let lib = "export interface Rated extends Component { mtbf = 1000h  mttr = 1h }\n";
    let text = base("estimate: 99, ").replace("AppVm", "Rated");
    let out = avail(
        &[("lib.infra", lib), ("m.infra", &text)],
        "m.infra",
        "estimate",
    );
    assert_eq!(
        line(&out, "availability (exact):"),
        "availability (exact):    99.00000%"
    );
    assert_eq!(
        line(&out, "outages:"),
        "outages:                 not decided (RateMissing: V)"
    );
    // Without a figure of its own, the declaration takes the type's whole group.
    let text = base("").replace("AppVm", "Rated");
    let out = avail(
        &[("lib.infra", lib), ("m.infra", &text)],
        "m.infra",
        "estimate",
    );
    assert!(
        line(&out, "outages:").starts_with("outages:                 8.75 per year"),
        "{out}"
    );
}

#[test]
fn sla_is_not_in_the_group() {
    let lib = "export interface Contracted extends Component { sla = 99.5  estimate = 99.9 }\n";
    let text = base("mtbf: 100h, mttr: 100h, ").replace("AppVm", "Contracted");
    let out = avail(&[("lib.infra", lib), ("m.infra", &text)], "m.infra", "sla");
    assert_eq!(
        line(&out, "availability (exact):"),
        "availability (exact):    99.50000%"
    );
}

/// A literal constraint on a figure is the type's shape, not a default: it stays when the
/// declaration writes another figure of the group, and a value against it is still an error.
#[test]
fn a_literal_constraint_on_a_figure_stays_with_the_group() {
    let lib = "export interface Fixed extends Component { mttr: 1h  mtbf = 1000h }\n";
    let model = |fields: &str| {
        format!(
            "import {{ Fixed }} from \"./lib.infra\"
const V: Fixed = {{ label: \"v\", scope: \"global\", {fields}fulfils: W }}
const W: Role = {{ label: \"w\" }}
const S: Service = {{ label: \"s\", slo: 99, requires: [W] }}
"
        )
    };
    // 500h up, the constraint's 1h down: 500/501.
    let out = avail(
        &[("lib.infra", lib), ("m.infra", &model("mtbf: 500h, "))],
        "m.infra",
        "estimate",
    );
    assert_eq!(
        line(&out, "availability (exact):"),
        "availability (exact):    99.80040%"
    );
    let out = avail(
        &[
            ("lib.infra", lib),
            ("m.infra", &model("mtbf: 500h, mttr: 2h, ")),
        ],
        "m.infra",
        "estimate",
    );
    assert!(out.contains("error[ConstraintViolation]"), "{out}");
}
