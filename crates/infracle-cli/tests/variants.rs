//! Variants (docs/variants.md): each sample of `samples/variants/` answers every command as the
//! hand-written copy it replaces, and the errors of a variant are reported and never end the
//! command with a crash.

mod common;
use common::*;
use std::fs;

/// `(variant, twin)`: the file of `samples/variants/` and the model it replaces.
const PAIRS: [(&str, &str); 6] = [
    ("checkout-fixed", "checkout/checkout-fixed"),
    ("checkout-outage", "checkout/checkout-outage"),
    ("failover-checkout", "failover/failover-checkout"),
    (
        "failover-checkout-fixed",
        "failover/failover-checkout-fixed",
    ),
    ("failover-partition", "failover/failover-partition"),
    ("failover-always", "failover/failover-always"),
];

/// The commands the equivalence is asked of: each with its arguments before the model path.
fn commands() -> Vec<Vec<&'static str>> {
    let mut all = vec![vec!["check"], vec!["paths"], vec!["compromise"]];
    for cmd in ["avail", "cuts", "impact", "verify"] {
        for basis in ["estimate", "sla"] {
            all.push(vec![cmd, "--basis", basis]);
        }
    }
    for view in ["placement", "network"] {
        all.push(vec!["diagram", "--view", view]);
    }
    all
}

/// The text with each `path.infra:line:col` (or the path alone) replaced, so that two files
/// that say the same thing in different places compare equal.
fn without_places(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(".infra") {
        let start = rest[..at]
            .rfind(|c: char| c.is_whitespace() || "(`'\"".contains(c))
            .map_or(0, |i| i + 1);
        out.push_str(&rest[..start]);
        out.push_str("FILE");
        let mut end = at + ".infra".len();
        for _ in 0..2 {
            let digits = rest[end..]
                .strip_prefix(':')
                .map_or(0, |t| t.chars().take_while(char::is_ascii_digit).count());
            if digits > 0 {
                end += 1 + digits;
            }
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

fn run(args: &[&str], path: &str) -> (i32, String, String) {
    let mut all = args.to_vec();
    all.push(path);
    let r = infracle(&all);
    (r.code, without_places(&r.stdout), without_places(&r.stderr))
}

/// The lines of `text` in order, without the `~~~` that only stack what a placement draws:
/// they join neighbours in drawing order, so another order joins other pairs.
fn sorted(text: &str) -> Vec<&str> {
    let mut lines: Vec<_> = text.lines().filter(|l| !l.contains(" ~~~ ")).collect();
    lines.sort();
    lines
}

/// The placement diagram lists a declaration the variant adds after the base's, where the copy
/// wrote it beside its kin: the same lines in another order, stacked in other columns. Every
/// other output is identical.
const ORDER_ONLY: [(&str, &str); 3] = [
    ("checkout-fixed", "diagram --view placement"),
    ("checkout-outage", "diagram --view placement"),
    ("failover-checkout-fixed", "diagram --view placement"),
];

#[test]
fn a_variant_answers_every_command_as_its_hand_written_twin() {
    let mut order_only = Vec::new();
    let mut identical = 0;
    for (variant, twin) in PAIRS {
        let variant_path = sample(&format!("variants/{variant}.infra"));
        let twin_path = sample(&format!("{twin}.infra"));
        for cmd in commands() {
            let name = format!("{variant}: {}", cmd.join(" "));
            let (vc, vo, ve) = run(&cmd, &variant_path);
            let (tc, to, te) = run(&cmd, &twin_path);
            assert_eq!(vc, tc, "{name}: exit code");
            assert!(!vo.is_empty() || !ve.is_empty(), "{name}: no output");
            if (&vo, &ve) == (&to, &te) {
                identical += 1;
                continue;
            }
            assert_eq!(sorted(&vo), sorted(&to), "{name}: stdout, even sorted");
            assert_eq!(ve, te, "{name}: stderr");
            order_only.push((variant, cmd.join(" ")));
        }
    }
    let expected: Vec<_> = ORDER_ONLY
        .iter()
        .map(|(v, c)| (*v, c.to_string()))
        .collect();
    assert_eq!(
        order_only, expected,
        "the outputs that differ in line order"
    );
    assert_eq!(identical, PAIRS.len() * commands().len() - ORDER_ONLY.len());
}

#[test]
fn the_expect_headers_of_the_variants_are_the_twins() {
    for (variant, twin) in PAIRS {
        let v = expect_header(&sample_models_path(&format!("variants/{variant}.infra")));
        let t = expect_header(&sample_models_path(&format!("{twin}.infra")));
        assert!(v.is_some() && v == t, "{variant}");
    }
}

fn sample_models_path(rel: &str) -> std::path::PathBuf {
    sample(rel).into()
}

/// A variant `v.infra` and its base `base.infra` in a temporary directory.
fn pair(base: &str, variant: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("temp dir");
    fs::write(dir.path().join("base.infra"), base).unwrap();
    let path = dir.path().join("v.infra");
    fs::write(&path, variant).unwrap();
    (dir, path.display().to_string())
}

#[test]
fn the_error_of_a_variant_is_printed_with_its_place_and_the_exit_code_is_one() {
    let base = sample_text("checkout/checkout.infra");
    let cases = [
        (
            "extends \"./base.infra\"\ndelete Egress\n",
            "error[DeletedInUse]",
        ),
        (
            "extends \"./base.infra\"\noverride const Nope: Role = { label: \"n\", needs: 1 }\n",
            "error[NotInBase]",
        ),
        ("extends \"./gone.infra\"\n", "error[UnknownModule]"),
        ("extends \"./v.infra\"\n", "error[ImportCycle]"),
        (
            "extends \"./base.infra\"\nextends \"./base.infra\"\n",
            "error[Syntax]",
        ),
    ];
    for (text, want) in cases {
        let (_dir, path) = pair(&base, text);
        for cmd in ["check", "verify"] {
            let r = infracle(&[cmd, &path]);
            assert_eq!(r.code, 1, "{text}: {cmd}\n{}{}", r.stdout, r.stderr);
            let line = r
                .stdout
                .lines()
                .find(|l| l.contains(want))
                .unwrap_or_else(|| panic!("{text}: no {want} in\n{}", r.stdout));
            assert!(line.starts_with(&path), "{line}");
        }
    }
}

#[test]
fn deleted_in_use_names_the_place_in_the_base_and_what_refers() {
    let base = sample_text("checkout/checkout.infra");
    let (_dir, path) = pair(&base, "extends \"./base.infra\"\ndelete Egress\n");
    let r = infracle(&["check", &path]);
    let line = r
        .stdout
        .lines()
        .find(|l| l.contains("DeletedInUse"))
        .unwrap();
    assert!(line.contains("v.infra:2:8: error[DeletedInUse]"), "{line}");
    for referrer in ["(`NatA`)", "(`AppTier`)"] {
        assert!(line.contains(referrer), "{referrer} in {line}");
    }
    assert!(line.contains("base.infra:"), "{line}");
    // What the removal leaves in the base is reported where the base writes it.
    assert!(
        r.stdout
            .lines()
            .any(|l| l.contains("base.infra:") && l.contains("warning[OrphanComponent]")),
        "{}",
        r.stdout
    );
}

#[test]
fn a_variant_in_a_model_directory_is_an_invalid_clause() {
    let dir = tempfile::tempdir().expect("temp dir");
    fs::write(dir.path().join("MODEL"), "").unwrap();
    fs::write(
        dir.path().join("base.infra"),
        sample_text("checkout/checkout.infra"),
    )
    .unwrap();
    fs::write(
        dir.path().join("v.infra"),
        "extends \"./base.infra\"\ndelete LoseApps\n",
    )
    .unwrap();
    let r = infracle(&["check", &dir.path().display().to_string()]);
    assert_eq!(r.code, 1, "{}{}", r.stdout, r.stderr);
    assert!(r.stdout.contains("error[InvalidClause]"), "{}", r.stdout);
}
