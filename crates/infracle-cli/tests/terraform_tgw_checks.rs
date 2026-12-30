//! The Transit Gateway checks of P41 (docs/tgw-route-tables.md), written before the
//! implementation: what `prototype/terraform/patterns/p41-checks/run.sh` prints against its
//! `*.expected` files.

mod common;
use common::*;
use std::path::PathBuf;

fn patterns() -> PathBuf {
    repo_root().join("prototype/terraform/patterns")
}

/// A folder with probe `name` beside the import of `state`, as `run.sh` lays them out.
fn probe(name: &str, generated: &str, state: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let state = patterns().join(state).join("state.json");
    let run = infracle(&["import", "terraform", &state.display().to_string()]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    std::fs::write(dir.path().join(generated), run.stdout).unwrap();
    let file = format!("{name}.probe.infra");
    std::fs::copy(
        patterns().join("p41-checks").join(&file),
        dir.path().join(&file),
    )
    .unwrap();
    let path = dir.path().join(file).display().to_string();
    (dir, path)
}

/// The lines of section `## title` of an `.expected` file.
fn section<'a>(expected: &'a str, title: &str) -> Vec<&'a str> {
    expected
        .lines()
        .skip_while(|l| *l != format!("## {title}"))
        .skip(1)
        .take_while(|l| !l.starts_with("## "))
        .filter(|l| !l.is_empty())
        .collect()
}

fn matches_expected(name: &str, state: &str) {
    let expected = std::fs::read_to_string(
        patterns()
            .join("p41-checks")
            .join(format!("{name}.expected")),
    )
    .unwrap();
    let (_dir, path) = probe(name, &format!("{name}.generated.infra"), state);

    // The flow's name alone heads its paths; the binary prints its label after it.
    let paths = infracle(&["paths", &path]).stdout;
    let (_bounds, flows) = paths
        .split_once("\n\n")
        .expect("a line on the bounds first");
    let got: Vec<&str> = flows
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            if l.starts_with(' ') {
                l
            } else {
                l.split_whitespace().next().unwrap()
            }
        })
        .collect();
    let want = section(&expected, "paths");
    assert!(want.len() >= 6, "{expected}");
    assert_eq!(got, want, "{name}: paths");

    let verify = infracle(&["verify", &path]).stdout;
    let mut got: Vec<&str> = verify
        .split("\nservice Out1A ")
        .nth(1)
        .expect("the probe has the service")
        .lines()
        .take_while(|l| !l.starts_with("  importance"))
        .filter(|l| l.starts_with("    {"))
        .map(str::trim)
        .collect();
    let mut want = section(&expected, "cuts Out1A");
    got.sort_unstable();
    want.sort_unstable();
    assert!(!want.is_empty());
    assert_eq!(got, want, "{name}: cut sets");

    let got: Vec<&str> = verify
        .lines()
        .filter(|l| l.starts_with("survives("))
        .map(|l| l.split("  [").next().unwrap())
        .collect();
    let want = section(&expected, "verdicts");
    assert!(!want.is_empty());
    assert_eq!(got, want, "{name}: verdicts");
}

#[test]
fn the_hub_and_spoke_checks_give_what_was_expected() {
    matches_expected("hub-spoke", "aws-tgw-hub-spoke");
}

#[test]
fn the_isolated_spokes_checks_give_what_was_expected() {
    matches_expected("isolated", "aws-tgw-isolated-egress");
}

#[test]
fn a_blackhole_does_not_fall_to_the_default_route() {
    let (_dir, path) = probe(
        "isolated-blackhole",
        "isolated.generated.infra",
        "aws-tgw-isolated-egress",
    );
    let run = infracle(&["paths", &path]);
    let out = format!("{}{}", run.stdout, run.stderr);
    assert!(
        out.contains("error[Unreachable]: flow `App1ToApp2`"),
        "{out}"
    );
}
