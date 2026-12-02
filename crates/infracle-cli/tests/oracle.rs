//! `infracle verify` against the prototype's output, and the headline numbers of design.md.

mod common;
use common::*;

/// The prototype prints no locations; the CLI adds them under unmet verdicts.
fn without_locations(output: &str) -> Vec<&str> {
    output
        .lines()
        .filter(|l| {
            !l.starts_with("bounds:")
                && !l.starts_with("  asserted at ")
                && !l.contains(" declared at ")
        })
        .collect()
}

#[test]
fn verify_matches_the_prototype_line_for_line() {
    let cases = [
        ("checkout/checkout", "estimate"),
        ("checkout/checkout", "sla"),
        ("checkout/checkout-fixed", "estimate"),
        ("checkout/checkout-fixed", "sla"),
        ("shared-zone/shared-zone", "estimate"),
    ];
    for (file, basis) in cases {
        let name = file.rsplit('/').next().unwrap();
        let oracle = std::fs::read_to_string(repo_root().join(format!(
            "crates/infracle-cli/tests/oracle/{name}.{basis}.txt"
        )))
        .unwrap();
        let run = infracle(&[
            "verify",
            &format!("{}.infra", sample(file)),
            "--basis",
            basis,
        ]);
        assert_eq!(
            without_locations(&run.stdout),
            oracle.lines().collect::<Vec<_>>(),
            "{file} --basis {basis}"
        );
    }
}

fn avail_line(out: &str, label: &str) -> String {
    out.lines()
        .find_map(|l| l.trim_start().strip_prefix(label))
        .unwrap_or_else(|| panic!("no `{label}` line in:\n{out}"))
        .trim()
        .to_string()
}

#[test]
fn the_design_table_numbers() {
    // sample, basis, exact availability, availability with rto, SLO line tail
    let table = [
        (
            "checkout/checkout",
            "estimate",
            "99.88363%",
            "99.88280%",
            "unmet  (expected downtime 50.6 min, budget 43.2 min)",
        ),
        (
            "checkout/checkout-fixed",
            "estimate",
            "99.93911%",
            "99.93809%",
            "met  (expected downtime 26.7 min, budget 43.2 min)",
        ),
        (
            "checkout/checkout",
            "sla",
            "99.87755%",
            "99.87755%",
            "unmet  (expected downtime 52.9 min, budget 43.2 min)",
        ),
        (
            "checkout/checkout-fixed",
            "sla",
            "99.88744%",
            "99.88744%",
            "unmet  (expected downtime 48.6 min, budget 43.2 min)",
        ),
        (
            "shared-zone/shared-zone",
            "estimate",
            "99.94990%",
            "99.94990%",
            "unmet  (expected downtime 21.6 min, budget 4.3 min)",
        ),
    ];
    for (file, basis, exact, with_rto, slo) in table {
        let run = infracle(&[
            "avail",
            &format!("{}.infra", sample(file)),
            "--basis",
            basis,
        ]);
        let ctx = format!("{file} --basis {basis}");
        assert_eq!(
            avail_line(&run.stdout, "availability (exact):"),
            exact,
            "{ctx}"
        );
        assert_eq!(
            avail_line(&run.stdout, "availability with rto:"),
            with_rto,
            "{ctx}"
        );
        assert!(
            avail_line(&run.stdout, "slo ").ends_with(slo),
            "{ctx}: {}",
            avail_line(&run.stdout, "slo ")
        );
    }
}

#[test]
fn the_naive_edge_product_is_not_reported() {
    let run = infracle(&[
        "avail",
        &format!("{}.infra", sample("shared-zone/shared-zone")),
    ]);
    assert!(!run.stdout.contains("99.99978"), "{}", run.stdout);
}

#[test]
fn exit_codes_follow_the_verdicts() {
    let fixed = format!("{}.infra", sample("checkout/checkout-fixed"));
    assert_eq!(infracle(&["avail", &fixed]).code, 0);
    assert_eq!(infracle(&["verify", &fixed]).code, 0);
    assert_eq!(infracle(&["avail", &fixed, "--basis", "sla"]).code, 1);
    let checkout = format!("{}.infra", sample("checkout/checkout"));
    assert_eq!(infracle(&["verify", &checkout]).code, 1);
}
