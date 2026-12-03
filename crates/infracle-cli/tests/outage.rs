//! `avail` and `verify` print the outage frequency and the `max_outages` verdict
//! (docs/outage.md).

mod common;
use common::*;

fn line(out: &str, service: &str, label: &str) -> String {
    let block = out
        .split("\nservice ")
        .find(|b| b.starts_with(&format!("{service} ")))
        .unwrap_or_else(|| panic!("no service {service} in:\n{out}"));
    block
        .lines()
        .find_map(|l| l.trim_start().strip_prefix(label))
        .unwrap_or_else(|| panic!("no `{label}` for {service} in:\n{out}"))
        .trim()
        .to_string()
}

#[test]
fn the_sample_shows_both_verdicts_and_the_breakdown() {
    let run = infracle(&["avail", &sample("checkout/checkout-outage.infra")]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    assert_eq!(
        line(&run.stdout, "Checkout", "outages:"),
        "12.21 per year, mean 18.7 min  (structure 6.83/y x 32.6 min; switchover 5.38/y x 1.0 min)"
    );
    assert_eq!(
        line(&run.stdout, "Checkout", "avail. (mtbf/mttr):"),
        "99.95761%"
    );
    assert_eq!(
        line(&run.stdout, "Checkout", "outage objective 15/y:"),
        "met"
    );
    assert_eq!(
        line(&run.stdout, "Storefront", "outages:"),
        "4.58 per year, mean 33.9 min  (structure 4.58/y x 33.9 min; switchover 0.00/y)"
    );
    assert_eq!(
        line(&run.stdout, "Storefront", "outage objective 2/y:"),
        "unmet"
    );
}

#[test]
fn the_outage_lines_follow_the_slo_line() {
    let run = infracle(&["avail", &sample("checkout/checkout-outage.infra")]);
    let lines: Vec<&str> = run.stdout.lines().map(str::trim_start).collect();
    let at = |prefix: &str| lines.iter().position(|l| l.starts_with(prefix)).unwrap();
    assert!(at("slo ") < at("avail. (mtbf/mttr):"));
    assert!(at("avail. (mtbf/mttr):") < at("outages:"));
    assert!(at("outages:") < at("outage objective 15/y:"));
}

#[test]
fn the_sla_basis_has_no_rates() {
    let run = infracle(&[
        "avail",
        &sample("checkout/checkout-outage.infra"),
        "--basis",
        "sla",
    ]);
    // the unmet SLO of Checkout under sla outranks the undecided outages
    assert_eq!(run.code, 1, "{}", run.stdout);
    for (service, label) in [
        ("Checkout", "outage objective 15/y:"),
        ("Storefront", "outage objective 2/y:"),
    ] {
        assert_eq!(
            line(&run.stdout, service, label),
            "not decided (NoRatesUnderSla)"
        );
        assert_eq!(
            line(&run.stdout, service, "outages:"),
            "not decided (NoRatesUnderSla)"
        );
    }
}

#[test]
fn a_part_without_rates_names_itself_and_decides_nothing() {
    let text = sample_text("checkout/checkout-outage.infra").replace(
        "estimate 99.995  mtbf \"4000h\" mttr \"30m\"",
        "estimate 99.995",
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["avail", &path]);
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert_eq!(
        line(&run.stdout, "Storefront", "outage objective 2/y:"),
        "not decided (RateMissing: Lb)"
    );
}

#[test]
fn without_max_outages_a_missing_rate_leaves_the_exit_code_alone() {
    let run = infracle(&["avail", &sample("checkout/checkout-fixed.infra")]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert_eq!(
        line(&run.stdout, "Checkout", "outages:"),
        "not decided (RateMissing: Dns, Lb, NatA, NatB, PayGw)"
    );
    assert!(!run.stdout.contains("outage objective"));
}

#[test]
fn a_met_objective_exits_zero() {
    let text =
        sample_text("checkout/checkout-outage.infra").replace("max_outages 2", "max_outages 5");
    let (_dir, path) = fixture(&text);
    let run = infracle(&["verify", &path]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert_eq!(
        line(&run.stdout, "Storefront", "outage objective 5/y:"),
        "met"
    );
}
