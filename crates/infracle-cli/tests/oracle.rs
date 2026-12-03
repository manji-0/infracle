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

/// Where `--basis sla` output differs from the prototype on purpose.
///
/// The prototype is a throwaway oracle for numbers and plain verdicts. It has no
/// `VacuousUnderSla` rule, so under `--basis sla` it prints `met` for an assertion whose
/// failure events a contract folded out of the circuit. infracle reports those as
/// `not decided` (docs/design.md, the SLA section). The `.sla.txt` oracle files stay the
/// prototype's own output, so `scripts/gen-oracle.sh` can regenerate them; these pairs
/// rewrite the prototype's lines into what infracle must print. Every pair must be used, so
/// a rule that stops firing fails the test instead of passing silently.
const SLA_VACUITY: &[(&str, &str, &str)] = &[
    (
        "checkout",
        "survives(Checkout, LoseAz1): met  [up]",
        "survives(Checkout, LoseAz1): not decided (VacuousUnderSla: Az1 absorbed by App1, Cache, Database, NatA)",
    ),
    (
        "checkout",
        "tolerates(Checkout, 1).over(zone): met",
        "tolerates(Checkout, 1).over(zone): not decided (VacuousUnderSla: Az1 absorbed by App1, Database, NatA; Az2 absorbed by App2, Database)",
    ),
    (
        "checkout-fixed",
        "survives(Checkout, LoseAz1): met  [up]",
        "survives(Checkout, LoseAz1): not decided (VacuousUnderSla: Az1 absorbed by App1, Cache, Database, NatA)",
    ),
    (
        "checkout-fixed",
        "tolerates(Checkout, 1).over(zone): met",
        "tolerates(Checkout, 1).over(zone): not decided (VacuousUnderSla: Az1 absorbed by App1, Database, NatA; Az2 absorbed by App2, Database, NatB)",
    ),
];

/// The oracle's lines with the deliberate sla differences applied.
fn expected_lines(name: &str, basis: &str, oracle: &str) -> Vec<String> {
    let mut lines: Vec<String> = oracle.lines().map(str::to_string).collect();
    if basis != "sla" {
        return lines;
    }
    for (sample, prototype, infracle) in SLA_VACUITY {
        if *sample != name {
            continue;
        }
        let at = lines
            .iter()
            .position(|l| l == prototype)
            .unwrap_or_else(|| panic!("{name}: the prototype no longer prints `{prototype}`"));
        lines[at] = infracle.to_string();
    }
    lines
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
            expected_lines(name, basis, &oracle),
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
    // sample, basis, exact availability, availability with switchover, SLO line tail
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
    for (file, basis, exact, with_switchover, slo) in table {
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
            avail_line(&run.stdout, "avail. with switchover:"),
            with_switchover,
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

/// The properties in `verify` output as the oracle writes them:
/// `<Id> <verdict> states=<n>`, then `steps=...` for a counterexample and `end=here` or
/// `end=later` for a liveness one, `here` when its first down state is already a fair end.
fn property_results(output: &str) -> Vec<String> {
    let mut results: Vec<String> = Vec::new();
    let mut steps: Option<Vec<&str>> = None;
    let mut end = None;
    let mut seen_marker = false;
    let finish =
        |results: &mut Vec<String>, steps: &mut Option<Vec<&str>>, end: &mut Option<&str>| {
            if let Some(steps) = steps.take() {
                let last = results.last_mut().expect("steps follow a property line");
                last.push_str(&format!(" steps={}", steps.join(" ; ")));
                if let Some(end) = end.take() {
                    last.push_str(&format!(" end={end}"));
                }
            }
        };
    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("property ") {
            finish(&mut results, &mut steps, &mut end);
            seen_marker = false;
            let (id, rest) = rest.split_once(": ").expect("property line has a verdict");
            let verdict = rest.split_whitespace().next().unwrap();
            let states = rest
                .split('[')
                .nth(1)
                .and_then(|t| t.strip_suffix(" states]"))
                .expect("property line has a state count");
            results.push(format!("{id} {verdict} states={states}"));
        } else if line.starts_with("  counterexample") {
            steps = Some(Vec::new());
        } else if line.trim_start().starts_with("--- down from here on") {
            seen_marker = true;
            end = Some("here");
        } else if let Some(step) = line
            .strip_prefix("    ")
            .and_then(|l| l.split_once(". "))
            .filter(|(n, _)| n.chars().all(|c| c.is_ascii_digit()))
            .map(|(_, step)| step)
        {
            match (&mut steps, seen_marker) {
                (Some(steps), false) => steps.push(step),
                (Some(_), true) => end = Some("later"),
                (None, _) => panic!("a step outside a counterexample: {line}"),
            }
        }
    }
    finish(&mut results, &mut steps, &mut end);
    results
}

#[test]
fn properties_match_the_prototype_in_verdict_state_count_and_shortest_trace() {
    let dir = repo_root().join("crates/infracle-cli/tests/oracle/temporal");
    let mut compared = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let (sample_name, faults) = name.rsplit_once(".faults").expect("<sample>.faults<n>.txt");
        let oracle = std::fs::read_to_string(&path).unwrap();
        let run = infracle(&[
            "verify",
            &sample(&format!("failover/{sample_name}.infra")),
            "--faults",
            faults,
        ]);
        assert_eq!(
            property_results(&run.stdout),
            oracle.lines().collect::<Vec<_>>(),
            "{sample_name} --faults {faults}\n{}",
            run.stdout
        );
        compared += oracle.lines().count();
    }
    assert_eq!(
        compared, 24,
        "six samples, two properties each, two budgets"
    );
}

#[test]
fn every_failover_sample_is_in_the_oracle_or_beyond_the_prototype() {
    let dir = repo_root().join("crates/infracle-cli/tests/oracle/temporal");
    for entry in std::fs::read_dir(repo_root().join("samples/failover")).unwrap() {
        let path = entry.unwrap().path();
        let stem = path.file_stem().unwrap().to_str().unwrap().to_string();
        let covered = dir.join(format!("{stem}.faults1.txt")).exists();
        // The prototype has no `always`.
        assert!(covered || stem == "failover-always", "{stem} has no oracle");
    }
}
