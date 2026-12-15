//! `infracle verify` against the prototype's output, and the headline numbers of design.md.

mod common;
use common::*;
use infracle_core::ids::ComponentId;
use infracle_core::loss::destroyed_components;
use infracle_core::model::Node;
use infracle_core::num::Ratio;
use infracle_core::recovery::{recover, Restore, Time};
use infracle_core::{load, Code};

/// The prototype's spelling of a line the CLI printed. The oracle files stay the prototype's
/// own output, written before the notation changed, so a level is `.over(zone)` there and
/// `.over("zone")` here.
fn in_prototype_spelling(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(at) = rest.find(".over(\"") {
        out.push_str(&rest[..at + ".over(".len()]);
        rest = &rest[at + ".over(\"".len()..];
        let end = rest.find("\")").expect("a closing quote");
        out.push_str(&rest[..end]);
        out.push(')');
        rest = &rest[end + "\")".len()..];
    }
    out.push_str(rest);
    out
}

/// The prototype prints no locations; the CLI adds them under unmet verdicts.
fn without_locations(output: &str) -> Vec<String> {
    output
        .lines()
        .filter(|l| {
            !l.starts_with("bounds:")
                // judged against the recovery-time oracle below, not by infracle_proto.py
                && !l.starts_with("meetsRto(")
                && !l.starts_with("  asserted at ")
                && !l.contains(" declared at ")
        })
        .map(|l| match l.find(": warning[") {
            // The prototype prints no diagnostics; keep a warning's code and message only.
            Some(at) => l[at + 2..].to_string(),
            None => l.to_string(),
        })
        .map(|l| in_prototype_spelling(&l))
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
///
/// The prototype also predates P30: it drops what the members of a folded role require, and
/// it folds a role whatever its `slaAcross` condition. No sample has either shape, so no pair
/// is needed for them (docs/presets.md, Conditions of a role SLA).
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

/// The prototype reads only the declared primary's failures as switchovers. Since P35 (audit
/// H2) a role without `failback` stays on whoever took over, so the term weighs each member's
/// switchovers by the time spent on it, and the shares split between the members
/// (docs/failback.md). On the estimate basis only: the sla basis prints no shares here.
const NO_FAILBACK: &[(&str, &str, &str)] = &[
    (
        "checkout",
        "  switchover term:         0.00083%",
        "  switchover term:         0.00092%",
    ),
    (
        "checkout",
        "  avail. with switchover:  99.88280%",
        "  avail. with switchover:  99.88272%",
    ),
    (
        "checkout",
        "  slo 99.9% / 30d: unmet  (expected downtime 50.6 min, budget 43.2 min)",
        "  slo 99.9% / 30d: unmet  (expected downtime 50.7 min, budget 43.2 min)",
    ),
    (
        "checkout",
        "    Az2    I(e)   0.15367%  gain   0.00007%  switchover share   0.00000%",
        "    Az2    I(e)   0.15367%  gain   0.00007%  switchover share   0.00009%",
    ),
    (
        "checkout",
        "    Db1    I(e)   0.09543%  gain   0.00005%  switchover share   0.00083%",
        "    Db1    I(e)   0.09543%  gain   0.00005%  switchover share   0.00046%",
    ),
    (
        "checkout",
        "    Db2    I(e)   0.04989%  gain   0.00002%  switchover share   0.00000%",
        "    Db2    I(e)   0.04989%  gain   0.00002%  switchover share   0.00037%",
    ),
    (
        "checkout-fixed",
        "    Az1    I(e)   0.20918%  gain   0.00010%  switchover share   0.00019%",
        "    Az1    I(e)   0.20918%  gain   0.00010%  switchover share   0.00009%",
    ),
    (
        "checkout-fixed",
        "    Az2    I(e)   0.20918%  gain   0.00010%  switchover share   0.00000%",
        "    Az2    I(e)   0.20918%  gain   0.00010%  switchover share   0.00009%",
    ),
    (
        "checkout-fixed",
        "    Db1    I(e)   0.09544%  gain   0.00005%  switchover share   0.00083%",
        "    Db1    I(e)   0.09544%  gain   0.00005%  switchover share   0.00042%",
    ),
    (
        "checkout-fixed",
        "    Db2    I(e)   0.09544%  gain   0.00005%  switchover share   0.00000%",
        "    Db2    I(e)   0.09544%  gain   0.00005%  switchover share   0.00042%",
    ),
    (
        "checkout-outage",
        "    Az1    I(e)   0.20918%  gain   0.00010%  switchover share   0.00019%",
        "    Az1    I(e)   0.20918%  gain   0.00010%  switchover share   0.00009%",
    ),
    (
        "checkout-outage",
        "    Az2    I(e)   0.20918%  gain   0.00010%  switchover share   0.00000%",
        "    Az2    I(e)   0.20918%  gain   0.00010%  switchover share   0.00009%",
    ),
    (
        "checkout-outage",
        "    Db1    I(e)   0.09544%  gain   0.00005%  switchover share   0.00083%",
        "    Db1    I(e)   0.09544%  gain   0.00005%  switchover share   0.00042%",
    ),
    (
        "checkout-outage",
        "    Db2    I(e)   0.09544%  gain   0.00005%  switchover share   0.00000%",
        "    Db2    I(e)   0.09544%  gain   0.00005%  switchover share   0.00042%",
    ),
    (
        "degraded",
        "    Db1  I(e)   0.09555%  gain   0.00005%  switchover share   0.00083%",
        "    Db1  I(e)   0.09555%  gain   0.00005%  switchover share   0.00042%",
    ),
    (
        "degraded",
        "    Db2  I(e)   0.09555%  gain   0.00005%  switchover share   0.00000%",
        "    Db2  I(e)   0.09555%  gain   0.00005%  switchover share   0.00042%",
    ),
    (
        "degraded",
        "    Az1  I(e)   0.09555%  gain   0.00004%  switchover share   0.00019%",
        "    Az1  I(e)   0.09555%  gain   0.00004%  switchover share   0.00009%",
    ),
    (
        "degraded",
        "    Az2  I(e)   0.09555%  gain   0.00004%  switchover share   0.00000%",
        "    Az2  I(e)   0.09555%  gain   0.00004%  switchover share   0.00009%",
    ),
];

/// Replaces each prototype line of `name` by what infracle prints instead.
fn apply(lines: &mut [String], name: &str, pairs: &[(&str, &str, &str)]) {
    for (sample, prototype, infracle) in pairs {
        if *sample != name {
            continue;
        }
        let at = lines
            .iter()
            .position(|l| l == prototype)
            .unwrap_or_else(|| panic!("{name}: the prototype no longer prints `{prototype}`"));
        lines[at] = infracle.to_string();
    }
}

/// The oracle's lines with the deliberate differences applied.
fn expected_lines(name: &str, basis: &str, oracle: &str) -> Vec<String> {
    let mut lines: Vec<String> = oracle.lines().map(str::to_string).collect();
    if basis == "estimate" {
        apply(&mut lines, name, NO_FAILBACK);
    }
    if basis != "sla" {
        return lines;
    }
    // The prototype does not warn about a 100% SLA (docs/cloudflare.md); infracle prints the
    // warning first, before the first service.
    lines.insert(0, "warning[PerfectSla]: `Dns` has sla 100: under --basis sla it never fails, so no availability figure counts its outages; a 100% SLA promises credits, not availability; write `estimate` to count them".to_string());
    apply(&mut lines, name, SLA_VACUITY);
    lines
}

#[test]
fn verify_matches_the_prototype_line_for_line() {
    let cases = [
        ("checkout/checkout", "estimate"),
        ("checkout/checkout", "sla"),
        ("checkout/checkout-fixed", "estimate"),
        ("checkout/checkout-fixed", "sla"),
        ("checkout/checkout-outage", "estimate"),
        ("shared-zone/shared-zone", "estimate"),
        ("degraded/degraded", "estimate"),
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
            // 99.88280% before P35: the two DB members differ, so not failing back moves it.
            "99.88272%",
            "unmet  (expected downtime 50.7 min, budget 43.2 min)",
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

/// Seconds in a duration as `infracle verify` prints it: `60s`, `15m`, `4h`, `2d`.
fn seconds(text: &str) -> i64 {
    let (n, unit) = text.split_at(text.len() - 1);
    let unit = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => panic!("no unit in {text}"),
    };
    n.parse::<i64>().unwrap() * unit
}

/// A recovery time as the oracle writes it: whole seconds, or `never`.
fn oracle_seconds(t: &Time) -> String {
    match t {
        Time::At(h) => {
            let s = h * Ratio::from_integer(3600.into());
            assert!(s.is_integer(), "{h}h");
            s.to_integer().to_string()
        }
        Time::Never => "never".to_string(),
    }
}

#[test]
fn recovery_times_match_the_prototype_simulation() {
    let dir = repo_root().join("crates/infracle-cli/tests/oracle/rto");
    let (mut times, mut verdicts) = (0, 0);
    for (folder, name) in [
        ("checkout", "checkout"),
        ("checkout", "checkout-fixed"),
        ("rpo", "checkout-restore"),
        ("rpo", "checkout-corruption"),
        ("rpo", "checkout-corruption-pitr"),
        ("rpo", "checkout-corruption-async"),
        ("rpo", "checkout-corruption-edge"),
        ("rpo", "checkout-corruption-short"),
        ("rpo", "checkout-corruption-below-interval"),
    ] {
        let oracle = std::fs::read_to_string(dir.join(format!("{name}.txt"))).unwrap();
        let path = sample(&format!("{folder}/{name}.infra"));
        let text = std::fs::read_to_string(&path).unwrap();
        let (model, diags) = load(vec![(path.clone(), text)]);
        // The `rpo/` samples bound an RDS node's repair at 5m under a 1h mean: the warning
        // `MaxRepairBelowMttr`, and nothing else.
        assert!(
            diags.iter().all(|d| d.code == Code::MaxRepairBelowMttr),
            "{name}: {diags:?}"
        );
        let run = infracle(&["verify", &path]);
        for line in oracle.lines().filter(|l| !l.starts_with('#')) {
            if let Some(rest) = line.strip_prefix("meets_rto(") {
                // meets_rto(S, Sc) <verdict> [waiting=<events> mean=<seconds|none>]
                let (head, tail) = rest.split_once(") ").unwrap();
                let out = run
                    .stdout
                    .lines()
                    .find_map(|l| l.strip_prefix(&format!("meetsRto({head}): ")))
                    .unwrap_or_else(|| panic!("{name}: no line for {head}\n{}", run.stdout));
                let mut want = tail.split(' ');
                let verdict = want.next().unwrap();
                let word = match verdict {
                    "notdecided" => "not decided",
                    v => v,
                };
                assert!(out.starts_with(word), "{name} {head}: {out}");
                if verdict == "notdecided" {
                    let waiting = want.next().unwrap().strip_prefix("waiting=").unwrap();
                    let mean = want.next().unwrap().strip_prefix("mean=").unwrap();
                    let reason = out.split("RepairUnbounded: ").nth(1).unwrap();
                    let events = reason.split(';').next().unwrap().trim_end_matches(')');
                    assert_eq!(events.replace(", ", ","), waiting, "{name} {head}");
                    let printed = reason
                        .split("mean recovery ")
                        .nth(1)
                        .map(|m| seconds(m.split(' ').next().unwrap()).to_string())
                        .unwrap_or_else(|| "none".to_string());
                    assert_eq!(printed, mean, "{name} {head}");
                }
                verdicts += 1;
                continue;
            }
            // <Service> after <Scenario>: bound=<s|never> free=<s>
            let (who, figures) = line.split_once(": ").unwrap();
            let (service, scenario) = who.split_once(" after ").unwrap();
            let Some(Node::Service(s)) = model.lookup(service) else {
                panic!("no service {service}")
            };
            let Some(Node::Scenario(sc)) = model.lookup(scenario) else {
                panic!("no scenario {scenario}")
            };
            let fails = &model.scenario(sc).fails;
            let destroyed = destroyed_components(&model, &model.scenario(sc).destroys);
            let corruption = model.scenario(sc).corruption();
            let run_with = |missing: Time| {
                let restore_time = |c: ComponentId| {
                    model
                        .component(c)
                        .max_restore_hours
                        .clone()
                        .map_or_else(|| missing.clone(), Time::At)
                };
                recover(
                    &model,
                    s,
                    &|b| {
                        if !fails.contains(&b) {
                            Time::zero()
                        } else {
                            model
                                .basic_figures(b)
                                .max_repair_hours
                                .map_or_else(|| missing.clone(), Time::At)
                        }
                    },
                    Some(&Restore {
                        destroyed: &destroyed,
                        corruption,
                        time: &restore_time,
                    }),
                )
                .time
            };
            let got = format!(
                "bound={} free={}",
                oracle_seconds(&run_with(Time::Never)),
                oracle_seconds(&run_with(Time::zero()))
            );
            assert_eq!(got, figures, "{name}: {who}");
            times += 1;
        }
    }
    assert_eq!((times, verdicts), (17, 16));
}
