//! `infracle impact`: the blast radius is `survives` against a one-event scenario, the
//! importance table has the shape docs/cli-reference.md promises, and `verify` carries both.

mod common;
use common::*;
use std::collections::{BTreeMap, HashMap};

/// The samples that are a whole model in one text. A variant (`extends`) is read from a text
/// that names its base by a path, which a copy in a fixture does not keep; it has the same
/// output as its twin, which the variant tests check.
fn all_samples() -> Vec<std::path::PathBuf> {
    sample_models()
        .into_iter()
        .filter(|p| {
            !p.is_file()
                || !std::fs::read_to_string(p)
                    .unwrap()
                    .lines()
                    .any(|l| l.starts_with("extends "))
        })
        .collect()
}

/// `type -> parent` for the built-in domain types, the presets and the interfaces of `text`.
fn parents(text: &str) -> HashMap<String, String> {
    let mut parents: HashMap<String, String> = [("Region", "Domain"), ("Zone", "Domain")]
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .into();
    let presets = ["aws", "gcp"]
        .map(|m| std::fs::read_to_string(repo_root().join(format!("presets/{m}.infra"))).unwrap());
    for source in presets.iter().map(String::as_str).chain([text]) {
        for line in source.lines() {
            let line = line.strip_prefix("export ").unwrap_or(line);
            let Some(rest) = line.strip_prefix("interface ") else {
                continue;
            };
            if let Some((name, tail)) = rest.split_once(" extends ") {
                let parent = tail.split_whitespace().next().unwrap();
                parents.insert(name.to_string(), parent.to_string());
            }
        }
    }
    parents
}

/// The names of the `const Name: Type = {` lines of `text` whose type is, or extends, one of
/// the built-in types `roots`, in declaration order.
fn declared(text: &str, roots: &[&str]) -> Vec<String> {
    let parents = parents(text);
    text.lines()
        .filter_map(|l| {
            let (name, tail) = l.strip_prefix("const ")?.split_once(": ")?;
            let mut ty = tail.split_whitespace().next()?;
            while let Some(parent) = parents.get(ty) {
                ty = parent;
            }
            roots.contains(&ty).then(|| name.to_string())
        })
        .collect()
}

/// `event -> service -> outcome` from the blast radius section: `down`, `degraded`, `up`, or
/// the `not decided (...)` text.
fn blast_table(out: &str, services: &[String]) -> BTreeMap<String, BTreeMap<String, String>> {
    let section = out
        .split("\nblast radius (one basic event down at a time):\n")
        .nth(1)
        .unwrap_or_else(|| panic!("no blast radius section in:\n{out}"));
    let mut table: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut event = String::new();
    for line in section.lines() {
        if let Some(rest) = line.strip_prefix("    ") {
            let (service, verdict) = rest.split_once(": ").expect("service: verdict");
            table
                .get_mut(&event)
                .unwrap()
                .insert(service.to_string(), verdict.to_string());
        } else if let Some(rest) = line.strip_prefix("  ") {
            let (name, lists) = rest.split_once(": down ").expect("event: down ...");
            let (down, degraded) = lists.split_once("; degraded ").expect("; degraded ...");
            let list = |l: &str| -> Vec<String> {
                if l == "-" {
                    Vec::new()
                } else {
                    l.split(", ").map(str::to_string).collect()
                }
            };
            event = name.to_string();
            let row = table.entry(event.clone()).or_default();
            for s in services {
                row.insert(s.clone(), "up".to_string());
            }
            for s in list(down) {
                row.insert(s, "down".to_string());
            }
            for s in list(degraded) {
                row.insert(s, "degraded".to_string());
            }
        } else {
            break;
        }
    }
    table
}

#[test]
fn the_blast_radius_is_survives_against_a_one_event_scenario() {
    let mut cells = 0;
    for path in all_samples() {
        let original = model_text(&path);
        let services = declared(&original, &["Service"]);
        let events: Vec<String> = declared(&original, &["Domain"])
            .into_iter()
            .chain(declared(&original, &["Component"]))
            .collect();
        let mut text = format!("{original}\n// one scenario per event\n");
        for e in &events {
            text.push_str(&format!(
                "const Alone_{e}: Scenario = {{ label: \"{e} alone\", fails: [{e}] }}\n"
            ));
            for s in &services {
                text.push_str(&format!("survives({s}, Alone_{e})\n"));
            }
        }
        let (_dir, file) = fixture(&text);
        for basis in ["estimate", "sla"] {
            let ctx = format!("{} --basis {basis}", path.display());
            let impact = infracle(&["impact", &file, "--basis", basis]);
            let verify = infracle(&["verify", &file, "--basis", basis]);
            let table = blast_table(&impact.stdout, &services);
            assert_eq!(
                blast_table(&verify.stdout, &services),
                table,
                "{ctx}: verify prints the same table"
            );
            for e in &events {
                for s in &services {
                    let prefix = format!("survives({s}, Alone_{e}): ");
                    let verdict = verify
                        .stdout
                        .lines()
                        .find_map(|l| l.strip_prefix(&prefix))
                        .unwrap_or_else(|| panic!("{ctx}: no `{prefix}` line"));
                    let expected = if verdict.starts_with("not decided") {
                        verdict.to_string()
                    } else if verdict.ends_with("[down]") {
                        "down".to_string()
                    } else if verdict.ends_with("[degraded]") {
                        "degraded".to_string()
                    } else {
                        assert!(verdict.ends_with("[up]"), "{ctx}: {verdict}");
                        "up".to_string()
                    };
                    assert_eq!(table[e][s], expected, "{ctx}: {e} down, service {s}");
                    cells += 1;
                }
            }
        }
    }
    assert!(cells > 100, "{cells} cells were compared");
}

#[test]
fn impact_prints_the_bounds_line_the_services_and_the_blast_radius() {
    let run = infracle(&[
        "impact",
        &format!("{}.infra", sample("checkout/checkout-fixed")),
    ]);
    let lines: Vec<&str> = run.stdout.lines().collect();
    assert!(lines[0].starts_with("bounds: exact availability by ROBDD"));
    assert_eq!(lines[2], "service Checkout \"注文確定\"");
    assert_eq!(lines[3], "  importance (Birnbaum), by I(e) descending:");
    assert!(lines[4].starts_with("    PayGw  I(e)  99.98911%  gain   0.04999%"));
    assert!(run.stdout.contains("\n  Az1: down -; degraded Checkout\n"));
    assert!(!run.stdout.contains("minimal cut sets"));
    assert!(!run.stdout.contains("availability (exact)"));
    assert_eq!(run.code, 0);
}

#[test]
fn failover_members_have_a_small_importance_and_split_the_switchover_share() {
    // The two DB members are alike, and the role stays on whoever took over, so each serves
    // half the time (docs/failback.md).
    let run = infracle(&[
        "impact",
        &format!("{}.infra", sample("checkout/checkout-fixed")),
    ]);
    let row = |name: &str| {
        run.stdout
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("{name} ")))
            .unwrap_or_else(|| panic!("no row for {name}"))
            .to_string()
    };
    assert!(
        row("Db1").ends_with("switchover share   0.00042%"),
        "{}",
        row("Db1")
    );
    assert!(
        row("Db2").ends_with("switchover share   0.00042%"),
        "{}",
        row("Db2")
    );
}

#[test]
fn under_sla_the_absorbed_events_are_not_decided() {
    let run = infracle(&[
        "impact",
        &format!("{}.infra", sample("checkout/checkout-fixed")),
        "--basis",
        "sla",
    ]);
    assert!(run.stdout.contains(
        "    Az1       not decided (VacuousUnderSla: Az1 absorbed by App1, Database, NatA)\n"
    ));
    assert!(run.stdout.contains(
        "  Az1: down -; degraded -\n    Checkout: not decided (VacuousUnderSla: Az1 absorbed by App1, Cache, Database, NatA)\n"
    ));
    assert_eq!(run.code, 2, "{}", run.stdout);
}

#[test]
fn a_missing_figure_makes_the_importance_not_decided_with_the_same_reason() {
    let text = sample_text("checkout/checkout-fixed.infra").edit(
        "sla: 99.95, estimate: 99.95, fulfils: Payment",
        "sla: 99.95, fulfils: Payment",
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["impact", &path]);
    assert!(
        run.stdout
            .contains("  importance: not decided (no figure for PayGw)\n"),
        "{}",
        run.stdout
    );
    assert!(run.stdout.contains("\nblast radius"), "{}", run.stdout);
    assert_eq!(run.code, 2);
}

#[test]
fn a_failover_primary_without_mtbf_leaves_only_its_switchover_share_not_decided() {
    let text = sample_text("checkout/checkout-fixed.infra").edit(
        "type: \"rdbms\", mtbf: 2000h, mttr: 1h, in: Az1",
        "type: \"rdbms\", estimate: 99.95, in: Az1",
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["impact", &path]);
    let db1 = run
        .stdout
        .lines()
        .find(|l| l.trim_start().starts_with("Db1 "))
        .unwrap();
    assert!(
        db1.contains("I(e)")
            && db1.ends_with(
                "switchover share not decided (FailoverRateMissing: Database: Db1 has no mtbf)"
            ),
        "{db1}"
    );
    assert_eq!(run.code, 2);
}

#[test]
fn verify_carries_the_importance_after_the_cut_sets_and_the_blast_radius_after_the_services() {
    let run = infracle(&[
        "verify",
        &format!("{}.infra", sample("checkout/checkout-fixed")),
    ]);
    let at = |needle: &str| {
        run.stdout
            .find(needle)
            .unwrap_or_else(|| panic!("no `{needle}`"))
    };
    assert!(at("minimal cut sets") < at("importance (Birnbaum)"));
    assert!(at("importance (Birnbaum)") < at("blast radius"));
    assert!(at("blast radius") < at("survives(Checkout, LoseAz1)"));
    for command in ["avail", "cuts"] {
        let other = infracle(&[
            command,
            &format!("{}.infra", sample("checkout/checkout-fixed")),
        ]);
        assert!(!other.stdout.contains("blast radius"), "{command}");
        assert!(!other.stdout.contains("importance"), "{command}");
    }
}
