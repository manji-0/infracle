//! `degradedBelow` (docs/degraded.md): a role with fewer than `m` members up is `degraded`
//! though `needs` is met. The verdicts of the checks without `.fullyUp()` stay as they were; the
//! `survives` level and the `fully up` line change. `tests/fully_up.rs` covers `.fullyUp()`.

mod common;
use common::*;

fn model() -> String {
    sample_text("degraded/degraded.infra")
}

fn run(args: &[&str], text: &str) -> Run {
    let (_dir, path) = fixture(text);
    let mut all = vec![args[0], path.as_str()];
    all.extend(&args[1..]);
    infracle(&all)
}

/// The value of the line `label` opens in the block of `service`.
fn figure(out: &str, service: &str, label: &str) -> String {
    let block = out
        .split("\nservice ")
        .find(|b| b.starts_with(&format!("{service} ")))
        .unwrap_or_else(|| panic!("no service {service}:\n{out}"));
    block
        .lines()
        .find_map(|l| l.trim_start().strip_prefix(label))
        .unwrap_or_else(|| panic!("no `{label}` for {service}:\n{out}"))
        .trim()
        .to_string()
}

/// The `survives` lines of the checks that do not ask for `up`.
fn survives_lines(out: &str) -> Vec<&str> {
    out.lines()
        .filter(|l| l.starts_with("survives(") && !l.contains(".fullyUp()"))
        .collect()
}

fn fully_up_lines(out: &str) -> Vec<&str> {
    out.lines()
        .filter(|l| l.starts_with("survives(") && l.contains(".fullyUp()"))
        .collect()
}

#[test]
fn a_role_that_lost_a_member_is_degraded_and_the_verdict_stays_met() {
    let out = infracle(&["verify", &sample("degraded/degraded.infra")]).stdout;
    assert_eq!(
        survives_lines(&out),
        [
            "survives(Api, LoseAz2): met  [degraded]",
            "survives(Api, LoseStandby): met  [up]",
            "survives(Api, LoseApps): unmet  [down]",
            "survives(Orders, LoseStandby): met  [degraded]",
            "survives(Orders, LoseAz1): met  [degraded]",
            "survives(Orders, LoseAz2): met  [degraded]",
        ]
    );
    assert_eq!(
        fully_up_lines(&out),
        [
            "survives(Api, LoseAz2).fullyUp(): unmet  [degraded]",
            "survives(Api, LoseStandby).fullyUp(): met  [up]",
        ]
    );
}

#[test]
fn without_degraded_below_the_same_scenarios_stay_up_and_the_verdicts_do_not_move() {
    let plain = model().edit(", degradedBelow: 2", "");
    let out = run(&["verify"], &plain).stdout;
    let verdicts: Vec<String> = survives_lines(&out)
        .iter()
        .map(|l| l.split("  [").next().unwrap().to_string())
        .collect();
    let with = infracle(&["verify", &sample("degraded/degraded.infra")]).stdout;
    let with_verdicts: Vec<String> = survives_lines(&with)
        .iter()
        .map(|l| l.split("  [").next().unwrap().to_string())
        .collect();
    assert_eq!(verdicts, with_verdicts);
    // Nothing is lost in redundancy, so asking for `up` changes no verdict either.
    assert_eq!(
        fully_up_lines(&out),
        [
            "survives(Api, LoseAz2).fullyUp(): met  [up]",
            "survives(Api, LoseStandby).fullyUp(): met  [up]",
        ]
    );
    assert!(
        survives_lines(&out)
            .iter()
            .filter(|l| l.contains(": met "))
            .all(|l| l.ends_with("[up]")),
        "{out}"
    );
}

#[test]
fn fully_up_drops_by_the_spare_and_the_availability_does_not() {
    let sample_out = infracle(&["avail", &sample("degraded/degraded.infra")]).stdout;
    let plain = run(&["avail"], &model().edit(", degradedBelow: 2", "")).stdout;
    for service in ["Api", "Orders"] {
        let label = "availability (exact):";
        assert_eq!(
            figure(&sample_out, service, label),
            figure(&plain, service, label)
        );
    }
    assert_eq!(figure(&sample_out, "Api", "fully up:"), "99.70092%");
    assert_eq!(figure(&plain, "Api", "fully up:"), "99.99978%");
    assert_eq!(figure(&sample_out, "Orders", "fully up:"), "99.80890%");
}

#[test]
fn degraded_below_equal_to_needs_is_the_same_as_none() {
    let same = run(
        &["avail"],
        &model().edit("degradedBelow: 2", "degradedBelow: 1"),
    )
    .stdout;
    let none = run(&["avail"], &model().edit(", degradedBelow: 2", "")).stdout;
    assert_eq!(same, none);
}

#[test]
fn degraded_below_under_needs_is_an_error() {
    let text = model().edit(
        "const AppTier: Role = { label: \"app tier\", needs: 1, degradedBelow: 2 }",
        "const AppTier: Role = { label: \"app tier\", needs: 2, degradedBelow: 1 }",
    );
    let out = run(&["check"], &text);
    assert_eq!(out.code, 1, "{}", out.stdout);
    assert!(
        out.stdout.contains(
            "model.infra:20:54: error[DegradedBelowUnderNeeds]: role `AppTier` has degradedBelow 1 under its needs 2; a role that serves is not degraded"
        ),
        "{}",
        out.stdout
    );
}

#[test]
fn degraded_below_over_the_member_count_warns_and_the_role_is_never_up() {
    let text = model().edit("degradedBelow: 2 }", "degradedBelow: 3 }");
    let out = run(&["verify"], &text).stdout;
    assert!(
        out.contains(
            "model.infra:20:54: warning[DegradedBelowUnreachable]: role `AppTier` has degradedBelow 3 but 2 member(s); it is never up"
        ),
        "{out}"
    );
    assert!(
        out.contains("survives(Api, LoseStandby): met  [degraded]"),
        "no failure of the app tier's own, and still not up:\n{out}"
    );
    assert_eq!(figure(&out, "Api", "fully up:"), "0.00000%");
}

#[test]
fn degraded_below_is_a_whole_number_of_at_least_one() {
    for bad in ["0", "1.5", "\"two\""] {
        let text = model().edit("degradedBelow: 2 }", &format!("degradedBelow: {bad} }}"));
        let out = run(&["check"], &text);
        assert_eq!(out.code, 1, "{bad}: {}", out.stdout);
        assert!(
            out.stdout.contains(
                "error[InvalidClause]: `degradedBelow` takes a whole number of at least 1"
            ),
            "{bad}: {}",
            out.stdout
        );
    }
}

fn under_sla(out: &str) -> Vec<&str> {
    out.lines()
        .filter(|l| l.contains("warning[DegradedBelowUnderSla]"))
        .map(|l| l.split_once("model.infra:").expect("a located warning").1)
        .collect()
}

#[test]
fn a_role_with_an_sla_warns_under_the_sla_basis_for_every_command_that_reads_levels() {
    for cmd in ["avail", "impact", "verify"] {
        let out = run(&[cmd, "--basis", "sla"], &model()).stdout;
        assert_eq!(
            under_sla(&out),
            ["21:49: warning[DegradedBelowUnderSla]: role `Database` has `degradedBelow` but its `sla` covers its members under --basis sla; no level read sees it lose them; use --basis estimate to count them"],
            "{cmd}:\n{out}"
        );
    }
}

#[test]
fn no_warning_under_estimate_from_cuts_or_check_or_when_nothing_is_lost() {
    for args in [
        vec!["avail", "--basis", "estimate"],
        vec!["verify", "--basis", "estimate"],
        vec!["cuts", "--basis", "sla"],
        vec!["check"],
    ] {
        let out = run(&args, &model()).stdout;
        assert_eq!(under_sla(&out), Vec::<&str>::new(), "{args:?}:\n{out}");
    }
    // `degradedBelow` equal to `needs` has no spare to lose.
    let text = model().edit("degradedBelow: 2,", "degradedBelow: 1,");
    let out = run(&["avail", "--basis", "sla"], &text).stdout;
    assert_eq!(under_sla(&out), Vec::<&str>::new(), "{out}");
}

#[test]
fn a_role_no_service_reads_is_not_warned_about() {
    let text = model().edit("requires: [Database]", "requires: [AppTier]");
    let out = run(&["avail", "--basis", "sla"], &text).stdout;
    assert_eq!(under_sla(&out), Vec::<&str>::new(), "{out}");
}

#[test]
fn an_interface_default_sets_degraded_below() {
    let text = model().edit(
        "const AppTier: Role = { label: \"app tier\", needs: 1, degradedBelow: 2 }",
        "interface Redundant extends Role { degradedBelow = 2 }\nconst AppTier: Redundant = { label: \"app tier\", needs: 1 }",
    );
    let out = run(&["verify"], &text).stdout;
    assert!(
        out.contains("survives(Api, LoseAz2): met  [degraded]"),
        "{out}"
    );
}
