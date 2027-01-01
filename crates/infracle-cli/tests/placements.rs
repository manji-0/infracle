//! `in: oneOf(...)` and `apart` (docs/unknown-placement.md), through the binary. The random comparison with
//! every placement written out is `prototype/placement/oracle.py`.

mod common;
use common::*;

const BASE: &str = r#"const Tokyo: Region = { label: "r", estimate: 99.99 }
const ZoneA: Zone = { label: "a", in: Tokyo, maxRepair: 1h, estimate: 99.9 }
const ZoneB: Zone = { label: "b", in: Tokyo, maxRepair: 1h, estimate: 99.9 }
const LoseA: Scenario = { label: "a", fails: [ZoneA] }
const LoseB: Scenario = { label: "b", fails: [ZoneB] }
const LoseBoth: Scenario = { label: "both", fails: [ZoneA, ZoneB] }
const LoseTokyo: Scenario = { label: "region", fails: [Tokyo] }
"#;

/// A store whose parts are in two zones, and nobody knows which is where.
const PAIR: &str = r#"const Orders: Role = { label: "o", needs: 1, mode: "failover", switchover: 60s, replication: "async", maxLag: 5s, apart: "zone" }
const Primary: Component = { label: "p", type: "rdbms", in: oneOf(ZoneA, ZoneB), fulfils: [primary(Orders)] }
const Standby: Component = { label: "s", type: "rdbms", in: oneOf(ZoneA, ZoneB), fulfils: [Orders] }
const Fast: Service = { label: "f", requires: [Orders], rto: 30s, rpo: 1s, slo: 99 }
const Slow: Service = { label: "s", requires: [Orders], rto: 2m, rpo: 10s }
"#;

/// One part in some zone of the region.
const LONE: &str = r#"const One: Role = { label: "o", needs: 1 }
const Lone: Component = { label: "l", type: "vm", in: oneOf(Tokyo), fulfils: [One] }
const Solo: Service = { label: "s", requires: [One] }
"#;

fn run(command: &[&str], text: &str) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("model.infra");
    std::fs::write(&path, format!("{BASE}{text}\n")).unwrap();
    infracle(&[command, &[path.to_str().unwrap()]].concat())
}

/// The line of `check` in what `verify` prints, after the colon.
fn verdict(text: &str, check: &str) -> String {
    let out = run(&["verify"], &format!("{text}{check}"));
    let line = out
        .stdout
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{check}: ")));
    line.unwrap_or_else(|| panic!("{check}:\n{}", out.stdout))
        .to_string()
}

fn errors(text: &str) -> Vec<String> {
    let out = run(&["check"], text).stdout;
    let of = |l: &str| l.split_once("error[").map(|(_, e)| e.to_string());
    out.lines().filter_map(of).collect()
}

/// One zone takes one of the two parts wherever they are, so the store serves. Which one it takes is
/// open, and only what depends on that is not decided.
#[test]
fn a_check_is_decided_where_every_placement_agrees() {
    assert_eq!(verdict(PAIR, "survives(Fast, LoseB)"), "met  [up]");
    assert_eq!(verdict(PAIR, "survives(Fast, LoseBoth)"), "unmet  [down]");
    assert_eq!(
        verdict(PAIR, "meetsRto(Fast, LoseB)"),
        "not decided (PlacementsDisagree: depends on where Primary and Standby are; unmet with Primary in ZoneB and Standby in ZoneA)"
    );
    assert_eq!(
        verdict(PAIR, "meetsRto(Slow, LoseB)"),
        "met  (recovers within 60s by switchover of Orders; objective 2m)  (in the worst placement)"
    );
    assert!(verdict(PAIR, "meetsRpo(Fast, LoseB)").starts_with("not decided (PlacementsDisagree"));
    assert!(verdict(PAIR, "meetsRpo(Slow, LoseB)").starts_with("met  (loss 5s"));
    assert_eq!(
        run(&["verify"], &format!("{PAIR}meetsRto(Fast, LoseB)")).code,
        2
    );
}

/// Without `apart` both parts may be in one zone.
#[test]
fn apart_is_what_keeps_the_parts_in_two_zones() {
    let together = PAIR.replace(", apart: \"zone\"", "");
    assert!(verdict(&together, "survives(Fast, LoseB)").starts_with(
        "not decided (PlacementsDisagree: depends on where Primary and Standby are; unmet"
    ));
    let tolerates = "tolerates(Fast, 1).over(\"zone\")";
    assert_eq!(verdict(PAIR, tolerates), "met");
    assert!(verdict(&together, tolerates).contains("unmet when ZoneA fails with"));
}

/// A region stands for the zones in it, and for one that the model does not declare: no loss of the
/// declared ones is sure to stop the part, and the loss of some zone is.
#[test]
fn a_region_stands_for_a_zone_that_may_not_be_declared() {
    assert!(verdict(LONE, "survives(Solo, LoseB)").ends_with("unmet with Lone in ZoneB)"));
    assert!(verdict(LONE, "survives(Solo, LoseBoth)").starts_with("not decided"));
    assert_eq!(verdict(LONE, "survives(Solo, LoseTokyo)"), "unmet  [down]");
    assert_eq!(
        verdict(LONE, "tolerates(Solo, 1).over(\"zone\")"),
        "unmet in every placement  counterexample {ZoneA} with Lone in ZoneA"
    );
    let named = LONE.replace("oneOf(Tokyo)", "oneOf(ZoneA, ZoneB)");
    assert_eq!(verdict(&named, "survives(Solo, LoseBoth)"), "unmet  [down]");
}

/// Two zones of one region, each down for its own share of the time, and a part that never fails by
/// itself: the figures of a service on it are those of the zone it is in.
const ZONES: &str = r#"const Osaka: Region = { label: "o", estimate: 100 }
const Good: Zone = { label: "g", in: Osaka, estimate: 99.9 }
const Poor: Zone = { label: "p", in: Osaka, estimate: 99 }
const Only: Role = { label: "o", needs: 1 }
const Part: Component = { label: "p", type: "vm", in: oneOf(Good, Poor), estimate: 100, monthlyCost: 1, fulfils: [Only] }
"#;

/// The lines of `service` in what `command` prints for `text`, without what `BASE` declares.
fn section(command: &str, text: &str, service: &str) -> (String, i32) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("model.infra");
    std::fs::write(&path, text).unwrap();
    let out = infracle(&[command, path.to_str().unwrap()]);
    let of = out.stdout.split("\n\n");
    let found = of
        .filter(|s| s.starts_with(&format!("service {service} ")))
        .collect();
    (found, out.code)
}

fn has(text: &str, line: &str) {
    let plain = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let found = text.lines().any(|l| plain(l) == line);
    assert!(found, "no `{line}` in:\n{text}");
}

/// A figure is the range over the placements, and a verdict on it is the one that each gives.
#[test]
fn a_figure_is_a_range_over_the_placements() {
    let slo = |slo: &str| {
        let service = format!(
            "{ZONES}const App: Service = {{ label: \"a\", requires: [Only], slo: {slo} }}\n"
        );
        section("avail", &service, "App")
    };
    let (out, _) = slo("98");
    has(&out, "ranges over: every place of Part");
    has(&out, "availability (exact): 99.00000% to 99.90000%");
    has(&out, "fully up: 99.00000% to 99.90000%");
    has(&out, "switchover term: 0.00000%");
    has(
        &out,
        "slo 98% / 30d: met (expected downtime 43.2 to 432.0 min, budget 864.0 min)",
    );
    let (out, code) = slo("99.5");
    assert_eq!(code, 2);
    has(&out, "slo 99.5% / 30d: not decided (PlacementsDisagree: depends on where Part is; unmet with Part in Poor) (expected downtime 43.2 to 432.0 min, budget 216.0 min)");
    let (out, code) = slo("99.95");
    assert_eq!(code, 1);
    assert!(out.contains("slo 99.95% / 30d: unmet"), "{out}");
}

/// The availability is lowest with `P` in the poor zone, and the most switchovers come with `X` in the
/// busy one. `Mate` keeps them from being there together, so the downtime of no placement is that of
/// both ends.
#[test]
fn a_verdict_does_not_add_up_the_ends_of_two_ranges() {
    let zone = |n: &str, figures: &str| {
        format!("const {n}: Zone = {{ label: \"z\", in: Osaka, {figures} }}\n")
    };
    let part = |n: &str, places: &str, roles: &str| {
        format!("const {n}: Component = {{ label: \"c\", type: \"vm\", in: {places}, mtbf: 1000000h, mttr: 0h, fulfils: [{roles}] }}\n")
    };
    let text = [
        "const Osaka: Region = { label: \"o\", mtbf: 1000000h, mttr: 0h }\n".to_string(),
        zone("Poor", "mtbf: 990h, mttr: 10h"),
        zone("Busy", "mtbf: 10h, mttr: 36s"),
        zone("Calm", "mtbf: 1000000h, mttr: 0h"),
        zone("Still", "mtbf: 1000000h, mttr: 0h"),
        "const Only: Role = { label: \"o\", needs: 1 }\nconst Pair: Role = { label: \"p\", mode: \"failover\", failback: 0s, needs: 1, switchover: 6m, replication: \"sync\" }\n".to_string(),
        "const Keep: Role = { label: \"k\", needs: 1, apart: \"zone\" }\nconst Hold: Role = { label: \"h\", needs: 1, apart: \"zone\" }\n".to_string(),
        part("P", "oneOf(Poor, Calm)", "Only, Keep"),
        part("Mate", "oneOf(Poor, Busy)", "Keep, Hold"),
        part("X", "oneOf(Busy, Still)", "primary(Pair), Hold"),
        part("Spare", "Still", "Pair"),
        "const App: Service = { label: \"a\", requires: [Only, Pair], slo: 98.5 }\n".to_string(),
    ]
    .concat();
    let (out, _) = section("avail", &text, "App");
    has(&out, "availability (exact): 99.00000% to 100.00000%");
    has(&out, "switchover term: 0.00001% to 0.99901%");
    assert!(out.contains("slo 98.5% / 30d: met"), "{out}");
}

/// Whether two parts share a zone that the model does not declare decides whether the contract holds.
#[test]
fn two_zones_that_are_not_declared_are_told_apart() {
    let text = "const T: Region = { label: \"t\", estimate: 99.9 }\nconst R: Role = { label: \"r\", needs: 1, sla: 99.9, slaAcross: \"zone\" }\nconst P: Component = { label: \"p\", type: \"vm\", in: oneOf(T), sla: 99, fulfils: [R] }\nconst Q: Component = { label: \"q\", type: \"vm\", in: oneOf(T), sla: 99, fulfils: [R] }\nconst App: Service = { label: \"a\", requires: [R], slo: 99.95 }\n";
    let out = run(&["avail", "--basis", "sla"], text).stdout;
    has(&out, "availability (exact): 99.90000% to 99.99000%");
    assert!(out.contains("slo 99.95% / 30d: not decided (PlacementsDisagree: depends on where Q is; unmet with Q in another zone of T (2))"), "{out}");
}

/// A zone that the model does not declare has no figure. The range leaves it out and says so, and
/// no verdict is given on what it leaves out.
#[test]
fn a_range_leaves_out_a_zone_that_is_not_declared() {
    let text = format!(
        "{}const App: Service = {{ label: \"a\", requires: [Only], slo: 98 }}\n",
        ZONES.replace("oneOf(Good, Poor)", "oneOf(Osaka)")
    );
    let (out, code) = section("avail", &text, "App");
    has(&out, "ranges over: every place of Part, but for Part in a zone that the model does not declare, which has no figure");
    has(&out, "availability (exact): 99.00000% to 99.90000%");
    assert!(out.contains("slo 98% / 30d: not decided (ZoneNotDeclared: Part may be in a zone that the model does not declare, which has no figure)  (expected downtime 43.2 to 432.0 min"), "{out}");
    assert_eq!(code, 2);
    // Without a verdict too: the figure is not that of every placement.
    let bare = text.replace(", slo: 98", ", downtimeCost: 1");
    assert_eq!(section("avail", &bare, "App").1, 2);
    assert_eq!(section("cost", &bare, "App").1, 2);
    // Beside one part in the only zone that is declared, the other is in one that is not.
    let pair = "const T: Region = { label: \"t\", estimate: 99.9 }\nconst Z: Zone = { label: \"z\", in: T, estimate: 99.9 }\nconst R: Role = { label: \"r\", needs: 1, apart: \"zone\" }\nconst P: Component = { label: \"p\", type: \"vm\", in: Z, estimate: 99, fulfils: [R] }\nconst Q: Component = { label: \"q\", type: \"vm\", in: oneOf(T), estimate: 99, fulfils: [R] }\nconst App: Service = { label: \"a\", requires: [R], slo: 90 }\n";
    let (out, _) = section("verify", pair, "App");
    has(&out, "basic events: 4: P, Q, T, Z");
    has(&out, "availability (exact): not decided (ZoneNotDeclared: Q may be in a zone that the model does not declare, which has no figure)");
    has(&out, "minimal cut sets (size <= 3): 3");
    has(&out, "{Q, Z}");
    has(
        &out,
        "more, by where Q is, without the zones that the model does not declare (size <= 3): 0",
    );
}

/// A declared zone without a figure leaves a figure not decided, as everywhere else.
#[test]
fn a_declared_zone_without_a_figure_is_named() {
    let text = format!(
        "{}const App: Service = {{ label: \"a\", requires: [Only] }}\n",
        ZONES
            .replace(", estimate: 99 }", " }")
            .replace(", estimate: 99.9 }", " }")
    );
    let (out, _) = section("avail", &text, "App");
    has(
        &out,
        "availability (exact): not decided (no figure for Good, Poor)",
    );
}

/// Both zones together stop the part wherever it is, though neither alone is sure to: that set is in
/// no placement's own list.
#[test]
fn a_cut_set_stops_in_every_placement_or_in_some() {
    let text = format!("{ZONES}const App: Service = {{ label: \"a\", requires: [Only] }}\n");
    let (out, code) = section("cuts", &text, "App");
    assert_eq!(
        out.trim_end(),
        "service App \"a\"\n  minimal cut sets (size <= 3): 3\n    {Osaka}\n    {Part}\n    {Good, Poor}\n  more, by where Part is (size <= 3): 2\n    {Good}\n    {Poor}"
    );
    assert_eq!(code, 0);
}

#[test]
fn what_an_event_is_worth_is_a_range_too() {
    let text = format!("{ZONES}const App: Service = {{ label: \"a\", requires: [Only] }}\nconst Lax: Service = {{ label: \"l\", requires: [soft(Only)] }}\n");
    let (out, code) = section("impact", &text, "App");
    assert_eq!(code, 0);
    has(&out, "ranges over: every place of Part");
    has(&out, "importance (Birnbaum), by highest I(e) descending:");
    has(
        &out,
        "Poor I(e) 0.00000% to 100.00000% gain 0.00000% to 1.00000% switchover share 0.00000%",
    );
    has(
        &out,
        "Part I(e) 99.00000% to 99.90000% gain 0.00000% switchover share 0.00000%",
    );
    let out = run(&["impact"], &text).stdout;
    let (_, blast) = out.split_once("  Poor: down -; degraded -\n").unwrap();
    assert!(
        blast.starts_with("    App: down in the worst placement, up in the best\n    Lax: degraded in the worst placement, up in the best\n"),
        "{blast}"
    );
}

/// One of the two parts is in the poor zone in every placement, so what both services lose together
/// does not depend on which.
#[test]
fn the_cost_of_all_services_is_summed_in_each_placement() {
    let text = ZONES.replace("const Part", "const Other: Role = { label: \"o\", needs: 1 }\nconst Keep: Role = { label: \"k\", needs: 1, apart: \"zone\" }\nconst Mate: Component = { label: \"m\", type: \"vm\", in: oneOf(Good, Poor), estimate: 100, monthlyCost: 1, fulfils: [Other, Keep] }\nconst Part").replace("fulfils: [Only]", "fulfils: [Only, Keep]")
        + "const One: Service = { label: \"1\", requires: [Only], downtimeCost: 10 }\nconst Two: Service = { label: \"2\", requires: [Other], downtimeCost: 10 }\n";
    let out = run(&["cost"], &text).stdout;
    has(&out, "infrastructure: 2.00 per month");
    for (s, part) in [("One", "Part"), ("Two", "Mate")] {
        has(&out, &format!("downtime {s}: 7.30 to 73.00 per month (unavailability 0.10000% to 1.00000%, 10.00 per hour; over every place of {part})"));
    }
    has(&out, "total: 82.30 per month");
}

/// A ring that is spread over two zones folds into its contract wherever its members are, which the
/// model with the places left open does not show.
#[test]
fn a_contract_of_open_members_is_an_event() {
    let member = |n: &str| {
        format!("const {n}: Component = {{ label: \"m\", type: \"vm\", in: oneOf(Good, Poor), fulfils: [Ring] }}\n")
    };
    let text = [
        ZONES,
        "const Ring: Role = { label: \"r\", replicas: 2, needs: 1, spreadOver: \"zone\", sla: 99.9, slaAcross: \"zone\" }\n",
        &member("M1"),
        &member("M2"),
        &member("M3"),
        "const App: Service = { label: \"a\", requires: [Ring] }\n",
    ]
    .concat();
    let out = run(&["impact", "--basis", "sla"], &text).stdout;
    has(&out, "Ring: down App; degraded -");
}

/// Under `--basis sla` a role folds into its contract where its members are in two zones, and it is an
/// event of its own only there.
#[test]
fn a_contract_that_holds_in_some_placement_is_an_event_there() {
    let text = ZONES
        .replace("needs: 1 }", "needs: 1, sla: 99.9, slaAcross: \"zone\" }")
        + "const Mate: Component = { label: \"m\", type: \"vm\", in: Good, fulfils: [Only] }\nconst App: Service = { label: \"a\", requires: [Only] }\n";
    let out = run(&["impact", "--basis", "sla"], &text).stdout;
    assert!(
        out.contains(
            "  Only: down -; degraded -\n    App: down in the worst placement, up in the best\n"
        ),
        "{out}"
    );
}

/// A property explores failures in an order of its own, which no placement is fixed for.
#[test]
fn a_property_of_what_has_an_open_place_is_not_decided() {
    let property = "const One: Property = { label: \"one\", holds: singleActive(Orders) }";
    let text = format!("{}{property}", PAIR.replace("60s,", "60s, fencing: true,"));
    let out = run(&["verify"], &text).stdout;
    assert!(
        out.contains("property One: not decided (PlacementOpen: `oneOf` leaves open where Primary and Standby are)"),
        "{out}"
    );
}

/// `can(...).during(S)` takes the place for a doubt where the scenario depends on it, and for
/// nothing where it does not.
#[test]
fn what_can_be_done_during_an_outage_depends_on_the_place() {
    let text = "const Idp: Role = { label: \"i\", needs: 1 }\nconst IdpA: Component = { label: \"a\", type: \"vm\", in: oneOf(ZoneA, ZoneB), fulfils: Idp }\nconst Db: Component = { label: \"d\", type: \"s3\", in: Tokyo }\nconst Op: PermissionSet = { label: \"op\", allow: [read(Db)], trusts: [], requires: [Idp] }\n";
    let asked = |s: &str| {
        let out = run(
            &["verify"],
            &format!("{text}can(Op, \"read\", Db).during({s})"),
        );
        (out.code, out.stdout)
    };
    let (code, out) = asked("LoseA");
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("where IdpA is, which its `oneOf` leaves open"),
        "{out}"
    );
    assert!(!out.contains("scenario `LoseA` stops nothing"), "{out}");
    assert!(!out.contains("scenario `LoseA` fails nothing"), "{out}");
    assert_eq!(asked("LoseBoth").0, 1);
    assert_eq!(asked("LoseTokyo").0, 1);
}

#[test]
fn a_diagram_draws_the_part_once_and_marks_what_stops_a_service_in_every_placement() {
    let out = run(
        &["diagram", "--view", "placement"],
        &format!("{PAIR}{LONE}"),
    );
    assert_eq!(out.code, 0);
    assert!(out
        .stdout
        .contains("Primary[\"Primary<br/>p<br/>in one of ZoneA, ZoneB<br/>"));
    assert!(out
        .stdout
        .contains("Lone[\"Lone<br/>l<br/>in a zone of Tokyo<br/>"));
    assert!(out
        .stdout
        .contains("%% there may be more single points of failure: Solo"));
    assert!(!out.stdout.contains("-.-"), "{}", out.stdout);

    // A zone that may be one of two, and a zone that the model does not declare.
    for place in ["oneOf(ZoneA, ZoneB)", "oneOf(Nagoya)"] {
        let text = format!(
            "const Nagoya: Region = {{ label: \"n\" }}\nconst Own: Role = {{ label: \"o\", needs: 1 }}\nconst Part: Component = {{ label: \"p\", type: \"vm\", in: {place}, fulfils: [Own] }}\nconst Small: Service = {{ label: \"s\", requires: [Own] }}\n"
        );
        let out = run(&["diagram", "--view", "placement"], &text);
        assert!(
            out.stdout.contains("more single points of failure: Small"),
            "{place}: {}",
            out.stdout
        );
    }

    // Too many placements to try: nothing of that service is marked, and the diagram says so.
    let many: String = (0..13)
        .map(|n| format!("const M{n}: Component = {{ label: \"m\", type: \"vm\", in: oneOf(ZoneA, ZoneB), fulfils: [Many] }}\n"))
        .collect();
    let out = run(
        &["diagram", "--view", "placement"],
        &format!("{many}const Many: Role = {{ label: \"m\", needs: 1 }}\nconst Large: Service = {{ label: \"l\", requires: [Many] }}\n"),
    );
    assert_eq!(out.code, 0);
    assert!(
        out.stdout.contains("more single points of failure: Large"),
        "{}",
        out.stdout
    );
}

/// A member of a ring is in one zone in each placement, and a ring that keeps its copies in distinct
/// zones has members in enough of them.
#[test]
fn the_members_of_a_ring_are_in_enough_zones_for_its_copies() {
    let ring = |third: &str| {
        let member = |n: u8, at: &str| {
            format!("const M{n}: Component = {{ label: \"m\", type: \"vm\", in: {at}, fulfils: [Ring] }}\n")
        };
        format!(
            "const Ring: Role = {{ label: \"r\", replicas: 2, needs: 1, replication: \"sync\", spreadOver: \"zone\" }}\n{}{}{}const App: Service = {{ label: \"a\", requires: [Ring] }}\n",
            member(1, "ZoneA"),
            member(2, "ZoneA"),
            member(3, third)
        )
    };
    let open = ring("oneOf(ZoneA, ZoneB)");
    assert_eq!(verdict(&open, "survives(App, LoseA)"), "met  [up]");
    assert!(errors(&ring("oneOf(Tokyo)"))[0].starts_with("SpreadUnplaced]: `M3`"));
    assert!(errors(&ring("oneOf(ZoneA)"))[0].starts_with("RoleUnderfilled]: role `Ring`"));
}

#[test]
fn a_role_that_cannot_be_apart_is_an_error() {
    let same = PAIR.replace("oneOf(ZoneA, ZoneB)", "oneOf(ZoneA)");
    assert_eq!(
        errors(&same),
        ["ApartBroken]: role `Orders` has `apart: \"zone\"`, but wherever its members are, one domain of that level holds them all"]
    );
    let written = PAIR.replace("oneOf(ZoneA, ZoneB)", "ZoneA");
    assert_eq!(
        errors(&written),
        ["ApartBroken]: role `Orders` has `apart: \"zone\"`, but one domain of that level holds all its members"]
    );
    let level = PAIR.replace("apart: \"zone\"", "apart: \"rack\"");
    assert!(errors(&level)[0].ends_with("but no domain has that level"));
    assert!(errors(&PAIR.replace("oneOf(ZoneA, ZoneB)", "oneOf(Tokyo)")).is_empty());
}

#[test]
fn one_of_stands_alone_and_only_for_a_component() {
    let lone = |at: &str| errors(&LONE.replace("oneOf(Tokyo)", at));
    assert!(lone("[ZoneA, oneOf(ZoneB)]")[0].starts_with("InvalidClause]: `oneOf` stands alone"));
    assert!(lone("oneOf()")[0].contains("`oneOf` takes one or more names"));
    assert!(lone("oneOf(ZoneA, ZoneA)")[0].contains("listed twice"));
    assert!(!errors("const N: Network = { label: \"n\", in: oneOf(ZoneA, ZoneB) }").is_empty());
    let shards = "const K: Role = { label: \"k\", mode: \"shards\", apart: \"zone\" }";
    let refused = |e: &String| e.contains("`apart` does not apply to role `K`");
    assert!(errors(shards).iter().any(refused));
}

/// A type that asks for a zone takes a region in `oneOf`, which stands for a zone in it. One that
/// asks for a region does not.
#[test]
fn a_region_in_one_of_is_a_zone_to_the_type() {
    let of = |ty: &str| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("model.infra");
        let text = format!("import {{ {ty} }} from \"aws\"\n{BASE}const R: Role = {{ label: \"r\", needs: 1 }}\nconst D: {ty} = {{ label: \"d\", in: oneOf(Tokyo), fulfils: [R] }}\n");
        std::fs::write(&path, text).unwrap();
        infracle(&["check", path.to_str().unwrap()]).stdout
    };
    assert!(
        !of("RdsSingleAz").contains("error["),
        "{}",
        of("RdsSingleAz")
    );
    assert!(
        of("DynamoDb").contains("error[TypeMismatch]"),
        "{}",
        of("DynamoDb")
    );
}

/// Stores that only their role shows do not multiply: each is read at its worst and its best.
#[test]
fn many_stores_are_decided_one_by_one() {
    let stores: String = (0..13)
        .map(|i| {
            ["Orders", "Primary", "Standby"]
                .iter()
                .fold(PAIR.to_string(), |t, n| t.replace(n, &format!("{n}{i}")))
                .lines()
                .take(3)
                .map(|l| format!("{l}\n"))
                .collect::<String>()
        })
        .collect();
    let all: Vec<String> = (0..13).map(|i| format!("Orders{i}")).collect();
    let text = format!(
        "{stores}const App: Service = {{ label: \"a\", requires: [{}], rto: 2m, rpo: 10s }}\n",
        all.join(", ")
    );
    for check in ["survives", "meetsRto", "meetsRpo"] {
        let got = verdict(&text, &format!("{check}(App, LoseB)"));
        assert!(got.starts_with("met"), "{check}: {got}");
    }
    assert_eq!(verdict(&text, "tolerates(App, 1).over(\"zone\")"), "met");
    // Every event may fail, so each placement is tried, and these are too many.
    assert!(verdict(&text, "tolerates(App, 1)").starts_with("not decided (TooManyPlacements"));
}

/// What a report says holds wherever the part is: no zone that it may not be in is on a path, and a
/// zone that the model does not declare has a name of its own.
#[test]
fn a_report_tells_no_place_as_a_fact() {
    let solo = LONE.replace("requires: [One]", "requires: [One], rto: 2h");
    let repaired = "const Hour: Scenario = { label: \"h\", fails: [ZoneA, ZoneB] }\n";
    let two = solo.replace("oneOf(Tokyo)", "oneOf(ZoneA, ZoneB)");
    assert_eq!(
        verdict(&format!("{two}{repaired}"), "meetsRto(Solo, Hour)"),
        "met  (recovers at 60m by repair of ZoneA via One -> Lone; objective 2h)  (in one of the placements)"
    );
    // No zone is declared at all.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("model.infra");
    let text = "const Tokyo: Region = { label: \"r\", maxRepair: 1h }\nconst one: Role = { label: \"o\", needs: 1 }\nconst lone: Component = { label: \"l\", type: \"vm\", in: oneOf(Tokyo), sla: 99.9, fulfils: [one] }\nconst Solo: Service = { label: \"s\", requires: [one], rto: 2h }\nconst Lose: Scenario = { label: \"x\", fails: [Tokyo] }\nmeetsRto(Solo, Lose)\ntolerates(Solo, 1)\n";
    std::fs::write(&path, text).unwrap();
    let of = |basis: &str| {
        let out = infracle(&["verify", "--basis", basis, path.to_str().unwrap()]);
        assert!(!out.stderr.contains("panicked"), "{}", out.stderr);
        out.stdout
    };
    let estimate = of("estimate");
    assert!(estimate.contains("meetsRto(Solo, Lose): met  (recovers at 60m by repair of Tokyo via one -> lone; objective 2h)"), "{estimate}");
    assert!(
        estimate.contains("tolerates(Solo, 1): unmet  counterexample {Tokyo}"),
        "{estimate}"
    );
    let sla = of("sla");
    assert!(
        sla.contains("VacuousUnderSla: Tokyo absorbed by lone"),
        "{sla}"
    );
}

/// An `override` that says where the parts are settles the checks.
#[test]
fn an_override_settles_the_place() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("base.infra"), format!("{BASE}{PAIR}")).unwrap();
    let path = dir.path().join("model.infra");
    let text = "extends \"./base.infra\"\noverride Primary { in: ZoneB }\noverride Standby { in: ZoneA }\nmeetsRto(Fast, LoseB)\n";
    std::fs::write(&path, text).unwrap();
    let out = infracle(&["verify", path.to_str().unwrap()]).stdout;
    assert!(
        out.contains("meetsRto(Fast, LoseB): unmet  (recovers at 60s by switchover of Orders"),
        "{out}"
    );
    assert!(!out.contains("PlacementOpen"), "{out}");
}

/// A flow reads the places of its hops as a service reads those of its stores.
#[test]
fn a_flow_through_hops_with_open_places() {
    let hops = |apart: &str| {
        format!(
            "const Near: Network = {{ label: \"n\", routes: {{ Far: [Fw] }} }}\nconst Far: Network = {{ label: \"f\", routes: {{ Near: [Fw] }} }}\nconst Fw: Role = {{ label: \"fw\", needs: 1{apart} }}\nconst F1: Component = {{ label: \"1\", type: \"fw\", in: oneOf(ZoneA, ZoneB), attaches: [Near, Far], fulfils: [Fw] }}\nconst F2: Component = {{ label: \"2\", type: \"fw\", in: oneOf(ZoneA, ZoneB), attaches: [Near, Far], fulfils: [Fw] }}\nconst Way: Flow = {{ label: \"w\", from: Near, to: Far }}\n"
        )
    };
    let apart = hops(", apart: \"zone\"");
    assert_eq!(verdict(&apart, "survives(Way, LoseA)"), "met  [up]");
    assert_eq!(verdict(&apart, "survives(Way, LoseBoth)"), "unmet  [down]");
    assert_eq!(verdict(&apart, "tolerates(Way, 1).over(\"zone\")"), "met");
    assert!(verdict(&hops(""), "survives(Way, LoseA)").starts_with("not decided"));
    let one = format!("{ZONES}const Near: Network = {{ label: \"n\", routes: {{ Far: [Fw] }} }}\nconst Far: Network = {{ label: \"f\", routes: {{ Near: [Fw] }} }}\nconst Fw: Component = {{ label: \"1\", type: \"fw\", in: oneOf(Osaka), estimate: 100, attaches: [Near, Far] }}\nconst Way: Flow = {{ label: \"w\", from: Near, to: Far }}\n");
    let out = run(&["avail"], &one).stdout;
    has(&out, "Way w 99.00000% to 99.90000% (but for Fw in a zone that the model does not declare, which has no figure)");
}

/// A flow by one member of a role sees more of the places than the role does: the role serves in each,
/// and the flow stops in one.
#[test]
fn a_part_that_a_flow_goes_by_is_not_read_through_its_role() {
    let text = "const ZoneC: Zone = { label: \"c\", in: Tokyo }\nconst Near: Network = { label: \"n\", routes: { Far: [F1] } }\nconst Far: Network = { label: \"f\", routes: { Near: [F1] } }\nconst Fw: Role = { label: \"fw\", needs: 1, apart: \"zone\" }\nconst F2: Component = { label: \"2\", type: \"fw\", in: oneOf(ZoneB, ZoneA), fulfils: [Fw] }\nconst F1: Component = { label: \"1\", type: \"fw\", in: oneOf(ZoneC, ZoneA), attaches: [Near, Far], fulfils: [Fw] }\nconst Way: Flow = { label: \"w\", from: Near, to: Far }\nconst App: Service = { label: \"a\", requires: [Fw, Way] }\n";
    assert_eq!(
        verdict(text, "survives(App, LoseA)"),
        "not decided (PlacementsDisagree: depends on where F1 is; unmet with F1 in ZoneA)"
    );
}
