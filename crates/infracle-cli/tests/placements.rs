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

#[test]
fn a_figure_of_what_has_an_open_place_is_not_decided() {
    let other = "const Two: Role = { label: \"t\", needs: 1 }\nconst Fixed: Component = { label: \"x\", type: \"vm\", in: ZoneA, estimate: 99.9, fulfils: [Two] }\nconst Other: Service = { label: \"o\", requires: [Two] }\n";
    let out = run(&["avail"], &format!("{PAIR}{other}"));
    let open = "not decided (PlacementOpen: `oneOf` leaves open where Primary and Standby are)";
    assert!(out
        .stdout
        .contains(&format!("availability (exact):    {open}")));
    assert!(out.stdout.contains(&format!("slo 99% / 30d: {open}")));
    // A service that does not need them has its figures.
    let (_, rest) = out.stdout.split_once("service Other").unwrap();
    assert!(!rest.contains("PlacementOpen"), "{rest}");
    assert!(run(&["cuts"], PAIR).stdout.contains(open));
    let impact = run(&["impact"], PAIR).stdout;
    assert!(impact.contains("Tokyo: down Fast, Slow"), "{impact}");
    assert!(impact.contains("ZoneB: down -"), "{impact}");
    assert!(impact.contains(&format!("    Fast: {open}")), "{impact}");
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
fn a_diagram_draws_the_part_once_and_says_what_it_does_not_mark() {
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
        .contains("%% single points of failure not decided: Fast, Slow, Solo"));
    assert!(!out.stdout.contains("-.-"), "{}", out.stdout);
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
    let stores: String = (0..12)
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
    let all: Vec<String> = (0..12).map(|i| format!("Orders{i}")).collect();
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
