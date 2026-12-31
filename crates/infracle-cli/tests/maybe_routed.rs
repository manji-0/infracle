//! Routes whose hop is `uncertain(X)` (docs/network.md, Routes that may be missing): an attacker takes them, no flow
//! does, and `can` does not know.

mod common;
use common::infracle;

/// `Lan` goes out by `routes`, and a site is on the Internet beyond two gateways. `Office` is part of `Abroad`.
fn verify(routes: &str, checks: &str) -> String {
    let text = format!(
        r#"
const Internet: Network = {{ label: "i" }}
const Abroad: Network = {{ label: "abroad" }}
const Office: Network = {{ label: "office", partOf: Abroad }}
const Lan: Network = {{ label: "lan", routes: {{ {routes} }} }}
const GwA: Component = {{ label: "a", type: "nat", scope: "global", attaches: [Lan, Internet] }}
const GwB: Component = {{ label: "b", type: "nat", scope: "global", attaches: [Lan, Internet] }}
const Line: Component = {{ label: "line", type: "router", scope: "global", attaches: [Lan, Office] }}
const Far: Component = {{ label: "line", type: "router", scope: "global", attaches: [Lan, Office] }}
const Vm: Component = {{ label: "vm", type: "vm", scope: "global", attaches: [Lan] }}
const Site: Component = {{ label: "s", type: "vm", scope: "global", attaches: [Internet] }}
const OnlyB: Firewall = {{ label: "f", allows: [GwB] }}
const Partner: Component = {{ label: "p", type: "vm", scope: "global", attaches: [Internet], guardedBy: [OnlyB] }}
const Desk: Component = {{ label: "d", type: "vm", scope: "global", attaches: [Office] }}
{checks}
"#
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("m.infra");
    std::fs::write(&path, text).unwrap();
    let run = infracle(&["verify", path.to_str().unwrap()]);
    format!("{}{}", run.stdout, run.stderr)
}

/// Asks whether an attacker on `Lan` gets to `part`.
fn reached(routes: &str, part: &str) -> bool {
    let said = verify(routes, &format!("resistsCompromise({part}, 0).from(Lan)"));
    let line = said
        .lines()
        .find(|l| l.starts_with("resistsCompromise"))
        .unwrap_or_else(|| panic!("{said}"));
    match line.rsplit(": ").next().unwrap().split_whitespace().next() {
        Some("unmet") => true,
        Some("met") => false,
        _ => panic!("{line}"),
    }
}

/// What a flow from the machine to `to` says when `down` is lost, or the error.
fn flow(routes: &str, to: &str, down: &str) -> String {
    verify(
        routes,
        &format!("const Out: Flow = {{ label: \"o\", from: Vm, to: {to} }}\nconst App: Service = {{ label: \"app\", requires: [Out] }}\nconst Lost: Scenario = {{ label: \"l\", fails: [{down}] }}\nsurvives(App, Lost)"),
    )
}

#[test]
fn an_attacker_takes_a_route_that_may_be_missing_and_a_flow_does_not() {
    assert!(!reached("Office: Line", "Site"));
    assert!(reached("default: uncertain(GwA)", "Site"));
    let said = flow("default: uncertain(GwA)", "Site", "GwB");
    assert!(said.contains("error[Unreachable]"), "{said}");
    assert!(said.contains("a route that is `uncertain(...)`"), "{said}");

    // Beside a hop that is sure, it is no second way for a flow.
    let said = flow("default: [GwA, uncertain(GwB)]", "Site", "GwA");
    assert!(said.contains("survives(App, Lost): unmet"), "{said}");
    let said = flow("default: [GwA, GwB]", "Site", "GwA");
    assert!(said.contains("survives(App, Lost): met"), "{said}");
}

#[test]
fn a_nat_that_may_be_on_the_way_shows_its_address() {
    assert!(!reached("default: GwA", "Partner"));
    assert!(reached("default: [GwA, uncertain(GwB)]", "Partner"));
}

#[test]
fn an_entry_that_may_be_missing_leaves_the_packet_to_the_broader_one() {
    // Were the entry of `Office` missing, `Abroad` or `default` would carry the packet.
    let routes = "Office: uncertain(GwA), Abroad: uncertain(GwB), default: Line";
    assert!(reached(routes, "Desk"));
    assert!(!reached(
        "Office: [GwA, uncertain(GwB)], default: Line",
        "Desk"
    ));
    assert!(!reached("Office: drop, default: Line", "Desk"));
    // A flow is on neither.
    let said = flow(routes, "Desk", "GwB");
    assert!(said.contains("error[Unreachable]"), "{said}");
}

#[test]
fn a_mark_in_a_route_takes_one_name() {
    for wrong in [
        "uncertain(GwA, GwB)",
        "uncertain()",
        "soft(GwA)",
        "uncertain(uncertain(GwA))",
    ] {
        let said = verify(&format!("default: {wrong}"), "");
        assert!(said.contains("error[InvalidClause]"), "{wrong}: {said}");
    }
    let said = verify("default: [GwA, uncertain(GwA)]", "");
    assert!(
        said.contains("`GwA` is listed twice in one route"),
        "{said}"
    );
}

#[test]
fn a_login_over_a_route_that_may_be_missing_is_not_proven() {
    let verdict = |routes: &str, during: &str| {
        let ask = "const Data: Component = { label: \"d\", type: \"rdbms\", scope: \"global\", attaches: [Internet], guardedBy: [Wall] }\nconst Wall: Firewall = { label: \"w\", allowsAll: true }\nconst Set: PermissionSet = { label: \"set\", trusts: [], allow: [read(Secret)] }\nconst Login: PermissionSet = { label: \"login\", trusts: [], allow: [read(Data)] }\nconst Secret: Component = { label: \"secret\", type: \"secret\", scope: \"global\", unlocks: [Login] }\nconst Lost: Scenario = { label: \"l\", fails: [Line] }\ncan(Set, \"read\", Data).from(Lan)";
        let said = verify(routes, &format!("{ask}{during}"));
        let line = said.lines().find(|l| l.starts_with("can("));
        line.unwrap_or_else(|| panic!("{said}")).to_string()
    };
    for during in ["", ".during(Lost)"] {
        assert!(verdict("default: GwA", during).ends_with(": met"));
        for routes in ["default: uncertain(GwA)", "default: [GwA, uncertain(GwB)]"] {
            let said = verdict(routes, during);
            assert!(said.contains(": not decided"), "{routes}{during}: {said}");
        }
    }
}

#[test]
fn the_diagram_says_which_route_may_be_missing() {
    let text = "const Internet: Network = { label: \"i\" }\nconst Lan: Network = { label: \"lan\", routes: { default: [GwA, uncertain(GwB)] } }\nconst GwA: Component = { label: \"a\", scope: \"global\", attaches: [Lan, Internet] }\nconst GwB: Component = { label: \"b\", scope: \"global\", attaches: [Lan, Internet] }\n";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("m.infra");
    std::fs::write(&path, text).unwrap();
    let drawn = infracle(&["diagram", path.to_str().unwrap(), "--view", "network"]).stdout;
    let line = |to: &str| {
        drawn
            .lines()
            .find(|l| l.contains("Lan -") && l.ends_with(to))
            .unwrap_or_else(|| panic!("{drawn}"))
            .to_string()
    };
    assert!(!line("GwA").contains("uncertain"));
    assert!(line("GwB").contains("default (uncertain)"));
}
