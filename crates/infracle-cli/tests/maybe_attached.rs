//! `attaches: [uncertain(N)]` through the binary (docs/network.md, Attachments that may be missing): an attacker uses
//! it, a flow does not, and `can` rests on it.

mod common;
use common::*;

const BASE: &str = r#"const R: Region = { label: "r" }
const Internet: Network = { label: "Internet" }
const Vpc: Network = { label: "vpc" }
const A: Network = { label: "a", estimate: 99.9, partOf: Vpc, routes: { default: Gateway } }
const Gateway: Component = { label: "g", type: "igw", in: R, attaches: [Vpc, Internet], fulfils: [Out] }
const Out: Role = { label: "out", needs: 1 }
const Data: Role = { label: "data", needs: 1 }
const Db: Component = { label: "db", type: "rdbms", in: R, fulfils: [Data], attaches: [A] }
"#;

fn said(command: &str, text: &str) -> String {
    let (_dir, path) = fixture(&format!("{BASE}{text}"));
    let run = infracle(&[command, &path]);
    // A diagnostic names its file, which is another one each time.
    format!("{}{}", run.stdout, run.stderr).replace(&path, "m")
}

fn vm(attaches: &str) -> String {
    format!(
        "const Vm: Component = {{ label: \"vm\", type: \"vm\", in: R, attaches: [{attaches}] }}\n"
    )
}

#[test]
fn an_attacker_gets_to_a_component_over_an_attachment_that_may_be_missing() {
    let check = "resistsCompromise(Vm, 0).from(Internet)\n";
    let verdict = |on: &str| said("compromise", &format!("{}{check}", vm(on)));
    let wide = verdict("A, uncertain(Internet)");
    assert!(wide.contains(": unmet"), "{wide}");
    assert_eq!(wide, verdict("A, Internet"));
    let alone = verdict("uncertain(Internet)");
    assert!(alone.contains(": unmet"), "{alone}");
    // And from it to what is on the network that it may be on.
    let onward = "const S: Component = { label: \"s\", type: \"vm\", in: R, attaches: [A] }\nresistsCompromise(S, 1).from(Internet)\n";
    let through = |on: &str| said("compromise", &format!("{}{onward}", vm(on)));
    let cut = |text: String| text.replace("routes: { default: Gateway }", "");
    assert_eq!(
        cut(through("Internet, uncertain(A)")),
        cut(through("Internet, A"))
    );
}

#[test]
fn a_flow_does_not_use_an_attachment_that_may_be_missing() {
    // The table of the Internet has no route, so what gets in has to be on the Internet itself.
    let flow = "const In: Flow = { label: \"in\", from: Internet, to: Vm }\n";
    let on = |on: &str| said("check", &format!("{}{flow}", vm(on)));
    assert!(
        !on("A, Internet").contains("error["),
        "{}",
        on("A, Internet")
    );
    let maybe = on("A, uncertain(Internet)");
    assert!(maybe.contains("error[Unreachable]"), "{maybe}");
    assert!(
        maybe.contains("there is one over an `attaches` or a route that is `uncertain(...)`"),
        "{maybe}"
    );
    let without = on("A");
    assert!(without.contains("error[Unreachable]"), "{without}");
    assert!(!without.contains("uncertain"), "{without}");
    let alone = on("uncertain(Internet)");
    assert!(alone.contains("error[NotAttached]"), "{alone}");
    assert!(alone.contains("nothing but `uncertain(...)`"), "{alone}");
}

#[test]
fn a_flow_out_of_a_component_that_may_be_on_the_internet_stops_with_the_gateway() {
    let text = |on: &str| {
        format!(
            "{}const Pull: Flow = {{ label: \"pull\", from: Vm, to: Internet }}\nconst Site: Service = {{ label: \"s\", requires: [Pull] }}\nconst Lost: Scenario = {{ label: \"lost\", fails: [Gateway] }}\nsurvives(Site, Lost)\n",
            vm(on)
        )
    };
    let verdict = |on: &str| said("verify", &text(on));
    assert_eq!(verdict("A, uncertain(Internet)"), verdict("A"));
    assert_ne!(verdict("A, uncertain(Internet)"), verdict("A, Internet"));
}

#[test]
fn a_hop_carries_a_flow_to_no_network_that_it_may_be_on() {
    let text = |on: &str| {
        format!("const B: Network = {{ label: \"b\", routes: {{ default: Hop }} }}\nconst Hop: Component = {{ label: \"h\", type: \"router\", in: R, attaches: [B, {on}] }}\nconst C: Network = {{ label: \"c\" }}\nconst F: Flow = {{ label: \"f\", from: B, to: C }}\n")
    };
    assert!(!said("check", &text("C")).contains("error["));
    let maybe = said("check", &text("uncertain(C)"));
    assert!(maybe.contains("error[Unreachable]"), "{maybe}");
    // An attacker on `B` may be carried there.
    let check = "const T: Component = { label: \"t\", type: \"vm\", in: R, attaches: [C] }\nresistsCompromise(T, 0).from(B)\n";
    let attacked = |on: &str| {
        let text = text(on).replace("const F: Flow = { label: \"f\", from: B, to: C }\n", check);
        said("compromise", &text)
    };
    assert!(
        attacked("uncertain(C)").contains(": unmet"),
        "{}",
        attacked("uncertain(C)")
    );
}

#[test]
fn members_of_a_hop_that_differ_in_a_mark_are_on_different_networks() {
    let text = |second: &str| {
        format!("const C: Network = {{ label: \"c\" }}\nconst B: Network = {{ label: \"b\", routes: {{ default: Pair }} }}\nconst Pair: Role = {{ label: \"p\", needs: 1 }}\nconst H1: Component = {{ label: \"h1\", type: \"router\", in: R, attaches: [B, C], fulfils: [Pair] }}\nconst H2: Component = {{ label: \"h2\", type: \"router\", in: R, attaches: [B, {second}], fulfils: [Pair] }}\nconst F: Flow = {{ label: \"f\", from: B, to: C }}\n")
    };
    assert!(!said("check", &text("C")).contains("error["));
    assert!(said("check", &text("uncertain(C)")).contains("error[RoleHopUnattached]"));
    let more = "const D: Network = { label: \"d\" }\n".to_string() + &text("C, uncertain(D)");
    assert!(said("check", &more).contains("error[RoleHopUnattached]"));
}

/// What `can` says of a login to `Vault`, whose set may read `Db`, and of the component `Vm`.
fn can(on: &str, ask: &str) -> String {
    let text = format!(
        "const Lan: Network = {{ label: \"lan\", estimate: 99.9 }}\nconst Set: PermissionSet = {{ label: \"set\", trusts: [], allow: [read(Db)] }}\nconst Vm: Component = {{ label: \"vm\", type: \"vm\", in: R, attaches: [{on}], runsAs: [Set] }}\nconst Lost: Scenario = {{ label: \"lost\", fails: [A] }}\nconst Fine: Scenario = {{ label: \"fine\", fails: [Lan] }}\n{ask}\n"
    );
    said("verify", &text)
}

#[test]
fn can_rests_on_an_attachment_that_may_be_missing() {
    let verdict = |on: &str, lost: &str| {
        let out = can(on, &format!("can(Vm, \"read\", Db).during({lost})"));
        let line = out.lines().find(|l| l.starts_with("can("));
        line.unwrap_or_else(|| panic!("{out}")).to_string()
    };
    // With one network down, it sends from the other when it is there.
    assert!(verdict("A, Internet", "Lost").ends_with(": met"));
    let maybe = verdict("A, uncertain(Internet)", "Lost");
    assert!(maybe.contains(": not decided"), "{maybe}");
    assert!(verdict("A, uncertain(Internet)", "Fine").ends_with(": met"));
    assert!(verdict("A", "Lost").ends_with(": unmet"));
}

#[test]
fn a_login_over_an_attachment_that_may_be_missing_is_not_proven() {
    let verdict = |on: &str| {
        let out = said(
            "verify",
            &format!("const Set: PermissionSet = {{ label: \"set\", trusts: [], allow: [read(Secret)] }}\nconst Login: PermissionSet = {{ label: \"login\", trusts: [], allow: [read(Store)] }}\nconst Secret: Component = {{ label: \"secret\", type: \"secret\", in: R, unlocks: [Login] }}\nconst Wall: Firewall = {{ label: \"w\", allowsAll: true }}\nconst Store: Component = {{ label: \"store\", type: \"rdbms\", in: R, attaches: [{on}], guardedBy: [Wall] }}\ncan(Set, \"read\", Store).from(Internet)\n"),
        );
        let line = out.lines().find(|l| l.starts_with("can("));
        line.unwrap_or_else(|| panic!("{out}")).to_string()
    };
    assert!(
        verdict("Internet").ends_with(": met"),
        "{}",
        verdict("Internet")
    );
    for on in ["uncertain(Internet)", "A, uncertain(Internet)"] {
        assert!(verdict(on).contains(": not decided"), "{}", verdict(on));
    }
}

#[test]
fn the_diagram_draws_an_attachment_that_may_be_missing_dotted() {
    let out = said(
        "diagram",
        &format!(
            "{}const F: Flow = {{ label: \"f\", from: Vm, to: Db }}\n",
            vm("A, uncertain(Internet)")
        ),
    );
    let args = |view: &str| {
        let (_dir, path) = fixture(&format!("{BASE}{}", vm("A, uncertain(Internet)")));
        infracle(&["diagram", &path, "--view", view]).stdout
    };
    let network = args("network");
    assert!(network.contains("Vm -.- Internet"), "{network}\n{out}");
    assert!(!network.contains("Vm --- "), "{network}");
}

#[test]
fn a_login_through_a_hop_that_may_not_carry_it_is_not_proven() {
    let verdict = |on: &str, scenario: &str| {
        let out = said(
            "verify",
            &format!("const C: Network = {{ label: \"c\" }}\nconst B: Network = {{ label: \"b\", routes: {{ default: Hop }} }}\nconst Hop: Component = {{ label: \"h\", type: \"router\", in: R, attaches: [B, {on}] }}\nconst Set: PermissionSet = {{ label: \"set\", trusts: [], allow: [read(Secret)] }}\nconst Login: PermissionSet = {{ label: \"login\", trusts: [], allow: [read(Store)] }}\nconst Secret: Component = {{ label: \"secret\", type: \"secret\", in: R, unlocks: [Login] }}\nconst Wall: Firewall = {{ label: \"w\", allowsAll: true }}\nconst Store: Component = {{ label: \"store\", type: \"rdbms\", in: R, attaches: [C], guardedBy: [Wall] }}\nconst Lost: Scenario = {{ label: \"l\", fails: [Db] }}\ncan(Set, \"read\", Store).from(B){scenario}\n"),
        );
        let line = out.lines().find(|l| l.starts_with("can("));
        line.unwrap_or_else(|| panic!("{out}")).to_string()
    };
    for scenario in ["", ".during(Lost)"] {
        assert!(
            verdict("C", scenario).ends_with(": met"),
            "{}",
            verdict("C", scenario)
        );
        let maybe = verdict("uncertain(C)", scenario);
        assert!(maybe.contains(": not decided"), "{maybe}");
    }
}
