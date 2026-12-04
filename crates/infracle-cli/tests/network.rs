//! The network layer (docs/network.md): the values table of "例で確かめる値" as exact
//! rationals, the prototype's oracle, routing, every diagnostic of the table "診断", and the
//! checks that read a flow through the circuit.

mod common;
use common::*;
use infracle_core::check::check;
use infracle_core::ids::FlowId;
use infracle_core::model::Model;
use infracle_core::num::Ratio;
use infracle_core::{load, Analysis, Basis, Bounds, Checked, Code, Diagnostic, Severity};

const TY2: &str = "network/shop-network.infra";
const SPLIT: &str = "network/shop-network-split.infra";

fn rational(text: &str) -> Ratio {
    text.parse().expect("a rational")
}

fn model_of(text: &str) -> (Model, Vec<Diagnostic>) {
    let (model, mut diags) = load(vec![("t.infra".into(), text.into())]);
    diags.extend(check(&model));
    (model, diags)
}

/// The errors of a model as `(code, message)`, in the order the CLI prints them.
fn errors(text: &str) -> Vec<(Code, String)> {
    let (_, diags) = model_of(text);
    diags
        .into_iter()
        .filter(|d| d.severity() == Severity::Error)
        .map(|d| (d.code, d.message))
        .collect()
}

fn warnings(text: &str) -> Vec<Code> {
    let (_, diags) = model_of(text);
    diags
        .into_iter()
        .filter(|d| d.severity() == Severity::Warning)
        .map(|d| d.code)
        .collect()
}

/// The codes of the errors only.
fn error_codes(text: &str) -> Vec<Code> {
    errors(text).into_iter().map(|(c, _)| c).collect()
}

fn flow_id(model: &Model, name: &str) -> FlowId {
    model
        .flow_ids()
        .find(|&f| model.flow(f).name == name)
        .unwrap_or_else(|| panic!("no flow {name}"))
}

/// Runs `f` on the analysis of a model that has no error.
fn with_analysis<R>(text: &str, basis: Basis, f: impl FnOnce(&Model, &Analysis) -> R) -> R {
    let (model, diags) = load(vec![("t.infra".into(), text.into())]);
    let checked = Checked::new(&model, diags).unwrap_or_else(|d| {
        let list: Vec<String> = d
            .iter()
            .map(|d| format!("{}: {}", d.code, d.message))
            .collect();
        panic!("the model has errors: {list:?}")
    });
    f(&model, &Analysis::new(&checked, basis, Bounds::default()))
}

fn flow_availability(text: &str, flow: &str) -> Ratio {
    with_analysis(text, Basis::Estimate, |m, a| {
        a.flow_avail(flow_id(m, flow)).expect("a decided figure")
    })
}

fn link_availability(text: &str, link: &str) -> Ratio {
    with_analysis(text, Basis::Estimate, |m, a| {
        let l = m
            .link_ids()
            .find(|&l| m.link(l).name == link)
            .unwrap_or_else(|| panic!("no link {link}"));
        a.link_avail(l).expect("a decided figure")
    })
}

/// The minimal cut sets of a flow, each as `A, B` in name order.
fn flow_cut_sets(text: &str, flow: &str, basis: Basis) -> Vec<String> {
    with_analysis(text, basis, |m, a| {
        a.flow_cuts(flow_id(m, flow))
            .expect("decided cut sets")
            .into_iter()
            .map(|set| {
                set.iter()
                    .map(|&b| m.basic_name(b))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .collect()
    })
}

/// The path lines `infracle paths` prints under a flow.
fn path_lines(text: &str, flow: &str) -> Vec<String> {
    let (_dir, path) = fixture(text);
    let run = infracle(&["paths", &path]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    let mut lines = run.stdout.lines().skip_while(|l| {
        !l.split("  ")
            .next()
            .is_some_and(|name| name == flow && !l.starts_with(' '))
    });
    assert!(lines.next().is_some(), "no flow {flow} in:\n{}", run.stdout);
    lines
        .take_while(|l| l.starts_with("  "))
        .map(|l| l.trim().to_string())
        .collect()
}

// ---- the values table of docs/network.md#例で確かめる値 ----------------------------------------

struct Row {
    flow: &'static str,
    sample: &'static str,
    value: &'static str,
    cuts: &'static [&'static str],
}

const ROWS: &[Row] = &[
    Row {
        flow: "UserIn",
        sample: TY2,
        value: "597266748572787/597359854437500",
        cuts: &["Igw", "Internet", "Tokyo", "Az1, Az2"],
    },
    Row {
        flow: "PayA",
        sample: TY2,
        value: "484401255939/484758476125",
        cuts: &["Az1", "Igw", "Internet", "NatA", "Tokyo"],
    },
    Row {
        flow: "LedgerA",
        sample: TY2,
        value: "2628523438059375/2630746577271659",
        cuts: &["Az1", "TY2", "Tokyo", "Dx1, Dx2"],
    },
    Row {
        flow: "LedgerA",
        sample: SPLIT,
        value: "7680540693806325000/7684410752210515939",
        cuts: &[
            "Az1", "Tokyo", "Dx1, Dx2", "Dx1, OS1", "Dx2, TY2", "OS1, TY2",
        ],
    },
    // The same flows in the other model do not depend on where the circuits end.
    Row {
        flow: "UserIn",
        sample: SPLIT,
        value: "597266748572787/597359854437500",
        cuts: &["Igw", "Internet", "Tokyo", "Az1, Az2"],
    },
    Row {
        flow: "PayA",
        sample: SPLIT,
        value: "484401255939/484758476125",
        cuts: &["Az1", "Igw", "Internet", "NatA", "Tokyo"],
    },
    // The prototype lists LedgerB only for the model where the circuits attach to the VPC.
    Row {
        flow: "LedgerB",
        sample: SPLIT,
        value: "7680540693806325000/7684410752210515939",
        cuts: &[
            "Az2", "Tokyo", "Dx1, Dx2", "Dx1, OS1", "Dx2, TY2", "OS1, TY2",
        ],
    },
];

#[test]
fn every_row_of_the_values_table_is_reproduced_exactly() {
    for row in ROWS {
        let text = sample_text(row.sample);
        assert_eq!(
            flow_availability(&text, row.flow),
            rational(row.value),
            "{} in {}",
            row.flow,
            row.sample
        );
        assert_eq!(
            flow_cut_sets(&text, row.flow, Basis::Estimate),
            row.cuts,
            "{} in {}",
            row.flow,
            row.sample
        );
    }
}

#[test]
fn a_link_alone_is_its_own_event_and_its_location() {
    // Dx1 and the location TY2: 399675/400177, 99.87456%.
    for sample in [TY2, SPLIT] {
        assert_eq!(
            link_availability(&sample_text(sample), "Dx1"),
            rational("399675/400177"),
            "{sample}"
        );
    }
}

#[test]
fn two_circuits_in_one_location_are_not_independent() {
    // The product of the two paths' availabilities counts TY2 and Az1 twice and is higher
    // than the truth by 8.420e-04.
    let text = sample_text(TY2);
    let ledger = flow_availability(&text, "LedgerA");
    let path = |link: &str| {
        // One circuit alone: the networks and the zone on the way, Tokyo, TY2 and the link.
        let one = text.edit(
            "routes: { default: NatA, OnPrem: [Dx1, Dx2] }",
            &format!("routes: {{ default: NatA, OnPrem: {link} }}"),
        );
        flow_availability(&one, "LedgerA")
    };
    let naive = Ratio::from_integer(1.into())
        - (Ratio::from_integer(1.into()) - path("Dx1"))
            * (Ratio::from_integer(1.into()) - path("Dx2"));
    assert!(naive > ledger);
    let excess = naive - &ledger;
    // 8.420e-04, to the prototype's four digits.
    let scaled = &excess * Ratio::from_integer(10_000_000.into());
    assert_eq!(scaled.round().to_integer(), 8_420.into(), "excess {excess}");
}

#[test]
fn a_flow_with_no_path_is_unreachable() {
    // LedgerB: the circuits are attached to PrivateA only, and PrivateB routes to the Internet.
    let ledger_b = format!(
        "{}\nconst LedgerB: Flow = {{ label: \"app (1c) → 台帳\", from: App2, to: Ledger }}\n",
        sample_text(TY2)
    );
    let found = errors(&ledger_b);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, Code::Unreachable);
    assert_eq!(
        found[0].1,
        "flow `LedgerB` has no path: routing runs out at Internet, Vpc on the way to OnPrem"
    );
    // UserToApp1: the Internet routes only to the public subnets.
    let to_app = format!(
        "{}\nconst UserToApp1: Flow = {{ label: \"利用者 → app\", from: Internet, to: App1 }}\n",
        sample_text(TY2)
    );
    let found = errors(&to_app);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, Code::Unreachable);
    assert!(
        found[0]
            .1
            .starts_with("flow `UserToApp1` has no path: routing runs out at Internet"),
        "{}",
        found[0].1
    );
    assert!(
        found[0].1.ends_with("on the way to PrivateA"),
        "{}",
        found[0].1
    );
}

// ---- the prototype's oracle -------------------------------------------------------------------

struct Entry {
    name: String,
    percent: String,
    value: String,
    paths: Vec<String>,
    cuts: Vec<String>,
}

/// `crates/infracle-cli/tests/oracle/network.txt`: for each model of the prototype, each
/// flow's availability, paths and cut sets.
fn oracle(title: &str) -> Vec<Entry> {
    let text =
        std::fs::read_to_string(repo_root().join("crates/infracle-cli/tests/oracle/network.txt"))
            .expect("the oracle exists");
    let mut sections = text.split("\n== ").skip(1);
    let section = sections
        .find(|s| s.starts_with(title))
        .unwrap_or_else(|| panic!("no section {title}"));
    let mut entries: Vec<Entry> = Vec::new();
    for line in section.lines().skip(1).take_while(|l| !l.is_empty()) {
        if let Some(path) = line.strip_prefix("    path ") {
            entries.last_mut().unwrap().paths.push(path.to_string());
        } else if let Some(cuts) = line.strip_prefix("    cuts") {
            let cuts = cuts.trim();
            if !cuts.is_empty() {
                entries.last_mut().unwrap().cuts = cuts
                    .split("}, {")
                    .map(|c| c.trim_matches(|ch| ch == '{' || ch == '}').to_string())
                    .collect();
            }
        } else {
            let mut words = line.split_whitespace();
            let name = words.next().unwrap().to_string();
            let percent = words.next().unwrap().to_string();
            let value = words
                .next()
                .unwrap()
                .trim_matches(|c| c == '(' || c == ')')
                .to_string();
            entries.push(Entry {
                name,
                percent,
                value,
                paths: Vec::new(),
                cuts: Vec::new(),
            });
        }
    }
    entries
}

/// The flows of a sample against the prototype's: availability as a percentage and a rational,
/// paths, and cut sets, through the three commands. A flow the prototype finds no path for is
/// an `Unreachable` error and so is not in a sample.
fn matches_oracle(sample_name: &str, title: &str, flows_in_sample: &[&str]) {
    let text = sample_text(sample_name);
    let path = sample(sample_name);
    let avail = infracle(&["avail", &path]).stdout;
    let cuts = infracle(&["cuts", &path]).stdout;
    let mut compared = 0;
    for entry in oracle(title) {
        if entry.value == "0" {
            assert!(
                !flows_in_sample.contains(&entry.name.as_str()),
                "{} has no path",
                entry.name
            );
            continue;
        }
        let name = entry.name.as_str();
        if !flows_in_sample.contains(&name) {
            continue;
        }
        assert_eq!(
            flow_availability(&text, name),
            rational(&entry.value),
            "{name} in {sample_name}"
        );
        let line = avail
            .lines()
            .find(|l| l.split_whitespace().next() == Some(name))
            .unwrap_or_else(|| panic!("no avail line for {name}:\n{avail}"));
        assert!(
            line.ends_with(&entry.percent),
            "{name}: {line:?} should end with {}",
            entry.percent
        );
        assert_eq!(path_lines(&text, name), entry.paths, "{name} paths");
        let block = cuts
            .split(&format!("\nflow {name} "))
            .nth(1)
            .unwrap_or_else(|| panic!("no cut block for {name}:\n{cuts}"));
        let listed: Vec<String> = block
            .lines()
            .skip(2)
            .take_while(|l| l.starts_with("    {"))
            .map(|l| l.trim().trim_matches(|c| c == '{' || c == '}').to_string())
            .collect();
        assert_eq!(listed, entry.cuts, "{name} cut sets");
        compared += 1;
    }
    assert_eq!(compared, flows_in_sample.len(), "{sample_name}");
}

#[test]
fn the_one_location_model_matches_the_prototype() {
    matches_oracle(
        TY2,
        "circuits at one location (TY2), attached to PrivateA",
        &["UserIn", "PayA", "PayB", "LedgerA"],
    );
}

#[test]
fn the_two_location_model_matches_the_prototype() {
    matches_oracle(
        SPLIT,
        "circuits at TY2 and OS1, attached to the VPC",
        &["UserIn", "PayA", "PayB", "LedgerA", "LedgerB"],
    );
}

// ---- diagnostics: one test for each row of the table "診断" ---------------------------------------

/// A model with one flow, `Up`, that has one path, and no diagnostic: the client is on `SubA`,
/// whose default route is the gateway; the gateway is on `Vpc` and `Out`; the server is on `Out`.
const SMALL: &str = r#"module t
const Az: Zone = { label: "z", estimate: 99.9 }
const Vpc: Network = { label: "vpc", in: Az }
const SubA: Network = { label: "a", partOf: Vpc, routes: { default: Gw } }
const SubB: Network = { label: "b", partOf: Vpc }
const Out: Network = { label: "out", estimate: 99.9, routes: { Vpc: Gw } }
const Far: Network = { label: "far", estimate: 99.9 }
const Gw: Component = { label: "gw", type: "igw", estimate: 99.9, in: Az, attaches: [Vpc, Out] }
const Wan: Link = { label: "wan", estimate: 99.9, between: [Vpc, Out] }
const Remote: Link = { label: "remote", estimate: 99.9, between: [Out, Far] }
const Client: Component = { label: "c", type: "vm", scope: "external", attaches: [SubA] }
const Server: Component = { label: "s", type: "vm", scope: "external", attaches: [Out] }
const Up: Flow = { label: "up", from: Client, to: Server }
"#;

#[test]
fn the_small_model_has_no_diagnostic_and_one_path() {
    assert_eq!(errors(SMALL), []);
    assert_eq!(warnings(SMALL), []);
    assert_eq!(path_lines(SMALL, "Up"), ["SubA -> Gw -> Out"]);
}

#[test]
fn an_unused_component_is_still_an_orphan_but_a_hop_and_an_endpoint_are_not() {
    // The control: a component nothing uses is reported, so the silence above means "used".
    let spare = format!(
        "{SMALL}const Spare: Component = {{ label: \"x\", type: \"vm\", scope: \"external\" }}\n"
    );
    assert_eq!(warnings(&spare), [Code::OrphanComponent]);
}

#[test]
fn unreachable_names_where_routing_runs_out() {
    // SubB has no route, and the Vpc's local route does not reach Out.
    let stuck = format!(
        "{SMALL}const Lost: Component = {{ label: \"l\", type: \"vm\", scope: \"external\", attaches: [SubB] }}\nconst Down: Flow = {{ label: \"d\", from: Lost, to: Server }}\n"
    );
    let found = errors(&stuck);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, Code::Unreachable);
    assert_eq!(
        found[0].1,
        "flow `Down` has no path: routing runs out at SubB on the way to Out"
    );
}

#[test]
fn a_flow_endpoint_without_attaches_is_not_attached() {
    let text = SMALL.edit(
        "scope: \"external\", attaches: [SubA] }",
        "scope: \"external\" }",
    );
    let found = errors(&text);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, Code::NotAttached);
    assert!(found[0].1.contains("`Client`"), "{}", found[0].1);
}

#[test]
fn a_hop_component_without_attaches_is_not_attached_once() {
    // Gw is the hop of two routes and is reported once, and no other error follows from it.
    let text = SMALL
        .edit(", attaches: [Vpc, Out] }", " }")
        .edit("routes: { Vpc: Gw }", "routes: { Vpc: Gw, SubB: Gw }");
    let found = errors(&text);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, Code::NotAttached);
    assert!(found[0].1.contains("`Gw`"), "{}", found[0].1);
}

#[test]
fn a_route_through_a_link_attached_elsewhere_is_a_link_not_attached() {
    // `Remote` joins Out and Far; SubA is neither, and neither is its parent Vpc.
    let text = SMALL.edit(
        "routes: { default: Gw } }",
        "routes: { default: Gw, Far: Remote } }",
    );
    let found = errors(&text);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, Code::LinkNotAttached);
    // Reported at the name in the route table.
    let (model, diags) = model_of(&text);
    let d = diags
        .iter()
        .find(|d| d.code == Code::LinkNotAttached)
        .unwrap();
    let at = model.sources.location(d.span);
    let offset = text.find("Far: Remote").unwrap() + "Far: ".len();
    let line = text[..offset].matches('\n').count() + 1;
    let col = offset - text[..offset].rfind('\n').unwrap();
    assert_eq!((at.line, at.col), (line, col));
}

#[test]
fn a_link_on_a_parent_serves_the_children_and_a_named_key_beats_default() {
    // Wan joins Vpc and Out, so it is attached to SubA through its parent. The key `Out` is
    // deeper than `default`, so the gateway is not a path of its own any more.
    let text = SMALL.edit(
        "routes: { default: Gw } }",
        "routes: { default: Gw, Out: Wan } }",
    );
    assert_eq!(errors(&text), []);
    assert_eq!(path_lines(&text, "Up"), ["SubA -> Wan -> Out"]);
}

#[test]
fn a_route_key_that_is_the_network_or_an_ancestor_is_invalid() {
    for (key, what) in [("SubA", "itself"), ("Vpc", "an ancestor")] {
        let text = SMALL.edit(
            "routes: { default: Gw } }",
            &format!("routes: {{ default: Gw, {key}: Gw }} }}"),
        );
        let found = errors(&text);
        assert_eq!(found.len(), 1, "{what}: {found:?}");
        assert_eq!(found[0].0, Code::InvalidClause, "{what}");
        assert!(found[0].1.contains("local route"), "{what}: {}", found[0].1);
    }
}

#[test]
fn between_needs_two_different_networks() {
    for (written, what) in [
        ("[Vpc]", "one"),
        ("[Vpc, Out, Far]", "three"),
        ("[Vpc, Vpc]", "the same twice"),
    ] {
        let text = SMALL.edit(
            "const Wan: Link = { label: \"wan\", estimate: 99.9, between: [Vpc, Out] }",
            &format!("const Wan: Link = {{ label: \"wan\", estimate: 99.9, between: {written} }}"),
        );
        assert_eq!(error_codes(&text), [Code::InvalidClause], "{what}");
    }
}

#[test]
fn a_route_key_or_hop_written_twice_is_invalid() {
    let key_twice = SMALL.edit(
        "routes: { default: Gw } }",
        "routes: { Out: Gw, Out: Gw } }",
    );
    assert_eq!(error_codes(&key_twice), [Code::InvalidClause]);
    let hop_twice = SMALL.edit("routes: { default: Gw } }", "routes: { Out: [Gw, Gw] } }");
    assert_eq!(error_codes(&hop_twice), [Code::InvalidClause]);
}

#[test]
fn part_of_cycles_are_reported_once_in_declaration_order() {
    let two = SMALL.edit(
        "const Vpc: Network = { label: \"vpc\", in: Az }",
        "const Vpc: Network = { label: \"vpc\", in: Az, partOf: SubA }",
    );
    let found = errors(&two);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        found[0],
        (Code::PartOfCycle, "Vpc -> SubA -> Vpc".to_string())
    );
    let own = SMALL.edit(
        "const Vpc: Network = { label: \"vpc\", in: Az }",
        "const Vpc: Network = { label: \"vpc\", in: Az, partOf: Vpc }",
    );
    let found = errors(&own);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0], (Code::PartOfCycle, "Vpc -> Vpc".to_string()));
}

/// A chain of `stages` hops, each a pair of gateways: 2^stages paths from `N0` to the last.
fn ladder(stages: usize) -> String {
    let mut text = String::from("module t\n");
    for i in 0..=stages {
        if i < stages {
            text += &format!(
                "const N{i}: Network = {{ label: \"n\", routes: {{ default: [Ga{n}, Gb{n}] }} }}\n",
                n = i + 1
            );
        } else {
            text += &format!("const N{i}: Network = {{ label: \"n\" }}\n");
        }
    }
    for i in 1..=stages {
        for side in ["a", "b"] {
            text += &format!(
                "const G{side}{i}: Component = {{ label: \"g\", type: \"igw\", attaches: [N{}, N{i}] }}\n",
                i - 1
            );
        }
    }
    text += &format!("const Chain: Flow = {{ label: \"c\", from: N0, to: N{stages} }}\n");
    text
}

#[test]
fn a_flow_may_have_1024_paths_and_not_more() {
    let at_limit = ladder(10);
    assert_eq!(errors(&at_limit), []);
    let (model, _) = model_of(&at_limit);
    assert_eq!(model.flows[0].paths.len(), 1024);
    let over = errors(&ladder(11));
    assert_eq!(over.len(), 1, "{over:?}");
    assert_eq!(over[0].0, Code::PathLimit);
    assert_eq!(
        over[0].1,
        "flow `Chain` has at least 1025 paths; a flow may have at most 1024"
    );
}

#[test]
fn wrong_kinds_in_a_route_table_and_a_flow_are_wrong_kind() {
    // A key that is a component, a hop that is a network, a flow end that is a link,
    // a parent that is a component.
    for (from, to) in [
        ("routes: { Vpc: Gw }", "routes: { Gw: Gw }"),
        ("routes: { Vpc: Gw }", "routes: { Vpc: Vpc }"),
        ("from: Client, to: Server", "from: Wan, to: Server"),
        (
            "partOf: Vpc, routes: { default: Gw }",
            "partOf: Gw, routes: { default: Gw }",
        ),
        ("between: [Vpc, Out] }", "between: [Gw, Out] }"),
    ] {
        let text = SMALL.edit(from, to);
        let codes = error_codes(&text);
        assert!(
            codes.contains(&Code::WrongKind),
            "{to}: expected WrongKind in {codes:?}"
        );
    }
}

#[test]
fn a_link_without_between_and_a_flow_without_an_end_are_missing_a_field() {
    let link = SMALL.edit(", between: [Out, Far]", "");
    assert_eq!(error_codes(&link), [Code::MissingField]);
    let flow = SMALL.edit("from: Client, to: Server", "from: Client");
    assert_eq!(error_codes(&flow), [Code::MissingField]);
}

#[test]
fn a_component_that_requires_its_own_flow_is_a_requires_cycle() {
    // The gateway is a hop of `Up`; if it needed `Up` to be up, nothing could start.
    let text = SMALL.edit(
        "in: Az, attaches: [Vpc, Out] }",
        "in: Az, attaches: [Vpc, Out], requires: [Up] }",
    );
    assert_eq!(error_codes(&text), [Code::RequiresCycle]);
}

#[test]
fn a_flow_does_not_make_the_component_that_requires_it_a_cycle_when_it_is_an_endpoint() {
    // An endpoint is not on the flow's path: the client may require the flow it starts.
    let text = SMALL.edit(
        "scope: \"external\", attaches: [SubA] }",
        "scope: \"external\", attaches: [SubA], requires: [Up] }",
    );
    assert_eq!(errors(&text), []);
}

#[test]
fn a_scenario_that_fails_only_a_network_without_a_figure_fails_nothing() {
    // Vpc has no figure, so it has no event of its own; the scenario is vacuous and says why.
    let text = format!("{SMALL}const LoseVpc: Scenario = {{ label: \"v\", fails: [Vpc] }}\nsurvives(Up, LoseVpc)\n");
    let (_, diags) = model_of(&text);
    let codes: Vec<Code> = diags.iter().map(|d| d.code).collect();
    assert_eq!(codes, [Code::VacuousScenario, Code::VacuousScenario]);
    assert!(
        diags[0].message.contains("no event of its own"),
        "{}",
        diags[0].message
    );
}
