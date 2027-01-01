//! The network layer (docs/network.md): the values table of "Values checked by example" as exact
//! rationals, the prototype's oracle, routing, every diagnostic of the table "Diagnostics", and the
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
        a.flow_avail(flow_id(m, flow))
            .only()
            .expect("a decided figure")
    })
}

fn link_availability(text: &str, link: &str) -> Ratio {
    with_analysis(text, Basis::Estimate, |m, a| {
        let l = m
            .link_ids()
            .find(|&l| m.link(l).name == link)
            .unwrap_or_else(|| panic!("no link {link}"));
        a.link_avail(l).only().expect("a decided figure")
    })
}

/// The minimal cut sets of a flow, each as `A, B` in name order.
fn flow_cut_sets(text: &str, flow: &str, basis: Basis) -> Vec<String> {
    with_analysis(text, basis, |m, a| {
        a.flow_cuts(flow_id(m, flow))
            .expect("decided cut sets")
            .sure
            .into_iter()
            .map(|set| {
                set.events
                    .iter()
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

// ---- the values table of docs/network.md#values-for-checking-against-the-example ----------------------------------------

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

// ---- diagnostics: one test for each row of the table "Diagnostics" ---------------------------------------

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

/// A chain of `stages` hops, each a pair of gateways: 2^stages paths from `N0` to the last, and
/// a flow `Chain` from `N0` to `to`.
fn ladder_to(stages: usize, to: &str) -> String {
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
    text += "const Iso: Network = { label: \"iso\" }\n";
    text += &format!("const Chain: Flow = {{ label: \"c\", from: N0, to: {to} }}\n");
    text
}

fn ladder(stages: usize) -> String {
    ladder_to(stages, &format!("N{stages}"))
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
fn a_ladder_that_leads_nowhere_is_unreachable_at_once() {
    // 2^40 ways to walk the ladder, none of which ends at an isolated network: the search must
    // see that the destination cannot be reached, not try every way.
    let found = errors(&ladder_to(40, "Iso"));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, Code::Unreachable);
    assert_eq!(
        found[0].1,
        "flow `Chain` has no path: routing runs out at N40 on the way to Iso"
    );
}

/// `N0` reaches `T` at once and also through a ladder of `stages` hops that ends back at `N0`:
/// one path, and 2^stages walks that end at a network already crossed.
fn ladder_back(stages: usize) -> String {
    let mut text = String::from("module t\nconst T: Network = { label: \"t\" }\n");
    text += "const N0: Network = { label: \"n\", routes: { T: [Gt, Ga1, Gb1] } }\n";
    for i in 1..=stages {
        let hops = if i < stages {
            format!("[Ga{n}, Gb{n}]", n = i + 1)
        } else {
            "Back".to_string()
        };
        text += &format!("const N{i}: Network = {{ label: \"n\", routes: {{ T: {hops} }} }}\n");
    }
    text += "const Gt: Component = { label: \"g\", type: \"igw\", scope: \"external\", attaches: [N0, T] }\n";
    for i in 1..=stages {
        for side in ["a", "b"] {
            text += &format!(
                "const G{side}{i}: Component = {{ label: \"g\", type: \"igw\", scope: \"external\", attaches: [N{}, N{i}] }}\n",
                i - 1
            );
        }
    }
    text += &format!(
        "const Back: Component = {{ label: \"b\", type: \"igw\", scope: \"external\", attaches: [N{stages}, N0] }}\n"
    );
    text += "const Chain: Flow = { label: \"c\", from: N0, to: T }\n";
    text
}

#[test]
fn a_search_that_makes_too_many_moves_is_a_path_limit_error() {
    // A few stages are searched in full: the one path through `Gt` is found.
    let small = ladder_back(6);
    assert_eq!(errors(&small), []);
    assert_eq!(path_lines(&small, "Chain"), ["N0 -> Gt -> T"]);
    // 2^22 walks that all end at N0 exceed the budget, though no path is lost to a limit.
    let found = errors(&ladder_back(22));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, Code::PathLimit);
    assert!(
        found[0].1.contains("moves to search its paths"),
        "{}",
        found[0].1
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

// ---- how a route is chosen: docs/network.md#how-routes-are-chosen -------------------------------------------

/// A source network `Core` whose table has `default` and two named keys. The destinations sit
/// at different depths of a tree: `Cloud` > `Zone1` > `Rack1`, and `Cloud` > `Zone2`.
const DEPTH: &str = r#"module t
const Cloud: Network = { label: "cloud" }
const Zone1: Network = { label: "z1", partOf: Cloud }
const Rack1: Network = { label: "r1", partOf: Zone1 }
const Zone2: Network = { label: "z2", partOf: Cloud }
const Other: Network = { label: "other" }
const Core: Network = { label: "core", routes: { default: G0, Cloud: G1, Zone1: G2 } }
const G0: Component = { label: "g0", type: "igw", scope: "external", attaches: [Core, Other] }
const G1: Component = { label: "g1", type: "igw", scope: "external", attaches: [Core, Cloud] }
const G2: Component = { label: "g2", type: "igw", scope: "external", attaches: [Core, Zone1] }
const Src: Component = { label: "s", type: "vm", scope: "external", attaches: [Core] }
const InRack: Component = { label: "r", type: "vm", scope: "external", attaches: [Rack1] }
const InZone2: Component = { label: "z", type: "vm", scope: "external", attaches: [Zone2] }
const Far: Component = { label: "f", type: "vm", scope: "external", attaches: [Other] }
const ToRack: Flow = { label: "to rack", from: Src, to: InRack }
const ToZone2: Flow = { label: "to zone 2", from: Src, to: InZone2 }
const ToOther: Flow = { label: "to other", from: Src, to: Far }
"#;

#[test]
fn the_deepest_key_that_covers_the_destination_wins() {
    assert_eq!(errors(DEPTH), []);
    // Rack1 is under Zone1 and Cloud: the key Zone1 (depth 2) beats Cloud (1) and default (0).
    assert_eq!(
        path_lines(DEPTH, "ToRack"),
        ["Core -> G2 -> Zone1 -> local(Zone1) -> Rack1"]
    );
    // Zone2 is under Cloud only.
    assert_eq!(
        path_lines(DEPTH, "ToZone2"),
        ["Core -> G1 -> Cloud -> local(Cloud) -> Zone2"]
    );
    // Other is under nothing named: default.
    assert_eq!(path_lines(DEPTH, "ToOther"), ["Core -> G0 -> Other"]);
}

/// `SubA` has a default route to a gateway that also reaches `SubB`; `Leaf` is under `Mid`,
/// and `SubA` names `Mid` itself.
const LOCAL: &str = r#"module t
const Vpc: Network = { label: "vpc" }
const SubA: Network = { label: "a", partOf: Vpc, routes: { default: Gw, Mid: GwM } }
const SubB: Network = { label: "b", partOf: Vpc }
const Mid: Network = { label: "mid", partOf: Vpc }
const Leaf: Network = { label: "leaf", partOf: Mid }
const Gw: Component = { label: "gw", type: "igw", scope: "external", attaches: [SubA, SubB] }
const GwM: Component = { label: "gwm", type: "igw", scope: "external", attaches: [SubA, Mid] }
const Vm: Component = { label: "vm", type: "vm", scope: "external", attaches: [SubA] }
const Peer: Component = { label: "peer", type: "vm", scope: "external", attaches: [SubB] }
const Deep: Component = { label: "deep", type: "vm", scope: "external", attaches: [Leaf] }
const Sibling: Flow = { label: "sibling", from: Vm, to: Peer }
const Down: Flow = { label: "down", from: Vm, to: Deep }
"#;

#[test]
fn the_local_route_beats_default_and_a_deeper_key_beats_the_local_route() {
    assert_eq!(errors(LOCAL), []);
    // SubA and SubB share Vpc (depth 1), which beats default (0): the gateway is not used.
    assert_eq!(path_lines(LOCAL, "Sibling"), ["SubA -> local(Vpc) -> SubB"]);
    // SubA and Leaf share Vpc (1), but the key Mid (2) is deeper: the named route is used.
    assert_eq!(
        path_lines(LOCAL, "Down"),
        ["SubA -> GwM -> Mid -> local(Mid) -> Leaf"]
    );
}

#[test]
fn a_route_does_not_turn_back_to_a_network_already_crossed() {
    // The gateway is on both ends of the route and leads back to the start: simple paths only.
    let text =
        format!("{SMALL}const Echo: Flow = {{ label: \"echo\", from: Client, to: Client }}\n");
    assert_eq!(errors(&text), []);
    assert_eq!(path_lines(&text, "Echo"), ["SubA"]);
}

#[test]
fn a_component_in_two_networks_is_an_endpoint_in_each() {
    // A load balancer on two subnets is reached through either: one path per network.
    let both = "module t\nconst Sub1: Network = { label: \"1\", estimate: 99 }\nconst Sub2: Network = { label: \"2\", estimate: 99 }\nconst Inet: Network = { label: \"i\", routes: { default: G } }\nconst G: Component = { label: \"g\", type: \"igw\", scope: \"external\", attaches: [Inet, Sub1, Sub2] }\nconst Lb: Component = { label: \"lb\", type: \"lb\", scope: \"external\", attaches: [Sub1, Sub2] }\nconst Users: Flow = { label: \"u\", from: Inet, to: Lb }\n";
    assert_eq!(errors(both), []);
    assert_eq!(
        path_lines(both, "Users"),
        ["Inet -> G -> Sub1", "Inet -> G -> Sub2"]
    );
}

// ---- survives, tolerates and soft requires take a flow ------------------------------------------

/// Two parallel links between `X` and `Y` and nothing else with an event.
const PARALLEL: &str = r#"module t
const X: Network = { label: "x", routes: { Y: [L1, L2] } }
const Y: Network = { label: "y" }
const L1: Link = { label: "l1", estimate: 99, mtbf: 1000h, mttr: 10h, between: [X, Y] }
const L2: Link = { label: "l2", estimate: 99, mtbf: 1000h, mttr: 10h, between: [X, Y] }
const A: Component = { label: "a", type: "vm", scope: "external", attaches: [X] }
const B: Component = { label: "b", type: "vm", scope: "external", attaches: [Y] }
const F: Flow = { label: "f", from: A, to: B }
const One: Scenario = { label: "one", fails: [L1] }
const Both: Scenario = { label: "both", fails: [L1, L2] }
"#;

fn verify_lines(text: &str, extra: &[&str]) -> Vec<String> {
    let (_dir, path) = fixture(text);
    let mut args = vec!["verify", path.as_str()];
    args.extend_from_slice(extra);
    infracle(&args)
        .stdout
        .lines()
        .filter(|l| !l.starts_with(' '))
        .map(str::to_string)
        .collect()
}

fn line_starting<'a>(lines: &'a [String], prefix: &str) -> &'a str {
    lines
        .iter()
        .find(|l| l.starts_with(prefix))
        .unwrap_or_else(|| panic!("no line {prefix:?} in {lines:#?}"))
}

#[test]
fn survives_and_tolerates_accept_a_flow() {
    let text = format!(
        "{PARALLEL}survives(F, One)\nsurvives(F, Both)\ntolerates(F, 1)\ntolerates(F, 2)\n"
    );
    let lines = verify_lines(&text, &[]);
    assert_eq!(
        line_starting(&lines, "survives(F, One)"),
        "survives(F, One): met  [up]"
    );
    assert_eq!(
        line_starting(&lines, "survives(F, Both)"),
        "survives(F, Both): unmet  [down]"
    );
    assert_eq!(
        line_starting(&lines, "tolerates(F, 1)"),
        "tolerates(F, 1): met"
    );
    assert_eq!(
        line_starting(&lines, "tolerates(F, 2)"),
        "tolerates(F, 2): unmet  counterexample {L1, L2}"
    );
}

#[test]
fn survives_and_tolerates_on_a_flow_follow_where_the_circuits_end() {
    // The two circuits at one location are cut by that location; at two locations they are not.
    let scenario = "const LoseSite: Scenario = { label: \"site\", fails: [TY2] }\nsurvives(LedgerA, LoseSite)\n";
    let one = verify_lines(&format!("{}{scenario}", sample_text(TY2)), &[]);
    assert_eq!(
        line_starting(&one, "survives(LedgerA, LoseSite)"),
        "survives(LedgerA, LoseSite): unmet  [down]"
    );
    let two = verify_lines(&format!("{}{scenario}", sample_text(SPLIT)), &[]);
    assert_eq!(
        line_starting(&two, "survives(LedgerA, LoseSite)"),
        "survives(LedgerA, LoseSite): met  [up]"
    );
}

#[test]
fn a_soft_flow_degrades_the_service_that_requires_it() {
    let text = format!(
        "{PARALLEL}const Soft: Service = {{ label: \"soft\", slo: 99, window: 30d, requires: [soft(F)] }}\nsurvives(Soft, Both)\n"
    );
    let lines = verify_lines(&text, &[]);
    assert_eq!(
        line_starting(&lines, "survives(Soft, Both)"),
        "survives(Soft, Both): met  [degraded]"
    );
}

// ---- the recovery time of a flow (docs/network.md#effect-on-each-check) -------------------------------------

/// `F` has two paths, over `L1` (4h to repair) and `L2` (2h); `Y` is part of `Hub` (6h), so
/// both paths cross `Hub`.
const RTO: &str = r#"module t
const X: Network = { label: "x", routes: { Y: [L1, L2] } }
const Y: Network = { label: "y", partOf: Hub }
const Hub: Network = { label: "hub", estimate: 99, mtbf: 1000h, mttr: 10h, maxRepair: 6h }
const L1: Link = { label: "l1", estimate: 99, mtbf: 1000h, mttr: 10h, maxRepair: 4h, between: [X, Y] }
const L2: Link = { label: "l2", estimate: 99, mtbf: 1000h, mttr: 10h, maxRepair: 2h, between: [X, Y] }
const A: Component = { label: "a", type: "vm", scope: "external", attaches: [X] }
const B: Component = { label: "b", type: "vm", scope: "external", attaches: [Y] }
const F: Flow = { label: "f", from: A, to: B }
const Svc: Service = { label: "svc", slo: 99, window: 30d, rto: RTO_OBJECTIVE, requires: [F] }
const Both: Scenario = { label: "both", fails: [L1, L2] }
const WithHub: Scenario = { label: "hub", fails: [Hub, L1, L2] }
const OneLink: Scenario = { label: "one", fails: [L2] }
meetsRto(Svc, Both)
meetsRto(Svc, WithHub)
meetsRto(Svc, OneLink)
"#;

#[test]
fn the_recovery_time_of_a_flow_is_the_earliest_path_of_the_slowest_element() {
    let at = |objective: &str| verify_lines(&RTO.edit("RTO_OBJECTIVE", objective), &[]);
    let lines = at("3h");
    // Both circuits down: the faster one, L2 (2h), brings the flow back, not the slower L1.
    assert_eq!(
        line_starting(&lines, "meetsRto(Svc, Both)"),
        "meetsRto(Svc, Both): met  (recovers at 2h by repair of L2 via F; objective 3h)"
    );
    // The hub is on every path: 6h, whichever circuit is back first.
    assert_eq!(
        line_starting(&lines, "meetsRto(Svc, WithHub)"),
        "meetsRto(Svc, WithHub): unmet  (recovers at 6h by repair of Hub via F -> Y; objective 3h)"
    );
    // A circuit that is down while the other carries the flow costs nothing.
    assert_eq!(
        line_starting(&lines, "meetsRto(Svc, OneLink)"),
        "meetsRto(Svc, OneLink): met  (recovers at 0s; objective 3h)"
    );
    // 90 minutes is before the faster circuit.
    let tight = at("90m");
    assert!(line_starting(&tight, "meetsRto(Svc, Both)").starts_with("meetsRto(Svc, Both): unmet"));
}

// ---- --basis sla: links and networks with an sla fold like components ----------------------------

/// `Core` and `Line` have an `sla` and sit in `Az`; `Edge` has one and no domain; `Child` is
/// part of `Core`.
const SLA: &str = r#"module t
const Az: Zone = { label: "z", estimate: 99.9 }
const Core: Network = { label: "core", sla: 99.9, estimate: 99.5, in: Az, routes: { Edge: Line } }
const Child: Network = { label: "child", sla: 99.99, estimate: 99.7, in: Az, partOf: Core, routes: { Edge: Line } }
const Edge: Network = { label: "edge", sla: 99.99, estimate: 99.8 }
const Line: Link = { label: "line", sla: 99.9, estimate: 99.6, in: Az, between: [Core, Edge] }
const A: Component = { label: "a", type: "vm", scope: "external", attaches: [Core] }
const A2: Component = { label: "a2", type: "vm", scope: "external", attaches: [Child] }
const B: Component = { label: "b", type: "vm", scope: "external", attaches: [Edge] }
const F: Flow = { label: "f", from: A, to: B }
const G: Flow = { label: "g", from: A2, to: B }
const LoseAz: Scenario = { label: "az", fails: [Az] }
survives(F, LoseAz)
"#;

fn flow_figure(text: &str, flow: &str, basis: Basis) -> Ratio {
    with_analysis(text, basis, |m, a| {
        a.flow_avail(flow_id(m, flow))
            .only()
            .expect("a decided figure")
    })
}

#[test]
fn a_link_and_a_network_with_an_sla_hide_their_domain_under_the_sla_basis() {
    // sla basis: Az is folded into Core and Line, so only their contracts count.
    assert_eq!(
        flow_figure(SLA, "F", Basis::Sla),
        rational("999/1000") * rational("999/1000") * rational("9999/10000")
    );
    // estimate basis: Az is an event of its own, counted once for both.
    assert_eq!(
        flow_figure(SLA, "F", Basis::Estimate),
        rational("999/1000") * rational("995/1000") * rational("996/1000") * rational("998/1000")
    );
}

#[test]
fn a_domain_hidden_by_a_contract_of_a_link_makes_a_scenario_vacuous() {
    let sla = verify_lines(SLA, &["--basis", "sla"]);
    assert_eq!(
        line_starting(&sla, "survives(F, LoseAz)"),
        "survives(F, LoseAz): not decided (VacuousUnderSla: Az absorbed by Core, Line)"
    );
    let estimate = verify_lines(SLA, &[]);
    assert_eq!(
        line_starting(&estimate, "survives(F, LoseAz)"),
        "survives(F, LoseAz): unmet  [down]"
    );
}

#[test]
fn a_parent_network_is_not_folded_into_its_child_by_a_contract() {
    // Child has an sla, and keeps Core: its failure is still an event of the flow G.
    assert_eq!(
        flow_cut_sets(SLA, "G", Basis::Sla),
        ["Child", "Core", "Edge", "Line"]
    );
}

// ---- outage counts, impact, the temporal explorer ------------------------------------------------

/// One circuit and nothing else with an event: the service stops when the circuit does.
const ONE_CIRCUIT: &str = r#"module t
const X: Network = { label: "x", routes: { Y: L } }
const Y: Network = { label: "y" }
const L: Link = { label: "l", estimate: 99, mtbf: 1000h, mttr: 10h, between: [X, Y] }
const A: Component = { label: "a", type: "vm", scope: "external", attaches: [X] }
const F: Flow = { label: "f", from: A, to: Y }
const Svc: Service = { label: "svc", slo: 99, window: 30d, maxOutages: 5, requires: [F] }
"#;

#[test]
fn a_circuit_failure_counts_as_an_outage_of_the_service_that_needs_its_flow() {
    let (_dir, path) = fixture(ONE_CIRCUIT);
    let out = infracle(&["avail", &path]).stdout;
    // 8760 / (1000 + 10) failures a year, each lasting 10 hours.
    let value = |label: &str| {
        out.lines()
            .find_map(|l| l.trim_start().strip_prefix(label))
            .unwrap_or_else(|| panic!("no {label} line in:\n{out}"))
            .trim_start()
    };
    assert!(
        value("outages:").starts_with("8.67 per year, mean 600.0 min"),
        "{out}"
    );
    assert_eq!(value("outage objective 5/y:"), "unmet");
}

#[test]
fn the_events_of_links_and_networks_are_in_the_importance_table_and_the_blast_radius() {
    let (_dir, path) = fixture(&sample_text(TY2));
    let out = infracle(&["impact", &path]).stdout;
    // The circuits are rows of the importance table...
    assert!(
        out.lines()
            .any(|l| l.trim_start().starts_with("Dx1 ") && l.contains("I(e)")),
        "{out}"
    );
    // ...and of the blast radius: one circuit alone stops no service, the location does.
    assert!(out.contains("\n  Dx1: down -; degraded -\n"), "{out}");
    assert!(out.contains("\n  TY2: down Shop; degraded -\n"), "{out}");
    assert!(
        out.contains("\n  Internet: down Shop; degraded -\n"),
        "{out}"
    );
}

#[test]
fn the_temporal_explorer_fails_and_repairs_links_and_networks() {
    let both_links = format!(
        "{PARALLEL}const OneAlways: Property = {{ label: \"f stays up\", holds: always(up(F)) }}\nconst TwoAlways: Property = {{ label: \"f stays up under two\", holds: always(up(F)).faults(2) }}\n"
    );
    let (_dir, path) = fixture(&both_links);
    let out = infracle(&["verify", &path]).stdout;
    assert!(out.contains("property OneAlways: met"), "{out}");
    // Two faults: the explorer fails both circuits, and the flow stops.
    assert!(out.contains("property TwoAlways: unmet"), "{out}");
    assert!(out.contains("1. Fail(L1)\n    2. Fail(L2)"), "{out}");
    // A network with a figure is an event of its own.
    let network = "module t\nconst Vpc: Network = { label: \"vpc\", estimate: 99, mtbf: 1000h, mttr: 10h }\nconst Sub1: Network = { label: \"1\", partOf: Vpc }\nconst Sub2: Network = { label: \"2\", partOf: Vpc }\nconst A: Component = { label: \"a\", type: \"vm\", scope: \"external\", attaches: [Sub1] }\nconst B: Component = { label: \"b\", type: \"vm\", scope: \"external\", attaches: [Sub2] }\nconst F: Flow = { label: \"f\", from: A, to: B }\nconst Up: Property = { label: \"f stays up\", holds: always(up(F)) }\n";
    let (_dir, path) = fixture(network);
    let out = infracle(&["verify", &path]).stdout;
    assert!(out.contains("property Up: unmet"), "{out}");
    assert!(out.contains("1. Fail(Vpc)"), "{out}");
}

// ---- opt-in --------------------------------------------------------------------------------------

#[test]
fn a_model_without_network_elements_prints_no_flow_or_link_section() {
    for command in ["avail", "cuts", "verify", "impact"] {
        let out = infracle(&[command, &sample("checkout/checkout.infra")]).stdout;
        assert!(
            !out.contains("\nflows\n") && !out.contains("\nlinks\n"),
            "{command}"
        );
        assert!(!out.contains("\nflow "), "{command}");
    }
}

#[test]
fn paths_lists_every_path_and_is_independent_of_the_basis() {
    let (_dir, path) = fixture(&sample_text(TY2));
    let out = infracle(&["paths", &path]).stdout;
    let body: Vec<&str> = out.lines().skip(2).collect();
    assert_eq!(
        body,
        [
            "UserIn  利用者 → ALB",
            "  Internet -> Igw -> Vpc -> local(Vpc) -> PublicA",
            "  Internet -> Igw -> Vpc -> local(Vpc) -> PublicB",
            "PayA  app (1a) → 決済",
            "  PrivateA -> NatA -> PublicA -> Igw -> Internet",
            "PayB  app (1c) → 決済",
            "  PrivateB -> NatB -> PublicB -> Igw -> Internet",
            "LedgerA  app (1a) → 台帳 (社内)",
            "  PrivateA -> Dx1 -> OnPrem",
            "  PrivateA -> Dx2 -> OnPrem",
        ]
    );
}

#[test]
fn paths_of_a_model_with_a_flow_error_prints_the_error_and_exits_1() {
    let text = format!(
        "{}\nconst UserToApp1: Flow = {{ label: \"x\", from: Internet, to: App1 }}\n",
        sample_text(TY2)
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["paths", &path]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    assert!(run.stdout.contains("error[Unreachable]"), "{}", run.stdout);
}

#[test]
fn paths_of_a_model_without_flows_says_so() {
    let run = infracle(&["paths", &sample("shared-zone/shared-zone.infra")]);
    assert_eq!(run.code, 0);
    assert!(run.stdout.ends_with("\nno flows\n"), "{}", run.stdout);
}

#[test]
fn the_flow_and_link_columns_line_up_by_display_width() {
    // Wide characters take two columns: the figures start in the same column on every line.
    let (_dir, path) = fixture(&sample_text(TY2));
    let out = infracle(&["avail", &path]).stdout;
    let widths: Vec<usize> = out
        .lines()
        .filter(|l| l.ends_with("%") && l.starts_with("  ") && l.contains("  ") && !l.contains(':'))
        .map(|l| {
            let figure = l.rsplit("  ").next().unwrap();
            l[..l.len() - figure.len()]
                .chars()
                .map(|c| if (c as u32) >= 0x2E80 { 2 } else { 1 })
                .sum()
        })
        .collect();
    assert_eq!(widths.len(), 6, "{out}");
    assert!(widths.iter().all(|&w| w == widths[0]), "{widths:?}\n{out}");
}

#[test]
fn a_flow_holds_no_data_so_meets_rpo_finds_no_data_role_through_it() {
    let text = ONE_CIRCUIT
        .edit("maxOutages: 5,", "maxOutages: 5, rpo: 5m,")
        .to_string()
        + "const Cut: Scenario = { label: \"cut\", fails: [L] }\nmeetsRpo(Svc, Cut)\n";
    let lines = verify_lines(&text, &[]);
    assert_eq!(
        line_starting(&lines, "meetsRpo(Svc, Cut)"),
        "meetsRpo(Svc, Cut): not decided (NoDataRole)"
    );
}

#[test]
fn the_prototypes_first_model_as_written_has_a_route_through_a_link_attached_elsewhere() {
    // The prototype's model 1 gives PrivateB the route `OnPrem: [Dx1, Dx2]`, but both circuits
    // are attached to PrivateA: the language rejects the route, so LedgerB is never searched
    // for a path. samples/network/shop-network.infra leaves that route out.
    let text = sample_text(TY2).edit(
        "const PrivateB: Network = { label: \"private (1c)\", in: Az2, partOf: Vpc,\n  routes: { default: NatB } }",
        "const PrivateB: Network = { label: \"private (1c)\", in: Az2, partOf: Vpc,\n  routes: { default: NatB, OnPrem: [Dx1, Dx2] } }",
    ) + "const LedgerB: Flow = { label: \"app (1c) → 台帳\", from: App2, to: Ledger }\n";
    let found = errors(&text);
    let codes: Vec<Code> = found.iter().map(|(c, _)| *c).collect();
    assert_eq!(
        codes,
        [Code::LinkNotAttached, Code::LinkNotAttached],
        "{found:?}"
    );
    assert!(
        found[0].1.contains("`Dx1`") && found[1].1.contains("`Dx2`"),
        "{found:?}"
    );
}

#[test]
fn destroying_a_link_or_a_network_stops_it_and_loses_no_data() {
    let text = "module t
const X: Network = { label: \"x\", estimate: 99, maxRepair: 3h, routes: { Y: L } }
const Y: Network = { label: \"y\", partOf: Hub }
const Hub: Network = { label: \"hub\", estimate: 99.9, maxRepair: 5h }
const L: Link = { label: \"l\", estimate: 99, maxRepair: 4h, between: [X, Y] }
const A: Component = { label: \"a\", type: \"vm\", scope: \"external\", attaches: [X] }
const B: Component = { label: \"b\", type: \"vm\", scope: \"external\", attaches: [Y] }
const F: Flow = { label: \"f\", from: A, to: B }
const Db: Role = { label: \"db\", needs: 1, replication: \"none\" }
const Dbc: Component = { label: \"dbc\", type: \"rdbms\", scope: \"external\", estimate: 99, fulfils: Db, requires: [F] }
const Svc: Service = { label: \"svc\", slo: 99, window: 30d, rto: 6h, rpo: 5m, requires: [Db] }
const KillLink: Scenario = { label: \"kl\", destroys: [L] }
const KillNet: Scenario = { label: \"kn\", destroys: [Hub] }
const KillBoth: Scenario = { label: \"kb\", destroys: [L, X] }
survives(Svc, KillLink)
survives(F, KillNet)
meetsRto(Svc, KillLink)
meetsRto(Svc, KillNet)
meetsRto(Svc, KillBoth)
meetsRpo(Svc, KillLink)
meetsRpo(Svc, KillNet)
";
    let lines = verify_lines(text, &[]);
    for (prefix, want) in [
        ("survives(Svc, KillLink)", "survives(Svc, KillLink): unmet  [down]"),
        ("survives(F, KillNet)", "survives(F, KillNet): unmet  [down]"),
        (
            "meetsRto(Svc, KillLink)",
            "meetsRto(Svc, KillLink): met  (recovers at 4h by repair of L via Db -> Dbc -> F; objective 6h)",
        ),
        (
            "meetsRto(Svc, KillNet)",
            "meetsRto(Svc, KillNet): met  (recovers at 5h by repair of Hub via Db -> Dbc -> F -> Y; objective 6h)",
        ),
        // The circuit takes 4h and the network X 3h: the later one decides.
        (
            "meetsRto(Svc, KillBoth)",
            "meetsRto(Svc, KillBoth): met  (recovers at 4h by repair of L via Db -> Dbc -> F; objective 6h)",
        ),
        (
            "meetsRpo(Svc, KillLink)",
            "meetsRpo(Svc, KillLink): met  (loss 0s: Db waits for the repair of its only copy; objective 5m)",
        ),
    ] {
        assert_eq!(line_starting(&lines, prefix), want);
    }
}

#[test]
fn network_link_and_flow_are_names_of_built_in_types() {
    for name in ["Network", "Link", "Flow"] {
        let text = format!(
            "const Az: Zone = {{ label: \"z\", estimate: 99 }}\nconst {name}: Component = {{ label: \"x\", type: \"vm\", in: Az }}\n"
        );
        assert_eq!(error_codes(&text), [Code::NameOverlap], "{name}");
    }
}

// ---- N3: shop.infra's egress written as route tables and flows --------------------------------

const ROLES: &str = "metrics/shop.infra";
const ROUTED: &str = "metrics/shop-routed.infra";

fn read_sample(name: &str) -> String {
    std::fs::read_to_string(sample(name)).unwrap()
}

/// The minimal cut sets of the service `Checkout`, each as `A, B` in name order.
fn checkout_cut_sets(text: &str) -> Vec<String> {
    with_analysis(text, Basis::Estimate, |m, a| {
        let s = m
            .service_ids()
            .find(|&s| m.service(s).name == "Checkout")
            .unwrap();
        let mut sets: Vec<String> = a
            .cuts(s)
            .expect("decided cut sets")
            .sure
            .into_iter()
            .map(|set| {
                set.events
                    .iter()
                    .map(|&b| m.basic_name(b))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .collect();
        sets.sort();
        sets
    })
}

/// The availability of `Checkout`, and the one with soft dependencies counted as hard.
fn checkout_availability(text: &str) -> (Ratio, Ratio) {
    with_analysis(text, Basis::Estimate, |m, a| {
        let s = m
            .service_ids()
            .find(|&s| m.service(s).name == "Checkout")
            .unwrap();
        let report = a.avail(s).only();
        (report.availability.unwrap(), report.full.unwrap())
    })
}

#[test]
fn the_route_tables_send_each_server_through_the_nat_gateway_of_its_zone() {
    let text = read_sample(ROUTED);
    assert_eq!(
        path_lines(&text, "PayA"),
        ["PrivateA -> NatA -> PublicA -> Igw -> Internet"]
    );
    assert_eq!(
        path_lines(&text, "PayB"),
        ["PrivateB -> NatB -> PublicB -> Igw -> Internet"]
    );
}

#[test]
fn the_routed_shop_has_the_cut_sets_of_the_roles_and_the_two_new_events_alone() {
    let mut want = checkout_cut_sets(&read_sample(ROLES));
    want.extend(["Igw".to_string(), "Internet".to_string()]);
    want.sort();
    assert_eq!(checkout_cut_sets(&read_sample(ROUTED)), want);
}

#[test]
fn the_routed_shop_is_as_available_as_the_roles_times_the_two_new_events() {
    // Igw (87600h, 1h) and Internet (8760h, 1h) depend on nothing but Tokyo, which the service
    // already requires, so each multiplies the availability by its own.
    let new_events = rational("87600/87601") * rational("8760/8761");
    let (roles, roles_full) = checkout_availability(&read_sample(ROLES));
    let (routed, routed_full) = checkout_availability(&read_sample(ROUTED));
    assert_eq!(routed, roles * new_events.clone());
    assert_eq!(routed_full, roles_full * new_events);
}

/// `between: [A, B]` written `[B, A]` everywhere in `text`.
fn swap_betweens(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("between: [") {
        let open = at + "between: [".len();
        let close = open + rest[open..].find(']').expect("a closed list");
        let ends: Vec<&str> = rest[open..close].split(", ").collect();
        out.push_str(&rest[..open]);
        match ends.as_slice() {
            [a, b] => out.push_str(&format!("{b}, {a}")),
            _ => out.push_str(&rest[open..close]),
        }
        rest = &rest[close..];
    }
    out.push_str(rest);
    out
}

#[test]
fn the_order_of_between_changes_no_path_and_no_verdict() {
    // Every sample, and a copy of them all with the two ends of every link swapped (audit N6).
    let root = std::fs::canonicalize(repo_root().join("samples")).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let copy = std::fs::canonicalize(tmp.path()).unwrap().join("samples");
    let mut swapped = 0;
    for entry in walkdir::WalkDir::new(&root) {
        let entry = entry.unwrap();
        let target = copy.join(entry.path().strip_prefix(&root).unwrap());
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(&target).unwrap();
            continue;
        }
        let bytes = std::fs::read(entry.path()).unwrap();
        let is_infra = entry.path().extension().is_some_and(|x| x == "infra");
        match String::from_utf8(bytes.clone()) {
            Ok(text) if is_infra && text.contains("between: [") => {
                std::fs::write(&target, swap_betweens(&text)).unwrap();
                swapped += 1;
            }
            _ => std::fs::write(&target, bytes).unwrap(),
        }
    }
    assert!(swapped >= 5, "{swapped}");
    let run = |command: &str, model: &std::path::Path, base: &std::path::Path| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_infracle"))
            .arg(command)
            .arg(model)
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap();
        text.replace(&base.display().to_string(), "<samples>")
    };
    for model in sample_models() {
        let model = std::fs::canonicalize(model).unwrap();
        let twin = copy.join(model.strip_prefix(&root).unwrap());
        for command in ["paths", "verify", "compromise"] {
            assert_eq!(
                run(command, &model, &root),
                run(command, &twin, &copy),
                "{command} {}",
                model.display()
            );
        }
    }
}

#[test]
fn a_link_to_a_network_the_sender_is_part_of_leads_to_that_network_either_way() {
    // The packet is at `Sub`, which is part of `Vpc`: the link leads to `Vpc` however its ends
    // are written (audit N6).
    for between in ["[Sub, Vpc]", "[Vpc, Sub]"] {
        let text = format!(
            "const Vpc: Network = {{ label: \"vpc\", routes: {{ Far: X }} }}
const Sub: Network = {{ label: \"sub\", partOf: Vpc, routes: {{ Far: L }} }}
const Far: Network = {{ label: \"far\" }}
const L: Link = {{ label: \"l\", estimate: 99.9, between: {between} }}
const X: Link = {{ label: \"x\", estimate: 99.9, between: [Vpc, Far] }}
const F: Flow = {{ label: \"f\", from: Sub, to: Far }}
"
        );
        assert_eq!(
            path_lines(&text, "F"),
            ["Sub -> L -> Vpc -> X -> Far"],
            "{between}"
        );
    }
}

// ---- a role as a hop (docs/transitions.md#e3-a-role-as-a-hop) ----------------------------------

const FW_PAIR: &str = r#"const R: Region = { label: "r", estimate: 99.99 }
const In: Network = { label: "inside", in: R, routes: { default: FwPair } }
const Out: Network = { label: "outside", in: R }
const FwPair: Role = { label: "active/standby firewall pair", needs: 1, mode: "failover", switchover: 2m }
const FwA: Component = { label: "fw a", mtbf: 1000h, mttr: 4h, in: R, attaches: [In, Out], fulfils: primary(FwPair) }
const FwB: Component = { label: "fw b", mtbf: 1000h, mttr: 4h, in: R, attaches: [In, Out], fulfils: [FwPair] }
const F: Flow = { label: "f", from: In, to: Out }
const S: Service = { label: "s", slo: 99.9, window: 30d, requires: [F] }
"#;

/// The audit's E3: a firewall pair that switches in 2 minutes could not be a hop (`WrongKind`),
/// and a list of the two firewalls has no switchover. Named as a hop, the role carries the
/// flow, and the flow's figures are the role's: the same availability and switchover term as
/// a service that requires the role directly.
#[test]
fn a_role_hop_carries_the_flow_with_its_switchover() {
    assert_eq!(path_lines(FW_PAIR, "F"), ["In -> FwPair -> Out"]);
    let direct = FW_PAIR
        .replace("requires: [F]", "requires: [FwPair]")
        .replace("routes: { default: FwPair } ", "")
        .replace("const F: Flow = { label: \"f\", from: In, to: Out }\n", "");
    let figures = |text: &str| {
        let (_dir, path) = fixture(text);
        let run = infracle(&["avail", &path]);
        assert_eq!(run.code, 0, "{}", run.stdout);
        run.stdout
            .lines()
            .filter(|l| l.contains("availability (exact)") || l.contains("switchover term"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let through_hop = figures(FW_PAIR);
    assert_eq!(
        through_hop,
        [
            "  availability (exact):    99.98841%",
            "  switchover term:         0.00331%"
        ]
    );
    assert_eq!(through_hop, figures(&direct));
    // The list of the two firewalls is the same structure with no switchover.
    let list = FW_PAIR.replace("default: FwPair", "default: [FwA, FwB]");
    assert_eq!(
        figures(&list),
        [
            "  availability (exact):    99.98841%",
            "  switchover term:         0.00000%"
        ]
    );
}

/// Every member of a role hop must be on the same networks, so that whichever serves, the
/// packet comes out in the same places.
#[test]
fn a_role_hop_with_members_on_other_networks_is_an_error() {
    let text = FW_PAIR.replace(
        "attaches: [In, Out], fulfils: [FwPair]",
        "attaches: [In], fulfils: [FwPair]",
    );
    let errs = errors(&text);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].0, Code::RoleHopUnattached);
}

/// Spoke A to spoke B through an inspection VPC: each Transit Gateway route table is a network
/// part of the gateway, and an attachment lands a packet in the table it is associated with
/// (docs/forwarding.md, audit N4).
const HAIRPIN: &str = r#"const R: Region = { label: "r", estimate: 100 }
const Tgw: Network = { label: "tgw", in: R, estimate: 99.99 }
const RtSpokes: Network = { label: "spokes table", in: R, partOf: Tgw, routes: { default: AttI } }
const RtInsp: Network = { label: "inspection table", in: R, partOf: Tgw, routes: { SpokeA: AttA, SpokeB: AttB } }
const SpokeA: Network = { label: "spoke a", in: R, routes: { default: AttA } }
const SpokeB: Network = { label: "spoke b", in: R, routes: { default: AttB } }
const InspVpc: Network = { label: "inspection vpc", in: R, routes: { default: Fw } }
const InspOut: Network = { label: "firewall egress", in: R, partOf: InspVpc, routes: { default: AttI } }
const AttA: Link = { label: "att a", estimate: 99.9, between: [SpokeA, Tgw], entersAt: RtSpokes }
const AttB: Link = { label: "att b", estimate: 99.9, between: [SpokeB, Tgw], entersAt: RtSpokes }
const AttI: Link = { label: "att insp", estimate: 99.9, between: [InspVpc, Tgw], entersAt: RtInsp }
const Fw: Component = { label: "fw", type: "fw", estimate: 99.9, in: R, attaches: [InspVpc, InspOut] }
const A: Component = { label: "a", type: "vm", estimate: 99.9, in: R, attaches: [SpokeA] }
const Bb: Component = { label: "b", type: "vm", estimate: 99.9, in: R, attaches: [SpokeB] }
const AtoB: Flow = { label: "a -> b", from: A, to: Bb }
"#;

#[test]
fn an_attachment_lands_a_packet_in_its_route_table() {
    assert_eq!(
        path_lines(HAIRPIN, "AtoB"),
        ["SpokeA -> AttA -> RtSpokes -> AttI -> InspVpc -> Fw -> InspOut -> AttI -> RtInsp -> AttB -> SpokeB"]
    );
    // Each attachment is one failure, crossed once or twice: 0.999^4 for AttA, AttI, Fw, AttB,
    // and the gateway's own figure through `partOf`.
    let (_dir, path) = fixture(HAIRPIN);
    let run = infracle(&["avail", &path]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    let line = run
        .stdout
        .lines()
        .find(|l| l.trim_start().starts_with("AtoB"));
    assert!(
        line.is_some_and(|l| l.ends_with("99.59064%")),
        "{}",
        run.stdout
    );
    // Without `entersAt` the gateway is one table and the packet would enter it twice.
    let one_table = HAIRPIN
        .replace(", entersAt: RtSpokes", "")
        .replace(", entersAt: RtInsp", "");
    let errs = errors(&one_table);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].0, Code::Unreachable);
}

#[test]
fn enters_at_must_be_part_of_exactly_one_end() {
    // An end itself, and a network part of neither end.
    for table in ["SpokeA", "InspOut"] {
        let text = HAIRPIN.replacen("entersAt: RtSpokes", &format!("entersAt: {table}"), 1);
        let errs = errors(&text);
        assert_eq!(errs.len(), 1, "{table}: {errs:?}");
        assert_eq!(errs[0].0, Code::InvalidClause, "{table}");
        assert!(
            errs[0].1.contains("exactly one of its ends"),
            "{}",
            errs[0].1
        );
    }
}

/// The N4 example written as the import writes a Transit Gateway with tables of its own: the
/// attachments are `partOf` the gateway and carry no numbers (docs/tgw-route-tables.md, item 3).
fn hairpin_part_of() -> String {
    HAIRPIN
        .edit(
            "const Tgw: Network = { label: \"tgw\", in: R, estimate: 99.99 }",
            "const Tgw: Network = { label: \"tgw\", in: R, sla: 99.99 }",
        )
        .replace("estimate: 99.9, between:", "partOf: Tgw, between:")
        .replace("estimate: 99.9, in: R", "sla: 99.9, in: R")
        .lines()
        .map(|l| {
            // Under the sla basis a network with no figure would read the region's.
            if l.contains(": Network = ") && !l.starts_with("const Tgw:") {
                l.replace(", in: R", "")
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Spoke to spoke through one table, in the network form and in the component form the import
/// writes for a plain default table.
const SPOKES_NETWORK: &str = r#"const R: Region = { label: "r", estimate: 100 }
const Tgw: Network = { label: "tgw", in: R, sla: 99.99 }
const Rt: Network = { label: "rt", partOf: Tgw, routes: { SpokeA: AttA, SpokeB: AttB } }
const SpokeA: Network = { label: "a", routes: { default: AttA } }
const SpokeB: Network = { label: "b", routes: { default: AttB } }
const AttA: Link = { label: "att a", partOf: Tgw, between: [SpokeA, Tgw], entersAt: Rt }
const AttB: Link = { label: "att b", partOf: Tgw, between: [SpokeB, Tgw], entersAt: Rt }
const A: Component = { label: "a", type: "vm", sla: 99.9, in: R, attaches: [SpokeA] }
const Bb: Component = { label: "b", type: "vm", sla: 99.9, in: R, attaches: [SpokeB] }
const AtoB: Flow = { label: "a -> b", from: A, to: Bb }
"#;

const SPOKES_COMPONENT: &str = r#"const R: Region = { label: "r", estimate: 100 }
const Tgw: Component = { label: "tgw", type: "tgw", in: R, sla: 99.99, attaches: [SpokeA, SpokeB] }
const SpokeA: Network = { label: "a", routes: { default: Tgw } }
const SpokeB: Network = { label: "b", routes: { default: Tgw } }
const A: Component = { label: "a", type: "vm", sla: 99.9, in: R, attaches: [SpokeA] }
const Bb: Component = { label: "b", type: "vm", sla: 99.9, in: R, attaches: [SpokeB] }
const AtoB: Flow = { label: "a -> b", from: A, to: Bb }
"#;

#[test]
fn a_link_part_of_a_network_is_no_event_and_the_figures_equal_the_component_form() {
    assert_eq!(
        path_lines(SPOKES_NETWORK, "AtoB"),
        ["SpokeA -> AttA -> Rt -> AttB -> SpokeB"]
    );
    let network = flow_figure(SPOKES_NETWORK, "AtoB", Basis::Sla);
    assert_eq!(network, flow_figure(SPOKES_COMPONENT, "AtoB", Basis::Sla));
    // The path is the gateway alone: the attachments add no event.
    assert_eq!(network, rational("9999/10000"));
    assert_eq!(
        flow_cut_sets(SPOKES_NETWORK, "AtoB", Basis::Sla),
        flow_cut_sets(SPOKES_COMPONENT, "AtoB", Basis::Sla)
    );
    assert!(flow_cut_sets(SPOKES_NETWORK, "AtoB", Basis::Sla)
        .iter()
        .all(|c| !c.contains("Att")));
    // The N4 example is decided under the sla basis, crossing the inspection attachment twice
    // and counting the gateway once: the gateway and the firewall.
    let hairpin = hairpin_part_of();
    assert_eq!(
        flow_figure(&hairpin, "AtoB", Basis::Sla),
        rational("9999/10000") * rational("999/1000")
    );
    assert!(flow_cut_sets(&hairpin, "AtoB", Basis::Sla)
        .iter()
        .all(|c| !c.contains("Att")));
}

#[test]
fn a_link_part_of_a_network_must_name_one_of_its_ends_and_have_no_numbers() {
    let text = SPOKES_NETWORK.edit(
        "const AttA: Link = { label: \"att a\", partOf: Tgw,",
        "const AttA: Link = { label: \"att a\", partOf: Rt,",
    );
    let errs = errors(&text);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].0, Code::InvalidClause);
    assert!(errs[0].1.contains("one of its ends"), "{}", errs[0].1);
    for figure in ["sla: 99.9", "estimate: 99.9", "mtbf: 1000h, mttr: 1h"] {
        let text = SPOKES_NETWORK.edit(
            "const AttA: Link = { label: \"att a\", partOf: Tgw,",
            &format!("const AttA: Link = {{ label: \"att a\", {figure}, partOf: Tgw,"),
        );
        let errs = errors(&text);
        assert_eq!(errs.len(), 1, "{figure}: {errs:?}");
        assert_eq!(errs[0].0, Code::InvalidClause, "{figure}");
        assert!(errs[0].1.contains("partOf"), "{}", errs[0].1);
    }
}

#[test]
fn a_scenario_that_fails_a_link_part_of_a_network_is_vacuous() {
    let text = format!(
        "{SPOKES_NETWORK}const LoseAtt: Scenario = {{ fails: [AttA] }}\n\
         const P: Property = survives(AtoB, LoseAtt)\n"
    );
    let (_, diags) = model_of(&text);
    assert!(
        diags.iter().any(|d| d.code == Code::VacuousScenario),
        "{:?}",
        diags
            .iter()
            .map(|d| (d.code, &d.message))
            .collect::<Vec<_>>()
    );
}

/// An attachment that lands in two subnets of its VPC: a packet crossing toward the VPC lands in
/// every entry under that end, as alternatives.
const TWO_LANDINGS: &str = r#"const R: Region = { label: "r" }
const Tgw: Network = { label: "tgw", in: R, sla: 99.99 }
const Rt: Network = { label: "rt", partOf: Tgw, routes: { default: AttB } }
const VpcA: Network = { label: "vpc a", in: R }
const SubA: Network = { label: "sub a", in: R, partOf: VpcA, routes: { default: AttA } }
const VpcB: Network = { label: "vpc b", in: R }
const SubB1: Network = { label: "sub b1", in: R, partOf: VpcB, routes: { default: Nat1 } }
const SubB2: Network = { label: "sub b2", in: R, partOf: VpcB, routes: { default: Nat2 } }
const Out: Network = { label: "out", in: R }
const AttA: Link = { label: "att a", partOf: Tgw, between: [VpcA, Tgw], entersAt: [Rt, SubA] }
const AttB: Link = { label: "att b", partOf: Tgw, between: [VpcB, Tgw], entersAt: [Rt, SubB1, SubB2] }
const Nat1: Component = { label: "nat 1", type: "nat", sla: 99.9, in: R, attaches: [SubB1, Out] }
const Nat2: Component = { label: "nat 2", type: "nat", sla: 99.9, in: R, attaches: [SubB2, Out] }
const A: Component = { label: "a", type: "vm", sla: 99.9, in: R, attaches: [SubA] }
const Saas: Component = { label: "saas", type: "api", sla: 99.9, in: R, attaches: [Out] }
const AOut: Flow = { label: "a -> out", from: A, to: Saas }
"#;

#[test]
fn an_enters_at_list_lands_in_every_entry_under_the_end_crossed_toward() {
    assert_eq!(
        path_lines(TWO_LANDINGS, "AOut"),
        [
            "SubA -> AttA -> Rt -> AttB -> SubB1 -> Nat1 -> Out",
            "SubA -> AttA -> Rt -> AttB -> SubB2 -> Nat2 -> Out"
        ]
    );
    // One entry behaves as the single network it names.
    let one = TWO_LANDINGS.edit("entersAt: [Rt, SubB1, SubB2]", "entersAt: [Rt, SubB1]");
    assert_eq!(
        path_lines(&one, "AOut"),
        ["SubA -> AttA -> Rt -> AttB -> SubB1 -> Nat1 -> Out"]
    );
}

#[test]
fn every_enters_at_entry_must_be_part_of_exactly_one_end_and_the_list_not_empty() {
    for (entry, why) in [
        ("VpcB", "exactly one of its ends"),
        ("Out", "exactly one of its ends"),
    ] {
        let text = TWO_LANDINGS.edit(
            "entersAt: [Rt, SubB1, SubB2]",
            &format!("entersAt: [Rt, SubB1, {entry}]"),
        );
        let errs = errors(&text);
        assert_eq!(errs.len(), 1, "{entry}: {errs:?}");
        assert_eq!(errs[0].0, Code::InvalidClause, "{entry}");
        assert!(errs[0].1.contains(why), "{}", errs[0].1);
    }
    let errs = errors(&TWO_LANDINGS.edit("entersAt: [Rt, SubB1, SubB2]", "entersAt: []"));
    assert!(
        errs.iter()
            .any(|e| e.0 == Code::InvalidClause && e.1.contains("entersAt")),
        "{errs:?}"
    );
}

/// The isolation table: spoke traffic for the other spoke is dropped, never sent through the
/// default route to the egress (docs/tgw-route-tables.md, item 6).
const ISOLATED: &str = r#"const R: Region = { label: "r" }
const Tgw: Network = { label: "tgw", in: R, sla: 99.99 }
const RtSpokes: Network = { label: "spokes", partOf: Tgw, routes: { default: AttE, SpokeB: drop } }
const RtEgress: Network = { label: "egress", partOf: Tgw, routes: { SpokeA: AttA, SpokeB: AttB } }
const SpokeA: Network = { label: "a", in: R, routes: { default: AttA } }
const SpokeB: Network = { label: "b", in: R, routes: { default: AttB } }
const Egress: Network = { label: "egress vpc", in: R, routes: { default: AttE } }
const AttA: Link = { label: "att a", partOf: Tgw, between: [SpokeA, Tgw], entersAt: RtSpokes }
const AttB: Link = { label: "att b", partOf: Tgw, between: [SpokeB, Tgw], entersAt: RtSpokes }
const AttE: Link = { label: "att e", partOf: Tgw, between: [Egress, Tgw], entersAt: RtEgress }
const A: Component = { label: "a", type: "vm", sla: 99.9, in: R, attaches: [SpokeA] }
const Bb: Component = { label: "b", type: "vm", sla: 99.9, in: R, attaches: [SpokeB] }
const E: Component = { label: "e", type: "vm", sla: 99.9, in: R, attaches: [Egress] }
const AtoE: Flow = { label: "a -> e", from: A, to: E }
const AtoB: Flow = { label: "a -> b", from: A, to: Bb }
"#;

#[test]
fn a_dropped_destination_does_not_fall_to_default_and_is_unreachable() {
    let errs = errors(ISOLATED);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].0, Code::Unreachable);
    assert!(
        errs[0].1.contains("`AtoB`") && errs[0].1.contains("it is dropped at RtSpokes"),
        "{}",
        errs[0].1
    );
    // The default route still carries what is not dropped.
    let reachable = ISOLATED.edit(
        "const AtoB: Flow = { label: \"a -> b\", from: A, to: Bb }\n",
        "",
    );
    assert_eq!(
        path_lines(&reachable, "AtoE"),
        ["SpokeA -> AttA -> RtSpokes -> AttE -> Egress"]
    );
    // Without the drop, the default route sends it to the egress VPC, which sends it back.
    let open = ISOLATED.edit(", SpokeB: drop", "");
    assert_eq!(errors(&open), []);
    assert!(
        path_lines(&open, "AtoB")
            .iter()
            .all(|p| p.starts_with("SpokeA -> AttA -> RtSpokes -> AttE -> Egress")),
        "{:?}",
        path_lines(&open, "AtoB")
    );
    // `[drop]` is `drop`.
    assert_eq!(
        errors(&ISOLATED.edit("SpokeB: drop", "SpokeB: [drop]")),
        errors(ISOLATED)
    );
}

#[test]
fn drop_is_reserved_and_takes_no_hop_beside() {
    let errs = errors(&ISOLATED.edit("SpokeB: drop", "SpokeB: [drop, AttE]"));
    assert!(
        errs.iter()
            .any(|e| e.0 == Code::InvalidClause && e.1.contains("lists no hop besides")),
        "{errs:?}"
    );
    let errs = errors(&format!(
        "{ISOLATED}const drop: Network = {{ label: \"d\", in: R }}\n"
    ));
    assert!(
        errs.iter()
            .any(|e| e.0 == Code::InvalidClause && e.1.contains("cannot be named so")),
        "{errs:?}"
    );
    // An empty route is still an error, not a drop.
    let errs = errors(&ISOLATED.edit("SpokeB: drop", "SpokeB: []"));
    assert!(errs.iter().any(|e| e.0 == Code::InvalidClause), "{errs:?}");
}

/// Three VPCs in a row, peered at the subnets: B's table sends traffic for C over the second
/// peering (docs/forwarding.md, audit N7).
const PEERED: &str = r#"const R: Region = { label: "r" }
const VpcA: Network = { label: "a", in: R }
const VpcB: Network = { label: "b", in: R }
const VpcC: Network = { label: "c", in: R }
const SubA: Network = { label: "sub a", in: R, partOf: VpcA, routes: { VpcB: P1, VpcC: P1 } }
const SubB: Network = { label: "sub b", in: R, partOf: VpcB, routes: { VpcA: P1, VpcC: P2 } }
const SubB2: Network = { label: "sub b2", in: R, partOf: VpcB }
const SubC: Network = { label: "sub c", in: R, partOf: VpcC, routes: { VpcB: P2 } }
const P1: Link = { label: "peer a-b", type: "peering", estimate: 99.9, between: [SubA, SubB] }
const P2: Link = { label: "peer b-c", type: "peering", estimate: 99.9, between: [SubB, SubC] }
const A: Component = { label: "a", type: "vm", estimate: 99.9, in: R, attaches: [SubA] }
const B2: Component = { label: "b2", type: "vm", estimate: 99.9, in: R, attaches: [SubB2] }
const C: Component = { label: "c", type: "vm", estimate: 99.9, in: R, attaches: [SubC] }
const AtoB2: Flow = { label: "a -> b2", from: A, to: B2 }
"#;

#[test]
fn a_peering_delivers_in_the_peer_and_forwards_nothing() {
    // Inside the peer VPC the local route still carries it.
    assert_eq!(
        path_lines(PEERED, "AtoB2"),
        ["SubA -> P1 -> SubB -> local(VpcB) -> SubB2"]
    );
    let through = format!("{PEERED}const AtoC: Flow = {{ label: \"a -> c\", from: A, to: C }}\n");
    let errs = errors(&through);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].0, Code::Unreachable);
    assert!(
        errs[0].1.contains("runs out at SubB on the way to SubC"),
        "{}",
        errs[0].1
    );
    // With a second way to C, the peering branch still ends in B: one path, over the line.
    let both = through
        .replace(
            "routes: { VpcB: P1, VpcC: P1 }",
            "routes: { VpcB: P1, VpcC: [P1, Dx] }",
        )
        .replace("routes: { VpcB: P2 }", "routes: { VpcB: P2, VpcA: Dx }")
        + "const Dx: Link = { label: \"line a-c\", estimate: 99.9, between: [SubA, SubC] }\n";
    assert_eq!(path_lines(&both, "AtoC"), ["SubA -> Dx -> SubC"]);
    // A link that is not a peering forwards as before.
    let lines = through.replace("type: \"peering\", ", "");
    assert_eq!(
        path_lines(&lines, "AtoC"),
        ["SubA -> P1 -> SubB -> P2 -> SubC"]
    );
}

/// Audit repro 10: office traffic comes over a dedicated line into a private subnet and leaves
/// through the subnet's NAT gateway (docs/edge-to-edge.md). The file writes the line with no
/// `type`; the rule reads the type, so the tests add it.
const EDGE_REPRO: &str =
    include_str!("../../../prototype/audit/2026-12-09/network/cases/10-edge-to-edge.infra");

fn edge(text: &str) -> String {
    text.replace(
        "label: \"dx\", estimate",
        "label: \"dx\", type: \"directconnect\", estimate",
    )
}

/// The one error of a model with an edge link before a NAT: the flow is unreachable, and the
/// subnet the line ends in is the dead end.
fn assert_cut_at(text: &str, flow: &str, at: &str, dest: &str) {
    let errs = errors(text);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].0, Code::Unreachable, "{errs:?}");
    assert!(
        errs[0].1.contains(&format!("flow `{flow}` has no path"))
            && errs[0]
                .1
                .contains(&format!("runs out at {at} on the way to {dest}")),
        "{}",
        errs[0].1
    );
}

#[test]
fn a_direct_connect_or_vpn_does_not_leave_through_a_nat() {
    let dx = edge(EDGE_REPRO);
    assert_cut_at(&dx, "F", "PrivateA", "Internet");
    let vpn = dx.replace("\"directconnect\"", "\"vpn\"");
    assert_cut_at(&vpn, "F", "PrivateA", "Internet");
    // A line of no type, or of another type, is not an edge link: the path stays.
    let path = ["OnPrem -> Dx -> PrivateA -> NatA -> PublicA -> Igw -> Internet"];
    assert_eq!(path_lines(EDGE_REPRO, "F"), path);
    let other = dx.replace("\"directconnect\"", "\"attachment\"");
    assert_eq!(path_lines(&other, "F"), path);
}

#[test]
fn an_edge_link_still_reaches_the_vpc_and_carries_its_replies() {
    let dx = edge(EDGE_REPRO)
        + "const App: Component = { label: \"app\", type: \"vm\", estimate: 99.9, in: R, attaches: [PrivateA] }\n"
        + "const ToApp: Flow = { label: \"office -> app\", from: Pc, to: App }\n"
        + "const ToNat: Flow = { label: \"office -> nat\", from: Pc, to: NatA }\n"
        + "const Home: Flow = { label: \"app -> office\", from: App, to: Pc }\n"
        + "const Out: Flow = { label: \"app -> saas\", from: App, to: Saas }\n";
    let dx = dx.replace("const F: Flow", "// const F: Flow");
    assert_eq!(path_lines(&dx, "ToApp"), ["OnPrem -> Dx -> PrivateA"]);
    // A local route is not a hop: the packet that came over the line is still delivered by it.
    assert_eq!(
        path_lines(&dx, "ToNat"),
        ["OnPrem -> Dx -> PrivateA -> local(Vpc) -> PublicA"]
    );
    // From the VPC to the office over the same line, and out through the NAT, as before.
    assert_eq!(path_lines(&dx, "Home"), ["PrivateA -> Dx -> OnPrem"]);
    assert_eq!(
        path_lines(&dx, "Out"),
        ["PrivateA -> NatA -> PublicA -> Igw -> Internet"]
    );
}

#[test]
fn a_transit_gateway_between_the_edge_link_and_the_nat_keeps_the_path() {
    // P41's form: the connection ends at the gateway's network, and an attachment enters the VPC.
    let network = edge(EDGE_REPRO)
        .replace(
            "routes: { default: Dx } }",
            "routes: { default: Dx } }\nconst TgwNet: Network = { label: \"tgw\", estimate: 99.99, in: R, routes: { default: Att, OnPrem: Dx } }\nconst Att: Link = { label: \"att\", type: \"attachment\", partOf: TgwNet, between: [Vpc, TgwNet], entersAt: [PrivateA] }",
        )
        .replace("OnPrem: Dx } }\nconst Dx", "OnPrem: Att } }\nconst Dx")
        .replace("between: [PrivateA, OnPrem]", "between: [TgwNet, OnPrem]");
    assert_eq!(
        path_lines(&network, "F"),
        ["OnPrem -> Dx -> TgwNet -> Att -> PrivateA -> NatA -> PublicA -> Igw -> Internet"]
    );
    assert_eq!(
        path_lines(&network.replace("\"directconnect\"", "\"vpn\""), "F"),
        ["OnPrem -> Dx -> TgwNet -> Att -> PrivateA -> NatA -> PublicA -> Igw -> Internet"]
    );
    // A gateway written as a component is a hop too.
    let component = edge(EDGE_REPRO)
        .replace(
            "routes: { default: Dx } }",
            "routes: { default: Dx } }\nconst Transit: Network = { label: \"transit\", in: R, routes: { default: Tgw, OnPrem: Dx } }\nconst Tgw: Component = { label: \"tgw\", type: \"tgw\", estimate: 99.99, in: R, attaches: [Transit, PrivateA] }",
        )
        .replace("OnPrem: Dx } }\nconst Dx", "OnPrem: Tgw } }\nconst Dx")
        .replace("between: [PrivateA, OnPrem]", "between: [Transit, OnPrem]");
    assert_eq!(
        path_lines(&component, "F"),
        ["OnPrem -> Dx -> Transit -> Tgw -> PrivateA -> NatA -> PublicA -> Igw -> Internet"]
    );
}

#[test]
fn an_appliance_before_the_nat_keeps_the_path() {
    let fw = "const FwNet: Network = { label: \"fw\", in: R, partOf: Vpc, routes: { default: NatA } }\nconst Fw: Component = { label: \"fw\", type: \"vm\", estimate: 99.9, in: R, attaches: [PrivateA, FwNet] }\n";
    let text = edge(EDGE_REPRO).replace("default: NatA, OnPrem", "default: Fw, OnPrem") + fw;
    assert_eq!(
        path_lines(&text, "F"),
        ["OnPrem -> Dx -> PrivateA -> Fw -> FwNet -> NatA -> PublicA -> Igw -> Internet"]
    );
    // Of two hops, the NAT is cut and the appliance stays.
    let both =
        edge(EDGE_REPRO).replace("default: NatA, OnPrem", "default: [NatA, Fw], OnPrem") + fw;
    assert_eq!(
        path_lines(&both, "F"),
        ["OnPrem -> Dx -> PrivateA -> Fw -> FwNet -> NatA -> PublicA -> Igw -> Internet"]
    );
}

#[test]
fn a_role_hop_after_an_edge_link_moves_only_through_members_that_are_not_nats() {
    let role = |second: &str, ty: &str| {
        edge(EDGE_REPRO)
            .replace("default: NatA, OnPrem", "default: Egress, OnPrem")
            .replace("attaches: [PublicA] }", "attaches: [PublicA], fulfils: [Egress] }")
            + &format!("const {second}: Component = {{ label: \"second\", type: \"{ty}\", estimate: 99.9, in: R, attaches: [PublicA], fulfils: [Egress] }}\n")
            + "const Egress: Role = { label: \"egress\", needs: 1 }\n"
    };
    assert_cut_at(&role("NatB", "nat"), "F", "PrivateA", "Internet");
    assert_eq!(
        path_lines(&role("ProxyB", "proxy"), "F"),
        ["OnPrem -> Dx -> PrivateA -> Egress[ProxyB] -> PublicA -> Igw -> Internet"]
    );
}

/// Repro 10 with the line typed and the region given a figure, its default route through role
/// `Egress` of `needs`, which `NatA` and the given members fulfil (docs/edge-to-edge.md, P43).
fn egress_role(members: &[(&str, &str)], needs: u32, role: &str) -> String {
    let mut text = edge(EDGE_REPRO)
        .replace(
            "const R: Region = { label: \"r\" }",
            "const R: Region = { label: \"r\", estimate: 99.99 }",
        )
        .replace("default: NatA, OnPrem", "default: Egress, OnPrem")
        .replace(
            "attaches: [PublicA] }",
            "attaches: [PublicA], fulfils: [Egress] }",
        );
    for (name, ty) in members {
        text += &format!(
            "const {name}: Component = {{ label: \"{}\", type: \"{ty}\", estimate: 99.9, in: R, attaches: [PublicA], fulfils: [Egress] }}\n",
            name.to_lowercase()
        );
    }
    text + &format!("const Egress: Role = {{ label: \"egress\", needs: {needs}{role} }}\n")
}

#[test]
fn after_an_edge_link_a_role_of_a_nat_and_a_proxy_needs_the_proxy() {
    let text = egress_role(&[("ProxyB", "proxy")], 1, "");
    assert_eq!(
        path_lines(&text, "F"),
        ["OnPrem -> Dx -> PrivateA -> Egress[ProxyB] -> PublicA -> Igw -> Internet"]
    );
    // The NAT up and the proxy down no longer reads as up: the proxy alone cuts the flow.
    assert_eq!(
        flow_cut_sets(&text, "F", Basis::Estimate),
        ["Dx", "Igw", "Internet", "ProxyB", "R"]
    );
    // With the proxy up the role is up, so the flow reads as a route through the proxy itself.
    let direct = text.replace("default: Egress, OnPrem", "default: ProxyB, OnPrem");
    assert_eq!(
        path_lines(&direct, "F"),
        ["OnPrem -> Dx -> PrivateA -> ProxyB -> PublicA -> Igw -> Internet"]
    );
    assert_eq!(
        flow_availability(&text, "F"),
        flow_availability(&direct, "F")
    );
}

#[test]
fn after_an_edge_link_a_mixed_role_needs_as_many_carriers_as_its_quorum() {
    let two = egress_role(&[("ProxyB", "proxy"), ("ProxyC", "proxy")], 2, "");
    assert_eq!(
        path_lines(&two, "F"),
        ["OnPrem -> Dx -> PrivateA -> Egress[ProxyB, ProxyC] -> PublicA -> Igw -> Internet"]
    );
    assert_eq!(
        flow_cut_sets(&two, "F", Basis::Estimate),
        ["Dx", "Igw", "Internet", "ProxyB", "ProxyC", "R"]
    );
    // One path for each set of two carriers, in the order the members are declared.
    let three = egress_role(
        &[
            ("ProxyB", "proxy"),
            ("ProxyC", "proxy"),
            ("ProxyD", "proxy"),
        ],
        2,
        "",
    );
    assert_eq!(
        path_lines(&three, "F"),
        [
            "OnPrem -> Dx -> PrivateA -> Egress[ProxyB, ProxyC] -> PublicA -> Igw -> Internet",
            "OnPrem -> Dx -> PrivateA -> Egress[ProxyB, ProxyD] -> PublicA -> Igw -> Internet",
            "OnPrem -> Dx -> PrivateA -> Egress[ProxyC, ProxyD] -> PublicA -> Igw -> Internet",
        ]
    );
    assert_eq!(
        flow_cut_sets(&three, "F", Basis::Estimate),
        [
            "Dx",
            "Igw",
            "Internet",
            "R",
            "ProxyB, ProxyC",
            "ProxyB, ProxyD",
            "ProxyC, ProxyD"
        ]
    );
    // A role that switches follows the rule as written, even with the NAT its primary
    // (Decision 3).
    let failover = egress_role(
        &[("ProxyB", "proxy")],
        1,
        ", mode: \"failover\", switchover: 60s",
    )
    .replacen("fulfils: [Egress]", "fulfils: [primary(Egress)]", 1);
    assert_eq!(
        path_lines(&failover, "F"),
        ["OnPrem -> Dx -> PrivateA -> Egress[ProxyB] -> PublicA -> Igw -> Internet"]
    );
    // A role that blocks writes without a standby needs one member more than `needs`.
    let block = egress_role(
        &[("ProxyB", "proxy"), ("ProxyC", "proxy")],
        1,
        ", mode: \"failover\", switchover: 60s, replication: \"sync\", withoutStandby: \"block\"",
    )
    .replacen("fulfils: [Egress]", "fulfils: [primary(Egress)]", 1);
    assert_eq!(
        path_lines(&block, "F"),
        ["OnPrem -> Dx -> PrivateA -> Egress[ProxyB, ProxyC] -> PublicA -> Igw -> Internet"]
    );
}

#[test]
fn after_an_edge_link_a_mixed_role_with_fewer_carriers_than_it_needs_is_a_dead_end() {
    let text = egress_role(&[("ProxyB", "proxy")], 2, "");
    assert_cut_at(&text, "F", "PrivateA", "Internet");
    let text = egress_role(
        &[("ProxyB", "proxy"), ("ProxyC", "proxy"), ("NatD", "nat")],
        3,
        "",
    );
    assert_cut_at(&text, "F", "PrivateA", "Internet");
}

#[test]
fn a_mixed_role_without_an_edge_link_or_a_role_without_a_nat_reads_as_before() {
    let mixed = egress_role(&[("ProxyB", "proxy")], 1, "");
    let path = ["OnPrem -> Dx -> PrivateA -> Egress -> PublicA -> Igw -> Internet"];
    let cuts = ["Dx", "Igw", "Internet", "R", "NatA, ProxyB"];
    // A line of no type, or of another type, is not an edge link.
    for plain in [
        mixed.replace("type: \"directconnect\", ", ""),
        mixed.replace("\"directconnect\"", "\"attachment\""),
    ] {
        assert_eq!(path_lines(&plain, "F"), path);
        assert_eq!(flow_cut_sets(&plain, "F", Basis::Estimate), cuts);
    }
    // A role with no NAT member: every member carries the packet.
    let proxies = mixed.replace("type: \"nat\"", "type: \"proxy\"");
    assert_eq!(path_lines(&proxies, "F"), path);
    assert_eq!(flow_cut_sets(&proxies, "F", Basis::Estimate), cuts);
    // A role of copies reads as before (Decision 4).
    let replicas = egress_role(&[("ProxyB", "proxy")], 1, ", replicas: 2");
    assert_eq!(path_lines(&replicas, "F"), path);
}

#[test]
fn the_path_limit_counts_each_set_of_carriers() {
    let proxies = |n: usize| -> Vec<(String, &str)> {
        (1..=n).map(|i| (format!("Proxy{i}"), "proxy")).collect()
    };
    let text = |n: usize| {
        let members = proxies(n);
        let members: Vec<(&str, &str)> = members.iter().map(|(m, t)| (m.as_str(), *t)).collect();
        egress_role(&members, 6, "")
    };
    // 12 carriers taken 6 at a time: 924 paths.
    let at = text(12);
    assert_eq!(errors(&at), []);
    let (model, _) = model_of(&at);
    assert_eq!(model.flows[0].paths.len(), 924);
    // 13 taken 6 at a time: 1,716.
    let over = errors(&text(13));
    assert_eq!(over.len(), 1, "{over:?}");
    assert_eq!(over[0].0, Code::PathLimit);
}
