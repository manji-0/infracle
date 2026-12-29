//! `infracle cost` prices the parts and the expected downtime (docs/cost.md).

mod common;
use common::*;

/// The text after `label` on the line of `out` that starts with it, squeezed to single spaces.
fn line(out: &str, label: &str) -> String {
    let rest = out
        .lines()
        .find_map(|l| l.trim_start().strip_prefix(label))
        .unwrap_or_else(|| panic!("no `{label}` line in:\n{out}"));
    rest.split_whitespace().collect::<Vec<_>>().join(" ")
}

const ONE_VM: &str = r#"
const Vm: Component = { label: "vm", estimate: 99.9, monthlyCost: 100, in: Az1, fulfils: App }
const Az1: Zone = { label: "a", estimate: 100 }
const App: Role = { label: "app", needs: 1 }
const Svc: Service = { label: "svc", slo: 99, requires: [App], downtimeCost: 1000 }
"#;

const TWO_VMS: &str = r#"
const V1: Component = { label: "vm 1", estimate: 99.9, monthlyCost: 100, in: Az1, fulfils: App }
const V2: Component = { label: "vm 2", estimate: 99.9, monthlyCost: 100, in: Az2, fulfils: App }
const Az1: Zone = { label: "a", estimate: 99.9 }
const Az2: Zone = { label: "b", estimate: 99.9 }
const App: Role = { label: "app", needs: 1 }
const Svc: Service = { label: "svc", slo: 99, requires: [App], downtimeCost: 1000 }
"#;

fn cost_of(text: &str) -> Run {
    let (_dir, path) = fixture(text);
    infracle(&["cost", &path])
}

#[test]
fn one_vm_costs_its_price_and_its_downtime() {
    let run = cost_of(ONE_VM);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert_eq!(line(&run.stdout, "infrastructure:"), "100.00 per month");
    assert_eq!(
        line(&run.stdout, "downtime Svc:"),
        "730.00 per month (unavailability 0.10000%, 1000.00 per hour)"
    );
    assert_eq!(line(&run.stdout, "total:"), "830.00 per month");
}

#[test]
fn the_bounds_line_comes_first_and_names_the_month() {
    let run = cost_of(ONE_VM);
    assert_eq!(
        run.stdout.lines().next().unwrap(),
        "bounds: exact availability by ROBDD (node cap 500000); basis estimate; failover term first order; a month is 730 h"
    );
}

#[test]
fn two_vms_in_two_zones_cost_little_downtime() {
    let run = cost_of(TWO_VMS);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert_eq!(line(&run.stdout, "infrastructure:"), "200.00 per month");
    assert!(
        line(&run.stdout, "downtime Svc:").starts_with("2.92 per month"),
        "{}",
        run.stdout
    );
    assert_eq!(line(&run.stdout, "total:"), "202.92 per month");
}

#[test]
fn parts_are_listed_by_price_then_name() {
    let text = ONE_VM.edit(
        "const App:",
        "const B: Component = { label: \"b\", monthlyCost: 100, scope: \"global\" }\n\
         const A: Component = { label: \"a\", monthlyCost: 100, scope: \"global\" }\n\
         const C: Component = { label: \"c\", monthlyCost: 250.5, scope: \"global\" }\n\
         const App:",
    );
    let run = cost_of(&text);
    let parts: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| l.starts_with("    "))
        .map(|l| l.split_whitespace().next().unwrap())
        .collect();
    assert_eq!(parts, ["C", "A", "B", "Vm"], "{}", run.stdout);
    assert_eq!(line(&run.stdout, "infrastructure:"), "550.50 per month");
}

#[test]
fn a_part_without_a_price_is_not_read_as_free() {
    let run = cost_of(&ONE_VM.edit(
        "const App:",
        "const Free: Component = { label: \"x\", scope: \"global\" }\n\
         const Also: Component = { label: \"y\", scope: \"global\" }\nconst App:",
    ));
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert_eq!(
        line(&run.stdout, "infrastructure:"),
        "not decided (CostMissing: Free, Also)"
    );
    // the downtime does not depend on a price of a part
    assert!(line(&run.stdout, "downtime Svc:").starts_with("730.00 per month"));
    assert_eq!(
        line(&run.stdout, "total:"),
        "not decided (CostMissing: Free, Also)"
    );
}

#[test]
fn a_link_without_a_price_is_named_too() {
    let text = ONE_VM.to_string()
        + r#"
const N1: Network = { label: "n1" }
const N2: Network = { label: "n2" }
const L: Link = { label: "l", between: [N1, N2] }
"#;
    let run = cost_of(&text);
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert_eq!(
        line(&run.stdout, "infrastructure:"),
        "not decided (CostMissing: L)"
    );
}

/// The calls of a function as `import terraform` writes them: the right to call, which nobody is billed for.
#[test]
fn a_right_to_call_is_priced_only_when_it_has_a_price() {
    let calls = |ty: &str, price: &str| {
        cost_of(&format!(
            r#"{ONE_VM}
const VmCalls: Component = {{ label: "calls", type: "{ty}", in: Az1, senders: [], deliversTo: [App]{price} }}
"#
        ))
    };
    let run = calls("call", "");
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert_eq!(line(&run.stdout, "infrastructure:"), "100.00 per month");
    assert!(!run.stdout.contains("VmCalls"), "{}", run.stdout);
    let run = calls("call", ", monthlyCost: 5");
    assert_eq!(line(&run.stdout, "infrastructure:"), "105.00 per month");
    // A queue is billed, and so may be a part that only has the word.
    let missing = "not decided (CostMissing: VmCalls)";
    let run = calls("queue", "");
    assert_eq!(line(&run.stdout, "infrastructure:"), missing);
    let run = cost_of(&format!(
        "{ONE_VM}\nconst VmCalls: Component = {{ label: \"x\", type: \"call\", in: Az1 }}\n"
    ));
    assert_eq!(line(&run.stdout, "infrastructure:"), missing);
}

#[test]
fn a_network_is_priced_only_when_it_has_a_price() {
    let base = ONE_VM.to_string() + "const N: Network = { label: \"n\" }\n";
    let free = cost_of(&base);
    assert_eq!(free.code, 0, "{}", free.stdout);
    assert_eq!(line(&free.stdout, "infrastructure:"), "100.00 per month");
    assert!(!free.stdout.contains("    N "), "{}", free.stdout);
    let priced = cost_of(&base.edit("label: \"n\"", "label: \"n\", monthlyCost: 45"));
    assert_eq!(priced.code, 0, "{}", priced.stdout);
    assert_eq!(line(&priced.stdout, "infrastructure:"), "145.00 per month");
    assert!(
        line(&priced.stdout, "N").starts_with("45.00"),
        "{}",
        priced.stdout
    );
}

/// A repository of images is a store as a bucket is, and its storage is billed (docs/compute-roles.md, P51g).
#[test]
fn a_store_without_a_price_leaves_the_cost_not_decided() {
    for ty in ["registry", "s3"] {
        let with = |more: &str| {
            let one = format!("const I: Component = {{ label: \"i\", type: \"{ty}\"{more} }}\n");
            cost_of(&(ONE_VM.to_string() + &one))
        };
        let priced = with(", monthlyCost: 45");
        assert_eq!(line(&priced.stdout, "infrastructure:"), "145.00 per month");
        let run = with("");
        assert_eq!(run.code, 2, "{ty}\n{}", run.stdout);
        assert!(run.stdout.contains("CostMissing: I"), "{}", run.stdout);
    }
}

#[test]
fn a_service_without_downtime_cost_is_named() {
    let run = cost_of(&ONE_VM.edit(", downtimeCost: 1000", ""));
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert_eq!(
        line(&run.stdout, "downtime Svc:"),
        "not decided (CostMissing: Svc)"
    );
    assert_eq!(line(&run.stdout, "infrastructure:"), "100.00 per month");
    assert_eq!(
        line(&run.stdout, "total:"),
        "not decided (CostMissing: Svc)"
    );
}

#[test]
fn the_total_names_the_parts_first_and_then_the_services() {
    let text = ONE_VM
        .edit(", monthlyCost: 100", "")
        .edit(", downtimeCost: 1000", "");
    let run = cost_of(&text);
    assert_eq!(
        line(&run.stdout, "total:"),
        "not decided (CostMissing: Vm, Svc)"
    );
}

#[test]
fn a_service_with_no_figure_has_the_reason_of_avail() {
    // no `estimate` on the VM or the zone
    let text = ONE_VM
        .edit("estimate: 99.9, ", "")
        .edit(", estimate: 100", "");
    let run = cost_of(&text);
    assert_eq!(run.code, 2, "{}", run.stdout);
    let (_dir, path) = fixture(&text);
    let avail = infracle(&["avail", &path]);
    let reason = line(&avail.stdout, "availability (exact):");
    assert!(reason.starts_with("not decided ("), "{reason}");
    assert_eq!(line(&run.stdout, "downtime Svc:"), reason);
    assert_eq!(line(&run.stdout, "infrastructure:"), "100.00 per month");
    assert_eq!(line(&run.stdout, "total:"), reason);
}

#[test]
fn a_model_with_no_prices_at_all_is_not_decided() {
    let text = ONE_VM
        .edit(", monthlyCost: 100", "")
        .edit(", downtimeCost: 1000", "");
    let run = cost_of(&text);
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert!(!run.stdout.contains("0.00"), "{}", run.stdout);
    assert_eq!(
        line(&run.stdout, "infrastructure:"),
        "not decided (CostMissing: Vm)"
    );
}

#[test]
fn a_price_of_zero_is_a_price() {
    let run = cost_of(&ONE_VM.edit("monthlyCost: 100", "monthlyCost: 0"));
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert_eq!(line(&run.stdout, "infrastructure:"), "0.00 per month");
    assert_eq!(line(&run.stdout, "total:"), "730.00 per month");
}

#[test]
fn an_interface_default_prices_every_declaration_of_the_type() {
    let text = r#"
interface AppVm extends Component {
  monthlyCost = 120
  estimate = 99.9
}
const V1: AppVm = { label: "vm 1", in: Az1, fulfils: App }
const V2: AppVm = { label: "vm 2", in: Az2, fulfils: App, monthlyCost: 80.5 }
const Az1: Zone = { label: "a", estimate: 100 }
const Az2: Zone = { label: "b", estimate: 100 }
const App: Role = { label: "app", needs: 1 }
const Svc: Service = { label: "svc", slo: 99, requires: [App], downtimeCost: 0.5 }
"#;
    let run = cost_of(text);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert_eq!(line(&run.stdout, "infrastructure:"), "200.50 per month");
    assert!(
        line(&run.stdout, "V1").starts_with("120.00"),
        "{}",
        run.stdout
    );
    assert!(
        line(&run.stdout, "V2").starts_with("80.50"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_price_that_is_not_a_number_of_0_or_more_is_an_error() {
    // The lexer has no negative literal, so `-5` stops at `Syntax`, before the resolver.
    for (bad, code) in [
        ("-5", "Syntax"),
        ("\"free\"", "InvalidClause"),
        ("1h", "InvalidClause"),
        ("true", "InvalidClause"),
    ] {
        let run = cost_of(&ONE_VM.edit("monthlyCost: 100", &format!("monthlyCost: {bad}")));
        assert_eq!(run.code, 1, "{bad}: {}", run.stdout);
        assert!(
            run.stdout.contains(&format!("error[{code}]")),
            "{bad}: {}",
            run.stdout
        );
        assert!(
            !run.stdout.contains("infrastructure:"),
            "{bad}: {}",
            run.stdout
        );
    }
    let run = cost_of(&ONE_VM.edit("downtimeCost: 1000", "downtimeCost: \"x\""));
    assert_eq!(run.code, 1, "{}", run.stdout);
    assert!(
        run.stdout.contains("error[InvalidClause]"),
        "{}",
        run.stdout
    );
}

#[test]
fn other_commands_ignore_prices() {
    let (_dir, path) = fixture(ONE_VM);
    let (_dir2, bare) = fixture(
        &ONE_VM
            .edit(", monthlyCost: 100", "")
            .edit(", downtimeCost: 1000", ""),
    );
    let strip = |s: String, p: &str| s.replace(p, "");
    assert_eq!(
        strip(infracle(&["avail", &path]).stdout, &path),
        strip(infracle(&["avail", &bare]).stdout, &bare)
    );
}

#[test]
fn the_compare_table_has_a_row_per_path_in_order() {
    let (_d1, one) = fixture(ONE_VM);
    let (_d2, two) = fixture(TWO_VMS);
    let run = infracle(&["cost", &one, &two]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    let table: Vec<Vec<&str>> = run
        .stdout
        .lines()
        .skip_while(|l| !l.starts_with("compare"))
        .map(|l| l.split_whitespace().collect())
        .collect();
    assert_eq!(table.len(), 3, "{}", run.stdout);
    assert_eq!(table[0], ["compare", "infrastructure", "downtime", "total"]);
    assert_eq!(table[1], [one.as_str(), "100.00", "730.00", "830.00"]);
    assert_eq!(table[2][0], two);
    assert_eq!(table[2][1], "200.00");
    assert_eq!(table[2][3], "202.92");
    // each model has its own section, in the order given
    let at = |p: &str| run.stdout.find(&format!("model {p}\n")).unwrap();
    assert!(at(&one) < at(&two));
}

#[test]
fn one_path_has_no_compare_table() {
    assert!(!cost_of(ONE_VM).stdout.contains("compare"));
}

#[test]
fn an_undecided_figure_shows_in_the_table_and_the_exit_code_is_2() {
    let (_d1, one) = fixture(ONE_VM);
    let (_d2, unpriced) = fixture(&ONE_VM.edit(", downtimeCost: 1000", ""));
    let run = infracle(&["cost", &one, &unpriced]);
    assert_eq!(run.code, 2, "{}", run.stdout);
    let last: Vec<&str> = run
        .stdout
        .lines()
        .last()
        .unwrap()
        .split_whitespace()
        .collect();
    assert_eq!(
        last,
        [
            unpriced.as_str(),
            "100.00",
            "not",
            "decided",
            "not",
            "decided"
        ]
    );
}

#[test]
fn a_model_with_an_error_reads_error_and_the_exit_code_is_1() {
    let (_d1, one) = fixture(ONE_VM);
    let (_d2, bad) = fixture(&ONE_VM.edit("monthlyCost: 100", "monthlyCost: \"x\""));
    let (_d3, unpriced) = fixture(&ONE_VM.edit(", downtimeCost: 1000", ""));
    let run = infracle(&["cost", &one, &bad, &unpriced]);
    // an error wins over a figure that is not decided
    assert_eq!(run.code, 1, "{}", run.stdout);
    let rows: Vec<&str> = run.stdout.lines().rev().take(3).collect();
    assert!(rows[1].starts_with(&bad) && rows[1].matches("error").count() == 3);
    assert!(rows[2].starts_with(&one) && rows[2].ends_with("830.00"));
    assert!(run.stdout.contains(&format!("model {bad}\n")));
    assert!(run.stdout.contains("error[InvalidClause]"));
    assert_eq!(infracle(&["cost", &one, &one]).code, 0);
}

#[test]
fn a_missing_file_is_an_error_row() {
    let (_d1, one) = fixture(ONE_VM);
    let run = infracle(&["cost", &one, "no/such/model.infra"]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    assert!(run.stdout.contains("cannot read"), "{}", run.stdout);
}

#[test]
fn the_sla_basis_prices_the_contract_floor() {
    // the contract says 99.5; the estimate says 99.9
    let text = ONE_VM.edit("estimate: 99.9,", "sla: 99.5, estimate: 99.9,");
    let (_dir, path) = fixture(&text);
    let estimate = infracle(&["cost", &path]);
    let sla = infracle(&["cost", &path, "--basis", "sla"]);
    assert_eq!(sla.code, 0, "{}", sla.stdout);
    assert!(sla.stdout.lines().next().unwrap().contains("basis sla"));
    assert_eq!(line(&estimate.stdout, "total:"), "830.00 per month");
    // 0.005 * 730 * 1000
    assert_eq!(
        line(&sla.stdout, "downtime Svc:"),
        "3650.00 per month (unavailability 0.50000%, 1000.00 per hour)"
    );
    assert_eq!(line(&sla.stdout, "total:"), "3750.00 per month");
}

#[test]
fn the_bdd_cap_makes_the_downtime_not_decided() {
    let (_dir, path) = fixture(TWO_VMS);
    let run = infracle(&["cost", &path, "--bdd-nodes", "1"]);
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert!(
        line(&run.stdout, "downtime Svc:").starts_with("not decided (BDD node cap 1 exceeded"),
        "{}",
        run.stdout
    );
    assert_eq!(line(&run.stdout, "infrastructure:"), "200.00 per month");
}

#[test]
fn a_path_is_required() {
    let run = infracle(&["cost"]);
    assert_eq!(run.code, 1);
}

const SHOPS: [&str; 2] = [
    "samples/cost/shop.infra",
    "samples/cost/shop-single-az.infra",
];

fn shops() -> Run {
    infracle(&["cost", SHOPS[0], SHOPS[1]])
}

/// Set `INFRACLE_UPDATE_SNAPSHOTS=1` to rewrite the snapshot, then read the diff.
#[test]
fn the_two_shops_match_their_snapshot() {
    let run = shops();
    assert_eq!(run.code, 0, "{}", run.stdout);
    let file = repo_root().join("crates/infracle-cli/tests/snapshots/cost/shops.txt");
    if std::env::var_os("INFRACLE_UPDATE_SNAPSHOTS").is_some() {
        std::fs::write(&file, &run.stdout).unwrap();
    }
    assert_eq!(run.stdout, std::fs::read_to_string(&file).unwrap());
}

#[test]
fn the_output_example_of_the_doc_is_the_real_output() {
    let doc = std::fs::read_to_string(repo_root().join("docs/cost.md")).unwrap();
    assert!(
        doc.contains(&format!("```text\n{}```", shops().stdout)),
        "docs/cost.md does not show the output of `infracle cost {} {}`",
        SHOPS[0],
        SHOPS[1]
    );
}

#[test]
fn fewer_parts_cost_less_each_month_and_lose_more_to_downtime() {
    let run = shops();
    let row = |path: &str| -> Vec<f64> {
        let l = run
            .stdout
            .lines()
            .rev()
            .find(|l| l.starts_with(path))
            .unwrap();
        l.split_whitespace()
            .skip(1)
            .map(|x| x.parse().unwrap())
            .collect()
    };
    let (two, one) = (row(SHOPS[0]), row(SHOPS[1]));
    assert!(one[0] < two[0], "infrastructure");
    assert!(one[1] > two[1], "downtime");
}

#[test]
fn a_failover_term_without_rates_is_not_read_as_no_switchover() {
    let run = cost_of(
        r#"
const Az1: Zone = { label: "a", estimate: 99.9 }
const Az2: Zone = { label: "b", estimate: 99.9 }
const P: Component = { label: "p", estimate: 99.9, in: Az1, fulfils: primary(Db), monthlyCost: 10 }
const Q: Component = { label: "q", estimate: 99.9, in: Az2, fulfils: Db, monthlyCost: 10 }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s }
const S: Service = { label: "s", requires: [Db], downtimeCost: 100 }
"#,
    );
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert!(
        line(&run.stdout, "downtime S:").starts_with("not decided (FailoverRateMissing:"),
        "{}",
        run.stdout
    );
    assert!(
        line(&run.stdout, "total:").starts_with("not decided (FailoverRateMissing:"),
        "{}",
        run.stdout
    );
}

#[test]
fn the_compare_columns_round_exact_sums_not_rounded_rows() {
    // Each service loses 0.001 x 730 x 0.0055 = 0.004015 a month: 0.00 alone, 0.01 together.
    let (_d1, cents) = fixture(
        r#"
const A: Component = { label: "a", estimate: 99.9, scope: "global", fulfils: R, monthlyCost: 0.004 }
const B: Component = { label: "b", estimate: 99.9, scope: "global", fulfils: R2, monthlyCost: 0.004 }
const R: Role = { label: "r", needs: 1 }
const R2: Role = { label: "r2", needs: 1 }
const S1: Service = { label: "s1", requires: [R], downtimeCost: 0.0055 }
const S2: Service = { label: "s2", requires: [R2], downtimeCost: 0.0055 }
"#,
    );
    let (_d2, other) = fixture(ONE_VM);
    let run = infracle(&["cost", &cents, &other]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    let compare = run.stdout.split("compare").nth(1).expect("a compare table");
    assert_eq!(line(compare, &cents), "0.01 0.01 0.02", "{}", run.stdout);
}

/// A model generated from a Terraform state is priced by field overrides in a file that extends
/// it, without copying any declaration (docs/cost.md, "Generated models").
#[test]
fn a_generated_model_priced_entirely_through_field_overrides_has_a_decided_total() {
    let intent = sample("terraform-flow/intent.infra");
    let priced = sample("terraform-flow/priced.infra");

    let bare = infracle(&["cost", &intent]);
    assert_eq!(bare.code, 2, "{}", bare.stdout);
    assert!(
        line(&bare.stdout, "infrastructure:").starts_with("not decided (CostMissing: "),
        "{}",
        bare.stdout
    );

    let run = infracle(&["cost", &priced]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert_eq!(line(&run.stdout, "infrastructure:"), "731.00 per month");
    assert_eq!(line(&run.stdout, "total:"), "731.00 per month");
    // 140 is the price written on the generated instance, which still has its figure.
    assert_eq!(line(&run.stdout, "InstanceAppA"), "140.00");
    let compare = infracle(&["cost", &intent, &priced]);
    assert_eq!(compare.code, 2, "one of the two is not decided");
}
