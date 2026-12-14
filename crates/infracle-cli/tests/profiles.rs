//! Profiles and `import` through the CLI.

mod common;
use common::*;

const PROFILES: &str = r#"interface ZoneProfile extends Zone {
  label = "zone"
  estimate = 99.95
}
interface Vm extends Component {
  label = "vm"
  type = "vm"
  sla = 99.5
  estimate = 99
  mtbf = 720h
  mttr = 45m
}
const Az1: ZoneProfile = { label: "a" }
const Az2: ZoneProfile = { label: "b", estimate: 99.5 }
const App1: Vm = { label: "app 1", in: Az1, fulfils: Web }
const App2: Vm = { label: "app 2", estimate: 98, in: Az2, fulfils: Web }
"#;

const WRITTEN_OUT: &str = r#"const Az1: Zone = { label: "a", estimate: 99.95 }
const Az2: Zone = { label: "b", estimate: 99.5 }
const App1: Component = { label: "app 1", type: "vm", sla: 99.5, estimate: 99, mtbf: 720h,
  mttr: 45m, in: Az1, fulfils: Web }
const App2: Component = { label: "app 2", type: "vm", sla: 99.5, estimate: 98, in: Az2,
  fulfils: Web }
"#;
// App2 writes `estimate`, so it takes neither `mtbf` nor `mttr` from `Vm`: the three are one
// group (docs/language-reference.md, `interface`).

const SHAPE: &str = r#"const Web: Role = { label: "web", needs: 1 }
const Shop: Service = { label: "shop", slo: 99.9, requires: [Web] }
const LoseAz1: Scenario = { label: "az1 down", fails: [Az1] }
survives(Shop, LoseAz1)
tolerates(Shop, 1).over("zone")
"#;

#[test]
fn a_declared_type_gives_the_output_of_the_written_out_model() {
    let (_a, with_profiles) = fixture(&format!("{PROFILES}{SHAPE}"));
    let (_b, written_out) = fixture(&format!("{WRITTEN_OUT}{SHAPE}"));
    for command in ["check", "avail", "cuts", "verify"] {
        for basis in ["estimate", "sla"] {
            let run = |path: &str| {
                let mut args = vec![command, path];
                if command != "check" {
                    args.extend(["--basis", basis]);
                }
                infracle(&args)
            };
            let (a, b) = (run(&with_profiles), run(&written_out));
            assert_eq!(a.code, b.code, "{command} {basis}");
            assert_eq!(a.stdout, b.stdout, "{command} {basis}");
        }
    }
}

#[test]
fn importing_a_module_leaves_the_output_alone() {
    let (_a, plain) = fixture(&format!("{WRITTEN_OUT}{SHAPE}"));
    let (_b, imported) = fixture(&format!("import {{ Ec2Instance }} from \"aws\"\nimport {{ GceInstance }} from \"gcp\"\n{WRITTEN_OUT}{SHAPE}"));
    let (a, b) = (
        infracle(&["verify", &plain]),
        infracle(&["verify", &imported]),
    );
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(a.code, b.code);
}

#[test]
fn an_unknown_module_is_reported_at_the_import() {
    let (_dir, path) = fixture("import { Nope } from \"nope\"\n");
    let run = infracle(&["check", &path]);
    assert_eq!(run.code, 1);
    assert!(
        run.stdout.contains(":1:22: error[UnknownModule]"),
        "{}",
        run.stdout
    );
}

#[test]
fn presets_lists_the_built_in_modules() {
    let run = infracle(&["presets"]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    let run = infracle(&["presets", "aws"]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    let run = infracle(&["presets", "nope"]);
    assert_eq!(run.code, 1);
}

const ZONES: &str = r#"const Tokyo: Region = { label: "t", mtbf: 43800h, mttr: 2h }
const Az1: Zone = { label: "a", mtbf: 8760h, mttr: 4h, in: Tokyo }
"#;

const PLACES: &str = r#"const Tier: Role = { label: "tier", needs: 1 }
const S: Service = { label: "s", slo: 99, requires: [Tier] }
"#;

#[test]
fn the_built_in_presets_reject_a_wrong_place_or_type_with_one_error_each() {
    let (_dir, path) = fixture(&format!(
        "import {{ Ec2Instance, S3Standard }} from \"aws\"\n{ZONES}{PLACES}\
const App: Ec2Instance = {{ label: \"vm\", mtbf: 720h, mttr: 1h, in: Tokyo, fulfils: Tier }}
const Bucket: S3Standard = {{ label: \"bucket\", in: Az1, fulfils: Tier }}
const Vm: Ec2Instance = {{ label: \"db\", type: \"rdbms\", mtbf: 720h, mttr: 1h, in: Az1, fulfils: Tier }}
"
    ));
    let run = infracle(&["check", &path]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let errors: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| l.contains("error["))
        .collect();
    assert_eq!(errors.len(), 3, "{}", run.stdout);
    assert!(
        errors[0].contains(":6:")
            && errors[0]
                .contains("`Tokyo` is a Region, but `in` of `aws.Ec2Instance` asks for a Zone"),
        "{}",
        run.stdout
    );
    assert!(
        errors[1].contains(":7:")
            && errors[1]
                .contains("`Az1` is a Zone, but `in` of `aws.S3Standard` asks for a Region"),
        "{}",
        run.stdout
    );
    assert!(
        errors[2].contains(":8:")
            && errors[2].contains("error[ConstraintViolation]: `type` must be \"vm\""),
        "{}",
        run.stdout
    );
}

#[test]
fn a_multi_az_database_preset_is_a_failover_role_without_writing_the_mode() {
    let members = r#"const Az2: Zone = { label: "b", mtbf: 8760h, mttr: 4h, in: Tokyo }
const Db1: Component = { label: "db 1", type: "rdbms", mtbf: 2000h, mttr: 1h, in: Az1, fulfils: primary(Db) }
const Db2: Component = { label: "db 2", type: "rdbms", mtbf: 2000h, mttr: 1h, in: Az2, fulfils: Db }
const Svc: Service = { label: "svc", slo: 99, requires: [Db] }
const LoseDb1: Scenario = { label: "db1 down", fails: [Db1] }
survives(Svc, LoseDb1)
"#;
    let model =
        |role: &str| format!("import {{ RdsMultiAz }} from \"aws\"\n{ZONES}{role}\n{members}");
    let (_a, implied) = fixture(&model(
        r#"const Db: RdsMultiAz = { label: "db", needs: 1, switchover: 60s }"#,
    ));
    let (_b, written) = fixture(&model(
        r#"const Db: RdsMultiAz = { label: "db", needs: 1, mode: "failover", switchover: 60s }"#,
    ));
    for basis in ["estimate", "sla"] {
        let (a, b) = (
            infracle(&["verify", &implied, "--basis", basis]),
            infracle(&["verify", &written, "--basis", basis]),
        );
        assert_eq!(a.code, b.code, "{basis}");
        assert_eq!(a.stdout, b.stdout, "{basis}");
        assert!(a.stdout.contains("failover"), "{}", a.stdout);
    }
    // A plain role with the same `switchover` switches the same way (docs/transitions.md);
    // without it, nothing times the takeover.
    let (_c, plain) = fixture(&model(r#"const Db: Role = { label: "db", needs: 1 }"#));
    assert_ne!(
        infracle(&["verify", &plain]).stdout,
        infracle(&["verify", &implied]).stdout
    );
}

/// One line of `infracle presets <module>`: the name without its module, the root it extends,
/// and the text of its defaults and constraints.
struct Listed {
    name: String,
    root: String,
    fields: String,
}

fn listed(module: &str) -> Vec<Listed> {
    let listing = infracle(&["presets", module]).stdout;
    listing
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let name = words.next()?.split('.').nth(1)?.to_string();
            assert_eq!(words.next(), Some("extends"), "{line}");
            let root = words.next()?.to_string();
            Some(Listed {
                name,
                root,
                fields: line.to_string(),
            })
        })
        .collect()
}

/// The clauses that make a declaration of a type of this root valid on its own, besides `in`.
fn body(root: &str) -> &'static str {
    match root {
        "Component" => ", fulfils: Tier",
        "Link" => ", between: [NetA, NetB]",
        "Network" => "",
        other => panic!("no body for a preset that extends {other}"),
    }
}

const NETS: &str = r#"const NetA: Network = { label: "a", estimate: 99 }
const NetB: Network = { label: "b", estimate: 99 }
"#;

/// The line numbers of the errors, each of which must be a `TypeMismatch` or the code given.
fn error_lines(stdout: &str, code: &str) -> Vec<usize> {
    stdout
        .lines()
        .filter(|l| l.contains("error["))
        .map(|l| {
            assert!(l.contains(&format!("error[{code}]")), "{l}");
            l.split(':').nth(1).unwrap().parse().unwrap()
        })
        .collect()
}

/// Every built-in preset that constrains `in`, placed once where it belongs and once where it
/// does not: the first gives no error, the second exactly one, on its own line. A component,
/// a link and a network are all covered, each with the clauses its root needs.
#[test]
fn every_placement_constraint_accepts_its_level_and_rejects_the_other() {
    for module in ["aws", "gcp"] {
        let constrained: Vec<(Listed, &str)> = listed(module)
            .into_iter()
            .filter_map(|p| {
                let level = if p.fields.contains("  in: Zone") {
                    "Zone"
                } else if p.fields.contains("  in: Region") {
                    "Region"
                } else {
                    return None;
                };
                Some((p, level))
            })
            .collect();
        assert!(constrained.len() > 10, "{module}");
        for root in ["Component", "Link", "Network"] {
            assert!(
                constrained.iter().any(|(p, _)| p.root == root),
                "{module} has no {root} that constrains `in`"
            );
        }
        let mut names: Vec<String> = constrained.iter().map(|(p, _)| p.name.clone()).collect();
        // A preset that also constrains `partOf` gets a parent: the constrained declaration
        // `Ok<Parent>` when the parent type is in the list, else one declared here.
        let parent_of = |p: &Listed| {
            p.fields
                .split("  partOf: ")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
                .map(str::to_string)
        };
        let mut parents = String::new();
        for (p, _) in &constrained {
            if let Some(parent) = parent_of(p) {
                if !names.contains(&parent) {
                    parents += &format!("const Ok{parent}: {parent} = {{ label: \"p\" }}\n");
                    names.push(parent);
                }
            }
        }
        let mut text = format!(
            "import {{ {} }} from \"{module}\"\n{ZONES}{PLACES}{NETS}{parents}",
            names.join(", ")
        );
        let mut bad_lines = Vec::new();
        for (p, level) in &constrained {
            let (right, wrong) = if *level == "Zone" {
                ("Az1", "Tokyo")
            } else {
                ("Tokyo", "Az1")
            };
            let name = &p.name;
            let rest = match parent_of(p) {
                Some(parent) => format!("{}, partOf: Ok{parent}", body(&p.root)),
                None => body(&p.root).to_string(),
            };
            text += &format!("const Ok{name}: {name} = {{ label: \"ok\", in: {right}{rest} }}\n");
            text += &format!("const Bad{name}: {name} = {{ label: \"bad\", in: {wrong}{rest} }}\n");
            bad_lines.push(text.lines().count());
        }
        let (_dir, path) = fixture(&text);
        let run = infracle(&["check", &path]);
        let errors = error_lines(&run.stdout, "TypeMismatch");
        assert_eq!(errors, bad_lines, "{module}: {}", run.stdout);
    }
}

/// Every built-in preset that constrains `partOf` to a type, given a parent of that type and
/// a plain `Network`: the first gives no error, the second exactly one.
#[test]
fn every_parent_constraint_accepts_its_type_and_rejects_a_plain_network() {
    for module in ["aws", "gcp"] {
        let all = listed(module);
        let children: Vec<(&Listed, String)> = all
            .iter()
            .filter_map(|p| {
                let parent = p
                    .fields
                    .split("  partOf: ")
                    .nth(1)?
                    .split_whitespace()
                    .next()?;
                Some((p, parent.to_string()))
            })
            .collect();
        assert!(!children.is_empty(), "{module} has no partOf constraint");
        for (child, parent) in &children {
            // The parent type may itself constrain `in`; give it the level it asks for.
            let parent_line = all
                .iter()
                .find(|p| &p.name == parent)
                .expect("parent preset");
            let place = if parent_line.fields.contains("  in: Region") {
                ", in: Tokyo"
            } else {
                ""
            };
            let (child, parent) = (&child.name, parent);
            let text = format!(
                "import {{ {child}, {parent} }} from \"{module}\"\n{ZONES}\
const Net: {parent} = {{ label: \"net\"{place} }}
const Plain: Network = {{ label: \"plain\", in: Tokyo }}
const Ok{child}: {child} = {{ label: \"ok\", in: {zone}, partOf: Net }}
const Bad{child}: {child} = {{ label: \"bad\", in: {zone}, partOf: Plain }}
",
                zone = if all
                    .iter()
                    .any(|p| &p.name == child && p.fields.contains("  in: Zone"))
                {
                    "Az1"
                } else {
                    "Tokyo"
                }
            );
            let (_dir, path) = fixture(&text);
            let run = infracle(&["check", &path]);
            let errors = error_lines(&run.stdout, "TypeMismatch");
            assert_eq!(errors, vec![7], "{module}.{child}: {}", run.stdout);
            assert!(
                run.stdout.contains(&format!(
                    "`Plain` is a Network, but `partOf` of `{module}.{child}` asks for a {module}.{parent}"
                )),
                "{}",
                run.stdout
            );
        }
    }
}

/// Every built-in preset that fixes `type`, declared with that type (no error) and with
/// another (exactly one, `ConstraintViolation`, on its own line).
#[test]
fn every_type_constraint_rejects_another_type() {
    for (module, at_least) in [("aws", 21), ("gcp", 21), ("cloudflare", 3)] {
        let typed: Vec<(Listed, String)> = listed(module)
            .into_iter()
            .filter(|p| p.root != "Role")
            .filter_map(|p| {
                let ty = p
                    .fields
                    .split("  type: \"")
                    .nth(1)?
                    .split('"')
                    .next()?
                    .to_string();
                Some((p, ty))
            })
            .collect();
        assert!(typed.len() >= at_least, "{module}");
        let names: Vec<&str> = typed.iter().map(|(p, _)| p.name.as_str()).collect();
        let mut text = format!(
            "import {{ {} }} from \"{module}\"\n{ZONES}{PLACES}{NETS}",
            names.join(", ")
        );
        let mut bad_lines = Vec::new();
        for (p, ty) in &typed {
            let name = &p.name;
            let rest = body(&p.root);
            let level = if p.fields.contains("  in: Zone") {
                ", in: Az1"
            } else if p.fields.contains("  in: Region") {
                ", in: Tokyo"
            } else {
                ""
            };
            text += &format!(
                "const Ok{name}: {name} = {{ label: \"ok\", type: \"{ty}\"{level}{rest} }}\n"
            );
            text += &format!(
                "const Bad{name}: {name} = {{ label: \"bad\", type: \"not-{ty}\"{level}{rest} }}\n"
            );
            bad_lines.push(text.lines().count());
        }
        let (_dir, path) = fixture(&text);
        let run = infracle(&["check", &path]);
        let errors = error_lines(&run.stdout, "ConstraintViolation");
        assert_eq!(errors, bad_lines, "{module}: {}", run.stdout);
    }
}

/// A multi-zone role preset's `sla` holds only for members in two or more zones while one of
/// them answers (P30, audit B1). Otherwise the members count under `--basis sla`.
#[test]
fn a_multi_zone_role_preset_counts_its_members_when_the_sla_condition_fails() {
    let model = |members: &str, needs: u32| {
        format!(
            r#"import {{ Ec2Instance, Ec2MultiAz }} from "aws"
const R: Region = {{ label: "r", estimate: 99.99 }}
const Z1: Zone = {{ label: "z1", in: R, estimate: 99.99 }}
const Z2: Zone = {{ label: "z2", in: R, estimate: 99.99 }}
{members}
const T: Ec2MultiAz = {{ label: "t", needs: {needs} }}
const S: Service = {{ label: "s", slo: 99, window: 30d, requires: [T] }}
"#
        )
    };
    let a = r#"const A: Ec2Instance = { label: "a", in: Z1, fulfils: T }"#;
    let b = r#"const B: Ec2Instance = { label: "b", in: Z2, fulfils: T }"#;
    let c = r#"const C: Ec2Instance = { label: "c", in: Z2, fulfils: T }"#;
    let cases = [
        (
            a.to_string(),
            1,
            "99.50000%",
            Some("its members are all in `Z1`"),
        ),
        (
            format!("{a}\n{b}\n{c}"),
            3,
            "98.50749%",
            Some("it needs 3 members"),
        ),
        (format!("{a}\n{b}"), 1, "99.99000%", None),
        // One member in both zones stops with either of them.
        (
            r#"const A: Component = { label: "a", type: "vm", sla: 99.5, in: [Z1, Z2], fulfils: T }"#
                .to_string(),
            1,
            "99.50000%",
            Some("its members are all in `Z1`"),
        ),
    ];
    for (members, needs, avail, warning) in cases {
        let (_dir, path) = fixture(&model(&members, needs));
        let run = infracle(&["avail", &path, "--basis", "sla"]);
        let exact = run
            .stdout
            .lines()
            .find_map(|l| l.trim().strip_prefix("availability (exact):"))
            .unwrap_or_else(|| panic!("{}", run.stdout))
            .trim();
        assert_eq!(exact, avail, "{members}\n{}", run.stdout);
        let check = infracle(&["check", &path]);
        let found = check
            .stdout
            .lines()
            .chain(check.stderr.lines())
            .find(|l| l.contains("SlaConditionUnmet"));
        // A role that does not fold is no event of its own.
        let impact = infracle(&["impact", &path, "--basis", "sla"]);
        assert_eq!(
            impact.stdout.lines().any(|l| l.starts_with("  T: ")),
            warning.is_none(),
            "{}",
            impact.stdout
        );
        match warning {
            Some(why) => assert!(
                found.is_some_and(|l| l.contains(why)),
                "{members}\n{}{}",
                check.stdout,
                check.stderr
            ),
            None => assert!(found.is_none(), "{found:?}"),
        }
    }
}

/// A failover preset with both members in one zone falls outside its SLA too (P30, B1).
#[test]
fn a_multi_az_database_in_one_zone_counts_its_members_under_sla() {
    let text = r#"import { RdsMultiAz, RdsSingleAz } from "aws"
const R: Region = { label: "r", estimate: 99.99 }
const Z1: Zone = { label: "z1", in: R, estimate: 99.99 }
const D1: RdsSingleAz = { label: "d1", in: Z1, fulfils: primary(Db) }
const D2: RdsSingleAz = { label: "d2", in: Z1, fulfils: Db }
const Db: RdsMultiAz = { label: "db", needs: 1, switchover: 60s }
const S: Service = { label: "s", slo: 99, window: 30d, requires: [Db] }
"#;
    let (_dir, path) = fixture(text);
    let run = infracle(&["avail", &path, "--basis", "sla"]);
    assert!(
        run.stdout.contains("warning[SlaConditionUnmet]: role `Db`"),
        "{}",
        run.stdout
    );
    let events = run
        .stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("basic events:"))
        .unwrap_or_else(|| panic!("{}", run.stdout))
        .trim();
    assert_eq!(events, "2: D1, D2", "{}", run.stdout);
}

#[test]
fn sla_across_without_an_sla_is_refused() {
    let text = r#"const Z1: Zone = { label: "z", estimate: 99 }
const A: Component = { label: "a", type: "vm", estimate: 99, in: Z1, fulfils: T }
const T: Role = { label: "t", needs: 1, slaAcross: "zone" }
const S: Service = { label: "s", requires: [T] }
"#;
    let (_dir, path) = fixture(text);
    let run = infracle(&["check", &path]);
    assert!(
        run.stdout
            .contains("error[InvalidClause]: `slaAcross` applies to a role with `sla`"),
        "{}",
        run.stdout
    );
    assert_eq!(run.code, 1);
}

/// A member whose zone the model does not state does not count against `slaAcross`: a
/// generated Multi-AZ standby is placed by the vendor (P30 review).
#[test]
fn an_unplaced_standby_keeps_the_multi_az_contract() {
    let text = r#"import { RdsMultiAz } from "aws"
const R: Region = { label: "r" }
const Za: Zone = { label: "a", in: R }
const Db: RdsMultiAz = { label: "db", needs: 1, switchover: 120s, replication: "sync" }
const DbPrimary: Component = { label: "p", type: "rdbms", in: Za, fulfils: [primary(Db)] }
const DbStandby: Component = { label: "s", type: "rdbms", fulfils: [Db] }
const S: Service = { label: "s", slo: 99.9, window: 30d, requires: [Db] }
"#;
    let (_dir, path) = fixture(text);
    let run = infracle(&["avail", &path, "--basis", "sla"]);
    assert!(!run.stdout.contains("SlaConditionUnmet"), "{}", run.stdout);
    let exact = run
        .stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("availability (exact):"))
        .unwrap_or_else(|| panic!("{}", run.stdout))
        .trim();
    assert_eq!(exact, "99.95000%", "{}", run.stdout);
}
