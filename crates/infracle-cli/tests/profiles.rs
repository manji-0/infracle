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
const App2: Component = { label: "app 2", type: "vm", sla: 99.5, estimate: 98, mtbf: 720h,
  mttr: 45m, in: Az2, fulfils: Web }
"#;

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
    let members = r#"const Db1: Component = { label: "db 1", type: "rdbms", mtbf: 2000h, mttr: 1h, in: Az1, fulfils: primary(Db) }
const Db2: Component = { label: "db 2", type: "rdbms", mtbf: 2000h, mttr: 1h, in: Az1, fulfils: Db }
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
    let (_c, plain) = fixture(&model(
        r#"const Db: Role = { label: "db", needs: 1, switchover: 60s }"#,
    ));
    assert_ne!(
        infracle(&["verify", &plain]).stdout,
        infracle(&["verify", &implied]).stdout
    );
}

/// Every built-in preset that constrains `in`, placed once where it belongs and once where it
/// does not: the first gives no error, the second exactly one, on its own line.
#[test]
fn every_placement_constraint_accepts_its_level_and_rejects_the_other() {
    for module in ["aws", "gcp"] {
        let listing = infracle(&["presets", module]).stdout;
        let constrained: Vec<(String, &str)> = listing
            .lines()
            .filter_map(|line| {
                let name = line
                    .split_whitespace()
                    .next()?
                    .split('.')
                    .nth(1)?
                    .to_string();
                let level = if line.contains("  in: Zone") {
                    "Zone"
                } else if line.contains("  in: Region") {
                    "Region"
                } else {
                    return None;
                };
                Some((name, level))
            })
            .collect();
        assert!(constrained.len() > 10, "{module}: {listing}");
        let names: Vec<&str> = constrained.iter().map(|(n, _)| n.as_str()).collect();
        let mut text = format!(
            "import {{ {} }} from \"{module}\"\n{ZONES}{PLACES}",
            names.join(", ")
        );
        let mut bad_lines = Vec::new();
        for (name, level) in &constrained {
            let (right, wrong) = if *level == "Zone" {
                ("Az1", "Tokyo")
            } else {
                ("Tokyo", "Az1")
            };
            text += &format!(
                "const Ok{name}: {name} = {{ label: \"ok\", in: {right}, fulfils: Tier }}\n"
            );
            text += &format!(
                "const Bad{name}: {name} = {{ label: \"bad\", in: {wrong}, fulfils: Tier }}\n"
            );
            bad_lines.push(text.lines().count());
        }
        let (_dir, path) = fixture(&text);
        let run = infracle(&["check", &path]);
        let errors: Vec<usize> = run
            .stdout
            .lines()
            .filter(|l| l.contains("error["))
            .map(|l| {
                assert!(l.contains("error[TypeMismatch]"), "{module}: {l}");
                l.split(':').nth(1).unwrap().parse().unwrap()
            })
            .collect();
        assert_eq!(errors, bad_lines, "{module}: {}", run.stdout);
    }
}
