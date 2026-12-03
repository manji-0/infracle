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
