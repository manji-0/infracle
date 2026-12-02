//! Profiles and `import` through the CLI.

mod common;
use common::*;

const PROFILES: &str = r#"profile Zone "zone" of domain level zone estimate 99.95
profile Vm "vm" of component type vm sla 99.5 estimate 99 mtbf "720h" mttr "45m"
domain Az1 "a" from Zone
domain Az2 "b" from Zone  estimate 99.5
component App1 "app 1" from Vm
component App2 "app 2" from Vm  estimate 98
"#;

const WRITTEN_OUT: &str = r#"domain Az1 "a" level zone estimate 99.95
domain Az2 "b" level zone estimate 99.5
component App1 "app 1" type vm sla 99.5 estimate 99 mtbf "720h" mttr "45m"
component App2 "app 2" type vm sla 99.5 estimate 98 mtbf "720h" mttr "45m"
"#;

const SHAPE: &str = r#"placed(App1, Az1)
placed(App2, Az2)
role Web "web" needs 1
fulfils(App1, Web)
fulfils(App2, Web)
service Shop "shop" slo 99.9
requires(Shop, Web)
scenario LoseAz1 "az1 down"
fails(LoseAz1, Az1)
survives(Shop, LoseAz1)
tolerates(Shop, 1).over(zone)
"#;

#[test]
fn from_gives_the_output_of_the_written_out_model() {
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
    let (_b, imported) = fixture(&format!("import aws\nimport gcp\n{WRITTEN_OUT}{SHAPE}"));
    let (a, b) = (
        infracle(&["verify", &plain]),
        infracle(&["verify", &imported]),
    );
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(a.code, b.code);
}

#[test]
fn an_unknown_module_is_reported_at_the_import() {
    let (_dir, path) = fixture("import nope\n");
    let run = infracle(&["check", &path]);
    assert_eq!(run.code, 1);
    assert!(
        run.stdout.contains(":1:1: error[UnknownModule]"),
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
