//! Libraries (docs/import.md): a model that imports its interfaces from `lib/` answers as the
//! model that has them written in, and a library given to a command is resolved, not analysed.

mod common;
use common::*;
use std::path::Path;

/// The output with its `path:line:col` places replaced, so two files that say the same thing
/// in different places compare equal.
fn without_places(out: &str) -> String {
    out.lines()
        .map(|l| match l.split_once(": error[") {
            Some((_, rest)) => format!("error[{rest}"),
            None => match l.split_once(": warning[") {
                Some((_, rest)) => format!("warning[{rest}"),
                None => l.to_string(),
            },
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn a_model_that_imports_its_interfaces_answers_as_the_model_that_writes_them_in() {
    let dir = Path::new(&sample("library")).to_path_buf();
    let text = model_text(&dir);
    assert!(text.contains("interface AppVm extends Ec2Instance"));
    assert!(!text.contains("./lib/"), "the path imports are gone");
    let (_tmp, inlined) = fixture(&text);
    let original = dir.display().to_string();
    for cmd in ["check", "avail", "cuts", "impact", "verify"] {
        for basis in ["estimate", "sla"] {
            let args =
                |path: &str| vec![cmd.to_string(), "--basis".into(), basis.into(), path.into()];
            let run = |path: &str| {
                let args = args(path);
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                infracle(&refs)
            };
            let (a, b) = (run(&original), run(&inlined));
            assert_eq!(a.code, b.code, "{cmd} --basis {basis}");
            assert_eq!(
                without_places(&a.stdout),
                without_places(&b.stdout),
                "{cmd} --basis {basis}"
            );
            assert_eq!(
                without_places(&a.stderr),
                without_places(&b.stderr),
                "{cmd} --basis {basis}"
            );
        }
    }
}

#[test]
fn a_library_given_to_a_command_is_resolved_with_no_service_to_analyse() {
    let lib = sample("library/lib");
    for target in [format!("{lib}/web.infra"), format!("{lib}/data.infra")] {
        for cmd in [
            "check",
            "avail",
            "cuts",
            "impact",
            "verify",
            "paths",
            "compromise",
        ] {
            let run = infracle(&[cmd, &target]);
            assert_eq!(run.code, 0, "{cmd} {target}\n{}{}", run.stdout, run.stderr);
        }
        let run = infracle(&["diagram", &target]);
        assert_eq!(run.code, 0, "diagram {target}");
    }
}

#[test]
fn a_library_that_is_wrong_says_so_where_it_is() {
    let text = "import { Vm } from \"./nope.infra\"\nexport interface A extends Component {}\n";
    let (dir, file) = fixture(text);
    let run = infracle(&["check", &file]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let want = format!("{file}:1:20: error[UnknownModule]: cannot read");
    assert!(run.stdout.contains(&want), "{}", run.stdout);
    drop(dir);
}

#[test]
fn a_member_imports_a_library_that_is_outside_its_directory() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("shared")).unwrap();
    std::fs::create_dir_all(tmp.path().join("model")).unwrap();
    std::fs::write(
        tmp.path().join("shared/vm.infra"),
        "export interface Vm extends Component {\n  type = \"vm\"\n  sla = 99\n}\n",
    )
    .unwrap();
    let model = "import { Vm } from \"../shared/vm.infra\"
const Z: Zone = { label: \"z\" }
const R: Role = { label: \"r\", needs: 1 }
const C: Vm = { label: \"c\", in: Z, fulfils: R }
const S: Service = { label: \"s\", requires: [R] }
";
    std::fs::write(tmp.path().join("model/m.infra"), model).unwrap();
    // Given as `model/../model/m.infra`, the path is still folded by text alone.
    let given = tmp
        .path()
        .join("model/../model/m.infra")
        .display()
        .to_string();
    let run = infracle(&["check", &given]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
}

/// A model directory whose `checks.infra` is a link to a file that is gone: the member is
/// part of the model, so it is an error that it cannot be read (the audit's A9). Before, the
/// walk dropped it and the model was checked without its checks.
#[cfg(unix)]
#[test]
fn a_member_that_cannot_be_read_is_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("m");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("MODEL"), "").unwrap();
    std::fs::write(
        dir.join("a.infra"),
        "const Z: Zone = { label: \"z\", estimate: 99.9 }
const V1: Component = { label: \"v1\", estimate: 99.9, in: Z, fulfils: W }
const W: Role = { label: \"w\", needs: 1 }
const S: Service = { label: \"s\", requires: [W] }
",
    )
    .unwrap();
    let link = dir.join("checks.infra");
    std::os::unix::fs::symlink(tmp.path().join("gone.infra"), &link).unwrap();
    let path = dir.display().to_string();
    for cmd in ["check", "verify"] {
        let run = infracle(&[cmd, &path]);
        assert_eq!(run.code, 1, "{cmd}: {}{}", run.stdout, run.stderr);
        assert!(
            run.stderr
                .contains(&format!("error: cannot read {}", link.display())),
            "{cmd}: {}",
            run.stderr
        );
    }
    // A link with another extension is not a member, and is no error.
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(tmp.path().join("gone.txt"), dir.join("notes.txt")).unwrap();
    let run = infracle(&["check", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
}

/// The audit's A7: one `export interface` in a member of a model directory made the whole file
/// a library, and an unimported library is checked for syntax only, so the member's scenario
/// and checks were dropped and `verify` exited 0. A file that declares or checks anything is a
/// member whatever it exports; the libraries under the directory still are libraries.
#[test]
fn a_member_that_exports_an_interface_is_still_a_member() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("m");
    std::fs::create_dir_all(dir.join("lib")).unwrap();
    std::fs::write(dir.join("MODEL"), "").unwrap();
    std::fs::write(
        dir.join("lib/vm.infra"),
        "export interface Vm extends Component {\n  type = \"vm\"\n  estimate = 99.9\n}\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("a.infra"),
        "import { Vm } from \"./lib/vm.infra\"
const Z: Zone = { label: \"z\", estimate: 99.9 }
const V1: Vm = { label: \"v1\", in: Z, fulfils: W }
const V2: Vm = { label: \"v2\", in: Z, fulfils: W }
const W: Role = { label: \"w\", needs: 1 }
const S: Service = { label: \"s\", requires: [W] }
",
    )
    .unwrap();
    let checks = "const LoseZ: Scenario = { label: \"zone outage\", fails: [Z] }
survives(S, LoseZ)
tolerates(S, 1)
export interface Scn extends Scenario { }
";
    std::fs::write(dir.join("checks.infra"), checks).unwrap();
    let path = dir.display().to_string();
    let run = infracle(&["verify", &path]);
    assert_eq!(run.code, 1, "{}{}", run.stdout, run.stderr);
    assert!(
        run.stdout.contains("survives(S, LoseZ): unmet  [down]")
            && run
                .stdout
                .contains("tolerates(S, 1): unmet  counterexample {Z}"),
        "{}",
        run.stdout
    );
}
