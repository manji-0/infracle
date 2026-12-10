//! The flow of docs/terraform-flow.md: `import terraform` reading standard input, writing a file
//! with `-o` and comparing with it under `--check`, and what writing `generated.infra` again
//! does to the hand-written `intent.infra` of `samples/terraform-flow/` when the state changes.

mod common;
use common::*;
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn shop_state() -> PathBuf {
    repo_root().join("prototype/terraform/shop.tfstate.json")
}

fn shop_json() -> Value {
    serde_json::from_str(&std::fs::read_to_string(shop_state()).unwrap()).unwrap()
}

/// Runs infracle with `input` on its standard input.
fn infracle_fed(args: &[&str], input: &str) -> Run {
    let mut child = Command::new(env!("CARGO_BIN_EXE_infracle"))
        .args(args)
        .current_dir(repo_root())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("infracle runs");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    Run {
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
        code: out.status.code().unwrap(),
    }
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn s(path: &Path) -> String {
    path.display().to_string()
}

/// A copy of `samples/terraform-flow/` in a temporary directory, and the path of a state file
/// beside it.
struct Copy {
    dir: tempfile::TempDir,
}

impl Copy {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["generated.infra", "intent.infra", "priced.infra"] {
            std::fs::copy(
                repo_root().join("samples/terraform-flow").join(name),
                dir.path().join(name),
            )
            .unwrap();
        }
        Copy { dir }
    }

    fn generated(&self) -> PathBuf {
        self.dir.path().join("generated.infra")
    }

    fn intent(&self) -> String {
        s(&self.dir.path().join("intent.infra"))
    }

    fn priced(&self) -> String {
        s(&self.dir.path().join("priced.infra"))
    }

    fn state(&self, state: &Value) -> String {
        let path = self.dir.path().join("state.json");
        std::fs::write(&path, serde_json::to_string_pretty(state).unwrap()).unwrap();
        s(&path)
    }

    /// Writes `generated.infra` again from `state`, as the flow does on every change.
    fn regenerate(&self, state: &Value) -> String {
        let state = self.state(state);
        let run = infracle(&["import", "terraform", &state, "-o", &s(&self.generated())]);
        assert_eq!(run.code, 0, "{}", run.stderr);
        state
    }
}

fn resources(state: &mut Value) -> &mut Vec<Value> {
    state["values"]["root_module"]["resources"]
        .as_array_mut()
        .unwrap()
}

fn resource<'a>(state: &'a mut Value, address: &str) -> &'a mut Value {
    resources(state)
        .iter_mut()
        .find(|r| r["address"] == address)
        .unwrap_or_else(|| panic!("the state has no {address}"))
}

/// Takes out the resource at `address` and every resource whose address names it, such as the
/// target group attachment of an instance.
fn remove(state: &mut Value, address: &str) {
    let all = resources(state);
    let before = all.len();
    all.retain(|r| r["address"] != address);
    assert_eq!(all.len(), before - 1, "the state has no {address}");
}

fn subnet_id(state: &mut Value, address: &str) -> Value {
    resource(state, address)["values"]["id"].clone()
}

/// Moves `aws_instance.app[key]` into the private subnet of `zone` (`a` or `c`).
fn move_app(state: &mut Value, key: &str, zone: &str) {
    let subnet = subnet_id(state, &format!("aws_subnet.private[\"{zone}\"]"));
    let values = &mut resource(state, &format!("aws_instance.app[\"{key}\"]"))["values"];
    assert_ne!(
        values["subnet_id"], subnet,
        "app[{key}] already is in {zone}"
    );
    values["subnet_id"] = subnet;
    values["availability_zone"] = json!(format!("ap-northeast-1{zone}"));
}

// ---- the sample -------------------------------------------------------------------------------

/// The generated half of the sample is what `import` writes. Write it again with
/// `infracle import terraform prototype/terraform/shop.tfstate.json -o samples/terraform-flow/generated.infra`.
#[test]
fn the_generated_half_of_the_sample_is_what_the_state_generates() {
    let run = infracle(&[
        "import",
        "terraform",
        &s(&shop_state()),
        "-o",
        "samples/terraform-flow/generated.infra",
        "--check",
    ]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(run.stdout, "");
}

/// The file names the state file it came from, and the same state on standard input still
/// matches it: CI writes the state somewhere else than where it was generated from.
#[test]
fn check_does_not_compare_where_the_state_came_from() {
    let generated = sample("terraform-flow/generated.infra");
    assert!(read(Path::new(&generated))
        .starts_with("// generated by infracle import terraform from shop.tfstate.json\n"));
    let run = infracle_fed(
        &["import", "terraform", "-", "-o", &generated, "--check"],
        &read(&shop_state()),
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
}

#[test]
fn the_sample_checks_and_matches_the_state_with_its_override() {
    let intent = sample("terraform-flow/intent.infra");
    let check = infracle(&["check", &intent]);
    assert_eq!(check.code, 0, "{}", check.stdout);
    assert!(!check.stdout.contains("warning["), "{}", check.stdout);
    let drift = infracle(&["drift", &intent, &s(&shop_state())]);
    assert_eq!(drift.code, 0, "{}", drift.stdout);
    assert!(drift.stdout.ends_with("\nok\n"), "{}", drift.stdout);
}

// ---- import terraform: -, -o, --check -------------------------------------------------------

#[test]
fn standard_input_generates_what_the_file_does_but_the_first_line() {
    let from_file = infracle(&["import", "terraform", &s(&shop_state())]);
    let fed = infracle_fed(&["import", "terraform", "-"], &read(&shop_state()));
    assert_eq!(fed.code, 0, "{}", fed.stderr);
    let (first, rest) = fed.stdout.split_once('\n').unwrap();
    assert_eq!(
        first,
        "// generated by infracle import terraform from standard input"
    );
    assert_eq!(rest, from_file.stdout.split_once('\n').unwrap().1);
}

#[test]
fn output_writes_the_file_and_nothing_on_standard_output() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("generated.infra");
    let run = infracle(&["import", "terraform", &s(&shop_state()), "-o", &s(&file)]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(run.stdout, "");
    assert_eq!(
        read(&file),
        infracle(&["import", "terraform", &s(&shop_state())]).stdout
    );
}

#[test]
fn a_failed_import_leaves_the_file_as_it_was() {
    let copy = Copy::new();
    let before = read(&copy.generated());
    let state = copy.state(&json!({ "format_version": "1.0", "planned_values": {} }));
    let run = infracle(&["import", "terraform", &state, "-o", &s(&copy.generated())]);
    assert_eq!(run.code, 1);
    assert!(run.stderr.starts_with("error: "), "{}", run.stderr);
    assert_eq!(run.stdout, "");
    assert_eq!(read(&copy.generated()), before);
}

#[test]
fn output_never_replaces_a_file_it_did_not_write() {
    let copy = Copy::new();
    let intent = copy.intent();
    let before = read(Path::new(&intent));
    for extra in [&[][..], &["--check"][..]] {
        let mut args = vec!["import", "terraform", "-", "-o", &intent];
        args.extend(extra);
        let run = infracle_fed(&args, &read(&shop_state()));
        assert_eq!(run.code, 1, "{args:?}");
        assert!(
            run.stderr.contains("is not a file this command wrote"),
            "{}",
            run.stderr
        );
        assert_eq!(read(Path::new(&intent)), before);
    }
}

#[test]
fn check_fails_on_a_stale_or_missing_file_and_writes_nothing() {
    let copy = Copy::new();
    let mut state = shop_json();
    remove(&mut state, "aws_nat_gateway.nat[\"c\"]");
    let changed = copy.state(&state);
    let before = read(&copy.generated());
    let run = infracle(&[
        "import",
        "terraform",
        &changed,
        "-o",
        &s(&copy.generated()),
        "--check",
    ]);
    assert_eq!(run.code, 1);
    assert!(
        run.stderr.contains("is not what the state generates"),
        "{}",
        run.stderr
    );
    assert_eq!(read(&copy.generated()), before);

    let missing = copy.dir.path().join("none.infra");
    let run = infracle(&[
        "import",
        "terraform",
        &changed,
        "-o",
        &s(&missing),
        "--check",
    ]);
    assert_eq!(run.code, 1);
    assert!(run.stderr.contains("does not exist"), "{}", run.stderr);
    assert!(!missing.exists());
}

/// A failed `import terraform <state> > <file>` leaves the file empty; `-o` writes over it.
#[test]
fn output_writes_over_an_empty_file() {
    let copy = Copy::new();
    std::fs::write(copy.generated(), "").unwrap();
    copy.regenerate(&shop_json());
    assert!(read(&copy.generated()).starts_with(GENERATED));
}

#[test]
fn check_needs_an_output_file() {
    let run = infracle(&["import", "terraform", &s(&shop_state()), "--check"]);
    assert_eq!(run.code, 1);
    assert_eq!(run.stdout, "");
}

#[test]
fn drift_reads_standard_input_and_names_it() {
    let mut state = shop_json();
    let mut extra = resource(&mut state, "aws_instance.app[\"c\"]").clone();
    extra["address"] = json!("aws_instance.app[\"d\"]");
    extra["index"] = json!("d");
    resources(&mut state).push(extra);
    let run = infracle_fed(
        &["drift", &sample("terraform-flow/intent.infra"), "-"],
        &state.to_string(),
    );
    assert_eq!(run.code, 1);
    assert!(
        run.stdout
            .contains("standard input: warning[DriftUnmodeled]: `aws_instance.app[\"d\"]`"),
        "{}",
        run.stdout
    );
}

// ---- writing generated.infra again: the table of the document ---------------------------------

#[test]
fn a_new_resource_is_written_and_the_intent_is_kept() {
    let copy = Copy::new();
    let mut state = shop_json();
    let mut extra = resource(&mut state, "aws_instance.app[\"c\"]").clone();
    extra["address"] = json!("aws_instance.app[\"d\"]");
    extra["index"] = json!("d");
    resources(&mut state).push(extra);
    let state = copy.regenerate(&state);
    assert!(read(&copy.generated()).contains("const InstanceAppD: Ec2Instance"));
    let drift = infracle(&["drift", &copy.intent(), &state]);
    assert_eq!(drift.code, 0, "{}", drift.stdout);
    let verify = infracle(&["verify", &copy.intent()]);
    assert!(
        verify.stdout.contains("survives(UserIn, LoseAz1): met"),
        "{}",
        verify.stdout
    );
}

#[test]
fn a_change_to_a_resource_nobody_overrides_is_taken_up() {
    let copy = Copy::new();
    let mut state = shop_json();
    move_app(&mut state, "c", "a");
    let stale = infracle(&["drift", &copy.intent(), &copy.state(&state)]);
    assert_eq!(stale.code, 1, "drift sees the stale generated file");
    let state = copy.regenerate(&state);
    let drift = infracle(&["drift", &copy.intent(), &state]);
    assert_eq!(drift.code, 0, "{}", drift.stdout);
}

const FIELD_OVERRIDE: &str = "override InstanceAppA { estimate: 99.9 }";

/// The field override of `InstanceAppA` in `priced.infra`, which writes a price only.
const PRICE_OVERRIDE: &str = "override InstanceAppA { monthlyCost: 140 }";

/// The `override const` that replaces `InstanceAppA` whole, as it was before the instance moved.
const STALE_REPLACEMENT: &str = "override const InstanceAppA: Ec2Instance = { label: \"app (1a)\", in: ApNortheast1a,\n  attaches: [SubnetPrivateA], fulfils: [LbTargetGroupApp], estimate: 99.9,\n  terraform: \"aws_instance.app[\\\"a\\\"]\" }";

impl Copy {
    /// Writes `replacement` in place of the field override of `InstanceAppA` in `intent.infra`.
    fn rewrite_override(&self, replacement: &str) {
        self.rewrite("intent.infra", FIELD_OVERRIDE, replacement);
    }

    fn rewrite(&self, name: &str, old: &str, new: &str) {
        let path = self.dir.path().join(name);
        let text = read(&path);
        assert!(text.contains(old), "{name} has no {old}");
        std::fs::write(path, text.replace(old, new)).unwrap();
    }

    /// `path:line:column` of the first `needle` in the file `name`, the place a diagnostic at it
    /// starts with.
    fn place(&self, name: &str, needle: &str) -> String {
        let path = self.dir.path().join(name);
        let text = read(&path);
        let at = text
            .find(needle)
            .unwrap_or_else(|| panic!("{name} has no {needle}"));
        let line = text[..at].matches('\n').count() + 1;
        let column = at - text[..at].rfind('\n').map_or(0, |i| i + 1) + 1;
        format!("{}:{line}:{column}: ", s(&path))
    }
}

/// The first `DriftMismatch` line of `drift`, which is expected to name `InstanceAppA`.
fn mismatch(drift: &Run) -> &str {
    let line = drift
        .stdout
        .lines()
        .find(|l| l.contains("error[DriftMismatch]"))
        .unwrap_or_else(|| panic!("{}", drift.stdout));
    assert!(line.contains("`InstanceAppA`"), "{line}");
    assert!(line.contains("state [`ap-northeast-1c`]"), "{line}");
    line
}

/// The field override writes one field, so a change to another one is taken up like any change
/// to a resource nobody overrides.
#[test]
fn a_change_to_a_field_an_override_does_not_write_is_taken_up() {
    let copy = Copy::new();
    let mut state = shop_json();
    move_app(&mut state, "a", "c");
    let state = copy.regenerate(&state);
    let drift = infracle(&["drift", &copy.intent(), &state]);
    assert_eq!(drift.code, 0, "{}", drift.stdout);
    let check = infracle(&["check", &copy.intent()]);
    assert_eq!(check.code, 0, "{}", check.stdout);
}

/// A field override that writes a field the state also holds pins it, and the difference is the
/// override's to fix: reported at the name after `override`.
#[test]
fn a_field_override_that_disagrees_with_the_state_is_reported_at_its_name() {
    let copy = Copy::new();
    copy.rewrite_override("override InstanceAppA { in: ApNortheast1a, estimate: 99.9 }");
    let drift = infracle(&["drift", &copy.intent(), &s(&shop_state())]);
    assert_eq!(
        drift.code, 0,
        "pinned to what the state says: {}",
        drift.stdout
    );
    let mut state = shop_json();
    move_app(&mut state, "a", "c");
    let state = copy.regenerate(&state);
    let drift = infracle(&["drift", &copy.intent(), &state]);
    assert_eq!(drift.code, 1);
    let line = mismatch(&drift);
    // The name after `override` on line 11 of the intent, not the declaration in `generated.infra`.
    assert!(
        line.starts_with(&format!("{}:11:10: ", copy.intent())),
        "{line}"
    );
}

/// What `override const` does with the same change: it keeps the body it restated.
#[test]
fn a_change_to_a_resource_replaced_whole_is_reported_at_the_override() {
    let copy = Copy::new();
    copy.rewrite_override(STALE_REPLACEMENT);
    let mut state = shop_json();
    move_app(&mut state, "a", "c");
    let state = copy.regenerate(&state);
    let drift = infracle(&["drift", &copy.intent(), &state]);
    assert_eq!(drift.code, 1);
    let line = mismatch(&drift);
    assert!(line.starts_with(&format!("{}:", copy.intent())), "{line}");
}

/// A field override moves where a difference is reported only if it writes a field `drift`
/// compares. The price that `priced.infra` adds on top of the intent's pin leaves the difference
/// with the pin.
#[test]
fn a_price_on_top_of_a_pin_leaves_the_difference_at_the_pin() {
    let copy = Copy::new();
    copy.rewrite_override("override InstanceAppA { in: ApNortheast1a, estimate: 99.9 }");
    let mut state = shop_json();
    move_app(&mut state, "a", "c");
    let state = copy.regenerate(&state);
    let drift = infracle(&["drift", &copy.priced(), &state]);
    assert_eq!(drift.code, 1);
    let line = mismatch(&drift);
    let pin = copy.place("intent.infra", "InstanceAppA {");
    assert!(line.starts_with(&pin), "{line}, expected at {pin}");
}

/// The same with an `override const` in the intent: the difference stays at its name.
#[test]
fn a_price_on_top_of_a_stale_replacement_leaves_the_difference_at_the_replacement() {
    let copy = Copy::new();
    copy.rewrite_override(STALE_REPLACEMENT);
    let mut state = shop_json();
    move_app(&mut state, "a", "c");
    let state = copy.regenerate(&state);
    let drift = infracle(&["drift", &copy.priced(), &state]);
    assert_eq!(drift.code, 1);
    let line = mismatch(&drift);
    let replacement = copy.place("intent.infra", "InstanceAppA:");
    assert!(
        line.starts_with(&replacement),
        "{line}, expected at {replacement}"
    );
}

/// Overrides that write figures only take no difference over: with the generated file not yet
/// written again, the stale declaration in it is where the difference is.
#[test]
fn figures_on_a_stale_generated_declaration_leave_the_difference_there() {
    let copy = Copy::new();
    let mut state = shop_json();
    move_app(&mut state, "a", "c");
    let drift = infracle(&["drift", &copy.priced(), &copy.state(&state)]);
    assert_eq!(drift.code, 1);
    let line = mismatch(&drift);
    let generated = copy.place("generated.infra", "InstanceAppA:");
    assert!(
        line.starts_with(&generated),
        "{line}, expected at {generated}"
    );
}

/// A pin written in the last file of the chain is reported there.
#[test]
fn a_pin_in_the_last_file_is_reported_there() {
    let copy = Copy::new();
    copy.rewrite(
        "priced.infra",
        PRICE_OVERRIDE,
        "override InstanceAppA { in: ApNortheast1a, monthlyCost: 140 }",
    );
    let mut state = shop_json();
    move_app(&mut state, "a", "c");
    let state = copy.regenerate(&state);
    let drift = infracle(&["drift", &copy.priced(), &state]);
    assert_eq!(drift.code, 1);
    let line = mismatch(&drift);
    let pin = copy.place("priced.infra", "InstanceAppA {");
    assert!(line.starts_with(&pin), "{line}, expected at {pin}");
}

#[test]
fn an_overridden_resource_that_goes_away_is_reported_at_the_override() {
    let copy = Copy::new();
    let mut state = shop_json();
    remove(&mut state, "aws_instance.app[\"a\"]");
    remove(&mut state, "aws_lb_target_group_attachment.app[\"a\"]");
    copy.regenerate(&state);
    let check = infracle(&["check", &copy.intent()]);
    assert_eq!(check.code, 1);
    assert!(
        check.stdout.contains(&format!(
            "{}:11:10: error[NotInBase]: the base model declares no `InstanceAppA`",
            copy.intent()
        )),
        "{}",
        check.stdout
    );
}

#[test]
fn a_resource_the_intent_refers_to_that_goes_away_is_reported_in_the_intent() {
    let copy = Copy::new();
    let mut state = shop_json();
    for address in ["aws_lb.alb", "aws_lb_listener.http"] {
        remove(&mut state, address);
    }
    copy.regenerate(&state);
    let check = infracle(&["check", &copy.intent()]);
    assert_eq!(check.code, 1);
    let line = check
        .stdout
        .lines()
        .find(|l| l.contains("error[") && l.contains("LbAlb"))
        .unwrap_or_else(|| panic!("{}", check.stdout));
    assert!(line.starts_with(&format!("{}:", copy.intent())), "{line}");
}

/// The file is renamed into place from a temporary file, which is readable by its owner only.
/// The file keeps the permissions it had, and a new one gets the usual ones.
#[cfg(unix)]
#[test]
fn output_keeps_the_permissions_of_the_file() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let copy = Copy::new();
    std::fs::set_permissions(copy.generated(), std::fs::Permissions::from_mode(0o640)).unwrap();
    copy.regenerate(&shop_json());
    assert_eq!(mode(&copy.generated()), 0o640);

    let new = copy.dir.path().join("new.infra");
    let run = infracle(&["import", "terraform", &s(&shop_state()), "-o", &s(&new)]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_ne!(mode(&new) & 0o044, 0, "{:o}", mode(&new));
}

/// The last row of the table: a generated declaration the intent deletes leaves its resource
/// written by no declaration, which `drift` reports whatever the state does.
#[test]
fn a_deleted_generated_declaration_keeps_drift_failing() {
    let copy = Copy::new();
    let intent = copy.intent();
    let text = read(Path::new(&intent));
    std::fs::write(&intent, format!("{text}\ndelete InstanceAppC\n")).unwrap();
    let check = infracle(&["check", &intent]);
    assert_eq!(check.code, 0, "{}", check.stdout);
    let state = copy.regenerate(&shop_json());
    let drift = infracle(&["drift", &intent, &state]);
    assert_eq!(drift.code, 1);
    assert!(
        drift
            .stdout
            .contains("warning[DriftUnmodeled]: `aws_instance.app[\"c\"]`"),
        "{}",
        drift.stdout
    );
}

// ---- names kept across regenerations (audit C1) ------------------------------------------------

/// A copy of `aws_instance.app["c"]` at `address`, with an id of its own.
fn app_copy(state: &mut Value, address: &str, index: Option<&str>) -> Value {
    let mut extra = resource(state, "aws_instance.app[\"c\"]").clone();
    extra["address"] = json!(address);
    match index {
        Some(key) => extra["index"] = json!(key),
        None => {
            extra.as_object_mut().unwrap().remove("index");
        }
    }
    let name = address
        .rsplit('.')
        .next()
        .unwrap()
        .split('[')
        .next()
        .unwrap();
    extra["name"] = json!(name);
    extra["values"]["id"] = json!(format!("i-{}", address.len()));
    extra
}

/// The declaration line of `name` in a generated file.
fn line_of<'t>(text: &'t str, name: &str) -> &'t str {
    let head = format!("const {name}: ");
    text.lines()
        .find(|l| l.starts_with(&head))
        .unwrap_or_else(|| panic!("no {name} in\n{text}"))
}

/// `aws_instance.app_a` makes the same name as `aws_instance.app["a"]` and comes first in the
/// state. Written fresh, it would take `InstanceAppA`, and the override in `intent.infra` would
/// move to it; written over the file, the name stays with the resource it was given to.
#[test]
fn a_new_resource_never_takes_the_name_of_one_the_file_has() {
    let copy = Copy::new();
    let mut state = shop_json();
    let extra = app_copy(&mut state, "aws_instance.app_a", None);
    resources(&mut state).insert(0, extra);
    let fresh = infracle(&["import", "terraform", &copy.state(&state)]);
    assert!(
        line_of(&fresh.stdout, "InstanceAppA").contains("\"aws_instance.app_a\""),
        "the case needs a state whose new resource takes the name when written fresh"
    );
    let state = copy.regenerate(&state);
    let text = read(&copy.generated());
    assert!(line_of(&text, "InstanceAppA").contains("terraform: \"aws_instance.app[\\\"a\\\"]\""));
    assert!(line_of(&text, "InstanceAppA2").contains("terraform: \"aws_instance.app_a\""));
    let drift = infracle(&["drift", &copy.intent(), &state]);
    assert_eq!(drift.code, 0, "{}", drift.stdout);
    let check = infracle(&[
        "import",
        "terraform",
        &state,
        "--check",
        "-o",
        &s(&copy.generated()),
    ]);
    assert_eq!(check.code, 0, "{}", check.stderr);
}

/// The instances of a module with `for_each`. A file written before names had module keys
/// (F1 of the audit) calls `module.app["b"]` `AppInstanceWeb` and `module.app["c"]`
/// `AppInstanceWeb2`; a new key that sorts first takes neither, and gets a name with its key.
#[test]
fn a_new_module_instance_keeps_the_names_of_the_others() {
    let copy = Copy::new();
    let mut state = shop_json();
    let module = |state: &mut Value, keys: &[&str]| {
        let children: Vec<Value> = keys
            .iter()
            .map(|k| {
                let at = format!("module.app[\"{k}\"]");
                json!({"address": at, "resources": [app_copy(state, &format!("{at}.aws_instance.web"), None)]})
            })
            .collect();
        state["values"]["root_module"]["child_modules"] = json!(children);
    };
    module(&mut state, &["b", "c"]);
    copy.regenerate(&state);
    let keyed = read(&copy.generated());
    assert!(line_of(&keyed, "AppBInstanceWeb").contains("module.app[\\\"b\\\"]"));
    let unkeyed = keyed
        .replace("AppBInstanceWeb", "AppInstanceWeb")
        .replace("AppCInstanceWeb", "AppInstanceWeb2");
    std::fs::write(copy.generated(), &unkeyed).unwrap();
    module(&mut state, &["a", "b", "c"]);
    copy.regenerate(&state);
    let after = read(&copy.generated());
    for l in unkeyed.lines().filter(|l| l.contains("module.app")) {
        assert!(after.contains(l), "{l} is gone from\n{after}");
    }
    assert!(line_of(&after, "AppAInstanceWeb").contains("module.app[\\\"a\\\"]"));
}

/// A resource whose address changes in one apply, as `moved` does: its name is not given to the
/// new address, so the override that named it reports `NotInBase` and moves nowhere.
#[test]
fn the_name_of_a_resource_gone_is_not_given_to_another() {
    let copy = Copy::new();
    let mut state = shop_json();
    let moved = app_copy(&mut state, "aws_instance.app_a", None);
    let old = resource(&mut state, "aws_instance.app[\"a\"]");
    let mut moved_whole = old.clone();
    moved_whole["address"] = moved["address"].clone();
    moved_whole["name"] = moved["name"].clone();
    moved_whole.as_object_mut().unwrap().remove("index");
    remove(&mut state, "aws_instance.app[\"a\"]");
    resources(&mut state).push(moved_whole);
    copy.regenerate(&state);
    let text = read(&copy.generated());
    assert!(!text.contains("const InstanceAppA:"), "{text}");
    let check = infracle(&["check", &copy.intent()]);
    assert_ne!(check.code, 0);
    assert!(check.stdout.contains("NotInBase"), "{}", check.stdout);
}
