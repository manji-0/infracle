//! Google Cloud firewall rules and forwarding rule targets in `infracle import terraform` and
//! `infracle drift` (docs/compromise.md, S2b), on `prototype/terraform/gsecure.tfstate.json` and
//! on edits of it: the expected file and the five verdicts of the example, what the fixture does
//! not reach (each edit's lines are those `gfw_import.py` gives), every row of the drift table,
//! and a state with both AWS and Google Cloud.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};
use std::path::PathBuf;

const SAMPLE: &str = "terraform-gcp-secure";
const URL: &str = "https://www.googleapis.com/compute/v1/projects/shop-synthetic/";
const APP_SA: &str = "shop-app@shop-synthetic.iam.gserviceaccount.com";
const REPORTS_SA: &str = "shop-reports@shop-synthetic.iam.gserviceaccount.com";

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn gsecure_state() -> Value {
    serde_json::from_str(&read(
        repo_root().join("prototype/terraform/gsecure.tfstate.json"),
    ))
    .unwrap()
}

/// The state in a temporary file named as the fixture, so that the first line of `import` is
/// the expected file's.
fn state_file(state: &Value) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gsecure.tfstate.json");
    std::fs::write(&path, serde_json::to_string_pretty(state).unwrap()).unwrap();
    let path = path.display().to_string();
    (dir, path)
}

fn import_of(state: &Value) -> String {
    let (_dir, path) = state_file(state);
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    unmarked(&path, &run.stdout)
}

fn decl_line<'a>(out: &'a str, name: &str) -> &'a str {
    out.lines()
        .find(|l| l.starts_with(&format!("const {name}:")))
        .unwrap_or_else(|| panic!("no declaration {name} in\n{out}"))
}

fn notes(out: &str) -> Vec<&str> {
    out.lines().filter(|l| l.starts_with("// note:")).collect()
}

fn resources(state: &mut Value) -> &mut Vec<Value> {
    state["values"]["root_module"]["resources"]
        .as_array_mut()
        .expect("the state has root resources")
}

/// The values of the resource at `address`. A test that edits a resource the state does not
/// have has edited nothing, so it fails here.
fn values<'a>(state: &'a mut Value, address: &str) -> &'a mut Value {
    &mut resources(state)
        .iter_mut()
        .find(|r| r["address"] == address)
        .unwrap_or_else(|| panic!("the state has no {address}"))["values"]
}

/// Sets `key` of the resource at `address` to `value`, which must change it.
fn set(state: &mut Value, address: &str, key: &str, value: Value) {
    let values = values(state, address);
    assert_ne!(values[key], value, "{address}.{key} is already {value}");
    values[key] = value;
}

fn remove_resource(state: &mut Value, address: &str) {
    let all = resources(state);
    let before = all.len();
    all.retain(|r| r["address"] != address);
    assert_eq!(all.len(), before - 1, "the state has no {address}");
}

/// Adds the resource `tf_type.name` with `values`.
fn add_resource(state: &mut Value, tf_type: &str, name: &str, values: Value) {
    resources(state).push(json!({
        "address": format!("{tf_type}.{name}"),
        "mode": "managed",
        "type": tf_type,
        "name": name,
        "values": values,
    }));
}

/// Adds an enabled ingress rule `name` that allows TCP on the network `network`, with `more`.
fn add_rule(state: &mut Value, name: &str, network: &str, more: Value) {
    let mut values = json!({
        "name": name, "network": format!("{URL}global/networks/{network}"), "direction": "INGRESS",
        "allow": [{"ports": [], "protocol": "tcp"}], "deny": [],
        "id": format!("projects/shop-synthetic/global/firewalls/{name}"),
        "self_link": format!("{URL}global/firewalls/{name}"),
    });
    for (k, v) in more.as_object().unwrap() {
        values[k] = v.clone();
    }
    add_resource(state, "google_compute_firewall", name, values);
}

const FW: &str = "google_compute_firewall.";
const GLOBAL_RULE: &str = "google_compute_global_forwarding_rule.app";
const BATCH_RULE: &str = "google_compute_forwarding_rule.batch";
const ADMIN_RULE: &str = "google_compute_forwarding_rule.admin";

fn rule(name: &str) -> String {
    format!("{FW}{name}")
}

fn drift_with(model: &str, state: &Value) -> Run {
    let (_dir, path) = state_file(state);
    infracle(&["drift", model, &path])
}

/// The lines of a drift report that are diagnostics. Without its checks, the sample's
/// `SqlDatabaseInstanceCache` is an `OrphanComponent`, which is not a finding of `drift`.
fn findings(run: &Run) -> Vec<&str> {
    run.stdout
        .lines()
        .filter(|l| {
            (l.contains(": error[") || l.contains(": warning["))
                && !l.contains("warning[OrphanComponent]")
        })
        .collect()
}

fn no_drift(run: &Run) {
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(findings(run).is_empty(), "{}", run.stdout);
    assert!(run.stdout.ends_with("\nok\n"), "{}", run.stdout);
}

/// The files of the sample in a temporary directory: `generated` as its generated half, and its
/// intent with or without the `resistsCompromise` checks.
fn model_with(generated: &str, checks: bool) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    std::fs::write(dir.path().join("generated.infra"), generated).unwrap();
    let mut intent = read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("intent.infra"),
    );
    // `BatchA` is guarded by the rule `allow_batch`; a state where it is no firewall has no
    // declaration for it.
    if !generated.contains("const FirewallAllowBatch:") {
        intent = intent.edit("guardedBy: [FirewallAllowBatch],", "");
    }
    let intent: String = intent
        .lines()
        .filter(|l| checks || !l.starts_with("resistsCompromise"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_eq!(
        intent.matches("\nresistsCompromise(").count(),
        if checks { 5 } else { 0 }
    );
    std::fs::write(dir.path().join("intent.infra"), intent).unwrap();
    let path = dir.path().display().to_string();
    (dir, path)
}

fn generated() -> String {
    read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("generated.infra"),
    )
}

// ---- the example of docs/compromise.md ------------------------------------------------------------

#[test]
fn import_of_the_gsecure_state_is_the_expected_file_and_the_generated_half_of_the_sample() {
    let run = infracle(&[
        "import",
        "terraform",
        &repo_root()
            .join("prototype/terraform/gsecure.tfstate.json")
            .display()
            .to_string(),
    ]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(
        run.stdout,
        read(repo_root().join("prototype/terraform/gsecure.expected.infra"))
    );
    assert_eq!(run.stdout, generated());
    // The sample's intent is the prototype's, under its `// expect:` line.
    let intent = read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("intent.infra"),
    );
    let (head, rest) = intent.split_once('\n').unwrap();
    assert!(head.starts_with("// expect: "));
    assert_eq!(
        rest,
        read(repo_root().join("prototype/terraform/gsecure.intent.infra"))
    );
}

#[test]
fn the_security_part_is_the_block_of_the_document() {
    let doc = read(repo_root().join("docs/compromise.md"));
    let block = doc
        .split("```ts\n")
        .find(|b| b.starts_with("const InstanceAppA: GceInstance"))
        .and_then(|b| b.split("```").next())
        .expect("docs/compromise.md has the block of S2b の例");
    let out = generated();
    let lines: Vec<&str> = block.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 25);
    for line in lines {
        assert!(out.lines().any(|l| l == line), "{line}");
    }
}

/// The five verdicts of S2b example, in the spelling of the document.
const VERDICTS: [&str; 5] = [
    "resistsCompromise(SqlDatabaseInstanceOrders, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion}",
    "resistsCompromise(InstanceReports, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion}",
    "resistsCompromise(BatchA, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion, InstanceReports}, {InstanceBastion, RegionInstanceGroupManagerBatch}",
    "resistsCompromise(InstanceMetrics, 0) from Internet: met  sets: (none)",
    "resistsCompromise(SqlDatabaseInstanceCache, 0) from Internet: unmet  sets: {}",
];

/// The `resistsCompromise` blocks of `compromise` output as one line each, the sets joined.
fn verdict_lines(stdout: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for block in stdout.split("\nresistsCompromise(").skip(1) {
        let mut lines = block.lines();
        let head = format!("resistsCompromise({}", lines.next().unwrap());
        let sets: Vec<&str> = lines
            .filter_map(|l| l.strip_prefix("    "))
            .filter(|l| l.starts_with('{'))
            .collect();
        let sets = if sets.is_empty() {
            "(none)".to_string()
        } else {
            sets.join(", ")
        };
        out.push(format!("{head}  sets: {sets}"));
    }
    out
}

#[test]
fn compromise_gives_the_five_verdicts_and_sets_of_the_example() {
    let run = infracle(&["compromise", &sample(SAMPLE)]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    assert_eq!(verdict_lines(&run.stdout), VERDICTS);
    // Each check is told that it reads no permissions, and the instances run as service accounts.
    let unread = run.stdout.matches("warning[PermissionsNotRead]").count();
    assert_eq!(unread, VERDICTS.len());
    // One other warning: the partner's range, a foothold with no firewall.
    let warnings: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| l.contains(": warning[") || l.contains(": error["))
        .filter(|l| !l.contains("[PermissionsNotRead]"))
        .collect();
    assert_eq!(warnings.len(), 1, "{}", run.stdout);
    assert!(
        warnings[0].ends_with(
            "warning[Unguarded]: `External198_51_100_0_24` has no `guardedBy`: anyone the routes carry can connect to it"
        ),
        "{}",
        warnings[0]
    );
    // `verify` gives the same verdicts.
    let run = infracle(&["verify", &sample(SAMPLE)]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    for v in VERDICTS {
        let head = v.split("  sets: ").next().unwrap();
        assert!(run.stdout.contains(&format!("{head}\n")), "{head}");
    }
}

#[test]
fn batch_a_through_the_passthrough_balancer_is_not_reached_from_the_bastion_alone() {
    // What passthrough is for (S2b example): written with keepsSource, the rule that allows the
    // app subnetwork would admit the bastion through the balancer.
    let keeps = generated().edit("passthrough: true", "keepsSource: true");
    let (_dir, path) = model_with(&keeps, true);
    let run = infracle(&["compromise", &path]);
    let lines = verdict_lines(&run.stdout);
    assert_eq!(
        lines[2],
        "resistsCompromise(BatchA, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion}"
    );
    // Without the balancer's forwardsTo (how the document computed the sets), the answer is
    // that of passthrough.
    let without = generated().edit(
        ", forwardsTo: [RegionBackendServiceBatch], passthrough: true",
        "",
    );
    let (_dir, path) = model_with(&without, true);
    let run = infracle(&["compromise", &path]);
    assert_eq!(verdict_lines(&run.stdout), VERDICTS);
}

#[test]
fn the_state_the_model_was_generated_from_has_no_drift() {
    no_drift(&infracle(&[
        "drift",
        &sample(SAMPLE),
        &repo_root()
            .join("prototype/terraform/gsecure.tfstate.json")
            .display()
            .to_string(),
    ]));
    let (_dir, path) = model_with(&generated(), false);
    no_drift(&drift_with(&path, &gsecure_state()));
}

// ---- what the fixture does not reach: each edit against the prototype ---------------------------

// ---- drift: the table of S2b drift check ------------------------------------------------------

/// A row of the table: a state edit and the findings it gives, each a code and the end of the
/// line.
type Row = (
    &'static str,
    fn(&mut Value),
    &'static [(&'static str, &'static str)],
);

const ROWS: [Row; 10] = [
    (
        "allow_ssh from 192.0.2.0/24",
        |s| set(s, &rule("allow_ssh"), "source_ranges", json!(["192.0.2.0/24"])),
        &[("DriftMismatch", "`FirewallAllowSsh` differs from the state's `google_compute_firewall.allow_ssh`: allowsAll: model true, state false")],
    ),
    (
        "allow_reports_from_app from the reports account",
        |s| set(s, &rule("allow_reports_from_app"), "source_service_accounts", json!([REPORTS_SA])),
        &[("DriftMismatch", "`FirewallAllowReportsFromApp` differs from the state's `google_compute_firewall.allow_reports_from_app`: allows: model [`google_compute_instance.app[\"a\"]`, `google_compute_instance.app[\"b\"]`], state [`google_compute_instance.reports`]")],
    ),
    (
        "bastion tagged app",
        |s| values(s, "google_compute_instance.bastion")["tags"].as_array_mut().unwrap().push(json!("app")),
        &[("DriftMismatch", "`InstanceBastion` differs from the state's `google_compute_instance.bastion`: guardedBy: model [`google_compute_firewall.allow_from_bastion`, `google_compute_firewall.allow_ssh`], state [`google_compute_firewall.allow_from_bastion`, `google_compute_firewall.allow_gfe`, `google_compute_firewall.allow_iap`, `google_compute_firewall.allow_ssh`]")],
    ),
    (
        "allow_ssh disabled",
        |s| set(s, &rule("allow_ssh"), "disabled", json!(true)),
        &[("DriftKind", "`FirewallAllowSsh` is a firewall, but the state's `google_compute_firewall.allow_ssh` makes none: a rule is a firewall when it is an enabled ingress rule that allows")],
    ),
    (
        "allow_partner removed",
        |s| remove_resource(s, &rule("allow_partner")),
        &[("DriftMissing", "`FirewallAllowPartner` writes terraform `google_compute_firewall.allow_partner`, which the state does not have")],
    ),
    (
        "the URL map without its host rule and path matcher",
        |s| {
            set(s, "google_compute_url_map.app", "host_rule", json!([]));
            set(s, "google_compute_url_map.app", "path_matcher", json!([]));
        },
        &[("DriftMismatch", "`GlobalForwardingRuleApp` differs from the state's `google_compute_global_forwarding_rule.app`: requires: model [`google_compute_backend_service.app`, `google_compute_backend_service.reports`], state [`google_compute_backend_service.app`]; forwardsTo: model [`google_compute_backend_service.app`, `google_compute_backend_service.reports`], state [`google_compute_backend_service.app`]")],
    ),
    (
        "batch to the admin backend service",
        |s| set(s, BATCH_RULE, "backend_service", json!("projects/shop-synthetic/regions/asia-northeast1/backendServices/admin")),
        &[("DriftMismatch", "`ForwardingRuleBatch` differs from the state's `google_compute_forwarding_rule.batch`: requires: model [`google_compute_region_backend_service.batch`], state [`google_compute_region_backend_service.admin`]; forwardsTo: model [`google_compute_region_backend_service.batch`], state [`google_compute_region_backend_service.admin`]")],
    ),
    (
        "an untargeted allow rule on ops",
        |s| add_rule(s, "ops_all", "ops", json!({"source_ranges": ["10.9.0.0/16"]})),
        &[
            ("DriftMismatch", "`InstanceMetrics` differs from the state's `google_compute_instance.metrics`: guardedBy: model [`google_compute_network.ops (implied deny)`], state []"),
            ("DriftUnmodeled", "`google_compute_firewall.ops_all` (google_compute_firewall) is in the state, and no declaration writes it as `terraform`"),
        ],
    ),
    (
        "a firewall policy on shop",
        |s| add_resource(s, "google_compute_network_firewall_policy_association", "p", json!({"attachment_target": format!("{URL}global/networks/shop"), "name": "p"})),
        &[
            ("DriftMismatch", "`InstanceAppA` differs from the state's `google_compute_instance.app[\"a\"]`: guardedBy: model [`google_compute_firewall.allow_from_bastion`, `google_compute_firewall.allow_gfe`, `google_compute_firewall.allow_iap`], state []"),
            ("DriftMismatch", "`InstanceAppB` differs from the state's `google_compute_instance.app[\"b\"]`: guardedBy: model [`google_compute_firewall.allow_from_bastion`, `google_compute_firewall.allow_gfe`, `google_compute_firewall.allow_iap`], state []"),
            ("DriftMismatch", "`InstanceBastion` differs from the state's `google_compute_instance.bastion`: guardedBy: model [`google_compute_firewall.allow_from_bastion`, `google_compute_firewall.allow_ssh`], state []"),
            ("DriftMismatch", "`InstanceReports` differs from the state's `google_compute_instance.reports`: guardedBy: model [`google_compute_firewall.allow_from_bastion`, `google_compute_firewall.allow_partner`, `google_compute_firewall.allow_proxy_only`, `google_compute_firewall.allow_reports_from_app`], state []"),
        ],
    ),
    (
        "an allow rule for the tag nothing",
        |s| add_rule(s, "nothing", "shop", json!({"source_ranges": ["0.0.0.0/0"], "target_tags": ["nothing"]})),
        &[("DriftUnmodeled", "`google_compute_firewall.nothing` (google_compute_firewall) is in the state, and no declaration writes it as `terraform`")],
    ),
];

/// The findings of a run as (code, the line after the code).
fn coded(run: &Run) -> Vec<(String, String)> {
    findings(run)
        .into_iter()
        .map(|l| {
            let at = l.find("error[").or_else(|| l.find("warning[")).unwrap();
            let rest = &l[at..];
            let open = rest.find('[').unwrap();
            let close = rest.find("]: ").unwrap();
            (
                rest[open + 1..close].to_string(),
                rest[close + 3..].to_string(),
            )
        })
        .collect()
}

#[test]
fn every_row_of_the_drift_table_gives_its_findings() {
    for (row, edit, want) in ROWS {
        let mut state = gsecure_state();
        edit(&mut state);
        let run = drift_with(&sample(SAMPLE), &state);
        assert_eq!(run.code, 1, "{row}\n{}", run.stdout);
        let want: Vec<(String, String)> = want
            .iter()
            .map(|(c, m)| (c.to_string(), m.to_string()))
            .collect();
        assert_eq!(coded(&run), want, "{row}");
    }
}

/// Without a `resistsCompromise`, a row gives only its removed resource, or the targets a load
/// balancer requires, which are not security.
#[test]
fn without_resists_compromise_only_a_removed_resource_or_a_required_target_is_found() {
    let (_dir, path) = model_with(&generated(), false);
    for (row, edit, want) in ROWS {
        let mut state = gsecure_state();
        edit(&mut state);
        let run = drift_with(&path, &state);
        let required: Vec<(String, String)> = want
            .iter()
            .filter_map(|(code, message)| {
                let (head, rest) = message.split_once(": ")?;
                let kept: Vec<&str> = rest
                    .split("; ")
                    .filter(|d| d.starts_with("requires: "))
                    .collect();
                (!kept.is_empty())
                    .then(|| (code.to_string(), format!("{head}: {}", kept.join("; "))))
            })
            .collect();
        if want[0].0 == "DriftMissing" {
            assert_eq!(coded(&run).len(), 1, "{row}\n{}", run.stdout);
            assert_eq!(coded(&run)[0].0, "DriftMissing", "{row}");
        } else if !required.is_empty() {
            assert_eq!(coded(&run), required, "{row}");
        } else {
            no_drift(&run);
        }
    }
}

#[test]
fn a_rule_that_is_no_firewall_is_a_kind_finding_and_is_not_compared_where_it_guards() {
    // Disabled, a deny rule, or an egress rule: each is a `DriftKind`, and the instances it
    // guarded in the model are compared without it.
    for (key, value) in [
        ("disabled", json!(true)),
        ("deny", json!([{"ports": [], "protocol": "tcp"}])),
        ("direction", json!("EGRESS")),
    ] {
        let mut state = gsecure_state();
        set(&mut state, &rule("allow_gfe"), key, value);
        let run = drift_with(&sample(SAMPLE), &state);
        assert_eq!(
            coded(&run),
            [(
                "DriftKind".to_string(),
                "`FirewallAllowGfe` is a firewall, but the state's `google_compute_firewall.allow_gfe` makes none: a rule is a firewall when it is an enabled ingress rule that allows".to_string()
            )],
            "{key}\n{}",
            run.stdout
        );
    }
    // A rule with neither allow nor deny makes no firewall either.
    let mut state = gsecure_state();
    set(&mut state, &rule("allow_gfe"), "allow", json!([]));
    let run = drift_with(&sample(SAMPLE), &state);
    assert_eq!(coded(&run).len(), 1, "{}", run.stdout);
    assert_eq!(coded(&run)[0].0, "DriftKind");
    // Without resistsCompromise, nothing is found.
    let (_dir, path) = model_with(&generated(), false);
    let mut state = gsecure_state();
    set(&mut state, &rule("allow_gfe"), "disabled", json!(true));
    no_drift(&drift_with(&path, &state));
}

#[test]
fn a_model_that_writes_the_wrong_security_is_a_mismatch() {
    for (from, to, name, difference) in [
        // A balancer that does not pass the source through.
        (
            ", passthrough: true",
            "",
            "ForwardingRuleBatch",
            "passthrough: model false, state true",
        ),
        // One that keeps it as well.
        (
            "forwardsTo: [BackendServiceApp, BackendServiceReports]",
            "forwardsTo: [BackendServiceApp, BackendServiceReports], passthrough: true",
            "GlobalForwardingRuleApp",
            "passthrough: model true, state false",
        ),
        // An implied deny by another label.
        (
            r#"label: "google_compute_network.ops (implied deny)""#,
            r#"label: "ops (implied deny)""#,
            "InstanceMetrics",
            "guardedBy: model [`ops (implied deny)`], state [`google_compute_network.ops (implied deny)`]",
        ),
        // A guard the state does not have.
        (
            "guardedBy: [FirewallAllowFromBastion, FirewallAllowSsh]",
            "guardedBy: [FirewallAllowSsh]",
            "InstanceBastion",
            "guardedBy: model [`google_compute_firewall.allow_ssh`], state [`google_compute_firewall.allow_from_bastion`, `google_compute_firewall.allow_ssh`]",
        ),
        // A source the GFE range does not give.
        (
            "allows: [GlobalForwardingRuleApp]",
            "allows: [GlobalForwardingRuleApp, ForwardingRuleAdmin]",
            "FirewallAllowGfe",
            "allows: model [`google_compute_forwarding_rule.admin`, `google_compute_global_forwarding_rule.app`], state [`google_compute_global_forwarding_rule.app`]",
        ),
    ] {
        let (_dir, path) = model_with(&generated().edit(from, to), true);
        let run = drift_with(&path, &gsecure_state());
        let found = coded(&run);
        assert_eq!(found.len(), 1, "{}", run.stdout);
        assert_eq!(found[0].0, "DriftMismatch");
        assert!(found[0].1.starts_with(&format!("`{name}` differs")), "{}", found[0].1);
        assert!(found[0].1.ends_with(difference), "{}", found[0].1);
    }
}

// ---- the order of the file ------------------------------------------------------------------------

#[test]
fn the_notes_come_in_the_order_of_the_document() {
    // Forwarding rules, rules, instances, then the rules that apply to a template; one note per
    // text; the S2b notes after the others and before `// not modeled:`.
    let mut state = gsecure_state();
    set(
        &mut state,
        GLOBAL_RULE,
        "target",
        json!(format!("{URL}global/targetHttpProxies/nope")),
    );
    values(&mut state, "google_compute_instance.bastion")["network_interface"][0]["network"] =
        json!(format!("{URL}global/networks/default"));
    let out = import_of(&state);
    let all = notes(&out);
    // T3's seven: the route, the bastion's network and its external IP, the target, the switchover and the zones of the
    // database, the managed group.
    let s2b = &all[7..];
    let starts: Vec<&str> = s2b
        .iter()
        .map(|n| n.split(':').nth(1).unwrap().trim())
        .collect();
    assert_eq!(
        starts,
        [
            "google_compute_global_forwarding_rule.app",
            "google_compute_firewall.allow_gfe",
            "google_compute_firewall.allow_gfe",
            "google_compute_firewall.allow_iap",
            "google_compute_firewall.allow_metrics",
            "google_compute_firewall.deny_blocklist",
            "google_compute_instance.bastion",
            "google_compute_network.ops",
            // What the state gives no value for, of what each machine is given (P51e).
            "google_compute_instance.app[\"a\"]",
            "google_compute_instance.app[\"b\"]",
            "google_compute_instance.bastion",
            "google_compute_instance.metrics",
            "google_compute_instance.reports",
            "google_compute_region_instance_group_manager.batch",
            // What P51c does not read of the group, who may change it, and an older template; and the balancer that
            // sends to it (P51f).
            "google_compute_region_instance_group_manager.batch",
            "google_compute_region_instance_group_manager.batch",
            "google_compute_region_instance_group_manager.batch",
            "google_compute_region_instance_group_manager.batch",
        ],
        "{out}"
    );
    // The notes come before what is not modeled, when anything is: S3c reads the service
    // accounts, which were the state's only resources not modeled.
    let last_note = out.rfind("// note:").unwrap();
    assert!(out
        .find("// not modeled:")
        .is_none_or(|first| last_note < first));
}

#[test]
fn a_network_that_two_instances_need_has_one_implied_deny_and_one_note() {
    let mut state = gsecure_state();
    let mut twin = resources(&mut state)
        .iter()
        .find(|r| r["address"] == "google_compute_instance.metrics")
        .unwrap()
        .clone();
    twin["address"] = json!("google_compute_instance.metrics2");
    twin["name"] = json!("metrics2");
    twin["values"]["name"] = json!("metrics2");
    twin["values"]["network_interface"][0]["network_ip"] = json!("10.1.0.3");
    resources(&mut state).push(twin);
    let out = import_of(&state);
    assert_eq!(
        out.matches("const NetworkOpsImpliedDeny:").count(),
        1,
        "{out}"
    );
    assert!(decl_line(&out, "InstanceMetrics2").contains("guardedBy: [NetworkOpsImpliedDeny]"));
    let denies: Vec<&str> = notes(&out)
        .into_iter()
        .filter(|n| n.contains("no rule of the state admits"))
        .collect();
    assert_eq!(denies.len(), 1, "{out}");
    assert!(denies[0].contains("admits google_compute_instance.metrics,"));
}

// ---- a state with AWS and Google Cloud ------------------------------------------------------------

#[test]
fn a_mixed_state_writes_aws_then_gcp_firewalls_then_denies_then_externals_and_s2a_notes_first() {
    let mut state = gsecure_state();
    let secure: Value = serde_json::from_str(&read(
        repo_root().join("prototype/terraform/secure.tfstate.json"),
    ))
    .unwrap();
    resources(&mut state).extend(
        secure["values"]["root_module"]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .cloned(),
    );
    // A second external, from a GCP rule, sorts before the shared one.
    set(
        &mut state,
        &rule("allow_partner"),
        "source_ranges",
        json!(["198.51.100.0/24", "192.0.2.0/24"]),
    );
    let out = import_of(&state);
    let decls: Vec<&str> = out
        .lines()
        .filter(|l| l.starts_with("const "))
        .map(|l| l.split(':').next().unwrap().trim_start_matches("const "))
        .collect();
    let from = decls.iter().position(|d| *d == "SecurityGroupAlb").unwrap();
    assert_eq!(
        &decls[from..],
        [
            "SecurityGroupAlb",
            "SecurityGroupApp",
            "SecurityGroupBastion",
            "SecurityGroupBatch",
            "SecurityGroupDb",
            "SecurityGroupReports",
            "FirewallAllowBatch",
            "FirewallAllowFromBastion",
            "FirewallAllowGfe",
            "FirewallAllowIap",
            "FirewallAllowPartner",
            "FirewallAllowProxyOnly",
            "FirewallAllowReportsFromApp",
            "FirewallAllowSsh",
            "NetworkOpsImpliedDeny",
            "External192_0_2_0_24",
            "External198_51_100_0_24",
            // The project the GCP part lives in (P47), then its service accounts as permission
            // sets (P45).
            "GcpProjectShopSynthetic",
            "ServiceAccountApp",
            "ServiceAccountReports",
        ]
    );
    // One external for the CIDR both clouds allow.
    assert_eq!(out.matches("const External198_51_100_0_24:").count(), 1);
    assert!(decl_line(&out, "SecurityGroupBatch").contains("allows: [External198_51_100_0_24]"));
    assert!(decl_line(&out, "FirewallAllowPartner")
        .contains("allows: [External192_0_2_0_24, External198_51_100_0_24]"));
    // The note of S2a, then those of S2b, then `// not modeled:`.
    let all = notes(&out);
    let s2a = all
        .iter()
        .position(|n| n.contains("aws_instance.metrics: security group"))
        .unwrap();
    let s2b = all
        .iter()
        .position(|n| n.contains("google_compute_firewall.allow_iap:"))
        .unwrap();
    assert_eq!(s2b, s2a + 1, "{all:#?}");
    assert!(all[s2b..].iter().all(|n| !n.contains("aws_")), "{all:#?}");
    // A rule of either cloud is read against its own networks only: GCP's /20 inside no AWS
    // network, AWS's 192.168.0.0/16 inside no GCP one.
    assert!(decl_line(&out, "FirewallAllowBatch").contains("allows: [SubnetworkApp]"));
    // The merged state round-trips through drift with the Google Cloud intent (the AWS half has
    // no check of its own here).
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    std::fs::write(dir.path().join("generated.infra"), &out).unwrap();
    let intent = read(repo_root().join("prototype/terraform/gsecure.intent.infra"));
    std::fs::write(dir.path().join("intent.infra"), intent).unwrap();
    let run = drift_with(&dir.path().display().to_string(), &state);
    no_drift(&run);
}

// ---- what the fixture does not reach (continued): the lines of each edit ----------------------

/// A case: an edit of the state, the lines of `gsecure.expected.infra` the output no longer has,
/// and the lines it has that the file does not. Both lists are what `gfw_import.py` gives for
/// the edited state over the output of `import` before S2b. Since P47 every line of a component
/// carries its `account`: those lines were taken from the binary and reviewed by kind of change
/// (only `account` differs from the prototype's), not computed by `gfw_import.py`.
type Case = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
);

fn apply(name: &str, s: &mut Value) {
    let bastion = "google_compute_instance.bastion";
    let url_map = "google_compute_url_map.app";
    match name {
        "instance network not in state" => {
            values(s, bastion)["network_interface"][0]["network"] =
                json!(format!("{URL}global/networks/default"));
        }
        "network with no firewall rule (ops)" => remove_resource(s, &rule("allow_metrics")),
        "policy association global" | "policy association regional" => {
            let tf_type = if name.ends_with("global") {
                "google_compute_network_firewall_policy_association"
            } else {
                "google_compute_region_network_firewall_policy_association"
            };
            add_resource(
                s,
                tf_type,
                "p",
                json!({"attachment_target": format!("{URL}global/networks/shop"), "firewall_policy": "pol", "name": "p"}),
            );
        }
        "target pool" | "target instance" => {
            set(s, BATCH_RULE, "backend_service", Value::Null);
            let target = if name == "target pool" {
                format!("{URL}regions/asia-northeast1/targetPools/pool")
            } else {
                format!("{URL}zones/asia-northeast1-a/targetInstances/ti")
            };
            set(s, BATCH_RULE, "target", json!(target));
        }
        "tcp proxy" | "ssl proxy" => {
            let (tf_type, coll, name, service) = if name == "tcp proxy" {
                (
                    "google_compute_target_tcp_proxy",
                    "targetTcpProxies",
                    "tcp",
                    "app",
                )
            } else {
                (
                    "google_compute_target_ssl_proxy",
                    "targetSslProxies",
                    "ssl",
                    "reports",
                )
            };
            add_resource(
                s,
                tf_type,
                name,
                json!({
                    "name": name, "id": format!("projects/shop-synthetic/global/{coll}/{name}"),
                    "self_link": format!("{URL}global/{coll}/{name}"),
                    "backend_service": format!("{URL}global/backendServices/{service}"),
                }),
            );
            set(
                s,
                GLOBAL_RULE,
                "target",
                json!(format!("{URL}global/{coll}/{name}")),
            );
        }
        "target missing" | "gfe with no global external lb (target missing)" => set(
            s,
            GLOBAL_RULE,
            "target",
            json!(format!("{URL}global/targetHttpProxies/nope")),
        ),
        "url map missing" => set(
            s,
            "google_compute_target_http_proxy.app",
            "url_map",
            json!(format!("{URL}global/urlMaps/nope")),
        ),
        "backend service missing (url map default)" => set(
            s,
            url_map,
            "default_service",
            json!(format!("{URL}global/backendServices/nope")),
        ),
        "backend service missing (passthrough)" => set(
            s,
            BATCH_RULE,
            "backend_service",
            json!("projects/shop-synthetic/regions/asia-northeast1/backendServices/nope"),
        ),
        "route action on a route rule" => {
            values(s, url_map)["path_matcher"][0]["route_rules"] = json!([{
                "priority": 1, "service": format!("{URL}global/backendServices/app"),
                "route_action": [{"weighted_backend_services": [{"backend_service": "x", "weight": 1}]}],
            }]);
        }
        "proxy-only subnet unused (lb internal)" => {
            set(s, ADMIN_RULE, "load_balancing_scheme", json!("INTERNAL"))
        }
        "cidr wider than proxy-only" => set(
            s,
            &rule("allow_proxy_only"),
            "source_ranges",
            json!(["10.0.0.0/16"]),
        ),
        "/32 equal to a network_ip" => set(
            s,
            &rule("allow_partner"),
            "source_ranges",
            json!(["10.0.16.2/32"]),
        ),
        "cidr inside a subnet" => set(
            s,
            &rule("allow_partner"),
            "source_ranges",
            json!(["10.0.0.0/24"]),
        ),
        "invalid cidr" => set(
            s,
            &rule("allow_partner"),
            "source_ranges",
            json!(["not-a-cidr"]),
        ),
        "source sa matches template" => set(
            s,
            "google_compute_instance_template.batch",
            "service_account",
            json!([{"email": APP_SA, "scopes": []}]),
        ),
        "two nics on two networks" => {
            values(s, "google_compute_instance.metrics")["network_interface"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "network": format!("{URL}global/networks/shop"),
                    "subnetwork": format!("{URL}regions/asia-northeast1/subnetworks/app"),
                    "network_ip": "10.0.0.9", "access_config": [], "alias_ip_range": [],
                }));
        }
        "ipv6 ::/0" => set(s, &rule("allow_partner"), "source_ranges", json!(["::/0"])),
        "ipv6 range" => set(
            s,
            &rule("allow_partner"),
            "source_ranges",
            json!(["2001:db8::/32"]),
        ),
        "iap and gfe in one rule" => set(
            s,
            &rule("allow_iap"),
            "source_ranges",
            json!(["35.235.240.0/20", "130.211.0.0/22"]),
        ),
        "deny and allow" => set(
            s,
            &rule("allow_batch"),
            "deny",
            json!([{"ports": [], "protocol": "udp"}]),
        ),
        "egress allow" => set(s, &rule("allow_batch"), "direction", json!("EGRESS")),
        "no allow no deny" => set(s, &rule("allow_batch"), "allow", json!([])),
        "source tag matches template" => set(
            s,
            &rule("allow_from_bastion"),
            "source_tags",
            json!(["bastion", "batch"]),
        ),
        "target sa of template" => {
            apply("source sa matches template", s);
            set(s, &rule("allow_batch"), "target_tags", Value::Null);
            set(
                s,
                &rule("allow_batch"),
                "target_service_accounts",
                json!([APP_SA]),
            );
        }
        "same external in two rules" => set(
            s,
            &rule("allow_batch"),
            "source_ranges",
            json!(["198.51.100.0/24"]),
        ),
        "default route action on the map" => set(
            s,
            url_map,
            "default_route_action",
            json!([{"weighted_backend_services": []}]),
        ),
        "default route action on a path matcher" => {
            values(s, url_map)["path_matcher"][0]["default_route_action"] = json!([{"x": 1}]);
        }
        "route rules only" => {
            let matcher = &mut values(s, url_map)["path_matcher"][0];
            matcher["path_rule"] = json!([]);
            matcher["route_rules"] = json!([{
                "priority": 1, "service": format!("{URL}global/backendServices/reports"), "route_action": [],
            }]);
        }
        "two backend services named app" => add_resource(
            s,
            "google_compute_region_backend_service",
            "app2",
            json!({
                "name": "app", "region": "asia-northeast1", "backend": [],
                "id": "projects/shop-synthetic/regions/asia-northeast1/backendServices/app",
                "self_link": format!("{URL}regions/asia-northeast1/backendServices/app"),
            }),
        ),
        "a reference by a name two have" => {
            apply("two backend services named app", s);
            set(s, url_map, "default_service", json!("app"));
        }
        "global rule internal managed" => set(
            s,
            GLOBAL_RULE,
            "load_balancing_scheme",
            json!("INTERNAL_MANAGED"),
        ),
        "regional rule external managed" => set(
            s,
            ADMIN_RULE,
            "load_balancing_scheme",
            json!("EXTERNAL_MANAGED"),
        ),
        "admin in another region" => set(s, ADMIN_RULE, "region", json!("us-central1")),
        "proxy-only subnet on ops" => set(
            s,
            "google_compute_subnetwork.proxy",
            "network",
            json!(format!("{URL}global/networks/ops")),
        ),
        "global rule with no scheme" => set(s, GLOBAL_RULE, "load_balancing_scheme", Value::Null),
        "global rule with a region" => set(s, GLOBAL_RULE, "region", json!("asia-northeast1")),
        "source tag of a template on another network" => add_rule(
            s,
            "ops_from_batch",
            "ops",
            json!({"source_tags": ["batch"], "target_tags": ["metrics"]}),
        ),
        "template target on another network" => add_rule(
            s,
            "ops_to_batch",
            "ops",
            json!({"source_ranges": ["10.9.0.0/16"], "target_tags": ["batch"]}),
        ),
        "cidr wider than proxy-only, nothing else" => set(
            s,
            &rule("allow_proxy_only"),
            "source_ranges",
            json!(["10.0.32.0/22"]),
        ),
        "a rule late in the state sorts first" => add_rule(
            s,
            "aaa_late",
            "shop",
            json!({"source_ranges": ["192.0.2.0/24"], "target_tags": ["app"]}),
        ),
        "two nics on one denied network" => {
            values(s, "google_compute_instance.metrics")["network_interface"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "network": format!("{URL}global/networks/ops"),
                    "subnetwork": format!("{URL}regions/asia-northeast1/subnetworks/ops"),
                    "network_ip": "10.1.0.9", "access_config": [], "alias_ip_range": [],
                }));
        }
        "global gfe and proxy on a global subnet" => {
            set(
                s,
                "google_compute_subnetwork.proxy",
                "purpose",
                json!("GLOBAL_MANAGED_PROXY"),
            );
            set(
                s,
                GLOBAL_RULE,
                "network",
                json!(format!("{URL}global/networks/shop")),
            );
        }
        "proxy-only subnet of the old purpose" => set(
            s,
            "google_compute_subnetwork.proxy",
            "purpose",
            json!("INTERNAL_HTTPS_LOAD_BALANCER"),
        ),
        "proxy-only subnet global" => set(
            s,
            "google_compute_subnetwork.proxy",
            "purpose",
            json!("GLOBAL_MANAGED_PROXY"),
        ),
        "cidr wider than a gfe range" => set(
            s,
            &rule("allow_partner"),
            "source_ranges",
            json!(["130.211.0.0/16"]),
        ),
        "cidr wider than the iap range" => set(
            s,
            &rule("allow_partner"),
            "source_ranges",
            json!(["35.235.0.0/16"]),
        ),
        "path matcher with no default service" => {
            values(s, url_map)["path_matcher"][0]["default_service"] = Value::Null;
        }
        other => panic!("no edit {other}"),
    }
}

#[test]
fn every_edit_gives_the_lines_the_prototype_gives() {
    let base = import_of(&gsecure_state());
    for (name, removed, added) in CASES {
        let mut state = gsecure_state();
        apply(name, &mut state);
        let out = import_of(&state);
        let gone: Vec<&str> = base
            .lines()
            .filter(|l| !l.is_empty() && !out.lines().any(|o| o == *l))
            .collect();
        let new: Vec<&str> = out
            .lines()
            .filter(|l| !l.is_empty() && !base.lines().any(|b| b == *l))
            .collect();
        assert_eq!(gone, *removed, "{name}: removed\n{out}");
        assert_eq!(new, *added, "{name}: added\n{out}");
    }
}

#[test]
fn every_edit_round_trips_through_drift() {
    // The state's own import, with the sample's intent and checks, has no drift from the state:
    // the generator and `drift` read the security the same way.
    // Three edits make a model `check` refuses, for what T3 writes: a role with no member, and
    // an instance attached twice to one subnetwork. `drift` stops at the model's errors, so
    // they are only seen to fail there.
    const T3_ERRORS: [&str; 3] = [
        "two backend services named app",
        "a reference by a name two have",
        "two nics on one denied network",
    ];
    for (name, _, _) in CASES {
        let mut state = gsecure_state();
        apply(name, &mut state);
        let (_dir, path) = model_with(&import_of(&state), true);
        let run = drift_with(&path, &state);
        if T3_ERRORS.contains(name) {
            assert_eq!(run.code, 1, "{name}\n{}", run.stdout);
            assert!(
                findings(&run).iter().all(|f| !f.contains("[Drift")),
                "{name}\n{}",
                run.stdout
            );
            continue;
        }
        assert_eq!(run.code, 0, "{name}\n{}", run.stdout);
        assert!(findings(&run).is_empty(), "{name}\n{}", run.stdout);
        assert!(run.stdout.ends_with("\nok\n"), "{name}\n{}", run.stdout);
    }
}

const CASES: &[Case] = &[
    ("instance network not in state", &[
        "const InstanceBastion: GceInstance = { label: \"google_compute_instance.bastion\", in: AsiaNortheast1A, attaches: [SubnetworkWeb, Internet], guardedBy: [FirewallAllowFromBastion, FirewallAllowSsh], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.bastion\" }",
        "const FirewallAllowFromBastion: Firewall = { label: \"google_compute_firewall.allow_from_bastion\", allows: [InstanceBastion], terraform: \"google_compute_firewall.allow_from_bastion\" }",
    ], &[
        "const InstanceBastion: GceInstance = { label: \"google_compute_instance.bastion\", in: AsiaNortheast1A, attaches: [SubnetworkWeb, Internet], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.bastion\" }",
        "const FirewallAllowFromBastion: Firewall = { label: \"google_compute_firewall.allow_from_bastion\", terraform: \"google_compute_firewall.allow_from_bastion\" }",
        "// note: google_compute_instance.bastion: network https://www.googleapis.com/compute/v1/projects/shop-synthetic/global/networks/default is not in the state",
        "// note: google_compute_instance.bastion: has an external IP, and its network is not in the state, so it may be on the Internet: an attacker reaches it there, and no flow uses it",
        "// note: google_compute_instance.bastion: its network is not in the state, so the firewall rules that apply are unknown; no guardedBy is written and anyone the routes carry can connect",
    ]),
    ("network with no firewall rule (ops)", &[
        "const InstanceMetrics: GceInstance = { label: \"google_compute_instance.metrics\", in: AsiaNortheast1B, attaches: [SubnetworkOps, Internet], guardedBy: [NetworkOpsImpliedDeny], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.metrics\" }",
        "const NetworkOpsImpliedDeny: Firewall = { label: \"google_compute_network.ops (implied deny)\" }",
        "// note: google_compute_firewall.allow_metrics: the rule is disabled and not enforced; it is not read",
        "// note: google_compute_network.ops: no rule of the state admits google_compute_instance.metrics, which is counted as refusing every connection; a rule made outside the state is not seen",
    ], &[
        "const InstanceMetrics: GceInstance = { label: \"google_compute_instance.metrics\", in: AsiaNortheast1B, attaches: [SubnetworkOps, Internet], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.metrics\" }",
        "// note: google_compute_instance.metrics: no firewall rule of the state is on google_compute_network.ops, so its rules are unknown; no guardedBy is written and anyone the routes carry can connect",
    ]),
    ("policy association global", &[
        "const InstanceAppA: GceInstance = { label: \"google_compute_instance.app[\\\"a\\\"]\", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"a\\\"]\" }",
        "const InstanceAppB: GceInstance = { label: \"google_compute_instance.app[\\\"b\\\"]\", in: AsiaNortheast1B, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"b\\\"]\" }",
        "const InstanceBastion: GceInstance = { label: \"google_compute_instance.bastion\", in: AsiaNortheast1A, attaches: [SubnetworkWeb, Internet], guardedBy: [FirewallAllowFromBastion, FirewallAllowSsh], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.bastion\" }",
        "const InstanceReports: GceInstance = { label: \"google_compute_instance.reports\", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowPartner, FirewallAllowProxyOnly, FirewallAllowReportsFromApp], fulfils: [BackendServiceReports, RegionBackendServiceAdmin], runsAs: [ServiceAccountReports], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.reports\" }",
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowBatch, FirewallAllowFromBastion], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
    ], &[
        "const InstanceAppA: GceInstance = { label: \"google_compute_instance.app[\\\"a\\\"]\", in: AsiaNortheast1A, attaches: [SubnetworkApp], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"a\\\"]\" }",
        "const InstanceAppB: GceInstance = { label: \"google_compute_instance.app[\\\"b\\\"]\", in: AsiaNortheast1B, attaches: [SubnetworkApp], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"b\\\"]\" }",
        "const InstanceBastion: GceInstance = { label: \"google_compute_instance.bastion\", in: AsiaNortheast1A, attaches: [SubnetworkWeb, Internet], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.bastion\" }",
        "const InstanceReports: GceInstance = { label: \"google_compute_instance.reports\", in: AsiaNortheast1A, attaches: [SubnetworkApp], fulfils: [BackendServiceReports, RegionBackendServiceAdmin], runsAs: [ServiceAccountReports], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.reports\" }",
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowBatch, FirewallAllowFromBastion, UnknownRules], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
        "const UnknownRules: Firewall = { label: \"rules that the state does not hold\", allowsAll: true }",
        "// note: google_compute_instance.app[\"a\"]: a firewall policy is associated with google_compute_network.shop and is not read; no guardedBy is written and anyone the routes carry can connect",
        "// note: google_compute_instance.app[\"b\"]: a firewall policy is associated with google_compute_network.shop and is not read; no guardedBy is written and anyone the routes carry can connect",
        "// note: google_compute_instance.bastion: a firewall policy is associated with google_compute_network.shop and is not read; no guardedBy is written and anyone the routes carry can connect",
        "// note: google_compute_instance.reports: a firewall policy is associated with google_compute_network.shop and is not read; no guardedBy is written and anyone the routes carry can connect",
        "// note: google_compute_region_instance_group_manager.batch: a firewall policy is associated with google_compute_network.shop and is not read, so its rules are unknown; anyone the routes carry is read as able to connect; an override of its guardedBy narrows it",
        "// not modeled: google_compute_network_firewall_policy_association.p (google_compute_network_firewall_policy_association)",
    ]),
    ("policy association regional", &[
        "const InstanceAppA: GceInstance = { label: \"google_compute_instance.app[\\\"a\\\"]\", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"a\\\"]\" }",
        "const InstanceAppB: GceInstance = { label: \"google_compute_instance.app[\\\"b\\\"]\", in: AsiaNortheast1B, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"b\\\"]\" }",
        "const InstanceBastion: GceInstance = { label: \"google_compute_instance.bastion\", in: AsiaNortheast1A, attaches: [SubnetworkWeb, Internet], guardedBy: [FirewallAllowFromBastion, FirewallAllowSsh], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.bastion\" }",
        "const InstanceReports: GceInstance = { label: \"google_compute_instance.reports\", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowPartner, FirewallAllowProxyOnly, FirewallAllowReportsFromApp], fulfils: [BackendServiceReports, RegionBackendServiceAdmin], runsAs: [ServiceAccountReports], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.reports\" }",
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowBatch, FirewallAllowFromBastion], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
    ], &[
        "const InstanceAppA: GceInstance = { label: \"google_compute_instance.app[\\\"a\\\"]\", in: AsiaNortheast1A, attaches: [SubnetworkApp], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"a\\\"]\" }",
        "const InstanceAppB: GceInstance = { label: \"google_compute_instance.app[\\\"b\\\"]\", in: AsiaNortheast1B, attaches: [SubnetworkApp], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"b\\\"]\" }",
        "const InstanceBastion: GceInstance = { label: \"google_compute_instance.bastion\", in: AsiaNortheast1A, attaches: [SubnetworkWeb, Internet], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.bastion\" }",
        "const InstanceReports: GceInstance = { label: \"google_compute_instance.reports\", in: AsiaNortheast1A, attaches: [SubnetworkApp], fulfils: [BackendServiceReports, RegionBackendServiceAdmin], runsAs: [ServiceAccountReports], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.reports\" }",
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowBatch, FirewallAllowFromBastion, UnknownRules], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
        "const UnknownRules: Firewall = { label: \"rules that the state does not hold\", allowsAll: true }",
        "// note: google_compute_instance.app[\"a\"]: a firewall policy is associated with google_compute_network.shop and is not read; no guardedBy is written and anyone the routes carry can connect",
        "// note: google_compute_instance.app[\"b\"]: a firewall policy is associated with google_compute_network.shop and is not read; no guardedBy is written and anyone the routes carry can connect",
        "// note: google_compute_instance.bastion: a firewall policy is associated with google_compute_network.shop and is not read; no guardedBy is written and anyone the routes carry can connect",
        "// note: google_compute_instance.reports: a firewall policy is associated with google_compute_network.shop and is not read; no guardedBy is written and anyone the routes carry can connect",
        "// note: google_compute_region_instance_group_manager.batch: a firewall policy is associated with google_compute_network.shop and is not read, so its rules are unknown; anyone the routes carry is read as able to connect; an override of its guardedBy narrows it",
        "// not modeled: google_compute_region_network_firewall_policy_association.p (google_compute_region_network_firewall_policy_association)",
    ]),
    ("target pool", &[
        "const ForwardingRuleBatch: CloudLoadBalancing = { label: \"google_compute_forwarding_rule.batch\", in: AsiaNortheast1, attaches: [SubnetworkApp], forwardsTo: [RegionBackendServiceBatch], passthrough: true, requires: [RegionBackendServiceBatch], fulfils: [ForwardingRuleBatchEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_forwarding_rule.batch\" }",
        "const ForwardingRuleBatchEntry: Role = { label: \"google_compute_forwarding_rule.batch (entry)\", needs: 1 }",
    ], &[
        "const ForwardingRuleBatch: CloudLoadBalancing = { label: \"google_compute_forwarding_rule.batch\", in: AsiaNortheast1, attaches: [SubnetworkApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_forwarding_rule.batch\" }",
        "// note: google_compute_forwarding_rule.batch: target https://www.googleapis.com/compute/v1/projects/shop-synthetic/regions/asia-northeast1/targetPools/pool is not in the state; no backend is read",
        "// note: google_compute_forwarding_rule.batch: target https://www.googleapis.com/compute/v1/projects/shop-synthetic/regions/asia-northeast1/targetPools/pool is a target pool or a target instance; it is not read",
    ]),
    ("target instance", &[
        "const ForwardingRuleBatch: CloudLoadBalancing = { label: \"google_compute_forwarding_rule.batch\", in: AsiaNortheast1, attaches: [SubnetworkApp], forwardsTo: [RegionBackendServiceBatch], passthrough: true, requires: [RegionBackendServiceBatch], fulfils: [ForwardingRuleBatchEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_forwarding_rule.batch\" }",
        "const ForwardingRuleBatchEntry: Role = { label: \"google_compute_forwarding_rule.batch (entry)\", needs: 1 }",
    ], &[
        "const ForwardingRuleBatch: CloudLoadBalancing = { label: \"google_compute_forwarding_rule.batch\", in: AsiaNortheast1, attaches: [SubnetworkApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_forwarding_rule.batch\" }",
        "// note: google_compute_forwarding_rule.batch: target https://www.googleapis.com/compute/v1/projects/shop-synthetic/zones/asia-northeast1-a/targetInstances/ti is not in the state; no backend is read",
        "// note: google_compute_forwarding_rule.batch: target https://www.googleapis.com/compute/v1/projects/shop-synthetic/zones/asia-northeast1-a/targetInstances/ti is a target pool or a target instance; it is not read",
    ]),
    ("tcp proxy", &[
        "const GlobalForwardingRuleApp: CloudLoadBalancing = { label: \"google_compute_global_forwarding_rule.app\", scope: \"global\", attaches: [Internet, SubnetworkApp], forwardsTo: [BackendServiceApp, BackendServiceReports], requires: [BackendServiceApp, BackendServiceReports], fulfils: [GlobalForwardingRuleAppEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_global_forwarding_rule.app\" }",
        "// note: google_compute_global_forwarding_rule.app: it forwards to BackendServiceApp, BackendServiceReports, and which of them a request needs is not in the state; it requires all of them, so override it to require only those a service needs",
    ], &[
        "const GlobalForwardingRuleApp: CloudLoadBalancing = { label: \"google_compute_global_forwarding_rule.app\", scope: \"global\", attaches: [Internet], forwardsTo: [BackendServiceApp], requires: [BackendServiceApp], fulfils: [GlobalForwardingRuleAppEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_global_forwarding_rule.app\" }",
        "// note: google_compute_global_forwarding_rule.app: its target is not a proxy in the state; no backend is read",
        "// not modeled: google_compute_target_tcp_proxy.tcp (google_compute_target_tcp_proxy)",
    ]),
    ("ssl proxy", &[
        "const GlobalForwardingRuleApp: CloudLoadBalancing = { label: \"google_compute_global_forwarding_rule.app\", scope: \"global\", attaches: [Internet, SubnetworkApp], forwardsTo: [BackendServiceApp, BackendServiceReports], requires: [BackendServiceApp, BackendServiceReports], fulfils: [GlobalForwardingRuleAppEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_global_forwarding_rule.app\" }",
        "// note: google_compute_global_forwarding_rule.app: it forwards to BackendServiceApp, BackendServiceReports, and which of them a request needs is not in the state; it requires all of them, so override it to require only those a service needs",
    ], &[
        "const GlobalForwardingRuleApp: CloudLoadBalancing = { label: \"google_compute_global_forwarding_rule.app\", scope: \"global\", attaches: [Internet], forwardsTo: [BackendServiceReports], requires: [BackendServiceReports], fulfils: [GlobalForwardingRuleAppEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_global_forwarding_rule.app\" }",
        "// note: google_compute_global_forwarding_rule.app: its target is not a proxy in the state; no backend is read",
        "// not modeled: google_compute_target_ssl_proxy.ssl (google_compute_target_ssl_proxy)",
    ]),
    ("target missing", &[
        "const GlobalForwardingRuleApp: CloudLoadBalancing = { label: \"google_compute_global_forwarding_rule.app\", scope: \"global\", attaches: [Internet, SubnetworkApp], forwardsTo: [BackendServiceApp, BackendServiceReports], requires: [BackendServiceApp, BackendServiceReports], fulfils: [GlobalForwardingRuleAppEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_global_forwarding_rule.app\" }",
        "const GlobalForwardingRuleAppEntry: Role = { label: \"google_compute_global_forwarding_rule.app (entry)\", needs: 1 }",
        "const FirewallAllowGfe: Firewall = { label: \"google_compute_firewall.allow_gfe\", allows: [GlobalForwardingRuleApp], terraform: \"google_compute_firewall.allow_gfe\" }",
        "// note: google_compute_global_forwarding_rule.app: it forwards to BackendServiceApp, BackendServiceReports, and which of them a request needs is not in the state; it requires all of them, so override it to require only those a service needs",
    ], &[
        "const GlobalForwardingRuleApp: CloudLoadBalancing = { label: \"google_compute_global_forwarding_rule.app\", scope: \"global\", attaches: [Internet], account: GcpProjectShopSynthetic, terraform: \"google_compute_global_forwarding_rule.app\" }",
        "const FirewallAllowGfe: Firewall = { label: \"google_compute_firewall.allow_gfe\", terraform: \"google_compute_firewall.allow_gfe\" }",
        "// note: google_compute_global_forwarding_rule.app: target https://www.googleapis.com/compute/v1/projects/shop-synthetic/global/targetHttpProxies/nope is not in the state; no backend is read",
        "// note: google_compute_global_forwarding_rule.app: target https://www.googleapis.com/compute/v1/projects/shop-synthetic/global/targetHttpProxies/nope is not in the state",
        "// note: google_compute_firewall.allow_gfe: 130.211.0.0/22 is a range of Google's front ends and health checks, and no global external load balancer is in the state; nothing is allowed, and a load balancer outside the state is not seen",
        "// note: google_compute_firewall.allow_gfe: 35.191.0.0/16 is a range of Google's front ends and health checks, and no global external load balancer is in the state; nothing is allowed, and a load balancer outside the state is not seen",
    ]),
    ("url map missing", &[
        "const GlobalForwardingRuleApp: CloudLoadBalancing = { label: \"google_compute_global_forwarding_rule.app\", scope: \"global\", attaches: [Internet, SubnetworkApp], forwardsTo: [BackendServiceApp, BackendServiceReports], requires: [BackendServiceApp, BackendServiceReports], fulfils: [GlobalForwardingRuleAppEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_global_forwarding_rule.app\" }",
        "const GlobalForwardingRuleAppEntry: Role = { label: \"google_compute_global_forwarding_rule.app (entry)\", needs: 1 }",
        "// note: google_compute_global_forwarding_rule.app: it forwards to BackendServiceApp, BackendServiceReports, and which of them a request needs is not in the state; it requires all of them, so override it to require only those a service needs",
    ], &[
        "const GlobalForwardingRuleApp: CloudLoadBalancing = { label: \"google_compute_global_forwarding_rule.app\", scope: \"global\", attaches: [Internet], account: GcpProjectShopSynthetic, terraform: \"google_compute_global_forwarding_rule.app\" }",
        "// note: google_compute_global_forwarding_rule.app: the URL map of google_compute_target_http_proxy.app is not in the state",
        "// note: google_compute_target_http_proxy.app: URL map https://www.googleapis.com/compute/v1/projects/shop-synthetic/global/urlMaps/nope is not in the state",
    ]),
    ("backend service missing (url map default)", &[
    ], &[
        "// note: google_compute_url_map.app: default_service https://www.googleapis.com/compute/v1/projects/shop-synthetic/global/backendServices/nope is not in the state",
        "// note: google_compute_global_forwarding_rule.app: backend service https://www.googleapis.com/compute/v1/projects/shop-synthetic/global/backendServices/nope is not in the state",
    ]),
    ("backend service missing (passthrough)", &[
        "const ForwardingRuleBatch: CloudLoadBalancing = { label: \"google_compute_forwarding_rule.batch\", in: AsiaNortheast1, attaches: [SubnetworkApp], forwardsTo: [RegionBackendServiceBatch], passthrough: true, requires: [RegionBackendServiceBatch], fulfils: [ForwardingRuleBatchEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_forwarding_rule.batch\" }",
        "const ForwardingRuleBatchEntry: Role = { label: \"google_compute_forwarding_rule.batch (entry)\", needs: 1 }",
    ], &[
        "const ForwardingRuleBatch: CloudLoadBalancing = { label: \"google_compute_forwarding_rule.batch\", in: AsiaNortheast1, attaches: [SubnetworkApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_forwarding_rule.batch\" }",
        "// note: google_compute_forwarding_rule.batch: backend_service projects/shop-synthetic/regions/asia-northeast1/backendServices/nope is not in the state",
        "// note: google_compute_forwarding_rule.batch: backend service projects/shop-synthetic/regions/asia-northeast1/backendServices/nope is not in the state",
    ]),
    ("route action on a route rule", &[
    ], &[
        "// note: google_compute_url_map.app: a route action's weighted backend services are not read",
    ]),
    ("gfe with no global external lb (target missing)", &[
        "const GlobalForwardingRuleApp: CloudLoadBalancing = { label: \"google_compute_global_forwarding_rule.app\", scope: \"global\", attaches: [Internet, SubnetworkApp], forwardsTo: [BackendServiceApp, BackendServiceReports], requires: [BackendServiceApp, BackendServiceReports], fulfils: [GlobalForwardingRuleAppEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_global_forwarding_rule.app\" }",
        "const GlobalForwardingRuleAppEntry: Role = { label: \"google_compute_global_forwarding_rule.app (entry)\", needs: 1 }",
        "const FirewallAllowGfe: Firewall = { label: \"google_compute_firewall.allow_gfe\", allows: [GlobalForwardingRuleApp], terraform: \"google_compute_firewall.allow_gfe\" }",
        "// note: google_compute_global_forwarding_rule.app: it forwards to BackendServiceApp, BackendServiceReports, and which of them a request needs is not in the state; it requires all of them, so override it to require only those a service needs",
    ], &[
        "const GlobalForwardingRuleApp: CloudLoadBalancing = { label: \"google_compute_global_forwarding_rule.app\", scope: \"global\", attaches: [Internet], account: GcpProjectShopSynthetic, terraform: \"google_compute_global_forwarding_rule.app\" }",
        "const FirewallAllowGfe: Firewall = { label: \"google_compute_firewall.allow_gfe\", terraform: \"google_compute_firewall.allow_gfe\" }",
        "// note: google_compute_global_forwarding_rule.app: target https://www.googleapis.com/compute/v1/projects/shop-synthetic/global/targetHttpProxies/nope is not in the state; no backend is read",
        "// note: google_compute_global_forwarding_rule.app: target https://www.googleapis.com/compute/v1/projects/shop-synthetic/global/targetHttpProxies/nope is not in the state",
        "// note: google_compute_firewall.allow_gfe: 130.211.0.0/22 is a range of Google's front ends and health checks, and no global external load balancer is in the state; nothing is allowed, and a load balancer outside the state is not seen",
        "// note: google_compute_firewall.allow_gfe: 35.191.0.0/16 is a range of Google's front ends and health checks, and no global external load balancer is in the state; nothing is allowed, and a load balancer outside the state is not seen",
    ]),
    ("proxy-only subnet unused (lb internal)", &[
        "const FirewallAllowProxyOnly: Firewall = { label: \"google_compute_firewall.allow_proxy_only\", allows: [ForwardingRuleAdmin], terraform: \"google_compute_firewall.allow_proxy_only\" }",
    ], &[
        "const FirewallAllowProxyOnly: Firewall = { label: \"google_compute_firewall.allow_proxy_only\", terraform: \"google_compute_firewall.allow_proxy_only\" }",
        "// note: google_compute_firewall.allow_proxy_only: 10.0.32.0/23 reaches the proxy-only subnet google_compute_subnetwork.proxy, and no load balancer of the state uses it; nothing is allowed for it",
    ]),
    ("cidr wider than proxy-only", &[
        "const FirewallAllowProxyOnly: Firewall = { label: \"google_compute_firewall.allow_proxy_only\", allows: [ForwardingRuleAdmin], terraform: \"google_compute_firewall.allow_proxy_only\" }",
    ], &[
        "const FirewallAllowProxyOnly: Firewall = { label: \"google_compute_firewall.allow_proxy_only\", allows: [ForwardingRuleAdmin, SubnetworkApp, SubnetworkWeb], terraform: \"google_compute_firewall.allow_proxy_only\" }",
    ]),
    ("/32 equal to a network_ip", &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allows: [External198_51_100_0_24], terraform: \"google_compute_firewall.allow_partner\" }",
        "const External198_51_100_0_24: Component = { label: \"198.51.100.0/24\", type: \"external\", scope: \"external\", attaches: [Internet], compromisable: true }",
    ], &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allows: [InstanceBastion], terraform: \"google_compute_firewall.allow_partner\" }",
    ]),
    ("cidr inside a subnet", &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allows: [External198_51_100_0_24], terraform: \"google_compute_firewall.allow_partner\" }",
        "const External198_51_100_0_24: Component = { label: \"198.51.100.0/24\", type: \"external\", scope: \"external\", attaches: [Internet], compromisable: true }",
    ], &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allows: [SubnetworkApp], terraform: \"google_compute_firewall.allow_partner\" }",
        "// note: google_compute_firewall.allow_partner: 10.0.0.0/24 is part of 10.0.0.0/20; the whole of SubnetworkApp is allowed",
    ]),
    ("invalid cidr", &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allows: [External198_51_100_0_24], terraform: \"google_compute_firewall.allow_partner\" }",
        "const External198_51_100_0_24: Component = { label: \"198.51.100.0/24\", type: \"external\", scope: \"external\", attaches: [Internet], compromisable: true }",
    ], &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allowsAll: true, terraform: \"google_compute_firewall.allow_partner\" }",
        "// note: google_compute_firewall.allow_partner: not-a-cidr is not a CIDR block; it is counted as allowing every source",
    ]),
    ("source sa matches template", &[
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowBatch, FirewallAllowFromBastion], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
        "const FirewallAllowReportsFromApp: Firewall = { label: \"google_compute_firewall.allow_reports_from_app\", allows: [InstanceAppA, InstanceAppB], terraform: \"google_compute_firewall.allow_reports_from_app\" }",
    ], &[
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowBatch, FirewallAllowFromBastion], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
        "const FirewallAllowReportsFromApp: Firewall = { label: \"google_compute_firewall.allow_reports_from_app\", allows: [InstanceAppA, InstanceAppB, RegionInstanceGroupManagerBatch], terraform: \"google_compute_firewall.allow_reports_from_app\" }",
        "// note: google_compute_region_instance_group_manager.batch: it serves google_compute_region_backend_service.batch, and it is no member of that role: a member written by hand needs the runsAs of this one, shop-app@shop-synthetic.iam.gserviceaccount.com",
    ]),
    ("two nics on two networks", &[
        "const InstanceMetrics: GceInstance = { label: \"google_compute_instance.metrics\", in: AsiaNortheast1B, attaches: [SubnetworkOps, Internet], guardedBy: [NetworkOpsImpliedDeny], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.metrics\" }",
        "const NetworkOpsImpliedDeny: Firewall = { label: \"google_compute_network.ops (implied deny)\" }",
        "// note: google_compute_network.ops: no rule of the state admits google_compute_instance.metrics, which is counted as refusing every connection; a rule made outside the state is not seen",
    ], &[
        "const InstanceMetrics: GceInstance = { label: \"google_compute_instance.metrics\", in: AsiaNortheast1B, attaches: [SubnetworkOps, SubnetworkApp, Internet], guardedBy: [FirewallAllowFromBastion], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.metrics\" }",
    ]),
    ("ipv6 ::/0", &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allows: [External198_51_100_0_24], terraform: \"google_compute_firewall.allow_partner\" }",
        "const External198_51_100_0_24: Component = { label: \"198.51.100.0/24\", type: \"external\", scope: \"external\", attaches: [Internet], compromisable: true }",
    ], &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allowsAll: true, terraform: \"google_compute_firewall.allow_partner\" }",
    ]),
    ("ipv6 range", &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allows: [External198_51_100_0_24], terraform: \"google_compute_firewall.allow_partner\" }",
        "const External198_51_100_0_24: Component = { label: \"198.51.100.0/24\", type: \"external\", scope: \"external\", attaches: [Internet], compromisable: true }",
    ], &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allows: [External2001_db8___32], terraform: \"google_compute_firewall.allow_partner\" }",
        "const External2001_db8___32: Component = { label: \"2001:db8::/32\", type: \"external\", scope: \"external\", attaches: [Internet], compromisable: true }",
    ]),
    ("iap and gfe in one rule", &[
        "const FirewallAllowIap: Firewall = { label: \"google_compute_firewall.allow_iap\", terraform: \"google_compute_firewall.allow_iap\" }",
    ], &[
        "const FirewallAllowIap: Firewall = { label: \"google_compute_firewall.allow_iap\", allows: [GlobalForwardingRuleApp], terraform: \"google_compute_firewall.allow_iap\" }",
    ]),
    ("deny and allow", &[
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowBatch, FirewallAllowFromBastion], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
        "const FirewallAllowBatch: Firewall = { label: \"google_compute_firewall.allow_batch\", allows: [SubnetworkApp], terraform: \"google_compute_firewall.allow_batch\" }",
    ], &[
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
        "// note: google_compute_firewall.allow_batch: a deny rule is not read; every allow rule is counted as if no deny rule took precedence",
    ]),
    ("egress allow", &[
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowBatch, FirewallAllowFromBastion], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
        "const FirewallAllowBatch: Firewall = { label: \"google_compute_firewall.allow_batch\", allows: [SubnetworkApp], terraform: \"google_compute_firewall.allow_batch\" }",
    ], &[
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
    ]),
    ("no allow no deny", &[
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowBatch, FirewallAllowFromBastion], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
        "const FirewallAllowBatch: Firewall = { label: \"google_compute_firewall.allow_batch\", allows: [SubnetworkApp], terraform: \"google_compute_firewall.allow_batch\" }",
    ], &[
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
    ]),
    ("source tag matches template", &[
        "const FirewallAllowFromBastion: Firewall = { label: \"google_compute_firewall.allow_from_bastion\", allows: [InstanceBastion], terraform: \"google_compute_firewall.allow_from_bastion\" }",
    ], &[
        "const FirewallAllowFromBastion: Firewall = { label: \"google_compute_firewall.allow_from_bastion\", allows: [InstanceBastion, RegionInstanceGroupManagerBatch], terraform: \"google_compute_firewall.allow_from_bastion\" }",
    ]),
    ("target sa of template", &[
        "const InstanceAppA: GceInstance = { label: \"google_compute_instance.app[\\\"a\\\"]\", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"a\\\"]\" }",
        "const InstanceAppB: GceInstance = { label: \"google_compute_instance.app[\\\"b\\\"]\", in: AsiaNortheast1B, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"b\\\"]\" }",
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowBatch, FirewallAllowFromBastion], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
        "const FirewallAllowReportsFromApp: Firewall = { label: \"google_compute_firewall.allow_reports_from_app\", allows: [InstanceAppA, InstanceAppB], terraform: \"google_compute_firewall.allow_reports_from_app\" }",
    ], &[
        "const InstanceAppA: GceInstance = { label: \"google_compute_instance.app[\\\"a\\\"]\", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowBatch, FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"a\\\"]\" }",
        "const InstanceAppB: GceInstance = { label: \"google_compute_instance.app[\\\"b\\\"]\", in: AsiaNortheast1B, attaches: [SubnetworkApp], guardedBy: [FirewallAllowBatch, FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"b\\\"]\" }",
        "const RegionInstanceGroupManagerBatch: Component = { label: \"google_compute_region_instance_group_manager.batch\", type: \"vm\", in: AsiaNortheast1, attaches: [SubnetworkApp], guardedBy: [FirewallAllowBatch, FirewallAllowFromBastion], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_region_instance_group_manager.batch\" }",
        "const FirewallAllowReportsFromApp: Firewall = { label: \"google_compute_firewall.allow_reports_from_app\", allows: [InstanceAppA, InstanceAppB, RegionInstanceGroupManagerBatch], terraform: \"google_compute_firewall.allow_reports_from_app\" }",
        "// note: google_compute_region_instance_group_manager.batch: it serves google_compute_region_backend_service.batch, and it is no member of that role: a member written by hand needs the runsAs of this one, shop-app@shop-synthetic.iam.gserviceaccount.com",
    ]),
    ("same external in two rules", &[
        "const FirewallAllowBatch: Firewall = { label: \"google_compute_firewall.allow_batch\", allows: [SubnetworkApp], terraform: \"google_compute_firewall.allow_batch\" }",
    ], &[
        "const FirewallAllowBatch: Firewall = { label: \"google_compute_firewall.allow_batch\", allows: [External198_51_100_0_24], terraform: \"google_compute_firewall.allow_batch\" }",
    ]),
    ("default route action on the map", &[
    ], &[
        "// note: google_compute_url_map.app: a route action's weighted backend services are not read",
    ]),
    ("default route action on a path matcher", &[
    ], &[
        "// note: google_compute_url_map.app: a route action's weighted backend services are not read",
    ]),
    ("route rules only", &[
    ], &[
    ]),
    ("two backend services named app", &[
    ], &[
        "const RegionBackendServiceApp2: Role = { label: \"google_compute_region_backend_service.app2\", needs: 1, terraform: \"google_compute_region_backend_service.app2\" }",
    ]),
    ("a reference by a name two have", &[
    ], &[
        "const RegionBackendServiceApp2: Role = { label: \"google_compute_region_backend_service.app2\", needs: 1, terraform: \"google_compute_region_backend_service.app2\" }",
        "// note: google_compute_url_map.app: default_service app is not in the state",
        "// note: google_compute_global_forwarding_rule.app: backend service app is not in the state",
    ]),
    ("global rule internal managed", &[
        "const GlobalForwardingRuleApp: CloudLoadBalancing = { label: \"google_compute_global_forwarding_rule.app\", scope: \"global\", attaches: [Internet, SubnetworkApp], forwardsTo: [BackendServiceApp, BackendServiceReports], requires: [BackendServiceApp, BackendServiceReports], fulfils: [GlobalForwardingRuleAppEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_global_forwarding_rule.app\" }",
        "const FirewallAllowGfe: Firewall = { label: \"google_compute_firewall.allow_gfe\", allows: [GlobalForwardingRuleApp], terraform: \"google_compute_firewall.allow_gfe\" }",
    ], &[
        "const GlobalForwardingRuleApp: CloudLoadBalancing = { label: \"google_compute_global_forwarding_rule.app\", scope: \"global\", attaches: [SubnetworkApp], forwardsTo: [BackendServiceApp, BackendServiceReports], requires: [BackendServiceApp, BackendServiceReports], fulfils: [GlobalForwardingRuleAppEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_global_forwarding_rule.app\" }",
        "const FirewallAllowGfe: Firewall = { label: \"google_compute_firewall.allow_gfe\", terraform: \"google_compute_firewall.allow_gfe\" }",
        "// note: google_compute_global_forwarding_rule.app: an internal forwarding rule that names no subnetwork",
        "// note: google_compute_firewall.allow_gfe: 130.211.0.0/22 is a range of Google's front ends and health checks, and no global external load balancer is in the state; nothing is allowed, and a load balancer outside the state is not seen",
        "// note: google_compute_firewall.allow_gfe: 35.191.0.0/16 is a range of Google's front ends and health checks, and no global external load balancer is in the state; nothing is allowed, and a load balancer outside the state is not seen",
    ]),
    ("regional rule external managed", &[
        "const ForwardingRuleAdmin: CloudLoadBalancing = { label: \"google_compute_forwarding_rule.admin\", in: AsiaNortheast1, attaches: [SubnetworkApp], forwardsTo: [RegionBackendServiceAdmin], requires: [RegionBackendServiceAdmin], fulfils: [ForwardingRuleAdminEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_forwarding_rule.admin\" }",
    ], &[
        "const ForwardingRuleAdmin: CloudLoadBalancing = { label: \"google_compute_forwarding_rule.admin\", in: AsiaNortheast1, attaches: [Internet, SubnetworkApp], forwardsTo: [RegionBackendServiceAdmin], requires: [RegionBackendServiceAdmin], fulfils: [ForwardingRuleAdminEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_forwarding_rule.admin\" }",
    ]),
    ("admin in another region", &[
        "const ForwardingRuleAdmin: CloudLoadBalancing = { label: \"google_compute_forwarding_rule.admin\", in: AsiaNortheast1, attaches: [SubnetworkApp], forwardsTo: [RegionBackendServiceAdmin], requires: [RegionBackendServiceAdmin], fulfils: [ForwardingRuleAdminEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_forwarding_rule.admin\" }",
        "const FirewallAllowProxyOnly: Firewall = { label: \"google_compute_firewall.allow_proxy_only\", allows: [ForwardingRuleAdmin], terraform: \"google_compute_firewall.allow_proxy_only\" }",
    ], &[
        "const UsCentral1: Region = { label: \"us-central1\" }",
        "const ForwardingRuleAdmin: CloudLoadBalancing = { label: \"google_compute_forwarding_rule.admin\", in: UsCentral1, attaches: [SubnetworkApp], forwardsTo: [RegionBackendServiceAdmin], requires: [RegionBackendServiceAdmin], fulfils: [ForwardingRuleAdminEntry], account: GcpProjectShopSynthetic, terraform: \"google_compute_forwarding_rule.admin\" }",
        "const FirewallAllowProxyOnly: Firewall = { label: \"google_compute_firewall.allow_proxy_only\", terraform: \"google_compute_firewall.allow_proxy_only\" }",
        "// note: google_compute_firewall.allow_proxy_only: 10.0.32.0/23 reaches the proxy-only subnet google_compute_subnetwork.proxy, and no load balancer of the state uses it; nothing is allowed for it",
    ]),
    ("proxy-only subnet on ops", &[
        "const SubnetworkProxy: Subnetwork = { label: \"google_compute_subnetwork.proxy\", in: AsiaNortheast1, partOf: NetworkShop, terraform: \"google_compute_subnetwork.proxy\" }",
        "const FirewallAllowProxyOnly: Firewall = { label: \"google_compute_firewall.allow_proxy_only\", allows: [ForwardingRuleAdmin], terraform: \"google_compute_firewall.allow_proxy_only\" }",
    ], &[
        "const SubnetworkProxy: Subnetwork = { label: \"google_compute_subnetwork.proxy\", in: AsiaNortheast1, partOf: NetworkOps, terraform: \"google_compute_subnetwork.proxy\" }",
        "const FirewallAllowProxyOnly: Firewall = { label: \"google_compute_firewall.allow_proxy_only\", terraform: \"google_compute_firewall.allow_proxy_only\" }",
        "// note: google_compute_firewall.allow_proxy_only: 10.0.32.0/23 reaches the proxy-only subnet google_compute_subnetwork.proxy, and no load balancer of the state uses it; nothing is allowed for it",
    ]),
    ("global rule with no scheme", &[
    ], &[
    ]),
    ("global rule with a region", &[
    ], &[
    ]),
    ("source tag of a template on another network", &[
        "const InstanceMetrics: GceInstance = { label: \"google_compute_instance.metrics\", in: AsiaNortheast1B, attaches: [SubnetworkOps, Internet], guardedBy: [NetworkOpsImpliedDeny], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.metrics\" }",
        "const NetworkOpsImpliedDeny: Firewall = { label: \"google_compute_network.ops (implied deny)\" }",
        "// note: google_compute_network.ops: no rule of the state admits google_compute_instance.metrics, which is counted as refusing every connection; a rule made outside the state is not seen",
    ], &[
        "const InstanceMetrics: GceInstance = { label: \"google_compute_instance.metrics\", in: AsiaNortheast1B, attaches: [SubnetworkOps, Internet], guardedBy: [FirewallOpsFromBatch], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.metrics\" }",
        "const FirewallOpsFromBatch: Firewall = { label: \"google_compute_firewall.ops_from_batch\", terraform: \"google_compute_firewall.ops_from_batch\" }",
    ]),
    ("template target on another network", &[
    ], &[
        "const FirewallOpsToBatch: Firewall = { label: \"google_compute_firewall.ops_to_batch\", allows: [External10_9_0_0_16], terraform: \"google_compute_firewall.ops_to_batch\" }",
        "const External10_9_0_0_16: Component = { label: \"10.9.0.0/16\", type: \"external\", scope: \"external\", attaches: [Internet], compromisable: true }",
    ]),
    ("cidr wider than proxy-only, nothing else", &[
    ], &[
    ]),
    ("a rule late in the state sorts first", &[
        "const InstanceAppA: GceInstance = { label: \"google_compute_instance.app[\\\"a\\\"]\", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"a\\\"]\" }",
        "const InstanceAppB: GceInstance = { label: \"google_compute_instance.app[\\\"b\\\"]\", in: AsiaNortheast1B, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"b\\\"]\" }",
    ], &[
        "const InstanceAppA: GceInstance = { label: \"google_compute_instance.app[\\\"a\\\"]\", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAaaLate, FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"a\\\"]\" }",
        "const InstanceAppB: GceInstance = { label: \"google_compute_instance.app[\\\"b\\\"]\", in: AsiaNortheast1B, attaches: [SubnetworkApp], guardedBy: [FirewallAaaLate, FirewallAllowFromBastion, FirewallAllowGfe, FirewallAllowIap], fulfils: [BackendServiceApp], runsAs: [ServiceAccountApp], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.app[\\\"b\\\"]\" }",
        "const FirewallAaaLate: Firewall = { label: \"google_compute_firewall.aaa_late\", allows: [External192_0_2_0_24], terraform: \"google_compute_firewall.aaa_late\" }",
        "const External192_0_2_0_24: Component = { label: \"192.0.2.0/24\", type: \"external\", scope: \"external\", attaches: [Internet], compromisable: true }",
    ]),
    ("two nics on one denied network", &[
        "const InstanceMetrics: GceInstance = { label: \"google_compute_instance.metrics\", in: AsiaNortheast1B, attaches: [SubnetworkOps, Internet], guardedBy: [NetworkOpsImpliedDeny], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.metrics\" }",
    ], &[
        "const InstanceMetrics: GceInstance = { label: \"google_compute_instance.metrics\", in: AsiaNortheast1B, attaches: [SubnetworkOps, SubnetworkOps, Internet], guardedBy: [NetworkOpsImpliedDeny], account: GcpProjectShopSynthetic, terraform: \"google_compute_instance.metrics\" }",
    ]),
    ("global gfe and proxy on a global subnet", &[
        "const FirewallAllowProxyOnly: Firewall = { label: \"google_compute_firewall.allow_proxy_only\", allows: [ForwardingRuleAdmin], terraform: \"google_compute_firewall.allow_proxy_only\" }",
    ], &[
        "const FirewallAllowProxyOnly: Firewall = { label: \"google_compute_firewall.allow_proxy_only\", allows: [GlobalForwardingRuleApp], terraform: \"google_compute_firewall.allow_proxy_only\" }",
    ]),
    ("proxy-only subnet of the old purpose", &[
    ], &[
    ]),
    ("proxy-only subnet global", &[
        "const FirewallAllowProxyOnly: Firewall = { label: \"google_compute_firewall.allow_proxy_only\", allows: [ForwardingRuleAdmin], terraform: \"google_compute_firewall.allow_proxy_only\" }",
    ], &[
        "const FirewallAllowProxyOnly: Firewall = { label: \"google_compute_firewall.allow_proxy_only\", terraform: \"google_compute_firewall.allow_proxy_only\" }",
        "// note: google_compute_firewall.allow_proxy_only: 10.0.32.0/23 reaches the proxy-only subnet google_compute_subnetwork.proxy, and no load balancer of the state uses it; nothing is allowed for it",
    ]),
    ("cidr wider than a gfe range", &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allows: [External198_51_100_0_24], terraform: \"google_compute_firewall.allow_partner\" }",
        "const External198_51_100_0_24: Component = { label: \"198.51.100.0/24\", type: \"external\", scope: \"external\", attaches: [Internet], compromisable: true }",
    ], &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allows: [External130_211_0_0_16], terraform: \"google_compute_firewall.allow_partner\" }",
        "const External130_211_0_0_16: Component = { label: \"130.211.0.0/16\", type: \"external\", scope: \"external\", attaches: [Internet], compromisable: true }",
    ]),
    ("cidr wider than the iap range", &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allows: [External198_51_100_0_24], terraform: \"google_compute_firewall.allow_partner\" }",
        "const External198_51_100_0_24: Component = { label: \"198.51.100.0/24\", type: \"external\", scope: \"external\", attaches: [Internet], compromisable: true }",
    ], &[
        "const FirewallAllowPartner: Firewall = { label: \"google_compute_firewall.allow_partner\", allows: [External35_235_0_0_16], terraform: \"google_compute_firewall.allow_partner\" }",
        "const External35_235_0_0_16: Component = { label: \"35.235.0.0/16\", type: \"external\", scope: \"external\", attaches: [Internet], compromisable: true }",
    ]),
    ("path matcher with no default service", &[
    ], &[
    ]),
];

/// The import of the state whose `allow_partner` rule has `sources`; its drift is none.
fn partner_with(sources: serde_json::Value) -> String {
    let mut state = gsecure_state();
    set(&mut state, &rule("allow_partner"), "source_ranges", sources);
    let out = import_of(&state);
    let (_dir, path) = model_with(&out, true);
    no_drift(&drift_with(&path, &state));
    out
}

const PARTNER: &str =
    r#"const FirewallAllowPartner: Firewall = { label: "google_compute_firewall.allow_partner", "#;
const PARTNER_END: &str = r#"terraform: "google_compute_firewall.allow_partner" }"#;

#[test]
fn a_bare_ipv4_address_is_one_host_as_in_s2a() {
    // docs/compromise.md, Points interpreted in S2b: `10.0.16.2` is `10.0.16.2/32`, the bastion.
    let bare = partner_with(json!(["10.0.16.2"]));
    let sized = partner_with(json!(["10.0.16.2/32"]));
    assert_eq!(bare, sized);
    assert!(
        decl_line(&bare, "FirewallAllowPartner").contains("allows: [InstanceBastion]"),
        "{bare}"
    );
    assert!(notes(&bare).iter().all(|n| !n.contains("not a CIDR")));
}

#[test]
fn a_bare_address_outside_the_model_is_the_external_of_its_host_length() {
    let v4 = partner_with(json!(["198.51.100.7"]));
    assert_eq!(
        decl_line(&v4, "FirewallAllowPartner"),
        format!("{PARTNER}allows: [External198_51_100_7_32], {PARTNER_END}")
    );
    assert_eq!(
        decl_line(&v4, "External198_51_100_7_32"),
        r#"const External198_51_100_7_32: Component = { label: "198.51.100.7/32", type: "external", scope: "external", attaches: [Internet], compromisable: true }"#
    );
    let v6 = partner_with(json!(["2001:db8::1"]));
    assert_eq!(
        decl_line(&v6, "FirewallAllowPartner"),
        format!("{PARTNER}allows: [External2001_db8__1_128], {PARTNER_END}")
    );
    assert_eq!(
        decl_line(&v6, "External2001_db8__1_128"),
        r#"const External2001_db8__1_128: Component = { label: "2001:db8::1/128", type: "external", scope: "external", attaches: [Internet], compromisable: true }"#
    );
    assert_eq!(v6, partner_with(json!(["2001:db8::1/128"])));
}

#[test]
fn a_bare_address_and_its_host_length_in_one_rule_are_one_external() {
    let out = partner_with(json!(["198.51.100.7", "198.51.100.7/32"]));
    assert_eq!(
        out.lines()
            .filter(|l| l.starts_with("const External198"))
            .count(),
        1,
        "{out}"
    );
    assert_eq!(out, partner_with(json!(["198.51.100.7/32"])));
}

#[test]
fn a_value_that_is_neither_a_cidr_nor_an_address_still_allows_every_source() {
    let out = partner_with(json!(["10.0.16.2.5"]));
    assert!(
        decl_line(&out, "FirewallAllowPartner").contains("allowsAll: true"),
        "{out}"
    );
    assert!(notes(&out).contains(
        &"// note: google_compute_firewall.allow_partner: 10.0.16.2.5 is not a CIDR block; it is counted as allowing every source"
    ));
}

/// The entry of a forwarding rule whose address has an index (docs/terraform.md, Entry and forwarding targets):
/// the label writes the address escaped, as every label does, and the note of a rule with two
/// backend services writes it as it is, as every note does.
#[test]
fn the_entry_of_an_indexed_rule_escapes_its_label_and_not_its_note() {
    let mut state = gsecure_state();
    let rule = state["values"]["root_module"]["resources"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|r| r["address"] == "google_compute_global_forwarding_rule.app")
        .unwrap();
    rule["address"] = json!("google_compute_global_forwarding_rule.app[\"x\"]");
    rule["index"] = json!("x");
    let out = import_of(&state);
    assert_eq!(
        decl_line(&out, "GlobalForwardingRuleAppXEntry"),
        "const GlobalForwardingRuleAppXEntry: Role = { label: \"google_compute_global_forwarding_rule.app[\\\"x\\\"] (entry)\", needs: 1 }"
    );
    assert!(
        out.lines().any(|l| l.starts_with(
            "// note: google_compute_global_forwarding_rule.app[\"x\"]: it forwards to BackendServiceApp, BackendServiceReports,"
        )),
        "{out}"
    );
}

/// A load balancer that forwards to two backend services may require only the one a service
/// needs, as the note of its entry proposes: a narrower `requires` is no difference (audit C2).
#[test]
fn a_load_balancer_may_require_fewer_targets_than_it_forwards_to() {
    let state = gsecure_state();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("generated.infra"), import_of(&state)).unwrap();
    let path = dir.path().join("intent.infra");
    std::fs::write(
        &path,
        "extends \"./generated.infra\"\n\
         const BatchA: Component = { label: \"batch\", type: \"vm\", in: AsiaNortheast1A,\n\
           attaches: [SubnetworkApp], fulfils: [RegionBackendServiceBatch] }\n\
         override GlobalForwardingRuleApp { requires: [BackendServiceApp] }\n",
    )
    .unwrap();
    no_drift(&drift_with(&path.display().to_string(), &state));
}

/// The provider says `capacity_scaler` cannot be set on an `INTERNAL` region backend service, and
/// its state may hold 0 for the field never set: such a service, or one with no scheme, keeps its
/// members. Any other scheme is drained (review of P31).
#[test]
fn capacity_scaler_drains_only_where_the_load_balancer_reads_it() {
    for (scheme, drained) in [
        (json!("INTERNAL"), false),
        (Value::Null, false),
        (json!("EXTERNAL"), true),
        (json!("INTERNAL_MANAGED"), true),
    ] {
        let mut state = gsecure_state();
        let service = values(&mut state, "google_compute_region_backend_service.admin");
        service["load_balancing_scheme"] = scheme.clone();
        service["backend"][0]["capacity_scaler"] = json!(0);
        let out = import_of(&state);
        let member = decl_line(&out, "InstanceReports").contains("RegionBackendServiceAdmin");
        assert_eq!(member, !drained, "{scheme}\n{out}");
        assert_eq!(
            notes(&out).iter().any(|n| n.contains("capacity_scaler 0")),
            drained,
            "{scheme}"
        );
    }
}
