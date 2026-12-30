//! AWS security groups and load balancer targets in `infracle import terraform` and
//! `infracle drift` (docs/compromise.md, S2a), on `prototype/terraform/secure.tfstate.json` and
//! on edits of it: every source rule, every case of `guardedBy`, the targets of listeners and
//! listener rules, `keepsSource`, the order of the file, and every row of the drift table.

mod common;
use common::unmarked::{plain, unmarked};
use common::*;
use serde_json::{json, Value};
use std::path::PathBuf;

const SAMPLE: &str = "terraform-secure";

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn secure_state_path() -> PathBuf {
    repo_root().join("prototype/terraform/secure.tfstate.json")
}

fn secure_state() -> Value {
    serde_json::from_str(&read(secure_state_path())).unwrap()
}

fn state_file(state: &Value) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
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

/// The text of one field of a declaration line: `allows: [A, B]`, `keepsSource: true`.
fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let at = line.find(&format!(", {name}: "))? + 2;
    let rest = &line[at..];
    let end = if rest[name.len() + 2..].starts_with('[') {
        rest.find(']').unwrap() + 1
    } else {
        rest.find(", ").unwrap_or(rest.len() - 2)
    };
    Some(&rest[..end])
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

/// Applies `edit` to the values of the resource at `address`, which must change them.
fn edit_values(state: &mut Value, address: &str, edit: impl FnOnce(&mut Value)) {
    let values = values(state, address);
    let before = values.clone();
    edit(values);
    assert_ne!(*values, before, "the edit of {address} changed nothing");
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

/// An inline `ingress` block with the given sources.
fn ingress(cidrs: &[&str], v6: &[&str], groups: &[&str], itself: bool, prefix: &[&str]) -> Value {
    json!({
        "cidr_blocks": cidrs, "ipv6_cidr_blocks": v6, "security_groups": groups, "self": itself,
        "prefix_list_ids": prefix, "from_port": 0, "to_port": 0, "protocol": "-1",
        "description": "",
    })
}

/// The secure state with a group `aws_security_group.probe` (`sg-probe`) that guards nothing,
/// whose inline rules are `inline`, and the rule resources `rules`, each `(type, values)`
/// without `security_group_id`, which is the probe's.
fn probe_state(inline: Vec<Value>, rules: Vec<(&str, Value)>) -> Value {
    let mut state = secure_state();
    add_resource(
        &mut state,
        "aws_security_group",
        "probe",
        json!({"id": "sg-probe", "arn": "arn:probe", "ingress": inline}),
    );
    for (i, (tf_type, mut values)) in rules.into_iter().enumerate() {
        values["security_group_id"] = json!("sg-probe");
        values["id"] = json!(format!("rule-{i}"));
        add_resource(&mut state, tf_type, &format!("probe_{i}"), values);
    }
    state
}

/// The declaration of the probe group, and the notes, for an inline rule `rule`.
fn probe_inline(rule: Value) -> (String, Vec<String>) {
    let out = import_of(&probe_state(vec![rule], vec![]));
    probe_of(&out)
}

fn probe_of(out: &str) -> (String, Vec<String>) {
    (
        decl_line(out, "SecurityGroupProbe").to_string(),
        notes(out)
            .into_iter()
            .filter(|n| n.contains("aws_security_group.probe"))
            .map(String::from)
            .collect(),
    )
}

const PROBE: &str = r#"const SecurityGroupProbe: Firewall = { label: "aws_security_group.probe", "#;

fn probe_line(body: &str) -> String {
    format!(r#"{PROBE}{body}terraform: "aws_security_group.probe" }}"#)
}

fn drift_with(model: &str, state: &Value) -> Run {
    let (_dir, path) = state_file(state);
    infracle(&["drift", model, &path])
}

/// The lines of a drift report that are diagnostics.
fn findings(run: &Run) -> Vec<&str> {
    run.stdout
        .lines()
        .filter(|l| {
            (l.contains(": error[") || l.contains(": warning["))
                && !l.contains("warning[OrphanComponent]")
        })
        .collect()
}

/// The one finding of a drift run, which must have `code` and name `name`.
fn one_finding(run: &Run, code: &str, name: &str) -> String {
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains(&format!("[{code}]")) && found[0].contains(&format!("`{name}`")),
        "{}",
        found[0]
    );
    found[0].to_string()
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
    let intent = read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("intent.infra"),
    );
    let intent: String = intent
        .lines()
        .filter(|l| checks || !l.starts_with("resistsCompromise"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_eq!(
        intent.matches("\nresistsCompromise(").count(),
        if checks { 3 } else { 0 }
    );
    std::fs::write(dir.path().join("intent.infra"), intent).unwrap();
    let path = dir.path().display().to_string();
    (dir, path)
}

/// A state's own import, with the sample's checks, has no drift from the state: the generator
/// and `drift` read the security the same way.
fn round_trip(state: &Value) {
    let (_dir, path) = model_with(&import_of(state), true);
    no_drift(&drift_with(&path, state));
}

// ---- the example of docs/compromise.md ------------------------------------------------------------

#[test]
fn import_of_the_secure_state_is_the_expected_file_and_the_generated_half_of_the_sample() {
    let run = infracle(&[
        "import",
        "terraform",
        &secure_state_path().display().to_string(),
    ]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(
        run.stdout,
        read(repo_root().join("prototype/terraform/secure.expected.infra"))
    );
    assert_eq!(
        run.stdout,
        read(
            repo_root()
                .join("samples")
                .join(SAMPLE)
                .join("generated.infra")
        )
    );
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
        read(repo_root().join("prototype/terraform/secure.intent.infra"))
    );
}

#[test]
fn the_security_part_is_the_block_of_the_document() {
    let doc = read(repo_root().join("docs/compromise.md"));
    let block = doc
        .split("```ts\n")
        .find(|b| b.starts_with("const LbAlb: Component"))
        .and_then(|b| b.split("```").next())
        .expect("docs/compromise.md has the block of S2a の例");
    let out = read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("generated.infra"),
    );
    for line in block.lines().filter(|l| !l.is_empty()) {
        assert!(out.lines().any(|l| l == line), "{line}");
    }
}

/// The three verdicts of S2a example, in the spelling of tests/compromise.rs's oracle.
const VERDICTS: [&str; 3] = [
    "resistsCompromise(DbInstanceOrders, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppC}, {External198_51_100_0_24, InstanceBatch, InstanceReports}",
    "resistsCompromise(DbInstanceOrders, 1) from Cidr192_168_0_0_16: not decided (the origin reaches no component)",
    "resistsCompromise(InstanceBatch, 1) from Internet: unmet  sets: {External198_51_100_0_24}",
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
        if head.contains(": not decided (") {
            out.push(head);
        } else {
            let sets = if sets.is_empty() {
                "none".to_string()
            } else {
                sets.join(", ")
            };
            out.push(format!("{head}  sets: {sets}"));
        }
    }
    out
}

#[test]
fn the_sample_gives_the_three_verdicts_of_the_document() {
    let doc = read(repo_root().join("docs/compromise.md"));
    for line in VERDICTS {
        assert!(doc.lines().any(|l| l == line), "the doc has {line}");
    }
    let run = infracle(&["compromise", &sample(SAMPLE)]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    assert_eq!(verdict_lines(&run.stdout), VERDICTS, "{}", run.stdout);
    // The warnings the document names: two `Unguarded`, and the metrics' `OrphanComponent`.
    let mut warnings: Vec<&str> = run
        .stdout
        .lines()
        .filter_map(|l| l.split_once(": warning[").map(|(_, w)| w))
        .collect();
    warnings.sort_unstable();
    assert_eq!(
        warnings,
        [
            "OrphanComponent]: component `InstanceMetrics` fulfils no role",
            "Unguarded]: `External198_51_100_0_24` has no `guardedBy`: anyone the routes carry can connect to it",
            "Unguarded]: `InstanceMetrics` has no `guardedBy`: anyone the routes carry can connect to it",
        ]
    );
    // Without `keepsSource`, the partner's way through the NLB is gone, and batch is safe.
    let generated = read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("generated.infra"),
    )
    .edit(", keepsSource: true", "");
    let (_dir, path) = model_with(&generated, true);
    let run = infracle(&["compromise", &path]);
    let lines = verdict_lines(&run.stdout);
    assert_eq!(
        lines[0],
        "resistsCompromise(DbInstanceOrders, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppC}"
    );
    assert_eq!(
        lines[2],
        "resistsCompromise(InstanceBatch, 1) from Internet: met  sets: none"
    );
}

// ---- the source rules -------------------------------------------------------------------------

#[test]
fn zero_prefixes_allow_every_source_and_write_no_allows() {
    for (v4, v6) in [
        (&["0.0.0.0/0"][..], &[][..]),
        (&[][..], &["::/0"][..]),
        (&["0.0.0.0/0", "10.0.0.0/16"][..], &[][..]),
    ] {
        let (line, notes) = probe_inline(ingress(v4, v6, &["security_group-app"], true, &[]));
        assert_eq!(line, probe_line("allowsAll: true, "), "{v4:?} {v6:?}");
        assert!(notes.is_empty(), "{notes:?}");
    }
    // In the rule resources too.
    let out = import_of(&probe_state(
        vec![],
        vec![(
            "aws_vpc_security_group_ingress_rule",
            json!({"cidr_ipv6": "::/0"}),
        )],
    ));
    assert_eq!(probe_of(&out).0, probe_line("allowsAll: true, "));
}

#[test]
fn self_is_the_group_itself() {
    let (line, _) = probe_inline(ingress(&[], &[], &[], true, &[]));
    assert_eq!(line, probe_line("allows: [SecurityGroupProbe], "));
    let out = import_of(&probe_state(
        vec![],
        vec![(
            "aws_security_group_rule",
            json!({"type": "ingress", "self": true}),
        )],
    ));
    assert_eq!(
        probe_of(&out).0,
        probe_line("allows: [SecurityGroupProbe], ")
    );
}

#[test]
fn a_group_reference_is_its_firewall_in_each_of_the_three_forms() {
    let want = probe_line("allows: [SecurityGroupBatch], ");
    let (line, notes) = probe_inline(ingress(&[], &[], &["security_group-batch"], false, &[]));
    assert_eq!(line, want);
    assert!(notes.is_empty());
    let forms = [
        (
            "aws_security_group_rule",
            json!({"type": "ingress", "source_security_group_id": "security_group-batch"}),
        ),
        (
            "aws_vpc_security_group_ingress_rule",
            json!({"referenced_security_group_id": "security_group-batch"}),
        ),
    ];
    for (tf_type, values) in forms {
        let out = import_of(&probe_state(vec![], vec![(tf_type, values)]));
        assert_eq!(probe_of(&out), (want.clone(), vec![]), "{tf_type}");
    }
    // An egress rule allows nothing.
    let out = import_of(&probe_state(
        vec![],
        vec![(
            "aws_security_group_rule",
            json!({"type": "egress", "source_security_group_id": "security_group-batch"}),
        )],
    ));
    assert_eq!(probe_of(&out).0, probe_line(""));
}

#[test]
fn the_three_forms_are_read_as_one_set() {
    // The same source in each form, and the refreshed `ingress` that repeats a rule resource.
    let out = import_of(&probe_state(
        vec![
            ingress(&[], &[], &["security_group-batch"], false, &[]),
            ingress(&["198.51.100.0/24"], &[], &[], false, &[]),
        ],
        vec![
            (
                "aws_security_group_rule",
                json!({"type": "ingress", "source_security_group_id": "security_group-batch"}),
            ),
            (
                "aws_vpc_security_group_ingress_rule",
                json!({"referenced_security_group_id": "security_group-alb"}),
            ),
            (
                "aws_vpc_security_group_ingress_rule",
                json!({"cidr_ipv4": "198.51.100.0/24"}),
            ),
        ],
    ));
    assert_eq!(
        probe_of(&out).0,
        probe_line("allows: [External198_51_100_0_24, SecurityGroupAlb, SecurityGroupBatch], ")
    );
    // One external source for the CIDR the batch group and the probe share.
    assert_eq!(
        out.lines()
            .filter(|l| l.starts_with("const External198_51_100_0_24:"))
            .count(),
        1
    );
}

#[test]
fn a_group_not_in_the_state_is_the_components_that_carry_it() {
    // The VPC's default group: the metrics instance carries it.
    let (line, notes) = probe_inline(ingress(&[], &[], &["sg-default-shop"], false, &[]));
    assert_eq!(line, probe_line("allows: [InstanceMetrics], "));
    assert_eq!(
        notes,
        ["// note: aws_security_group.probe: source security group sg-default-shop is no security group of the state; the components that carry it are allowed"]
    );
    // Carried by the database: its primary and standby.
    let mut state = probe_state(vec![ingress(&[], &[], &["sg-gone"], false, &[])], vec![]);
    edit_values(&mut state, "aws_db_instance.orders", |v| {
        v["vpc_security_group_ids"] = json!(["sg-gone"]);
    });
    let out = import_of(&state);
    assert_eq!(
        probe_of(&out).0,
        probe_line("allows: [DbInstanceOrdersPrimary, DbInstanceOrdersStandby], ")
    );
    round_trip(&state);
    // Carried by nothing: nothing is allowed, and the note says why.
    let (line, notes) = probe_inline(ingress(&[], &[], &["sg-nobody"], false, &[]));
    assert_eq!(line, probe_line(""));
    assert_eq!(notes.len(), 1);
}

#[test]
fn a_prefix_list_allows_every_source_with_a_note_in_each_form() {
    let note = "// note: aws_security_group.probe: prefix list pl-1 is not read; it is counted as allowing every source";
    let (line, notes) = probe_inline(ingress(&[], &[], &["security_group-app"], false, &["pl-1"]));
    assert_eq!(line, probe_line("allowsAll: true, "));
    assert_eq!(notes, [note]);
    for (tf_type, values) in [
        (
            "aws_security_group_rule",
            json!({"type": "ingress", "prefix_list_ids": ["pl-1"]}),
        ),
        (
            "aws_vpc_security_group_ingress_rule",
            json!({"prefix_list_id": "pl-1"}),
        ),
    ] {
        let out = import_of(&probe_state(vec![], vec![(tf_type, values)]));
        assert_eq!(
            probe_of(&out),
            (probe_line("allowsAll: true, "), vec![note.to_string()]),
            "{tf_type}"
        );
    }
}

#[test]
fn a_cidr_that_holds_networks_allows_the_widest_of_them() {
    for (cidr, allows) in [
        // The VPC holds its subnets: the VPC is enough.
        ("10.0.0.0/8", "VpcShop"),
        ("10.0.0.0/16", "VpcShop"),
        // Two subnets and no VPC.
        ("10.0.10.0/23", "SubnetPrivateA, SubnetPrivateC"),
        // One subnet, with a host bit set.
        ("10.0.11.7/24", "SubnetPrivateC"),
        // The network T2 wrote a `cidr` for.
        ("192.168.0.0/16", "Cidr192_168_0_0_16"),
        // Wider than it, and holding no range of Cloudflare (192.0.0.0/2 holds 197.234.240.0/22,
        // so S2c adds Internet to it).
        ("192.160.0.0/11", "Cidr192_168_0_0_16"),
    ] {
        let (line, notes) = probe_inline(ingress(&[cidr], &[], &[], false, &[]));
        assert_eq!(line, probe_line(&format!("allows: [{allows}], ")), "{cidr}");
        assert!(notes.is_empty(), "{cidr}: {notes:?}");
    }
}

#[test]
fn one_address_is_the_instance_that_has_it() {
    let (line, notes) = probe_inline(ingress(&["10.0.11.30/32"], &[], &[], false, &[]));
    assert_eq!(line, probe_line("allows: [InstanceReports], "));
    assert!(notes.is_empty());
    let out = import_of(&probe_state(
        vec![],
        vec![(
            "aws_vpc_security_group_ingress_rule",
            json!({"cidr_ipv4": "10.0.0.10/32"}),
        )],
    ));
    assert_eq!(probe_of(&out).0, probe_line("allows: [InstanceBastion], "));
}

#[test]
fn a_cidr_inside_a_network_allows_the_narrowest_one_with_a_note() {
    for (cidr, network, block) in [
        // An address no instance has, in a subnet.
        ("10.0.10.99/32", "SubnetPrivateA", "10.0.10.0/24"),
        // A part of the VPC that is no subnet.
        ("10.0.200.0/24", "VpcShop", "10.0.0.0/16"),
        // A part of the network behind the VPN.
        ("192.168.1.0/24", "Cidr192_168_0_0_16", "192.168.0.0/16"),
    ] {
        let (line, notes) = probe_inline(ingress(&[cidr], &[], &[], false, &[]));
        assert_eq!(
            line,
            probe_line(&format!("allows: [{network}], ")),
            "{cidr}"
        );
        assert_eq!(
            notes,
            [format!(
                "// note: aws_security_group.probe: {cidr} is part of {block}; the whole of {network} is allowed"
            )]
        );
    }
}

#[test]
fn an_external_cidr_is_a_compromisable_component_on_the_internet() {
    let out = import_of(&probe_state(
        vec![ingress(
            &["203.0.113.0/24"],
            &["2001:db8::/32"],
            &[],
            false,
            &[],
        )],
        vec![],
    ));
    assert_eq!(
        probe_of(&out),
        (
            probe_line("allows: [External2001_db8___32, External203_0_113_0_24], "),
            vec![]
        )
    );
    assert_eq!(
        decl_line(&out, "External203_0_113_0_24"),
        r#"const External203_0_113_0_24: Component = { label: "203.0.113.0/24", type: "external", scope: "external", attaches: [Internet], compromisable: true }"#
    );
    // By the CIDR's text: the three externals of the file.
    let externals: Vec<&str> = out
        .lines()
        .filter(|l| l.starts_with("const External"))
        .map(|l| l.split(':').next().unwrap())
        .collect();
    assert_eq!(
        externals,
        [
            "const External198_51_100_0_24",
            "const External2001_db8___32",
            "const External203_0_113_0_24"
        ]
    );
}

#[test]
fn a_rule_that_is_no_cidr_allows_every_source_with_a_note() {
    let (line, notes) = probe_inline(ingress(&["10.0.0.0/33"], &[], &[], false, &[]));
    assert_eq!(line, probe_line("allowsAll: true, "));
    assert_eq!(
        notes,
        ["// note: aws_security_group.probe: 10.0.0.0/33 is not a CIDR block; it is counted as allowing every source"]
    );
}

/// The import of a probe group whose inline rule has the sources `sources` (IPv6 ones go in
/// `ipv6_cidr_blocks`); its drift is none.
fn probe_import(sources: &[&str]) -> String {
    let (v6, v4): (Vec<&str>, Vec<&str>) = sources.iter().partition(|c| c.contains(':'));
    let state = probe_state(vec![ingress(&v4, &v6, &[], false, &[])], vec![]);
    round_trip(&state);
    import_of(&state)
}

#[test]
fn a_bare_address_is_one_host_like_its_host_length() {
    // docs/compromise.md, S2a: `198.51.100.7` is `198.51.100.7/32`, `2001:db8::1` is `/128`.
    for (bare, sized, name) in [
        ("198.51.100.7", "198.51.100.7/32", "External198_51_100_7_32"),
        ("2001:db8::1", "2001:db8::1/128", "External2001_db8__1_128"),
    ] {
        let out = probe_import(&[bare]);
        assert_eq!(out, probe_import(&[sized]), "{bare}");
        assert_eq!(out, probe_import(&[bare, sized]), "{bare}: one external");
        assert_eq!(
            probe_of(&out),
            (probe_line(&format!("allows: [{name}], ")), vec![])
        );
        assert_eq!(
            decl_line(&out, name),
            format!(
                r#"const {name}: Component = {{ label: "{sized}", type: "external", scope: "external", attaches: [Internet], compromisable: true }}"#
            )
        );
    }
}

#[test]
fn a_value_that_is_neither_a_cidr_nor_an_address_allows_every_source() {
    let (line, notes) = probe_inline(ingress(&["10.0.0.0.1"], &[], &[], false, &[]));
    assert_eq!(line, probe_line("allowsAll: true, "));
    assert_eq!(
        notes,
        ["// note: aws_security_group.probe: 10.0.0.0.1 is not a CIDR block; it is counted as allowing every source"]
    );
}

#[test]
fn allows_is_by_name_and_allows_all_takes_its_place() {
    // The database group lists its sources by name, though the state has them in another order.
    let out = import_of(&secure_state());
    assert_eq!(
        field(decl_line(&out, "SecurityGroupDb"), "allows"),
        Some("allows: [InstanceBastion, SecurityGroupApp, SecurityGroupReports]")
    );
    assert_eq!(field(decl_line(&out, "SecurityGroupAlb"), "allows"), None);
    // A group with no ingress rule allows nothing and writes neither.
    let (line, _) = probe_inline(ingress(&[], &[], &[], false, &[]));
    assert_eq!(line, probe_line(""));
}

// ---- guardedBy --------------------------------------------------------------------------------

#[test]
fn a_group_outside_the_state_leaves_guarded_by_out_with_a_note() {
    let out = import_of(&secure_state());
    assert_eq!(field(decl_line(&out, "InstanceMetrics"), "guardedBy"), None);
    // With a known group beside it, still none: what the unknown one allows is not counted.
    let mut state = secure_state();
    edit_values(&mut state, "aws_instance.reports", |v| {
        v["vpc_security_group_ids"] = json!(["security_group-reports", "sg-x"]);
    });
    let out = import_of(&state);
    assert_eq!(field(decl_line(&out, "InstanceReports"), "guardedBy"), None);
    assert!(notes(&out).contains(
        &"// note: aws_instance.reports: security group sg-x is no security group of the state, so its rules are unknown; no guardedBy is written and anyone the routes carry can connect"
    ));
    round_trip(&state);
}

#[test]
fn no_attribute_or_an_empty_one_writes_no_guarded_by_and_no_note() {
    let mut state = secure_state();
    edit_values(&mut state, "aws_instance.reports", |v| {
        v.as_object_mut().unwrap().remove("vpc_security_group_ids");
    });
    let out = import_of(&state);
    assert_eq!(field(decl_line(&out, "InstanceReports"), "guardedBy"), None);
    assert_eq!(notes(&out), notes(&import_of(&secure_state())));
    // The NLB of the fixture has `security_groups = []`: no guardedBy, no note.
    let out = import_of(&secure_state());
    assert_eq!(field(decl_line(&out, "LbNlb"), "guardedBy"), None);
    assert!(!out.contains("aws_lb.nlb: security group"));
}

#[test]
fn guarded_by_lists_the_groups_by_id_and_goes_before_fulfils() {
    let mut state = secure_state();
    edit_values(&mut state, "aws_instance.batch", |v| {
        v["vpc_security_group_ids"] = json!(["security_group-reports", "security_group-batch"]);
    });
    let out = import_of(&state);
    assert_eq!(
        decl_line(&out, "InstanceBatch"),
        r#"const InstanceBatch: Ec2Instance = { label: "aws_instance.batch", in: ApNortheast1c, attaches: [SubnetPrivateC], guardedBy: [SecurityGroupBatch, SecurityGroupReports], fulfils: [LbTargetGroupBatch], terraform: "aws_instance.batch" }"#
    );
    round_trip(&state);
}

#[test]
fn a_database_is_guarded_on_its_parts_or_on_itself() {
    let out = import_of(&secure_state());
    for part in ["DbInstanceOrdersPrimary", "DbInstanceOrdersStandby"] {
        assert_eq!(
            field(decl_line(&out, part), "guardedBy"),
            Some("guardedBy: [SecurityGroupDb]")
        );
    }
    assert_eq!(
        field(decl_line(&out, "DbInstanceOrders"), "guardedBy"),
        None
    );
    // A single-AZ database is a component: the groups are its own.
    let mut state = secure_state();
    edit_values(&mut state, "aws_db_instance.orders", |v| {
        v["multi_az"] = json!(false);
    });
    let out = import_of(&state);
    assert_eq!(
        decl_line(&out, "DbInstanceOrders"),
        r#"const DbInstanceOrders: RdsSingleAz = { label: "aws_db_instance.orders", in: ApNortheast1a, attaches: [SubnetPrivateA], guardedBy: [SecurityGroupDb], terraform: "aws_db_instance.orders" }"#
    );
}

// ---- forwardsTo and keepsSource ---------------------------------------------------------------

const BATCH_ARN: &str = "arn:aws:synthetic:lb_target_group-batch";
const APP_ARN: &str = "arn:aws:synthetic:lb_target_group-app";

#[test]
fn a_listener_rule_adds_its_target_groups() {
    let mut state = secure_state();
    add_resource(
        &mut state,
        "aws_lb_listener_rule",
        "batch",
        json!({"id": "rule-batch", "listener_arn": "arn:aws:synthetic:lb_listener-https",
               "action": [{"type": "forward", "target_group_arn": BATCH_ARN, "forward": []}]}),
    );
    let out = import_of(&state);
    assert_eq!(
        field(decl_line(&out, "LbAlb"), "forwardsTo"),
        Some("forwardsTo: [LbTargetGroupApp, LbTargetGroupBatch]")
    );
    // An application load balancer never keeps the source.
    assert_eq!(field(decl_line(&out, "LbAlb"), "keepsSource"), None);
    // The rule is read, and still listed as not modeled, as the prototype has it.
    assert!(out.contains("// not modeled: aws_lb_listener_rule.batch (aws_lb_listener_rule)\n"));
    round_trip(&state);
    // A rule of a listener the state does not have adds nothing.
    let mut state = secure_state();
    add_resource(
        &mut state,
        "aws_lb_listener_rule",
        "stray",
        json!({"id": "rule-stray", "listener_arn": "arn:gone",
               "action": [{"type": "forward", "target_group_arn": BATCH_ARN}]}),
    );
    let out = import_of(&state);
    assert_eq!(
        field(decl_line(&out, "LbAlb"), "forwardsTo"),
        Some("forwardsTo: [LbTargetGroupApp]")
    );
}

#[test]
fn a_weighted_forward_block_adds_every_target_group() {
    let mut state = secure_state();
    edit_values(&mut state, "aws_lb_listener.https", |v| {
        v["default_action"][0]
            .as_object_mut()
            .unwrap()
            .remove("target_group_arn");
        v["default_action"][0]["forward"] = json!([{"target_group": [
            {"arn": BATCH_ARN, "weight": 10}, {"arn": APP_ARN, "weight": 90}
        ], "stickiness": []}]);
    });
    let out = import_of(&state);
    // In the order found.
    assert_eq!(
        field(decl_line(&out, "LbAlb"), "forwardsTo"),
        Some("forwardsTo: [LbTargetGroupBatch, LbTargetGroupApp]")
    );
    round_trip(&state);
}

#[test]
fn an_action_other_than_forward_adds_nothing_and_has_no_note() {
    for action in [
        json!({"type": "redirect", "redirect": [{"status_code": "HTTP_301"}]}),
        json!({"type": "fixed-response", "fixed_response": [{"status_code": "404"}]}),
    ] {
        let mut state = secure_state();
        edit_values(&mut state, "aws_lb_listener.https", |v| {
            v["default_action"] = json!([action]);
        });
        let out = import_of(&state);
        assert_eq!(
            field(decl_line(&out, "LbAlb"), "forwardsTo"),
            None,
            "{action}"
        );
        assert_eq!(notes(&out), notes(&import_of(&secure_state())), "{action}");
    }
}

#[test]
fn a_target_group_not_in_the_state_has_a_note() {
    let mut state = secure_state();
    edit_values(&mut state, "aws_lb_listener.https", |v| {
        v["default_action"][0]["target_group_arn"] = json!("arn:gone");
    });
    let out = import_of(&state);
    assert_eq!(field(decl_line(&out, "LbAlb"), "forwardsTo"), None);
    assert!(notes(&out)
        .contains(&"// note: aws_lb_listener.https: target group arn:gone is not in the state"));
    // A forward action that names no target group (the shop fixture's listener).
    let shop = infracle(&[
        "import",
        "terraform",
        "prototype/terraform/shop.tfstate.json",
    ]);
    assert!(shop.stdout.ends_with(
        "// note: aws_lb_listener.http: a forward action names no target group the state has\n"
    ));
}

#[test]
fn keeps_source_is_for_a_network_load_balancer_whose_target_keeps_the_client_ip() {
    for (value, keeps) in [
        (json!("false"), false),
        (json!(false), false),
        (json!("true"), true),
        (Value::Null, true),
    ] {
        let mut state = secure_state();
        values(&mut state, "aws_lb_target_group.batch")["preserve_client_ip"] = value.clone();
        let out = import_of(&state);
        assert_eq!(
            field(decl_line(&out, "LbNlb"), "keepsSource").is_some(),
            keeps,
            "{value}"
        );
        assert_eq!(
            field(decl_line(&out, "LbNlb"), "forwardsTo"),
            Some("forwardsTo: [LbTargetGroupBatch]")
        );
    }
    // Any of its target groups that keeps the client's IP is enough.
    let mut state = secure_state();
    values(&mut state, "aws_lb_target_group.batch")["preserve_client_ip"] = json!("false");
    add_resource(
        &mut state,
        "aws_lb_listener_rule",
        "app",
        json!({"id": "rule-app", "listener_arn": "arn:aws:synthetic:lb_listener-partner",
               "action": [{"type": "forward", "target_group_arn": APP_ARN}]}),
    );
    let out = import_of(&state);
    assert_eq!(
        field(decl_line(&out, "LbNlb"), "keepsSource"),
        Some("keepsSource: true")
    );
    round_trip(&state);
}

// ---- the order of the file --------------------------------------------------------------------

#[test]
fn the_security_types_leave_not_modeled_and_the_notes_come_after_the_others() {
    let out = import_of(&secure_state());
    assert!(!out.contains("// not modeled: aws_security_group"));
    assert!(!out.contains("// not modeled: aws_vpc_security_group_ingress_rule"));
    // The notes of S2a follow every other, and precede `// not modeled:`.
    let mut state = secure_state();
    // A type with no mapping (P51b reads `aws_glue_job`, so it is no longer one).
    add_resource(&mut state, "aws_athena_workgroup", "q", json!({"id": "q"}));
    let out = import_of(&state);
    let comments: Vec<&str> = out.lines().filter(|l| l.starts_with("//")).collect();
    assert_eq!(
        &comments[comments.len() - 2..],
        [
            "// note: aws_instance.metrics: security group sg-default-shop is no security group of the state, so its rules are unknown; no guardedBy is written and anyone the routes carry can connect",
            "// not modeled: aws_athena_workgroup.q (aws_athena_workgroup)",
        ]
    );
}

#[test]
fn firewalls_and_externals_come_after_every_declaration_and_every_note_of_cloudflare() {
    // The edge fixture (Google Cloud behind Cloudflare) and the secure one in one state.
    let mut state = secure_state();
    let edge: Value = serde_json::from_str(&read(
        repo_root().join("prototype/terraform/edge.tfstate.json"),
    ))
    .unwrap();
    resources(&mut state).extend(
        edge["values"]["root_module"]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .cloned(),
    );
    let out = without_groups(&import_of(&state));
    // The `Account` declarations of the AWS account the instances' ARNs name come after every
    // other declaration, as in a state with IAM (docs/grant-scope.md, Implemented).
    let decls: Vec<&str> = out
        .lines()
        .filter(|l| l.starts_with("const ") && !l.contains(": Account = "))
        .map(|l| l.split(':').next().unwrap())
        .collect();
    let firewalls = decls
        .iter()
        .position(|d| *d == "const SecurityGroupAlb")
        .unwrap();
    assert_eq!(decls.len() - firewalls, 7, "{decls:#?}");
    assert_eq!(decls.last(), Some(&"const External198_51_100_0_24"));
    let edge_only = without_groups(&import_of(&edge));
    let last_edge = edge_only
        .lines()
        .rfind(|l| l.starts_with("const ") && !l.contains(": Account = "))
        .unwrap();
    assert!(out.find(last_edge).unwrap() < out.find("const SecurityGroupAlb").unwrap());
    // The note of S2a comes after Cloudflare's, which come after the others, and before the
    // three of S2b, one for each Google Cloud instance (docs/compromise.md, S2b, Order).
    // Those of P51e on what a machine is given come later still.
    let given = |n: &&str| !n.contains("the state gives null for");
    let all: Vec<&str> = notes(&out).into_iter().filter(given).collect();
    let edge_notes: Vec<&str> = notes(&edge_only).into_iter().filter(given).collect();
    let s2b = &edge_notes[edge_notes.len() - 3..];
    assert!(
        s2b.iter()
            .all(|n| n.contains("no firewall rule of the state is on google_compute_network.shop")),
        "{edge_notes:#?}"
    );
    assert_eq!(&all[all.len() - 3..], s2b);
    assert!(
        all[all.len() - 4].contains("aws_instance.metrics"),
        "{all:#?}"
    );
    assert_eq!(all[all.len() - 5], edge_notes[edge_notes.len() - 4]);
}

// ---- drift: the table of Drift check ----------------------------------------------------------

#[test]
fn the_state_the_secure_model_was_generated_from_has_no_drift() {
    no_drift(&drift_with(&sample(SAMPLE), &secure_state()));
    let (_dir, path) = model_with(
        &read(
            repo_root()
                .join("samples")
                .join(SAMPLE)
                .join("generated.infra"),
        ),
        false,
    );
    no_drift(&drift_with(&path, &secure_state()));
}

/// The rows of the table, each a state edit and the finding it gives: the code, the declaration
/// and the start of the field's difference. A finding of `None` is a resource no declaration
/// writes.
type Row = (
    &'static str,
    fn(&mut Value),
    &'static str,
    &'static str,
    &'static str,
);

fn add_open_ingress(s: &mut Value) {
    edit_values(s, "aws_security_group.db", |v| {
        v["ingress"]
            .as_array_mut()
            .unwrap()
            .push(ingress(&["0.0.0.0/0"], &[], &[], false, &[]));
    });
}

fn remove_db_from_app(s: &mut Value) {
    remove_resource(s, "aws_security_group_rule.db_from_app");
    edit_values(s, "aws_security_group.db", |v| {
        v["ingress"]
            .as_array_mut()
            .unwrap()
            .retain(|r| r["security_groups"] != json!(["security_group-app"]));
    });
}

fn reports_gets_bastion(s: &mut Value) {
    edit_values(s, "aws_instance.reports", |v| {
        v["vpc_security_group_ids"]
            .as_array_mut()
            .unwrap()
            .push(json!("security_group-bastion"));
    });
}

fn orders_gets_app(s: &mut Value) {
    edit_values(s, "aws_db_instance.orders", |v| {
        v["vpc_security_group_ids"] = json!(["security_group-app"]);
    });
}

fn https_to_batch(s: &mut Value) {
    edit_values(s, "aws_lb_listener.https", |v| {
        v["default_action"][0]["target_group_arn"] = json!(BATCH_ARN);
    });
}

fn batch_drops_client_ip(s: &mut Value) {
    edit_values(s, "aws_lb_target_group.batch", |v| {
        v["preserve_client_ip"] = json!("false");
    });
}

fn remove_bastion_group(s: &mut Value) {
    remove_resource(s, "aws_security_group.bastion");
}

fn add_idle_group(s: &mut Value) {
    add_resource(
        s,
        "aws_security_group",
        "idle",
        json!({"id": "security_group-idle", "ingress": []}),
    );
}

const ROWS: [Row; 8] = [
    ("0.0.0.0/0 on db", add_open_ingress, "DriftMismatch", "SecurityGroupDb", "allowsAll: model false, state true"),
    ("db_from_app removed", remove_db_from_app, "DriftMismatch", "SecurityGroupDb", "allows: model [`aws_instance.bastion`, `aws_security_group.app`, `aws_security_group.reports`], state [`aws_instance.bastion`, `aws_security_group.reports`]"),
    ("reports gets bastion", reports_gets_bastion, "DriftMismatch", "InstanceReports", "guardedBy: model [`aws_security_group.reports`], state [`aws_security_group.bastion`, `aws_security_group.reports`]"),
    ("orders gets app", orders_gets_app, "DriftMismatch", "DbInstanceOrders", "member guardedBy: model [`aws_security_group.db`], state [`aws_security_group.app`]"),
    ("https to batch", https_to_batch, "DriftMismatch", "LbAlb", "requires: model [`aws_lb_target_group.app`], state [`aws_lb_target_group.batch`]; forwardsTo: model [`aws_lb_target_group.app`], state [`aws_lb_target_group.batch`]"),
    ("batch drops the client IP", batch_drops_client_ip, "DriftMismatch", "LbNlb", "keepsSource: model true, state false"),
    ("bastion group removed", remove_bastion_group, "DriftMissing", "SecurityGroupBastion", "writes terraform `aws_security_group.bastion`, which the state does not have"),
    ("an idle group", add_idle_group, "DriftUnmodeled", "aws_security_group.idle", "(aws_security_group) is in the state"),
];

#[test]
fn every_row_of_the_drift_table_gives_its_one_finding() {
    for (row, edit, code, name, difference) in ROWS {
        let mut state = secure_state();
        edit(&mut state);
        let run = drift_with(&sample(SAMPLE), &state);
        let found = one_finding(&run, code, name);
        assert!(found.contains(difference), "{row}: {found}");
        if code == "DriftMismatch" {
            // The fields of the row differ, and only they.
            assert!(found.ends_with(difference), "{row}: {found}");
        }
    }
}

/// Without a `resistsCompromise`, a row gives only its removed resource, or the targets a load
/// balancer requires, which are not security.
#[test]
fn without_resists_compromise_only_a_removed_resource_or_a_required_target_is_found() {
    let (_dir, path) = model_with(
        &read(
            repo_root()
                .join("samples")
                .join(SAMPLE)
                .join("generated.infra"),
        ),
        false,
    );
    for (_, edit, code, name, difference) in ROWS {
        let mut state = secure_state();
        edit(&mut state);
        let run = drift_with(&path, &state);
        if code == "DriftMissing" {
            one_finding(&run, code, name);
        } else if let Some(required) = difference.split("; ").find(|d| d.starts_with("requires: "))
        {
            assert!(one_finding(&run, code, name).ends_with(required));
        } else {
            no_drift(&run);
        }
    }
}

#[test]
fn a_model_that_writes_the_wrong_security_is_a_mismatch() {
    let generated = plain(&read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("generated.infra"),
    ));
    for (from, to, name, difference) in [
        // A source the state does not have.
        (
            "allows: [Cidr192_168_0_0_16]",
            "allows: [Cidr192_168_0_0_16, InstanceMetrics]",
            "SecurityGroupBastion",
            "allows: model [`192.168.0.0/16`, `aws_instance.metrics`], state [`192.168.0.0/16`]",
        ),
        // An external source by another CIDR.
        (
            r#"label: "198.51.100.0/24""#,
            r#"label: "198.51.100.0/25""#,
            "SecurityGroupBatch",
            "allows: model [`198.51.100.0/25`], state [`198.51.100.0/24`]",
        ),
        // A guard the state does not have on the metrics instance.
        (
            r#"attaches: [SubnetPrivateA], terraform: "aws_instance.metrics""#,
            r#"attaches: [SubnetPrivateA], guardedBy: [SecurityGroupApp], terraform: "aws_instance.metrics""#,
            "InstanceMetrics",
            "guardedBy: model [`aws_security_group.app`], state []",
        ),
        // A balancer that does not keep the source.
        (
            ", keepsSource: true",
            "",
            "LbNlb",
            "keepsSource: model false, state true",
        ),
        // A firewall that allows everything where the state lists sources.
        (
            "allows: [SecurityGroupAlb, SecurityGroupApp]",
            "allowsAll: true",
            "SecurityGroupApp",
            "allowsAll: model true, state false",
        ),
    ] {
        let (_dir, path) = model_with(&generated.edit(from, to), true);
        let found = one_finding(&drift_with(&path, &secure_state()), "DriftMismatch", name);
        assert!(found.contains(difference), "{found}");
    }
}

// ---- lists the language would refuse, and names -----------------------------------------------

#[test]
fn a_group_named_twice_is_guarded_by_once() {
    let mut state = secure_state();
    edit_values(&mut state, "aws_instance.batch", |v| {
        v["vpc_security_group_ids"] = json!(["security_group-batch", "security_group-batch"]);
    });
    let out = import_of(&state);
    assert_eq!(
        field(decl_line(&out, "InstanceBatch"), "guardedBy"),
        Some("guardedBy: [SecurityGroupBatch]")
    );
    round_trip(&state);
}

#[test]
fn a_target_group_found_twice_is_forwarded_to_once() {
    let mut state = secure_state();
    add_resource(
        &mut state,
        "aws_lb_listener_rule",
        "app",
        json!({"id": "rule-app", "listener_arn": "arn:aws:synthetic:lb_listener-https",
               "action": [{"type": "forward", "target_group_arn": APP_ARN}]}),
    );
    let out = import_of(&state);
    assert_eq!(
        field(decl_line(&out, "LbAlb"), "forwardsTo"),
        Some("forwardsTo: [LbTargetGroupApp]")
    );
    round_trip(&state);
}

#[test]
fn the_same_note_is_written_once() {
    let out = import_of(&probe_state(
        vec![ingress(&[], &[], &[], false, &["pl-1"])],
        vec![(
            "aws_vpc_security_group_ingress_rule",
            json!({"prefix_list_id": "pl-1"}),
        )],
    ));
    assert_eq!(probe_of(&out).1.len(), 1, "{out}");
}

#[test]
fn preserve_client_ip_is_read_in_any_case() {
    let mut state = secure_state();
    values(&mut state, "aws_lb_target_group.batch")["preserve_client_ip"] = json!("FALSE");
    let out = import_of(&state);
    assert_eq!(field(decl_line(&out, "LbNlb"), "keepsSource"), None);
}

#[test]
fn an_external_name_has_no_underscore_at_its_ends() {
    let out = import_of(&probe_state(
        vec![ingress(&[], &["::1/128"], &[], false, &[])],
        vec![],
    ));
    assert_eq!(probe_of(&out).0, probe_line("allows: [External1_128], "));
}

#[test]
fn an_external_source_brings_the_internet_into_a_state_with_no_gateway() {
    // The VPC, its subnets, the instances and the groups: no gateway makes the Internet.
    let mut state = secure_state();
    resources(&mut state).retain(|r| {
        let t = r["type"].as_str().unwrap();
        ["aws_vpc", "aws_subnet", "aws_instance"].contains(&t)
            || t.starts_with("aws_security_group")
            || t == "aws_vpc_security_group_ingress_rule"
    });
    let out = import_of(&state);
    assert!(!out.contains("aws_internet_gateway"), "{out}");
    assert!(
        out.lines().any(|l| l.starts_with("const Internet:")),
        "{out}"
    );
    let (_dir, path) = fixture(&format!("{out}resistsCompromise(InstanceBatch, 1)\n"));
    let run = infracle(&["compromise", &path]);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
}

// ---- drift: what is compared how ----------------------------------------------------------------

#[test]
fn a_network_with_no_address_is_compared_by_its_cidr_not_its_label() {
    let generated = read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("generated.infra"),
    )
    .edit(
        r#"const Cidr192_168_0_0_16: Network = { label: "192.168.0.0/16""#,
        r#"const Cidr192_168_0_0_16: Network = { label: "オンプレミス""#,
    );
    let (_dir, path) = model_with(&generated, true);
    no_drift(&drift_with(&path, &secure_state()));
}

#[test]
fn a_firewall_on_another_resource_is_only_looked_for_without_resists_compromise() {
    let generated = plain(&read(repo_root().join("samples").join(SAMPLE).join("generated.infra"))).edit(
        r#"const InstanceMetrics: Ec2Instance = { label: "aws_instance.metrics", in: ApNortheast1a, attaches: [SubnetPrivateA], terraform: "aws_instance.metrics" }"#,
        r#"const InstanceMetrics: Firewall = { label: "metrics", terraform: "aws_instance.metrics" }"#,
    );
    let (_dir, path) = model_with(&generated, false);
    no_drift(&drift_with(&path, &secure_state()));
    let (_dir, path) = model_with(&generated, true);
    one_finding(
        &drift_with(&path, &secure_state()),
        "DriftKind",
        "InstanceMetrics",
    );
}

#[test]
fn a_member_with_its_own_address_is_not_a_part_of_the_database() {
    // The reports instance fulfils the database's role too: its guardedBy is compared on its
    // own declaration, not as a part of the role's.
    let generated = plain(&read(repo_root().join("samples").join(SAMPLE).join("generated.infra"))).edit(
        r#"guardedBy: [SecurityGroupReports], terraform: "aws_instance.reports" }"#,
        r#"guardedBy: [SecurityGroupReports], fulfils: [DbInstanceOrders], terraform: "aws_instance.reports" }"#,
    );
    let (_dir, path) = model_with(&generated, true);
    no_drift(&drift_with(&path, &secure_state()));
}

/// A variant of the import of `state` whose hand-written half is `intent`, and the path of
/// that half.
fn variant(state: &Value, intent: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("generated.infra"), import_of(state)).unwrap();
    let path = dir.path().join("intent.infra");
    std::fs::write(&path, format!("extends \"./generated.infra\"\n{intent}")).unwrap();
    (dir, path.display().to_string())
}

/// A `requires` an override pins on a load balancer whose listener now forwards elsewhere is a
/// difference at the override, with or without a `resistsCompromise` (audit C2, F2).
#[test]
fn a_pinned_requires_the_listener_no_longer_forwards_to_is_found_at_the_override() {
    let mut state = secure_state();
    https_to_batch(&mut state);
    let (_dir, path) = variant(&state, "override LbAlb { requires: [LbTargetGroupApp] }\n");
    let found = one_finding(&drift_with(&path, &state), "DriftMismatch", "LbAlb");
    assert!(found.contains("intent.infra:2:10: "), "{found}");
    assert!(
        found.ends_with(
            "requires: model [`aws_lb_target_group.app`], state [`aws_lb_target_group.batch`]"
        ),
        "{found}"
    );
}

/// A flow in `requires` brings its end into the model (docs/network.md), which nobody wrote there
/// and the state need not have.
#[test]
fn the_end_of_a_flow_a_load_balancer_requires_is_no_difference() {
    let (_dir, path) = variant(
        &secure_state(),
        "const ToBatch: Flow = { label: \"batch\", from: LbAlb, to: InstanceBatch }\n\
         override LbAlb { requires: [LbTargetGroupApp, ToBatch] }\n",
    );
    no_drift(&drift_with(&path, &secure_state()));
}

/// A load balancer whose listener is gone forwards to nothing: the model that still requires the
/// target group differs from the state (review of P31).
#[test]
fn a_load_balancer_that_forwards_nowhere_no_longer_requires_its_target_group() {
    let (_dir, path) = variant(&secure_state(), "");
    let mut state = secure_state();
    remove_resource(&mut state, "aws_lb_listener.https");
    let found = one_finding(&drift_with(&path, &state), "DriftMismatch", "LbAlb");
    assert!(
        found.ends_with("requires: model [`aws_lb_target_group.app`], state []"),
        "{found}"
    );
}

/// A `fulfils` an override pins on an instance whose target group attachment is gone is a
/// difference at the override; a hand-written role beside it is the model's own (audit C2, F3).
#[test]
fn a_pinned_membership_of_a_target_group_the_state_dropped_is_found_at_the_override() {
    let mut state = secure_state();
    let all = state["values"]["root_module"]["resources"]
        .as_array_mut()
        .unwrap();
    let before = all.len();
    all.retain(|r| r["address"] != "aws_lb_target_group_attachment.app[\"a\"]");
    assert_eq!(all.len(), before - 1);
    let intent = "const Workers: Role = { label: \"workers\", needs: 1 }\n\
                  override InstanceAppA { fulfils: [LbTargetGroupApp, Workers] }\n";
    let (_dir, path) = variant(&state, intent);
    let found = one_finding(&drift_with(&path, &state), "DriftMismatch", "InstanceAppA");
    assert!(found.contains("intent.infra:3:10: "), "{found}");
    assert!(
        found.ends_with("fulfils: model [`aws_lb_target_group.app`], state []"),
        "{found}"
    );
    // Without the pin, the regenerated membership is the state's.
    let (_dir, path) = variant(&state, "const Workers: Role = { label: \"workers\", needs: 1 }\noverride InstanceAppA { fulfils: [Workers] }\n");
    no_drift(&drift_with(&path, &state));
}

/// A stopped instance is a target group's `unused` target and gets no traffic, so it is no
/// member; while it runs it is (audit C4). Drift reports a model that still has it as one.
#[test]
fn a_stopped_instance_fulfils_none_of_its_target_groups() {
    let line = |text: &str| {
        text.lines()
            .find(|l| l.starts_with("const InstanceAppC:"))
            .unwrap()
            .to_string()
    };
    let mut state = secure_state();
    edit_values(&mut state, "aws_instance.app[\"c\"]", |v| {
        v["instance_state"] = json!("running")
    });
    assert!(line(&import_of(&state)).contains("fulfils: [LbTargetGroupApp]"));
    for stopped in ["stopping", "stopped", "shutting-down", "terminated"] {
        edit_values(&mut state, "aws_instance.app[\"c\"]", |v| {
            v["instance_state"] = json!(stopped)
        });
        let text = import_of(&state);
        assert!(
            !line(&text).contains("fulfils"),
            "{stopped}: {}",
            line(&text)
        );
        assert!(
            text.contains(&format!("the instance is {stopped}")),
            "{text}"
        );
    }
    let found = one_finding(
        &drift_with(&sample(SAMPLE), &state),
        "DriftMismatch",
        "InstanceAppC",
    );
    assert!(
        found.ends_with("fulfils: model [`aws_lb_target_group.app`], state []"),
        "{found}"
    );
}

/// A Network Load Balancer whose subnets are all in one zone is in that zone, so losing the
/// zone stops it; with subnets in two zones it is in the region (audit C5).
#[test]
fn a_load_balancer_in_one_zone_is_in_that_zone() {
    let line = |text: &str| {
        text.lines()
            .find(|l| l.starts_with("const LbNlb:"))
            .unwrap()
            .to_string()
    };
    assert!(line(&import_of(&secure_state())).contains("in: ApNortheast1,"));
    let mut state = secure_state();
    edit_values(&mut state, "aws_lb.nlb", |v| {
        v["subnets"] = json!(["subnet-public-a"])
    });
    let text = import_of(&state);
    assert!(
        line(&text).contains("in: ApNortheast1a,"),
        "{}",
        line(&text)
    );
    assert!(text.contains("aws_lb.nlb: every subnet of the load balancer is in one zone"));
    let found = one_finding(
        &drift_with(&sample(SAMPLE), &state),
        "DriftMismatch",
        "LbNlb",
    );
    assert!(
        found.contains("in: model [`ap-northeast-1`], state [`ap-northeast-1a`]"),
        "{found}"
    );
    // The service behind it no longer survives the loss of 1a.
    let (_dir, path) = variant(
        &state,
        "const Batch: Service = { label: \"batch\", requires: [LbNlbEntry] }\n\
         const LoseA: Scenario = { label: \"1a\", fails: [ApNortheast1a] }\n\
         survives(Batch, LoseA)\n",
    );
    let run = infracle(&["verify", &path]);
    assert!(
        run.stdout.contains("survives(Batch, LoseA): unmet"),
        "{}",
        run.stdout
    );
}
