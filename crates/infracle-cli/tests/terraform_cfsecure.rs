//! Cloudflare in `infracle import terraform` and `infracle drift` for the security
//! (docs/compromise.md, S2c), on `prototype/terraform/cfsecure.tfstate.json` and on edits of it:
//! the expected file and the verdicts of the example, the zones' `forwardsTo`, the rules that
//! allow Cloudflare's IP ranges, and every row of the drift table.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};
use std::path::PathBuf;

const SAMPLE: &str = "terraform-cloudflare-secure";

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn cfsecure_state() -> Value {
    serde_json::from_str(&read(
        repo_root().join("prototype/terraform/cfsecure.tfstate.json"),
    ))
    .unwrap()
}

/// The state in a temporary file named as the fixture, so that the first line of `import` is
/// the expected file's.
fn state_file(state: &Value) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cfsecure.tfstate.json");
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

fn has_decl(out: &str, name: &str) -> bool {
    out.lines()
        .any(|l| l.starts_with(&format!("const {name}:")))
}

/// The notes of S2c: those that name Cloudflare's ranges, a zone or proxying.
fn s2c_notes(out: &str) -> Vec<&str> {
    out.lines()
        .filter(|l| l.starts_with("// note:"))
        .filter(|l| {
            l.contains("IP ranges of Cloudflare")
                || l.contains("is not proxied")
                || l.contains("its zone is not in the state")
        })
        .collect()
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

/// The source ranges of the rule `allow_cloudflare`.
fn cloudflare_rule_with(ranges: Value) -> String {
    let mut state = cfsecure_state();
    set(
        &mut state,
        "google_compute_firewall.allow_cloudflare",
        "source_ranges",
        ranges,
    );
    import_of(&state)
}

fn generated() -> String {
    read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("generated.infra"),
    )
}

/// The files of the sample in a temporary directory, its intent with or without the
/// `resistsCompromise` checks.
fn model_with(checks: bool) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    std::fs::write(dir.path().join("generated.infra"), generated()).unwrap();
    let intent: String = read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("intent.infra"),
    )
    .lines()
    .filter(|l| checks || !l.starts_with("resistsCompromise"))
    .map(|l| format!("{l}\n"))
    .collect();
    std::fs::write(dir.path().join("intent.infra"), intent).unwrap();
    let path = dir.path().display().to_string();
    (dir, path)
}

fn drift_with(model: &str, state: &Value) -> Run {
    let (_dir, path) = state_file(state);
    infracle(&["drift", model, &path])
}

/// The findings of a run as (code, the line after the code). Without its checks, the sample's
/// `SqlDatabaseInstanceCache` is an `OrphanComponent`, which is not a finding of `drift`.
fn coded(run: &Run) -> Vec<(String, String)> {
    run.stdout
        .lines()
        .filter(|l| l.contains(": error[") || l.contains(": warning["))
        .filter(|l| !l.contains("warning[OrphanComponent]"))
        .map(|l| {
            let at = l.find("error[").or_else(|| l.find("warning[")).unwrap();
            let rest = &l[at..];
            let close = rest.find("]: ").unwrap();
            (
                rest[rest.find('[').unwrap() + 1..close].to_string(),
                rest[close + 3..].to_string(),
            )
        })
        .collect()
}

// ---- the example of docs/compromise.md ----------------------------------------------------------

#[test]
fn import_of_the_cfsecure_state_is_the_expected_file_and_the_generated_half_of_the_sample() {
    let run = infracle(&["import", "terraform", &state_file(&cfsecure_state()).1]);
    let out = run.stdout;
    assert_eq!(
        out,
        read(repo_root().join("prototype/terraform/cfsecure.expected.infra"))
    );
    assert_eq!(out, generated());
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
        read(repo_root().join("prototype/terraform/cfsecure.intent.infra"))
    );
}

#[test]
fn the_cloudflare_part_is_the_block_of_the_document() {
    let doc = read(repo_root().join("docs/compromise.md"));
    let block = doc
        .split("```ts\n")
        .find(|b| b.starts_with("const CfZoneShop: BusinessProxy"))
        .and_then(|b| b.split("```").next())
        .expect("docs/compromise.md has the block of S2c の例");
    let out = generated();
    let lines: Vec<&str> = block.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 8);
    for line in lines {
        assert!(out.lines().any(|l| l == line), "{line}");
    }
}

/// The verdicts of the S2c column of the table of S2c example.
const VERDICTS: [&str; 5] = [
    "resistsCompromise(SqlDatabaseInstanceOrders, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion}, {InstancePortal}",
    "resistsCompromise(InstanceCms, 0) from Internet: unmet  sets: {}",
    "resistsCompromise(InstancePortal, 0) from Internet: unmet  sets: {}",
    "resistsCompromise(InstanceCms, 0) from SubnetworkApp: unmet  sets: {}",
    // Out through Cloud NAT, a packet shows an internet address, which the rule that reads
    // Cloudflare's ranges as `Internet` admits (docs/forwarding.md, G1).
    "resistsCompromise(InstancePortal, 0) from SubnetworkApp: unmet  sets: {}",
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
fn compromise_gives_the_verdicts_of_the_example() {
    let run = infracle(&["compromise", &sample(SAMPLE)]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    assert_eq!(verdict_lines(&run.stdout), VERDICTS);
}

#[test]
fn the_cms_is_reached_from_inside_through_the_nat_without_the_zone() {
    // Without the zone's relay, an attacker in the app subnetwork still reaches the CMS: it goes
    // out through Cloud NAT and arrives showing an internet address, and the group allows
    // Cloudflare's ranges, read as the Internet (docs/forwarding.md, G1).
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    let text = generated().replace("forwardsTo: [CfLoadBalancerWww, CfDnsRecordCms], ", "");
    assert_ne!(text, generated());
    std::fs::write(dir.path().join("generated.infra"), text).unwrap();
    std::fs::copy(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("intent.infra"),
        dir.path().join("intent.infra"),
    )
    .unwrap();
    let run = infracle(&["compromise", &dir.path().display().to_string()]);
    let lines = verdict_lines(&run.stdout);
    assert!(
        lines[3] == "resistsCompromise(InstanceCms, 0) from SubnetworkApp: unmet  sets: {}",
        "{}",
        lines[3]
    );
}

#[test]
fn the_state_the_model_was_generated_from_has_no_drift() {
    let run = infracle(&[
        "drift",
        &sample(SAMPLE),
        &repo_root()
            .join("prototype/terraform/cfsecure.tfstate.json")
            .display()
            .to_string(),
    ]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(coded(&run).is_empty(), "{}", run.stdout);
    assert!(run.stdout.ends_with("\nok\n"), "{}", run.stdout);
}

// ---- the generation ---------------------------------------------------------------------------

#[test]
fn a_zone_forwards_to_its_proxied_load_balancers_then_its_records() {
    let out = generated();
    assert!(
        decl_line(&out, "CfZoneShop")
            .contains("forwardsTo: [CfLoadBalancerWww, CfDnsRecordCms], fulfils: [CfZoneShopEdge]"),
        "{out}"
    );
    // `status` is not proxied: a role, and a note, but no forward.
    assert!(has_decl(&out, "CfLoadBalancerStatus"));
    assert!(s2c_notes(&out).contains(&"// note: cloudflare_load_balancer.status: the load balancer is not proxied; clients connect to its origins directly, not through cloudflare_zone.shop"));
}

#[test]
fn a_role_c2_does_not_make_is_not_forwarded_to() {
    for (address, key, value, forwards) in [
        (
            "cloudflare_load_balancer.www",
            "enabled",
            json!(false),
            "[CfDnsRecordCms]",
        ),
        (
            "cloudflare_load_balancer.www",
            "proxied",
            json!(false),
            "[CfDnsRecordCms]",
        ),
        (
            "cloudflare_dns_record.cms",
            "proxied",
            json!(false),
            "[CfLoadBalancerWww]",
        ),
        (
            "cloudflare_load_balancer.status",
            "proxied",
            json!(true),
            "[CfLoadBalancerStatus, CfLoadBalancerWww, CfDnsRecordCms]",
        ),
    ] {
        let mut state = cfsecure_state();
        set(&mut state, address, key, value);
        let out = import_of(&state);
        assert!(
            decl_line(&out, "CfZoneShop").contains(&format!("forwardsTo: {forwards}, ")),
            "{address}.{key}: {}",
            decl_line(&out, "CfZoneShop")
        );
    }
}

#[test]
fn a_role_whose_zone_is_not_in_the_state_is_noted_and_nothing_forwards_to_it() {
    let mut state = cfsecure_state();
    set(
        &mut state,
        "cloudflare_dns_record.cms",
        "zone_id",
        json!("elsewhere"),
    );
    let out = import_of(&state);
    assert!(decl_line(&out, "CfZoneShop").contains("forwardsTo: [CfLoadBalancerWww], "));
    assert!(s2c_notes(&out).contains(&"// note: cloudflare_dns_record.cms: its zone is not in the state, so nothing forwards to it through Cloudflare; the path through Cloudflare is not modeled"));

    let mut state = cfsecure_state();
    remove_resource(&mut state, "cloudflare_zone.shop");
    let out = import_of(&state);
    assert!(!has_decl(&out, "CfZoneShop"));
    assert_eq!(
        s2c_notes(&out)
            .iter()
            .filter(|n| n.contains("its zone is not in the state"))
            .count(),
        3,
        "{out}"
    );
}

#[test]
fn a_range_of_cloudflare_allows_the_internet_and_makes_no_external_source() {
    let out = generated();
    assert!(decl_line(&out, "FirewallAllowCloudflare").contains("allows: [Internet], "));
    assert!(decl_line(&out, "SecurityGroupCfOnly")
        .contains("allows: [External104_16_0_0_12, Internet], "));
    for gone in [
        "External103_21_244_0_22",
        "External173_245_48_0_20",
        "External2606_4700___32",
        "External162_158_0_0_15",
        "External172_64_0_0_13",
    ] {
        assert!(!has_decl(&out, gone), "{gone}");
    }
    assert!(has_decl(&out, "External104_16_0_0_12"));
}

#[test]
fn how_a_source_stands_to_the_ranges() {
    for (ranges, allows, note) in [
        // Inside a range: the Internet alone. A bare address is its host length.
        (
            json!(["104.16.1.1"]),
            "[Internet]",
            Some("104.16.1.1/32 is within"),
        ),
        (
            json!(["2400:cb00::/32", "2a06:98c0::/29"]),
            "[Internet]",
            Some("2400:cb00::/32, 2a06:98c0::/29 are within"),
        ),
        // Holding a range: the Internet as well as its external source.
        (
            json!(["2400::/12"]),
            "[External2400___12, Internet]",
            Some("2400::/12 holds"),
        ),
        // Beside the ranges: what S2a and S2b give.
        (json!(["104.28.0.0/14"]), "[External104_28_0_0_14]", None),
        (
            json!(["198.51.100.0/24", "131.0.72.0/22", "10.0.0.0/8"]),
            // 198.51.100.0/24 is an external source another rule made too, and S2b
            // resolves 10.0.0.0/8 to the subnetworks and the internal load balancer.
            "[External198_51_100_0_24, ForwardingRuleAdmin, Internet, SubnetworkApp, SubnetworkOps, SubnetworkWeb]",
            Some("131.0.72.0/22 is within"),
        ),
    ] {
        let out = cloudflare_rule_with(ranges.clone());
        let line = decl_line(&out, "FirewallAllowCloudflare");
        let want = format!("allows: {allows}, ");
        assert!(line.contains(&want), "{ranges}: {line}");
        let notes: Vec<&str> = s2c_notes(&out)
            .into_iter()
            .filter(|n| n.contains("google_compute_firewall.allow_cloudflare"))
            .collect();
        match note {
            Some(text) => assert!(
                notes.len() == 1 && notes[0].contains(text),
                "{ranges}: {notes:?}"
            ),
            None => assert!(notes.is_empty(), "{ranges}: {notes:?}"),
        }
    }
}

#[test]
fn a_range_of_cloudflare_declares_the_internet_when_nothing_else_attaches_to_it() {
    // A private CMS behind a group that allows one range of Cloudflare, and nothing else: no
    // gateway, no external address and no external source writes the Internet.
    let mut state = cfsecure_state();
    resources(&mut state).retain(|r| {
        [
            "aws_vpc.cms",
            "aws_subnet.cms",
            "aws_security_group.cf_only",
            "aws_instance.cms",
        ]
        .contains(&r["address"].as_str().unwrap())
    });
    set(
        &mut state,
        "aws_instance.cms",
        "associate_public_ip_address",
        json!(false),
    );
    set(&mut state, "aws_instance.cms", "public_ip", json!(""));
    values(&mut state, "aws_security_group.cf_only")["ingress"] = json!([{
        "cidr_blocks": ["173.245.48.0/20"], "description": "", "from_port": 443,
        "ipv6_cidr_blocks": [], "prefix_list_ids": [], "protocol": "tcp",
        "security_groups": [], "self": false, "to_port": 443
    }]);
    let out = import_of(&state);
    assert!(has_decl(&out, "Internet"), "{out}");
    assert!(decl_line(&out, "SecurityGroupCfOnly").contains("allows: [Internet], "));
    assert!(!out.contains("attaches: [Internet]"), "{out}");

    // `drift` finds the model's `Internet` though nothing attaches to it.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    std::fs::write(
        dir.path().join("intent.infra"),
        "resistsCompromise(InstanceCms, 0)\n",
    )
    .unwrap();
    let model = dir.path().display().to_string();
    for (generated, want) in [
        (out.clone(), Vec::new()),
        (
            out.replace("allows: [Internet], ", "allows: [], "),
            vec![(
                "DriftMismatch".to_string(),
                "`SecurityGroupCfOnly` differs from the state's `aws_security_group.cf_only`: \
                 allows: model [], state [`Internet`]"
                    .to_string(),
            )],
        ),
    ] {
        std::fs::write(dir.path().join("generated.infra"), generated).unwrap();
        let run = drift_with(&model, &state);
        assert_eq!(coded(&run), want, "{}{}", run.stdout, run.stderr);
    }
}

#[test]
fn a_firewall_that_allows_every_source_takes_no_note_and_keeps_no_cloudflare_source() {
    let mut state = cfsecure_state();
    values(&mut state, "aws_security_group.cf_only")["ingress"][0]["cidr_blocks"]
        .as_array_mut()
        .unwrap()
        .push(json!("0.0.0.0/0"));
    let out = import_of(&state);
    assert!(decl_line(&out, "SecurityGroupCfOnly").contains("allowsAll: true, "));
    assert!(!s2c_notes(&out)
        .iter()
        .any(|n| n.contains("aws_security_group.cf_only")));
    assert!(!has_decl(&out, "External173_245_48_0_20"));
    // The wider block is not a range of Cloudflare: S2a's external source, as before S2c.
    assert!(has_decl(&out, "External104_16_0_0_12"));
}

// ---- the drift table of docs/compromise.md --------------------------------------------------------

type Edit = fn(&mut Value);

/// The rows of S2c drift check: the edit, and the finding's code and declaration.
const ROWS: [(&str, Edit, &str, &str); 8] = [
    (
        "status proxied",
        |s| set(s, "cloudflare_load_balancer.status", "proxied", json!(true)),
        "DriftMismatch",
        "CfZoneShop",
    ),
    (
        "www not proxied",
        |s| set(s, "cloudflare_load_balancer.www", "proxied", json!(false)),
        "DriftMismatch",
        "CfZoneShop",
    ),
    (
        "cms not proxied",
        |s| set(s, "cloudflare_dns_record.cms", "proxied", json!(false)),
        "DriftKind",
        "CfDnsRecordCms",
    ),
    (
        "www disabled",
        |s| set(s, "cloudflare_load_balancer.www", "enabled", json!(false)),
        "DriftKind",
        "CfLoadBalancerWww",
    ),
    (
        "partner",
        |s| {
            set(
                s,
                "google_compute_firewall.allow_cloudflare",
                "source_ranges",
                json!(["198.51.100.0/24"]),
            )
        },
        "DriftMismatch",
        "FirewallAllowCloudflare",
    ),
    (
        "every source",
        |s| {
            values(s, "aws_security_group.cf_only")["ingress"][0]["cidr_blocks"]
                .as_array_mut()
                .unwrap()
                .push(json!("0.0.0.0/0"))
        },
        "DriftMismatch",
        "SecurityGroupCfOnly",
    ),
    (
        "cf_wide removed",
        |s| {
            remove_resource(s, "aws_vpc_security_group_ingress_rule.cf_wide");
            values(s, "aws_security_group.cf_only")["ingress"]
                .as_array_mut()
                .unwrap()
                .retain(|i| i["cidr_blocks"] != json!(["104.16.0.0/12"]));
        },
        "DriftMismatch",
        "SecurityGroupCfOnly",
    ),
    (
        "zone removed",
        |s| remove_resource(s, "cloudflare_zone.shop"),
        "DriftMissing",
        "CfZoneShop",
    ),
];

#[test]
fn every_row_of_the_drift_table_gives_one_finding() {
    let (_dir, path) = model_with(true);
    for (row, edit, code, name) in ROWS {
        let mut state = cfsecure_state();
        edit(&mut state);
        let run = drift_with(&path, &state);
        let found = coded(&run);
        assert_eq!(found.len(), 1, "{row}\n{}", run.stdout);
        assert_eq!(found[0].0, code, "{row}: {}", found[0].1);
        assert!(
            found[0].1.starts_with(&format!("`{name}`")),
            "{row}: {}",
            found[0].1
        );
    }
}

#[test]
fn the_messages_name_what_differs() {
    let (_dir, path) = model_with(true);
    let mut state = cfsecure_state();
    set(
        &mut state,
        "cloudflare_load_balancer.www",
        "proxied",
        json!(false),
    );
    let found = coded(&drift_with(&path, &state));
    assert!(found[0].1.ends_with("forwardsTo: model [`cloudflare_dns_record.cms`, `cloudflare_load_balancer.www`], state [`cloudflare_dns_record.cms`]"), "{}", found[0].1);
    let mut state = cfsecure_state();
    set(
        &mut state,
        "google_compute_firewall.allow_cloudflare",
        "source_ranges",
        json!(["198.51.100.0/24"]),
    );
    let found = coded(&drift_with(&path, &state));
    assert!(
        found[0]
            .1
            .ends_with("allows: model [`Internet`], state [`198.51.100.0/24`]"),
        "{}",
        found[0].1
    );
}

#[test]
fn without_resists_compromise_only_c2_and_a_removed_resource_are_found() {
    let (_dir, path) = model_with(false);
    for (row, edit, code, _) in ROWS {
        let mut state = cfsecure_state();
        edit(&mut state);
        let found = coded(&drift_with(&path, &state));
        if matches!(code, "DriftKind" | "DriftMissing") {
            assert_eq!(found.len(), 1, "{row}: {found:?}");
            assert_eq!(found[0].0, code, "{row}");
        } else {
            assert!(found.is_empty(), "{row}: {found:?}");
        }
    }
}

/// A `requires` written on a zone is the model's own: the generator writes none on a zone, so
/// the state's empty set says nothing (review of P32).
#[test]
fn a_requires_written_on_a_zone_is_no_drift() {
    let (dir, path) = model_with(false);
    let file = dir.path().join("generated.infra");
    let text = read(file.clone()).replacen(
        "forwardsTo: [CfLoadBalancerWww, CfDnsRecordCms], fulfils",
        "forwardsTo: [CfLoadBalancerWww, CfDnsRecordCms], requires: [RegionBackendServiceAdmin], fulfils",
        1,
    );
    assert!(text.contains("requires: [RegionBackendServiceAdmin]"));
    std::fs::write(file, text).unwrap();
    let run = drift_with(&path, &cfsecure_state());
    assert!(coded(&run).is_empty(), "{}", run.stdout);
}
