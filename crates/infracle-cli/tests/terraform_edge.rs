//! Cloudflare in `infracle import terraform` and `infracle drift` (docs/cloudflare.md, C2), on
//! `prototype/terraform/edge.tfstate.json` (Cloudflare in front of the GCP shop) and on small
//! states built here.

mod common;
use common::unmarked::{plain, unmarked};
use common::*;
use serde_json::{json, Value};
use std::path::PathBuf;

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn edge_state_path() -> PathBuf {
    repo_root().join("prototype/terraform/edge.tfstate.json")
}

fn edge_state() -> Value {
    serde_json::from_str(&read(edge_state_path())).unwrap()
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

fn has_decl(out: &str, name: &str) -> bool {
    out.lines()
        .any(|l| l.starts_with(&format!("const {name}:")))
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

fn drift_with(model: &str, state: &Value) -> Run {
    let (_dir, path) = state_file(state);
    infracle(&["drift", model, &path])
}

fn drift_edge(state: &Value) -> Run {
    drift_with(&sample("terraform-edge"), state)
}

/// The lines of a drift report that are diagnostics.
fn findings(run: &Run) -> Vec<&str> {
    run.stdout
        .lines()
        .filter(|l| l.contains(": error[") || l.contains(": warning["))
        .collect()
}

/// The one diagnostic a drift run reports, which must have `code` and name `name`.
fn one_finding(run: &Run, code: &str, name: &str) -> String {
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains(&format!("error[{code}]")) && found[0].contains(&format!("`{name}`")),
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

/// The files of `samples/terraform-edge/` in a temporary directory, with `edit` applied to the
/// text of the generated one.
fn edge_model_with(edit: impl Fn(String) -> String) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    for name in ["generated.infra", "intent.infra"] {
        let text = read(repo_root().join("samples/terraform-edge").join(name));
        let text = if name == "generated.infra" {
            edit(text)
        } else {
            text
        };
        std::fs::write(dir.path().join(name), text).unwrap();
    }
    let path = dir.path().display().to_string();
    (dir, path)
}

// ---- the example of docs/cloudflare.md ----------------------------------------------------------

/// `text` without its `Account` declarations and without `account` on its components.
fn without_accounts(text: &str) -> String {
    text.lines()
        .filter(|l| !(l.starts_with("const ") && l.contains(": Account = ")))
        .map(|l| {
            let mut l = l.to_string();
            while let Some(at) = l.find(", account: ") {
                let name = at + ", account: ".len();
                let end = l[name..]
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .map_or(l.len(), |e| name + e);
                l.replace_range(at..end, "");
            }
            l + "\n"
        })
        .collect()
}

/// The generated half of `samples/terraform-edge/` is what `import` writes, and so is the
/// expected output of the design with S2b's, S2c's and P21's additions (docs/compromise.md, S2b
/// and S2c, Existing output; docs/terraform.md, Entry and forwarding targets), which the S2b, S2c and P21 prototypes write (`scripts/gen-oracle.sh`). Regenerate it with
/// `infracle import terraform prototype/terraform/edge.tfstate.json > samples/terraform-edge/generated.infra`.
#[test]
fn import_of_the_edge_state_is_the_expected_file_and_the_generated_half_of_the_sample() {
    let run = infracle(&[
        "import",
        "terraform",
        &edge_state_path().display().to_string(),
    ]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    // The prototypes predate P47's accounts: the components' `account` and the `Account`
    // declarations are left out of that comparison (docs/grant-scope.md, Implemented), and so are the
    // managed group and what the machines are given (docs/compute-roles.md, P51e).
    let text = plain(&run.stdout);
    let lines = text.split_inclusive('\n');
    let old: String = lines
        .filter(|l| !l.contains("the state gives null for"))
        .collect();
    assert_eq!(
        without_accounts(&without_groups(&old)),
        without_groups(&read(repo_root().join(
            "crates/infracle-cli/tests/oracle/terraform/edge.entry_import.txt"
        )))
    );
    assert_eq!(
        run.stdout,
        read(repo_root().join("samples/terraform-edge/generated.infra"))
    );
}

#[test]
fn the_cloudflare_part_is_the_block_of_the_document() {
    let doc = read(repo_root().join("docs/cloudflare.md"));
    let block = doc
        .split("```ts\n")
        .find(|b| b.starts_with("import { BusinessProxy }"))
        .and_then(|b| b.split("```").next())
        .expect("docs/cloudflare.md has the block of the C2 example");
    let out = read(repo_root().join("samples/terraform-edge/generated.infra"));
    for line in block.lines().filter(|l| !l.is_empty()) {
        assert!(out.lines().any(|l| l == line), "{line}");
    }
}

#[test]
fn the_edge_sample_checks_with_no_error_and_no_warning() {
    let run = infracle(&["check", &sample("terraform-edge")]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(!run.stdout.contains("warning["), "{}", run.stdout);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
}

/// The minimal cut sets the table of the C2 example lists for a service, as sorted sets of names.
fn doc_cut_sets(service: &str) -> Vec<Vec<String>> {
    let doc = read(repo_root().join("docs/cloudflare.md"));
    let row = doc
        .lines()
        .find(|l| l.starts_with(&format!("| `{service}` | {{")))
        .unwrap_or_else(|| panic!("docs/cloudflare.md has no cut sets of {service}"));
    let cell = row.split(" | ").nth(1).unwrap().trim_end_matches(" |");
    let mut sets: Vec<Vec<String>> = cell
        .split("}, {")
        .map(|s| {
            let mut names: Vec<String> = s
                .trim_matches(|c| c == '{' || c == '}')
                .split(", ")
                .map(String::from)
                .collect();
            names.sort();
            names
        })
        .collect();
    sets.sort();
    sets
}

/// The minimal cut sets `cuts` prints for a service.
fn cut_sets(out: &str, service: &str) -> Vec<Vec<String>> {
    let block = out
        .split("\nservice ")
        .find(|b| b.starts_with(&format!("{service} ")))
        .unwrap_or_else(|| panic!("no service {service} in\n{out}"));
    let block = block.split("\n\n").next().unwrap();
    let mut sets: Vec<Vec<String>> = block
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('{'))
        .map(|l| {
            let mut names: Vec<String> = l
                .trim_matches(|c| c == '{' || c == '}')
                .split(", ")
                .map(String::from)
                .collect();
            names.sort();
            names
        })
        .collect();
    sets.sort();
    sets
}

#[test]
fn the_cut_sets_of_www_and_api_are_the_ones_the_document_lists() {
    let run = infracle(&["cuts", &sample("terraform-edge")]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    for service in ["Www", "Api"] {
        let doc = doc_cut_sets(service);
        assert_eq!(doc.len(), 7, "{doc:?}");
        assert_eq!(cut_sets(&run.stdout, service), doc, "{service}");
    }
}

// ---- drift: the table of C2 drift check ---------------------------------------------------

#[test]
fn the_state_the_edge_model_was_generated_from_has_no_drift() {
    no_drift(&infracle(&[
        "drift",
        &sample("terraform-edge"),
        &edge_state_path().display().to_string(),
    ]));
}

#[test]
fn a_zone_on_the_pro_plan_is_one_kind_drift() {
    let mut state = edge_state();
    edit_values(&mut state, "cloudflare_zone.shop", |v| {
        v["plan"]["legacy_id"] = json!("pro")
    });
    let line = one_finding(&drift_edge(&state), "DriftKind", "CfZoneShop");
    assert!(
        line.contains("`CfZoneShop` extends `BusinessProxy`, but the state's `cloudflare_zone.shop` is a `Component`"),
        "{line}"
    );
}

#[test]
fn a_disabled_pool_is_one_members_mismatch_of_the_load_balancer() {
    let mut state = edge_state();
    edit_values(&mut state, "cloudflare_load_balancer_pool.gcp", |v| {
        v["enabled"] = json!(false)
    });
    let line = one_finding(&drift_edge(&state), "DriftMismatch", "CfLoadBalancerWww");
    assert!(
        line.contains("members: model [`google_compute_global_forwarding_rule.app`, origin `shop-alb-123.ap-northeast-1.elb.amazonaws.com`], state [origin `shop-alb-123.ap-northeast-1.elb.amazonaws.com`]"),
        "{line}"
    );
    assert!(!line.contains("needs:"), "{line}");
}

#[test]
fn a_new_address_of_an_origin_is_one_members_mismatch_of_the_load_balancer() {
    let mut state = edge_state();
    edit_values(&mut state, "cloudflare_load_balancer_pool.aws", |v| {
        v["origins"][0]["address"] = json!("shop-alb-456.ap-northeast-1.elb.amazonaws.com")
    });
    let line = one_finding(&drift_edge(&state), "DriftMismatch", "CfLoadBalancerWww");
    assert!(
        line.contains("state [`google_compute_global_forwarding_rule.app`, origin `shop-alb-456.ap-northeast-1.elb.amazonaws.com`]"),
        "{line}"
    );
}

#[test]
fn a_pool_without_a_monitor_leaves_the_first_pool_only() {
    let mut state = edge_state();
    edit_values(&mut state, "cloudflare_load_balancer_pool.gcp", |v| {
        v.as_object_mut().unwrap().remove("monitor");
    });
    let line = one_finding(&drift_edge(&state), "DriftMismatch", "CfLoadBalancerWww");
    assert!(
        line.contains("state [`google_compute_global_forwarding_rule.app`]"),
        "{line}"
    );
    // The first pool `gcp` has one origin, so `needs` stays 1.
    assert!(!line.contains("needs:"), "{line}");
}

#[test]
fn a_record_no_longer_proxied_is_one_kind_drift() {
    let mut state = edge_state();
    edit_values(&mut state, "cloudflare_dns_record.api", |v| {
        v["proxied"] = json!(false)
    });
    let line = one_finding(&drift_edge(&state), "DriftKind", "CfDnsRecordApi");
    assert!(
        line.contains(
            "`CfDnsRecordApi` is a role, but the state's `cloudflare_dns_record.api` makes none"
        ),
        "{line}"
    );
}

#[test]
fn a_removed_load_balancer_is_one_missing_declaration() {
    let mut state = edge_state();
    remove_resource(&mut state, "cloudflare_load_balancer.www");
    let line = one_finding(&drift_edge(&state), "DriftMissing", "CfLoadBalancerWww");
    assert!(line.contains("`cloudflare_load_balancer.www`"), "{line}");
}

#[test]
fn a_removed_origin_resource_is_one_missing_declaration_and_no_members_mismatch() {
    // The state then makes an origin outside it from 198.51.100.7, for both roles. The missing
    // declaration is the one finding of that cause.
    let mut state = edge_state();
    remove_resource(&mut state, "google_compute_global_forwarding_rule.app");
    one_finding(
        &drift_edge(&state),
        "DriftMissing",
        "GlobalForwardingRuleApp",
    );
}

#[test]
fn a_new_label_of_an_external_origin_is_no_drift() {
    let (_dir, model) = edge_model_with(|text| {
        text.edit(
            "{ label: \"shop-alb-123.ap-northeast-1.elb.amazonaws.com\", type: \"origin\"",
            "{ label: \"AWS 側の ALB\", type: \"origin\"",
        )
    });
    no_drift(&drift_with(&model, &edge_state()));
}

// ---- drift: the rules beside the table --------------------------------------------------------

#[test]
fn a_new_address_of_an_external_origin_in_the_model_is_a_members_mismatch() {
    let (_dir, model) = edge_model_with(|text| {
        text.edit(
            "address: \"shop-alb-123.ap-northeast-1.elb.amazonaws.com\"",
            "address: \"shop-alb-999.ap-northeast-1.elb.amazonaws.com\"",
        )
    });
    let line = one_finding(
        &drift_with(&model, &edge_state()),
        "DriftMismatch",
        "CfLoadBalancerWww",
    );
    assert!(
        line.contains("members: model [`google_compute_global_forwarding_rule.app`, origin `shop-alb-999.ap-northeast-1.elb.amazonaws.com`]"),
        "{line}"
    );
    // Case and a trailing dot are not differences.
    let (_dir, model) = edge_model_with(|text| {
        text.edit(
            "address: \"shop-alb-123.ap-northeast-1.elb.amazonaws.com\"",
            "address: \"Shop-ALB-123.ap-northeast-1.elb.amazonaws.com.\"",
        )
    });
    no_drift(&drift_with(&model, &edge_state()));
}

#[test]
fn needs_of_a_cloudflare_role_is_compared() {
    let (_dir, model) = edge_model_with(|text| {
        text.edit(
            "label: \"cloudflare_load_balancer.www\", needs: 1,",
            "label: \"cloudflare_load_balancer.www\", needs: 2,",
        )
    });
    let run = drift_with(&model, &edge_state());
    let line = one_finding(&run, "DriftMismatch", "CfLoadBalancerWww");
    assert!(line.contains("needs: model 2, state 1"), "{line}");
}

#[test]
fn only_the_generated_edge_among_the_requires_is_compared() {
    // Without the edge, the role says a zone failure does not stop it.
    let (_dir, model) = edge_model_with(|text| {
        text.edit(
            "needs: 1, requires: [CfZoneShopEdge], terraform: \"cloudflare_load_balancer.www\"",
            "needs: 1, terraform: \"cloudflare_load_balancer.www\"",
        )
    });
    let line = one_finding(
        &drift_with(&model, &edge_state()),
        "DriftMismatch",
        "CfLoadBalancerWww",
    );
    assert!(
        line.contains("requires: model has no edge of `cloudflare_zone.shop`"),
        "{line}"
    );
    // The flow to the zone brings the edge with it, so a zone failure stops the role.
    let (_dir, model) = edge_model_with(|text| {
        text.edit(
            "requires: [CfZoneShopEdge], terraform: \"cloudflare_load_balancer.www\"",
            "requires: [ToZone], terraform: \"cloudflare_load_balancer.www\"",
        ) + "\nconst ToZone: Flow = { label: \"to the zone\", from: Internet, to: CfZoneShop }\n"
    });
    let run = drift_with(&model, &edge_state());
    assert!(!run.stdout.contains("CfLoadBalancerWww"), "{}", run.stdout);
    // A soft dependency on the edge does not stop the role either.
    let (_dir, model) = edge_model_with(|text| {
        text.edit(
            "requires: [CfZoneShopEdge], terraform: \"cloudflare_load_balancer.www\"",
            "requires: [soft(CfZoneShopEdge)], terraform: \"cloudflare_load_balancer.www\"",
        )
    });
    one_finding(
        &drift_with(&model, &edge_state()),
        "DriftMismatch",
        "CfLoadBalancerWww",
    );
    // A role the user adds is the model's own.
    let (_dir, model) = edge_model_with(|text| {
        text.edit(
            "requires: [CfZoneShopEdge], terraform: \"cloudflare_load_balancer.www\"",
            "requires: [CfZoneShopEdge, BackendServiceApp], terraform: \"cloudflare_load_balancer.www\"",
        )
    });
    no_drift(&drift_with(&model, &edge_state()));
}

#[test]
fn a_zone_written_with_the_root_type_is_right_only_for_a_plan_without_a_type() {
    let root = |text: String| {
        text.edit("import { BusinessProxy } from \"cloudflare\"\n", "")
            .edit(
                "const CfZoneShop: BusinessProxy = { label: \"cloudflare_zone.shop\",",
                "const CfZoneShop: Component = { label: \"cloudflare_zone.shop\", type: \"cdn\",",
            )
    };
    let (_dir, model) = edge_model_with(root);
    let line = one_finding(
        &drift_with(&model, &edge_state()),
        "DriftKind",
        "CfZoneShop",
    );
    assert!(
        line.contains("`CfZoneShop` does not extend `BusinessProxy`, but the state's `cloudflare_zone.shop` is a `BusinessProxy`"),
        "{line}"
    );
    let mut state = edge_state();
    edit_values(&mut state, "cloudflare_zone.shop", |v| {
        v["plan"]["legacy_id"] = json!("free")
    });
    no_drift(&drift_with(&model, &state));
    // An Enterprise zone written as Business.
    let mut state = edge_state();
    edit_values(&mut state, "cloudflare_zone.shop", |v| {
        v["plan"]["legacy_id"] = json!("enterprise")
    });
    let line = one_finding(&drift_edge(&state), "DriftKind", "CfZoneShop");
    assert!(
        line.contains("`CfZoneShop` extends `BusinessProxy`, but the state's `cloudflare_zone.shop` is a `EnterpriseProxy`"),
        "{line}"
    );
}

#[test]
fn a_record_whose_host_name_a_load_balancer_takes_is_a_kind_drift() {
    let mut state = edge_state();
    edit_values(&mut state, "cloudflare_dns_record.api", |v| {
        v["name"] = json!("www.shop.example")
    });
    one_finding(&drift_edge(&state), "DriftKind", "CfDnsRecordApi");
}

#[test]
fn a_disabled_load_balancer_is_a_kind_drift() {
    // Like a record that is no longer proxied, a disabled load balancer makes no role, and the
    // model's role would say traffic still reaches the origins (docs/cloudflare.md, C2 drift check).
    let mut state = edge_state();
    edit_values(&mut state, "cloudflare_load_balancer.www", |v| {
        v["enabled"] = json!(false)
    });
    let line = one_finding(&drift_edge(&state), "DriftKind", "CfLoadBalancerWww");
    assert!(
        line.contains("a load balancer is a role when it is enabled"),
        "{line}"
    );
}

#[test]
fn a_zone_the_model_does_not_write_is_one_unmodeled_warning() {
    let (_dir, model) =
        edge_model_with(|text| text.edit(", terraform: \"cloudflare_zone.shop\" }", " }"));
    let run = drift_with(&model, &edge_state());
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("warning[DriftUnmodeled]")
            && found[0].contains("`cloudflare_zone.shop` (cloudflare_zone)"),
        "{}",
        found[0]
    );
}

// ---- generation on small states ---------------------------------------------------------------

fn resource(ty: &str, name: &str, values: Value) -> Value {
    json!({
        "address": format!("{ty}.{name}"),
        "mode": "managed",
        "type": ty,
        "name": name,
        "values": values,
    })
}

fn state_of(resources: Vec<Value>) -> Value {
    json!({
        "format_version": "1.0",
        "values": { "root_module": { "resources": resources } },
    })
}

const ZONE_ID: &str = "z0";

fn zone(plan: &str) -> Value {
    resource(
        "cloudflare_zone",
        "shop",
        json!({ "id": ZONE_ID, "name": "shop.example", "plan": { "legacy_id": plan } }),
    )
}

/// A pool: `origins` are (address, enabled, weight).
fn pool(name: &str, monitor: bool, minimum: i64, origins: &[(&str, bool, i64)]) -> Value {
    let mut values = json!({
        "id": format!("pool-{name}"),
        "enabled": true,
        "minimum_origins": minimum,
        "origins": origins
            .iter()
            .enumerate()
            .map(|(i, (address, enabled, weight))| json!({
                "name": format!("o{i}"),
                "address": address,
                "enabled": enabled,
                "weight": weight,
            }))
            .collect::<Vec<_>>(),
    });
    if monitor {
        values["monitor"] = json!("monitor-1");
    }
    resource("cloudflare_load_balancer_pool", name, values)
}

fn load_balancer(name: &str, host: &str, defaults: &[&str], fallback: &str) -> Value {
    resource(
        "cloudflare_load_balancer",
        name,
        json!({
            "id": format!("lb-{name}"),
            "zone_id": ZONE_ID,
            "name": host,
            "enabled": true,
            "proxied": true,
            "default_pools": defaults.iter().map(|p| format!("pool-{p}")).collect::<Vec<_>>(),
            "fallback_pool": format!("pool-{fallback}"),
            "region_pools": {},
            "pop_pools": {},
            "country_pools": {},
        }),
    )
}

fn record(name: &str, host: &str, ty: &str, content: &str, proxied: bool) -> Value {
    resource(
        "cloudflare_dns_record",
        name,
        json!({
            "id": format!("rec-{name}"),
            "zone_id": ZONE_ID,
            "name": host,
            "type": ty,
            "content": content,
            "proxied": proxied,
        }),
    )
}

/// Two AWS instances with public addresses, in two zones.
fn instances() -> Vec<Value> {
    ["a", "c"]
        .iter()
        .enumerate()
        .map(|(i, z)| {
            resource(
                "aws_instance",
                z,
                json!({
                    "id": format!("i-{z}"),
                    "region": "ap-northeast-1",
                    "availability_zone": format!("ap-northeast-1{z}"),
                    "public_ip": format!("192.0.2.{}", i + 1),
                    "public_dns": format!("ec2-{z}.example"),
                }),
            )
        })
        .collect()
}

fn with(base: Vec<Value>, more: Vec<Value>) -> Value {
    state_of(base.into_iter().chain(more).collect())
}

#[test]
fn a_zone_is_typed_by_its_plan_and_an_r2_bucket_is_r2() {
    for (plan, ty) in [
        ("business", "BusinessProxy"),
        ("enterprise", "EnterpriseProxy"),
        ("pro", "Component"),
        ("free", "Component"),
    ] {
        let out = import_of(&state_of(vec![zone(plan)]));
        let line = decl_line(&out, "CfZoneShop");
        assert!(
            line.starts_with(&format!("const CfZoneShop: {ty} = ")),
            "{line}"
        );
        assert_eq!(line.contains("type: \"cdn\""), ty == "Component", "{line}");
        assert!(
            line.contains("scope: \"global\", attaches: [Internet], fulfils: [CfZoneShopEdge], terraform: \"cloudflare_zone.shop\""),
            "{line}"
        );
        assert_eq!(
            decl_line(&out, "CfZoneShopEdge"),
            "const CfZoneShopEdge: Role = { label: \"cloudflare_zone.shop (edge)\", needs: 1 }"
        );
    }
    let out = import_of(&state_of(vec![resource(
        "cloudflare_r2_bucket",
        "assets",
        json!({ "id": "assets", "name": "assets" }),
    )]));
    assert!(out.contains("import { R2 } from \"cloudflare\"\n"), "{out}");
    assert_eq!(
        decl_line(&out, "CfR2BucketAssets"),
        "const CfR2BucketAssets: R2 = { label: \"cloudflare_r2_bucket.assets\", scope: \"global\", terraform: \"cloudflare_r2_bucket.assets\" }"
    );
}

#[test]
fn a_record_cloudflare_does_not_proxy_is_not_modeled() {
    let out = import_of(&state_of(vec![
        zone("business"),
        record("plain", "plain.shop.example", "A", "192.0.2.1", false),
        record("mx", "shop.example", "MX", "mx.example", true),
    ]));
    assert!(!has_decl(&out, "CfDnsRecordPlain"), "{out}");
    assert!(!has_decl(&out, "CfDnsRecordMx"), "{out}");
    assert!(
        out.ends_with(
            "// not modeled: cloudflare_dns_record.plain (cloudflare_dns_record)\n\
         // not modeled: cloudflare_dns_record.mx (cloudflare_dns_record)\n"
        ),
        "{out}"
    );
}

#[test]
fn an_origin_resolves_by_each_attribute_of_the_table() {
    let gcp_instance = resource(
        "google_compute_instance",
        "web",
        json!({
            "id": "projects/p/zones/asia-northeast1-a/instances/web",
            "zone": "asia-northeast1-a",
            "network_interface": [{ "access_config": [{ "nat_ip": "198.51.100.20" }] }],
        }),
    );
    let cases: Vec<(&str, Vec<Value>, &str)> = vec![
        (
            "Shop-ALB.example.",
            vec![resource(
                "aws_lb",
                "shop",
                json!({ "id": "lb-1", "region": "ap-northeast-1", "dns_name": "shop-alb.example" }),
            )],
            "LbShop",
        ),
        ("192.0.2.1", instances(), "InstanceA"),
        ("EC2-C.example", instances(), "InstanceC"),
        (
            "203.0.113.5",
            instances()
                .into_iter()
                .chain([resource(
                    "aws_eip",
                    "c",
                    json!({ "id": "eipalloc-1", "public_ip": "203.0.113.5", "instance": "i-c" }),
                )])
                .collect(),
            "InstanceC",
        ),
        (
            "198.51.100.7",
            vec![resource(
                "google_compute_global_forwarding_rule",
                "app",
                json!({ "id": "projects/p/global/forwardingRules/app", "ip_address": "198.51.100.7" }),
            )],
            "GlobalForwardingRuleApp",
        ),
        (
            "198.51.100.8",
            vec![resource(
                "google_compute_forwarding_rule",
                "batch",
                json!({
                    "id": "projects/p/regions/asia-northeast1/forwardingRules/batch",
                    "region": "asia-northeast1",
                    "ip_address": "198.51.100.8",
                }),
            )],
            "ForwardingRuleBatch",
        ),
        ("198.51.100.20", vec![gcp_instance], "InstanceWeb"),
    ];
    for (content, others, member) in cases {
        let out = import_of(&with(
            others,
            vec![
                zone("business"),
                record("api", "api.shop.example", "CNAME", content, true),
            ],
        ));
        let line = decl_line(&out, member);
        assert!(line.contains("CfDnsRecordApi]"), "{content}: {line}");
        assert!(
            !out.contains("CfOrigin"),
            "{content} resolves to no resource:\n{out}"
        );
    }
}

#[test]
fn an_origin_two_resources_answer_on_is_an_external_component() {
    let mut both = instances();
    edit_values_of(&mut both[1], |v| v["public_ip"] = json!("192.0.2.1"));
    let out = import_of(&with(
        both,
        vec![
            zone("business"),
            record("api", "api.shop.example", "A", "192.0.2.1", true),
        ],
    ));
    assert!(!decl_line(&out, "InstanceA").contains("fulfils"), "{out}");
    assert!(!decl_line(&out, "InstanceC").contains("fulfils"), "{out}");
    assert_eq!(
        decl_line(&out, "CfOrigin192021"),
        "const CfOrigin192021: Component = { label: \"192.0.2.1\", type: \"origin\", scope: \"external\", attaches: [Internet], fulfils: [CfDnsRecordApi], address: \"192.0.2.1\" }"
    );
    assert!(
        notes(&out).contains(&"// note: cloudflare_dns_record.api: origin 192.0.2.1 is the address of aws_instance.a, aws_instance.c, so none of them is chosen; CfOrigin192021 stands for it"),
        "{out}"
    );
    // An elastic IP of an instance and the instance's own public IP are one origin.
    let eip = resource(
        "aws_eip",
        "a",
        json!({ "id": "eipalloc-1", "public_ip": "192.0.2.1", "instance": "i-a" }),
    );
    let out = import_of(&with(
        instances().into_iter().chain([eip]).collect(),
        vec![
            zone("business"),
            record("api", "api.shop.example", "A", "192.0.2.1", true),
        ],
    ));
    assert!(
        decl_line(&out, "InstanceA").contains("fulfils: [CfDnsRecordApi]"),
        "{out}"
    );
}

fn edit_values_of(resource: &mut Value, edit: impl FnOnce(&mut Value)) {
    let before = resource["values"].clone();
    edit(&mut resource["values"]);
    assert_ne!(resource["values"], before, "the edit changed nothing");
}

#[test]
fn records_of_one_host_name_are_one_role_that_needs_every_origin() {
    let out = import_of(&with(
        instances(),
        vec![
            zone("business"),
            record("api", "api.shop.example", "A", "192.0.2.1", true),
            record("other", "other.shop.example", "A", "192.0.2.1", true),
            record("api2", "API.shop.example.", "A", "192.0.2.2", true),
        ],
    ));
    assert_eq!(
        decl_line(&out, "CfDnsRecordApi"),
        "const CfDnsRecordApi: Role = { label: \"cloudflare_dns_record.api\", needs: 2, requires: [CfZoneShopEdge], terraform: \"cloudflare_dns_record.api\" }"
    );
    assert!(!has_decl(&out, "CfDnsRecordApi2"), "{out}");
    assert!(
        decl_line(&out, "InstanceA").contains("fulfils: [CfDnsRecordApi, CfDnsRecordOther]"),
        "{out}"
    );
    assert!(
        decl_line(&out, "InstanceC").contains("fulfils: [CfDnsRecordApi]"),
        "{out}"
    );
    assert!(
        notes(&out).contains(&"// note: cloudflare_dns_record.api2: has the host name api.shop.example of cloudflare_dns_record.api; CfDnsRecordApi stands for both"),
        "{out}"
    );
}

#[test]
fn a_load_balancer_takes_the_host_name_from_a_record() {
    let out = import_of(&with(
        instances(),
        vec![
            zone("business"),
            pool("p", true, 1, &[("192.0.2.1", true, 1)]),
            load_balancer("www", "www.shop.example", &["p"], "p"),
            record("www", "www.shop.example", "A", "192.0.2.2", true),
        ],
    ));
    assert!(has_decl(&out, "CfLoadBalancerWww"), "{out}");
    assert!(!has_decl(&out, "CfDnsRecordWww"), "{out}");
    assert!(!decl_line(&out, "InstanceC").contains("fulfils"), "{out}");
    assert!(
        notes(&out).contains(&"// note: cloudflare_dns_record.www: cloudflare_load_balancer.www has the host name www.shop.example too and takes precedence; no role"),
        "{out}"
    );
}

/// The `needs` of the role of `CfLoadBalancerWww`, and its line.
fn lb_role(out: &str) -> (u32, &str) {
    let line = decl_line(out, "CfLoadBalancerWww");
    let needs = line
        .split("needs: ")
        .nth(1)
        .and_then(|r| r.split(',').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no needs in {line}"));
    (needs, line)
}

/// The roles each instance fulfils, by name.
fn fulfils(out: &str, name: &str) -> String {
    let line = decl_line(out, name);
    line.split("fulfils: [")
        .nth(1)
        .and_then(|r| r.split(']').next())
        .unwrap_or("")
        .to_string()
}

/// Four instances with public IPs 192.0.2.1 to .4, for pools of two origins each.
fn four_instances() -> Vec<Value> {
    (1..=4)
        .map(|i| {
            resource(
                "aws_instance",
                &format!("i{i}"),
                json!({
                    "id": format!("i-{i}"),
                    "region": "ap-northeast-1",
                    "availability_zone": "ap-northeast-1a",
                    "public_ip": format!("192.0.2.{i}"),
                }),
            )
        })
        .collect()
}

fn two_pools(first_monitor: bool, first_minimum: i64) -> Vec<Value> {
    vec![
        zone("business"),
        pool(
            "a",
            first_monitor,
            first_minimum,
            &[("192.0.2.1", true, 1), ("192.0.2.2", true, 1)],
        ),
        pool(
            "b",
            true,
            1,
            &[
                ("192.0.2.3", true, 1),
                ("192.0.2.4", true, 1),
                ("192.0.2.9", true, 0),
            ],
        ),
        load_balancer("www", "www.shop.example", &["a"], "b"),
    ]
}

#[test]
fn two_monitored_pools_of_one_origin_each_are_the_union_with_needs_one() {
    let out = import_of(&with(four_instances(), two_pools(true, 1)));
    let (needs, _) = lb_role(&out);
    assert_eq!(needs, 1);
    for i in 1..=4 {
        assert_eq!(fulfils(&out, &format!("InstanceI{i}")), "CfLoadBalancerWww");
    }
    // An origin of weight 0 receives no traffic.
    assert!(!out.contains("CfOrigin192029"), "{out}");
    assert!(notes(&out).is_empty(), "{out}");
}

#[test]
fn a_pool_without_a_monitor_leaves_the_first_pool_with_needs_its_origins() {
    let out = import_of(&with(four_instances(), two_pools(false, 1)));
    let (needs, _) = lb_role(&out);
    assert_eq!(needs, 2);
    assert_eq!(fulfils(&out, "InstanceI1"), "CfLoadBalancerWww");
    assert_eq!(fulfils(&out, "InstanceI2"), "CfLoadBalancerWww");
    assert_eq!(fulfils(&out, "InstanceI3"), "");
    assert!(
        notes(&out).contains(&"// note: cloudflare_load_balancer.www: cloudflare_load_balancer_pool.a has no monitor, so traffic is steered without health; only the first pool cloudflare_load_balancer_pool.a counts, and needs is the number of its origins"),
        "{out}"
    );
}

#[test]
fn a_pool_that_needs_two_origins_beside_another_pool_leaves_the_first_pool() {
    let out = import_of(&with(four_instances(), two_pools(true, 2)));
    let (needs, _) = lb_role(&out);
    assert_eq!(needs, 2);
    assert_eq!(fulfils(&out, "InstanceI1"), "CfLoadBalancerWww");
    assert_eq!(fulfils(&out, "InstanceI3"), "");
    assert!(
        notes(&out).contains(&"// note: cloudflare_load_balancer.www: a pool needs more than one origin, which a role cannot write across pools; only the first pool cloudflare_load_balancer_pool.a counts, so the other pools add no redundancy"),
        "{out}"
    );
}

/// A pool that serves without two of its origins: `check` would ask what they hold, so the import says it.
#[test]
fn a_pool_that_serves_without_two_origins_has_interchangeable_members() {
    let import = |minimum: i64, count: usize| {
        let all = [
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.3",
            "192.0.2.4",
            "192.0.2.5",
        ];
        let origins = &all.map(|a| (a, true, 1))[..count];
        let mut resources = four_instances();
        resources.extend([
            zone("business"),
            pool("a", true, minimum, origins),
            load_balancer("www", "www.shop.example", &["a"], "a"),
        ]);
        import_of(&state_of(resources))
    };
    for (minimum, count, says) in [
        (1, 4, false),
        (2, 4, true),
        (3, 4, false),
        (3, 5, true),
        (4, 5, false),
    ] {
        let out = import(minimum, count);
        let (needs, line) = lb_role(&out);
        assert_eq!(i64::from(needs), minimum, "{line}");
        assert_eq!(line.contains("interchangeable: true"), says, "{line}");
        let (_dir, path) = fixture(&out);
        let run = infracle(&["check", &path]);
        assert!(!run.stderr.contains("QuorumUnstated"), "{}", run.stderr);
        assert!(!run.stdout.contains("QuorumUnstated"), "{}", run.stdout);
    }
}

#[test]
fn a_single_pool_needs_its_minimum_origins() {
    let mut resources = four_instances();
    resources.extend([
        zone("business"),
        pool(
            "a",
            true,
            2,
            &[
                ("192.0.2.1", true, 1),
                ("192.0.2.2", true, 1),
                ("192.0.2.3", false, 1),
            ],
        ),
        load_balancer("www", "www.shop.example", &["a"], "a"),
    ]);
    let out = import_of(&state_of(resources));
    let (needs, line) = lb_role(&out);
    assert_eq!(needs, 2, "{line}");
    assert_eq!(fulfils(&out, "InstanceI2"), "CfLoadBalancerWww");
    // A disabled origin is no member.
    assert_eq!(fulfils(&out, "InstanceI3"), "");
    assert!(notes(&out).is_empty(), "{out}");
    // A disabled pool is not used: the other pool is then the only one.
    let mut state = with(four_instances(), two_pools(true, 2));
    edit_values(&mut state, "cloudflare_load_balancer_pool.a", |v| {
        v["enabled"] = json!(false)
    });
    let out = import_of(&state);
    assert_eq!(lb_role(&out).0, 1);
    assert_eq!(fulfils(&out, "InstanceI1"), "");
    assert_eq!(fulfils(&out, "InstanceI3"), "CfLoadBalancerWww");
}

#[test]
fn a_disabled_load_balancer_makes_no_role() {
    let mut state = with(four_instances(), two_pools(true, 1));
    edit_values(&mut state, "cloudflare_load_balancer.www", |v| {
        v["enabled"] = json!(false)
    });
    let out = import_of(&state);
    assert!(!has_decl(&out, "CfLoadBalancerWww"), "{out}");
    assert_eq!(fulfils(&out, "InstanceI1"), "");
    assert_eq!(
        notes(&out),
        ["// note: cloudflare_load_balancer.www: the load balancer is disabled, so it sends to no origin; no role"]
    );
}

#[test]
fn region_pools_are_not_counted_and_are_noted() {
    let mut state = with(four_instances(), two_pools(true, 1));
    let before = import_of(&state);
    edit_values(&mut state, "cloudflare_load_balancer.www", |v| {
        v["region_pools"] = json!({ "WNAM": ["pool-a"] })
    });
    let out = import_of(&state);
    assert_eq!(
        notes(&out),
        ["// note: cloudflare_load_balancer.www: region_pools steer some clients only, so they are not counted"]
    );
    let decls = |o: &str| -> Vec<String> {
        o.lines()
            .filter(|l| l.starts_with("const "))
            .map(String::from)
            .collect()
    };
    assert_eq!(decls(&out), decls(&before));
}

// ---- rules of a load balancer (audit C3) --------------------------------------------------------

/// The pool of the edge state that holds the AWS origin.
const AWS_POOL: &str = "00000000000000000000000000000105";

fn with_rule(rule: Value) -> String {
    let mut state = edge_state();
    edit_values(&mut state, "cloudflare_load_balancer.www", |v| {
        v["rules"] = json!([rule])
    });
    import_of(&state)
}

fn role_line(text: &str) -> Option<&str> {
    text.lines()
        .find(|l| l.starts_with("const CfLoadBalancerWww: Role"))
}

/// The members of the load balancer's role: the declarations that fulfil it.
fn members(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| {
            l.split("fulfils: [")
                .nth(1)
                .and_then(|rest| rest.split(']').next())
                .is_some_and(|roles| roles.split(", ").any(|r| r == "CfLoadBalancerWww"))
        })
        .filter_map(|l| l.strip_prefix("const ")?.split(':').next())
        .collect()
}

#[test]
fn a_rule_for_every_request_that_overrides_the_pools_makes_the_members() {
    let base = import_of(&edge_state());
    assert!(members(&base).len() > 1, "{base}");
    let text = with_rule(
        json!({"name": "only-aws", "condition": "", "disabled": false,
        "priority": 0, "terminates": false, "fixed_response": null,
        "overrides": {"default_pools": [AWS_POOL], "fallback_pool": AWS_POOL}}),
    );
    assert_eq!(
        members(&text),
        ["CfOriginShopAlb123ApNortheast1ElbAmazonawsCom"],
        "{text}"
    );
    assert!(text.contains("rule only-aws overrides the pools of every request"));
}

#[test]
fn a_rule_that_answers_every_request_itself_leaves_no_role() {
    let text = with_rule(json!({"name": "maint", "condition": "", "disabled": false,
        "priority": 0, "terminates": true, "overrides": null,
        "fixed_response": {"status_code": 503, "message_body": "maintenance"}}));
    assert!(role_line(&text).is_none(), "{text}");
    assert!(text.contains("rule maint answers every request with a fixed response"));
    // As for a disabled load balancer, the sample's role is then a kind drift.
    let mut state = edge_state();
    edit_values(&mut state, "cloudflare_load_balancer.www", |v| {
        v["rules"] = json!([{"name": "maint", "condition": "",
            "fixed_response": {"status_code": 503}}])
    });
    let line = one_finding(&drift_edge(&state), "DriftKind", "CfLoadBalancerWww");
    assert!(line.contains("no rule answers every request"), "{line}");
}

#[test]
fn a_rule_with_a_condition_or_disabled_is_noted_or_ignored_and_changes_nothing() {
    let base = import_of(&edge_state());
    let fixed = json!({"status_code": 503});
    let conditional = with_rule(json!({"name": "some", "condition": "http.host eq \"a\"",
        "fixed_response": fixed}));
    assert_eq!(members(&conditional), members(&base));
    assert!(conditional.contains("rule some applies only to the requests that match"));
    let disabled = with_rule(json!({"name": "off", "condition": "", "disabled": true,
        "fixed_response": fixed}));
    assert_eq!(
        disabled.lines().skip(1).collect::<Vec<_>>(),
        base.lines().skip(1).collect::<Vec<_>>()
    );
}

/// A proxied CNAME to a DNS-only record of the state reaches what that record points to, here
/// the global forwarding rule, not an origin outside the state named after the record (audit C8).
#[test]
fn a_proxied_record_to_a_dns_only_record_reaches_its_target() {
    let mut state = edge_state();
    let all = state["values"]["root_module"]["resources"]
        .as_array_mut()
        .unwrap();
    let api = all
        .iter()
        .position(|r| r["address"] == "cloudflare_dns_record.api")
        .unwrap();
    let mut target = all[api].clone();
    target["address"] = json!("cloudflare_dns_record.origin");
    target["name"] = json!("origin");
    target["values"]["id"] = json!("000000000000000000000000000001ff");
    target["values"]["name"] = json!("origin.shop.example");
    target["values"]["proxied"] = json!(false);
    all.push(target);
    edit_values(&mut state, "cloudflare_dns_record.api", |v| {
        v["type"] = json!("CNAME");
        v["content"] = json!("origin.shop.example");
    });
    let text = import_of(&state);
    assert!(!text.contains("CfOriginOriginShopExample"), "{text}");
    let rule = text
        .lines()
        .find(|l| l.starts_with("const GlobalForwardingRuleApp:"))
        .unwrap();
    assert!(rule.contains("CfDnsRecordApi"), "{rule}");
    assert!(
        text.contains("origin.shop.example is the DNS-only record cloudflare_dns_record.origin")
    );
}
