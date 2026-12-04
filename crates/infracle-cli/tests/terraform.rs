//! `infracle import terraform` and `infracle drift` (docs/terraform.md), on the state of
//! `prototype/terraform/`: a `terraform show -json` of `shop.tf` made without an AWS account.

mod common;
use common::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn state_path() -> PathBuf {
    repo_root().join("prototype/terraform/shop.tfstate.json")
}

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn import_fixture() -> Run {
    infracle(&["import", "terraform", &state_path().display().to_string()])
}

// ---- import -----------------------------------------------------------------------------------

/// The generated half of `samples/terraform/` is what `import` writes. Regenerate it with
/// `infracle import terraform prototype/terraform/shop.tfstate.json > samples/terraform/generated.infra`.
#[test]
fn import_writes_the_generated_half_of_the_terraform_sample() {
    let run = import_fixture();
    assert_eq!(run.code, 0);
    assert_eq!(
        run.stdout,
        read(repo_root().join("samples/terraform/generated.infra"))
    );
}

#[test]
fn the_generated_file_checks_with_no_error_and_no_warning_beside_the_hand_written_flows() {
    let run = infracle(&["check", &sample("terraform")]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(!run.stdout.contains("warning["), "{}", run.stdout);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
}

#[test]
fn paths_of_the_sample_are_the_block_of_the_document() {
    let doc = read(repo_root().join("docs/terraform.md"));
    let block = doc
        .split("```text\n")
        .find(|b| b.starts_with("UserIn "))
        .and_then(|b| b.split("```").next())
        .expect("docs/terraform.md has the paths block");
    let run = infracle(&["paths", &sample("terraform")]);
    assert_eq!(run.code, 0);
    let (bounds, paths) = run
        .stdout
        .split_once("\n\n")
        .expect("a bounds line, a blank line");
    assert!(bounds.starts_with("bounds: "), "{bounds}");
    assert_eq!(paths, block);
}

#[test]
fn the_cut_sets_of_the_payment_flow_are_the_ones_the_document_lists() {
    let run = infracle(&["cuts", &sample("terraform")]);
    let flow = run
        .stdout
        .split("flow PayA ")
        .nth(1)
        .and_then(|s| s.split("\n\n").next())
        .expect("a PayA section");
    for set in [
        "{ApNortheast1}",
        "{ApNortheast1a}",
        "{InternetGatewayIgw}",
        "{NatGatewayNatA}",
    ] {
        assert!(flow.contains(set), "{set} in {flow}");
    }
    assert!(flow.contains("minimal cut sets (size <= 3): 4"), "{flow}");
}

// The declarations of a generated file as the prototype and the Rust generator share them. The
// prototype writes the root types and keeps the address in the label; the Rust generator writes
// the presets, the `terraform` field and the escaped address in the label. So the comparison
// leaves out label, terraform and the spelling of the type, and keeps the root kind, the
// `type` the type gives, and every field the two make.

/// The kind of node a type makes, and the `type` the type's preset gives it.
fn kind_of(ty: &str) -> (&'static str, Option<&'static str>) {
    match ty {
        "Region" => ("region", None),
        "Zone" => ("zone", None),
        "Network" | "Vpc" | "Subnet" => ("network", None),
        "Component" => ("component", None),
        "InternetGateway" => ("component", Some("igw")),
        "NatGateway" => ("component", Some("nat")),
        "Ec2Instance" => ("component", Some("vm")),
        "RdsSingleAz" => ("component", Some("rdbms")),
        "Role" | "RdsMultiAz" => ("role", None),
        other => panic!("a type the comparison does not know: {other}"),
    }
}

/// `a, [b, c], { d: e }` cut at the commas outside brackets, braces and quotes.
fn top_level(text: &str) -> Vec<String> {
    let (mut parts, mut depth, mut quoted, mut escaped) = (Vec::new(), 0, false, false);
    let mut current = String::new();
    for c in text.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '[' | '{' | '(' if !quoted => depth += 1,
            ']' | '}' | ')' if !quoted => depth -= 1,
            ',' if !quoted && depth == 0 => {
                parts.push(std::mem::take(&mut current).trim().to_string());
                continue;
            }
            _ => {}
        }
        current.push(c);
    }
    parts.push(current.trim().to_string());
    parts
}

/// A value as a sorted set of its items: `[A, B]` and `A` read the same as lists of one.
fn items(value: &str) -> String {
    let inner = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(value);
    let mut items = top_level(inner);
    items.sort();
    items.join(" ")
}

fn canonical_decl(line: &str) -> (String, String) {
    let rest = line.strip_prefix("const ").unwrap();
    let (name, rest) = rest.split_once(": ").unwrap();
    let (ty, body) = rest.split_once(" = { ").unwrap();
    let body = body.strip_suffix(" }").unwrap();
    let (kind, given) = kind_of(ty);
    let mut fields = BTreeMap::new();
    for field in top_level(body) {
        let (key, value) = field.split_once(": ").unwrap();
        let value = match key {
            "label" | "terraform" => continue,
            "routes" => {
                let entries = value
                    .strip_prefix("{ ")
                    .unwrap()
                    .strip_suffix(" }")
                    .unwrap();
                let mut routes: Vec<String> = top_level(entries)
                    .iter()
                    .map(|e| {
                        let (k, v) = e.split_once(": ").unwrap();
                        format!("{k}=>{}", items(v))
                    })
                    .collect();
                routes.sort();
                routes.join(" ")
            }
            "in" | "partOf" | "attaches" | "fulfils" => items(value),
            _ => value.to_string(),
        };
        fields.insert(key.to_string(), value);
    }
    if let Some(ty) = given {
        // A preset that gives the `type` and a declaration that writes the same one agree.
        fields
            .entry("type".to_string())
            .or_insert(format!("\"{ty}\""));
    }
    let fields: Vec<String> = fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
    (name.to_string(), format!("{kind} {}", fields.join(" ")))
}

/// The declarations by name, and the comment lines (`// note` and `// not modeled`, with the
/// quotes of an address read as the prototype writes them) in order.
fn shared(text: &str) -> (BTreeMap<String, String>, Vec<String>) {
    let mut decls = BTreeMap::new();
    let mut comments = Vec::new();
    for line in text.lines() {
        if line.starts_with("const ") {
            let (name, decl) = canonical_decl(line);
            assert!(decls.insert(name.clone(), decl).is_none(), "{name} twice");
        } else if line.starts_with("// note:") || line.starts_with("// not modeled:") {
            comments.push(line.replace('"', "'"));
        }
    }
    (decls, comments)
}

#[test]
fn import_makes_the_declarations_the_prototype_makes() {
    let oracle =
        read(repo_root().join("crates/infracle-cli/tests/oracle/terraform/shop.tf_import.txt"));
    let (prototype, prototype_comments) = shared(&oracle);
    let (rust, rust_comments) = shared(&import_fixture().stdout);
    assert_eq!(prototype.len(), 19, "the declarations of the prototype");
    assert_eq!(
        rust.keys().collect::<Vec<_>>(),
        prototype.keys().collect::<Vec<_>>(),
        "the same declarations"
    );
    for (name, decl) in &prototype {
        assert_eq!(&rust[name], decl, "{name}");
    }
    assert_eq!(rust_comments, prototype_comments);
    assert_eq!(
        rust_comments.len(),
        7,
        "three notes (two routes, the typical switchover) and four resources not modeled"
    );
}

#[test]
fn the_declarations_carry_their_terraform_address_and_the_presets_of_the_aws_module() {
    let out = import_fixture().stdout;
    assert!(
        out.contains(
            "const SubnetPrivateA: Subnet = { label: \"aws_subnet.private[\\\"a\\\"]\", in: ApNortheast1a, \
             partOf: VpcShop, routes: { default: NatGatewayNatA }, \
             terraform: \"aws_subnet.private[\\\"a\\\"]\" }"
        ),
        "{out}"
    );
    assert!(out.contains(
        "import { Ec2Instance, InternetGateway, NatGateway, RdsMultiAz, Subnet, Vpc } from \"aws\""
    ));
    // The members of the Multi-AZ role are no resource: only the role has the address.
    assert!(out.contains("const DbInstanceOrders: RdsMultiAz = { label: \"aws_db_instance.orders\", needs: 1, switchover: 120s, replication: \"sync\", terraform: \"aws_db_instance.orders\" }"));
    let members: Vec<&str> = out
        .lines()
        .filter(|l| {
            l.starts_with("const DbInstanceOrdersP") || l.starts_with("const DbInstanceOrdersS")
        })
        .collect();
    assert_eq!(members.len(), 2);
    assert!(
        members.iter().all(|l| !l.contains("terraform:")),
        "{members:?}"
    );
}

#[test]
fn an_rds_member_attaches_to_the_subnet_of_its_own_zone_only() {
    // Attaching to both subnets of the group puts the connection to the standby inside the
    // source subnet, and the loss of the standby's zone no longer cuts it.
    let out = import_fixture().stdout;
    let line = |name: &str| {
        out.lines()
            .find(|l| l.starts_with(&format!("const {name}:")))
            .unwrap()
    };
    let primary = line("DbInstanceOrdersPrimary");
    let standby = line("DbInstanceOrdersStandby");
    assert!(primary.contains("attaches: [SubnetPrivateA]"), "{primary}");
    assert!(standby.contains("attaches: [SubnetPrivateC]"), "{standby}");
    let paths = infracle(&["paths", &sample("terraform")]).stdout;
    assert!(
        paths.contains(
            "ToDbA  app (1a) → DB standby\n  SubnetPrivateA -> local(VpcShop) -> SubnetPrivateC\n"
        ),
        "{paths}"
    );
    let cuts = infracle(&["cuts", &sample("terraform")]).stdout;
    let flow = cuts.split("flow ToDbA ").nth(1).unwrap();
    assert!(
        flow.contains("{ApNortheast1c}"),
        "the standby's zone cuts ToDbA: {flow}"
    );
}

#[test]
fn import_of_a_plan_or_a_missing_file_is_an_error_with_the_reason() {
    let (_dir, plan) = state_file(&json!({"format_version": "1.2", "planned_values": {}}));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_infracle"))
        .args(["import", "terraform", &plan])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("plan"));
    assert!(out.stdout.is_empty());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_infracle"))
        .args(["import", "terraform", "/nonexistent/state.json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot read"));
}

#[test]
fn a_state_without_a_region_is_an_error_naming_the_resource() {
    let mut state = fixture_state();
    remove_attr(&mut state, "aws_vpc.shop", "region");
    let (_dir, path) = state_file(&state);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_infracle"))
        .args(["import", "terraform", &path])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("aws_vpc.shop") && err.contains("`region`"),
        "{err}"
    );
}

// ---- drift ------------------------------------------------------------------------------------

fn fixture_state() -> Value {
    serde_json::from_str(&read(state_path())).unwrap()
}

fn state_file(state: &Value) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    std::fs::write(&path, serde_json::to_string_pretty(state).unwrap()).unwrap();
    let path = path.display().to_string();
    (dir, path)
}

fn resources(state: &mut Value) -> &mut Vec<Value> {
    state["values"]["root_module"]["resources"]
        .as_array_mut()
        .expect("the state has root resources")
}

/// The resource at `address`. A test that edits a resource the state does not have has edited
/// nothing, so it fails here.
fn resource<'a>(state: &'a mut Value, address: &str) -> &'a mut Value {
    resources(state)
        .iter_mut()
        .find(|r| r["address"] == address)
        .unwrap_or_else(|| panic!("the state has no {address}"))
}

/// Sets an attribute to a value it does not have yet.
fn set_attr(state: &mut Value, address: &str, attr: &str, value: Value) {
    let values = &mut resource(state, address)["values"];
    assert_ne!(values[attr], value, "{address}.{attr} already is {value}");
    values[attr] = value;
}

fn remove_attr(state: &mut Value, address: &str, attr: &str) {
    let removed = resource(state, address)["values"]
        .as_object_mut()
        .unwrap()
        .remove(attr);
    assert!(removed.is_some(), "{address} has no {attr}");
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

fn drift_sample(state: &Value) -> Run {
    drift_with(&sample("terraform"), state)
}

/// The lines of a drift report that are diagnostics.
fn findings(run: &Run) -> Vec<&str> {
    run.stdout
        .lines()
        .filter(|l| l.contains(": error[") || l.contains(": warning["))
        .collect()
}

#[test]
fn the_state_the_model_was_generated_from_has_no_drift() {
    let run = infracle(&[
        "drift",
        &sample("terraform"),
        &state_path().display().to_string(),
    ]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(findings(&run).is_empty(), "{}", run.stdout);
    assert!(run.stdout.starts_with("bounds: "), "{}", run.stdout);
    assert!(run.stdout.ends_with("\nok\n"), "{}", run.stdout);
}

#[test]
fn a_removed_nat_gateway_is_one_missing_declaration() {
    let mut state = fixture_state();
    remove_resource(&mut state, "aws_nat_gateway.nat[\"a\"]");
    let run = drift_sample(&state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    // The route that sent to the gateway is not a second finding: the declaration of the
    // gateway is the one cause.
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("error[DriftMissing]")
            && found[0].contains("`NatGatewayNatA`")
            && found[0].contains("`aws_nat_gateway.nat[\"a\"]`"),
        "{}",
        found[0]
    );
    assert!(
        found[0].contains("samples/terraform/generated.infra:"),
        "{}",
        found[0]
    );
}

#[test]
fn a_default_route_that_goes_to_another_gateway_is_a_mismatch_of_routes_only() {
    let mut state = fixture_state();
    set_attr(
        &mut state,
        "aws_route.private_default[\"a\"]",
        "nat_gateway_id",
        json!("nat_gateway-nat-c"),
    );
    let run = drift_sample(&state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    let line = found[0];
    assert!(
        line.contains("error[DriftMismatch]") && line.contains("`SubnetPrivateA`"),
        "{line}"
    );
    assert!(line.contains("routes: model { default: `aws_nat_gateway.nat[\"a\"]` }, state { default: `aws_nat_gateway.nat[\"c\"]` }"), "{line}");
    assert!(
        !line.contains("in:") && !line.contains("attaches:"),
        "{line}"
    );
}

#[test]
fn an_instance_moved_to_the_other_zone_is_one_mismatch_of_in_and_attaches() {
    let mut state = fixture_state();
    set_attr(
        &mut state,
        "aws_instance.app[\"a\"]",
        "subnet_id",
        json!("subnet-private-c"),
    );
    set_attr(
        &mut state,
        "aws_instance.app[\"a\"]",
        "availability_zone",
        json!("ap-northeast-1c"),
    );
    let run = drift_sample(&state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    // One diagnostic for the declaration, with both fields; the target group role, whose
    // members are resources of their own, is not a second one.
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    let line = found[0];
    assert!(
        line.contains("error[DriftMismatch]") && line.contains("`InstanceAppA`"),
        "{line}"
    );
    assert!(
        line.contains("in: model [`ap-northeast-1a`], state [`ap-northeast-1c`]"),
        "{line}"
    );
    assert!(
        line.contains(
            "attaches: model [`aws_subnet.private[\"a\"]`], state [`aws_subnet.private[\"c\"]`]"
        ),
        "{line}"
    );
}

#[test]
fn a_database_that_is_not_multi_az_is_one_kind_drift() {
    let mut state = fixture_state();
    set_attr(
        &mut state,
        "aws_db_instance.orders",
        "multi_az",
        json!(false),
    );
    let run = drift_sample(&state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("error[DriftKind]")
            && found[0].contains("`DbInstanceOrders` is a role")
            && found[0].contains("`RdsSingleAz`"),
        "{}",
        found[0]
    );
}

#[test]
fn an_instance_the_model_does_not_write_is_a_warning_and_still_a_difference() {
    let mut state = fixture_state();
    let mut extra = resource(&mut state, "aws_instance.app[\"a\"]").clone();
    extra["address"] = json!("aws_instance.extra");
    extra["name"] = json!("extra");
    extra.as_object_mut().unwrap().remove("index");
    extra["values"]["id"] = json!("instance-extra");
    resources(&mut state).push(extra);
    let run = drift_sample(&state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("warning[DriftUnmodeled]") && found[0].contains("`aws_instance.extra`"),
        "{}",
        found[0]
    );
    assert!(
        found[0].starts_with("/") && found[0].contains("state.json:"),
        "{}",
        found[0]
    );
}

/// The files of `samples/terraform/` in a temporary directory, with `edit` applied to the text
/// of the generated one.
fn model_with(edit: impl Fn(String) -> String) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    for name in ["generated.infra", "intent.infra"] {
        let text = read(repo_root().join("samples/terraform").join(name));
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

#[test]
fn drift_compares_by_address_so_the_names_and_the_order_do_not_matter() {
    let (_dir, model) = model_with(|text| {
        let text = text.edit("SubnetPrivateA", "PrivA");
        // The order of a list is the order a state happens to list it in.
        text.edit(
            "attaches: [SubnetPublicA, SubnetPublicC]",
            "attaches: [SubnetPublicC, SubnetPublicA]",
        )
    });
    let run = drift_with(&model, &fixture_state());
    assert_eq!(run.code, 0, "{}", run.stdout);
}

#[test]
fn what_the_generator_does_not_make_is_the_models_own() {
    let (_dir, model) = model_with(|text| {
        text.edit(
            "const NatGatewayNatA: NatGateway = { label: \"aws_nat_gateway.nat[\\\"a\\\"]\",",
            "const NatGatewayNatA: NatGateway = { label: \"NAT (1a)\", mtbf: 4000h, mttr: 30m,",
        )
    });
    let run = drift_with(&model, &fixture_state());
    assert_eq!(run.code, 0, "{}", run.stdout);
}

#[test]
fn a_declaration_without_an_address_is_not_read_and_its_resource_is_the_one_finding() {
    // The subnet drops its address and is given the wrong zone. Nothing ties it to a resource,
    // so its zone is not compared, and the NAT gateway and the load balancer that attach to the
    // resource are not reported either: the resource no declaration writes is the one cause.
    let (_dir, model) = model_with(|text| {
        let old = "const SubnetPublicC: Subnet = { label: \"aws_subnet.public[\\\"c\\\"]\", in: ApNortheast1c, partOf: VpcShop, routes: { default: InternetGatewayIgw }, terraform: \"aws_subnet.public[\\\"c\\\"]\" }";
        text.edit(
            old,
            "const SubnetPublicC: Subnet = { label: \"public (1c)\", in: ApNortheast1a, partOf: VpcShop, routes: { default: InternetGatewayIgw } }",
        )
    });
    let run = drift_with(&model, &fixture_state());
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("warning[DriftUnmodeled]")
            && found[0].contains("`aws_subnet.public[\"c\"]`"),
        "{}",
        found[0]
    );
}

#[test]
fn a_zone_that_changed_is_a_mismatch_of_the_declaration_that_sits_in_it() {
    let mut state = fixture_state();
    set_attr(
        &mut state,
        "aws_nat_gateway.nat[\"a\"]",
        "subnet_id",
        json!("subnet-public-c"),
    );
    let run = drift_sample(&state);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("`NatGatewayNatA`")
            && found[0].contains("in: model [`ap-northeast-1a`], state [`ap-northeast-1c`]"),
        "{}",
        found[0]
    );
    assert!(found[0].contains("attaches:"), "{}", found[0]);
}

#[test]
fn a_standby_zone_that_left_the_subnet_group_is_a_mismatch_of_the_role() {
    let mut state = fixture_state();
    set_attr(
        &mut state,
        "aws_db_subnet_group.db",
        "subnet_ids",
        json!(["subnet-private-a"]),
    );
    let run = drift_sample(&state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("`DbInstanceOrders`")
            && found[0].contains("member zones: model [`ap-northeast-1a`, `ap-northeast-1c`], state [`ap-northeast-1a`]"),
        "{}",
        found[0]
    );
}

#[test]
fn an_error_in_the_model_stops_the_comparison() {
    let (_dir, model) = model_with(|text| {
        text.edit(
            "partOf: VpcShop, routes: { default: NatGatewayNatA }",
            "partOf: Nowhere, routes: { default: NatGatewayNatA }",
        )
    });
    let mut state = fixture_state();
    remove_resource(&mut state, "aws_nat_gateway.nat[\"a\"]");
    let run = drift_with(&model, &state);
    assert_eq!(run.code, 1);
    assert!(
        run.stdout.contains("error[UnknownReference]"),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains("Drift"), "{}", run.stdout);
}

#[test]
fn two_declarations_with_one_address_are_the_error_of_the_model() {
    let (_dir, model) = model_with(|text| {
        text.edit(
            "terraform: \"aws_subnet.public[\\\"c\\\"]\" }",
            "terraform: \"aws_subnet.public[\\\"a\\\"]\" }",
        )
    });
    let run = drift_with(&model, &fixture_state());
    assert_eq!(run.code, 1);
    assert!(
        run.stdout.contains("error[InvalidClause]"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_plan_is_not_a_state() {
    let (_dir, path) = state_file(&json!({"format_version": "1.2", "planned_values": {}}));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_infracle"))
        .args(["drift", &sample("terraform"), &path])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("plan"));
}
