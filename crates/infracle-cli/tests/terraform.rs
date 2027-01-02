//! `infracle import terraform` and `infracle drift` (docs/terraform.md), on the states of
//! `prototype/terraform/`: a `terraform show -json` of `shop.tf` (T1) and of `hybrid.tf` (T2),
//! made without an AWS account.

mod common;
use common::unmarked::{unmarked, with_hops_marked};
use common::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn state_path() -> PathBuf {
    repo_root().join("prototype/terraform/shop.tfstate.json")
}

fn hybrid_state_path() -> PathBuf {
    repo_root().join("prototype/terraform/hybrid.tfstate.json")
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
        "Domain" => ("domain", None),
        "Network" | "Vpc" | "Subnet" => ("network", None),
        "Link" => ("link", None),
        "SiteToSiteVpn" => ("link", Some("vpn")),
        "DirectConnect" => ("link", Some("directconnect")),
        "TransitGateway" | "TransitGatewayMultiAz" => ("component", Some("tgw")),
        "Component" => ("component", None),
        "InternetGateway" => ("component", Some("igw")),
        "NatGateway" => ("component", Some("nat")),
        "Ec2Instance" => ("component", Some("vm")),
        "RdsSingleAz" => ("component", Some("rdbms")),
        "Role" | "RdsMultiAz" => ("role", None),
        "VpcNetwork" | "Subnetwork" => ("network", None),
        "CloudNat" => ("component", Some("nat")),
        "GceInstance" | "GceMemoryOptimizedInstance" => ("component", Some("vm")),
        "CloudLoadBalancing" | "CloudLoadBalancingStandardTier" => ("component", Some("lb")),
        "CloudSqlEnterpriseHa" | "CloudSqlEnterprisePlusHa" => ("role", None),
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
            // `cidr` is the Rust generator's: the prototype names a destination by its label.
            // `scope` is too: docs/terraform.md (T3) has the global load balancer write it,
            // the prototype does not. So is `account`: P47 places a component in the account its
            // ARN or project names (docs/grant-scope.md, Implemented), after the prototypes.
            "label" | "terraform" | "cidr" | "scope" | "account" => continue,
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
            "in" | "partOf" | "attaches" | "between" | "fulfils" => items(value),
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
        // The `Account` declarations come after the prototypes, as `account` does.
        if line.starts_with("const ") && !line.contains(": Account = ") {
            let (name, decl) = canonical_decl(line);
            assert!(decls.insert(name.clone(), decl).is_none(), "{name} twice");
        } else if line.contains("the state gives null for") {
            // What a machine is given (docs/compute-roles.md, P51e) is newer than the prototypes.
        } else if line.starts_with("// note:") || line.starts_with("// not modeled:") {
            comments.push(line.replace('"', "'"));
        }
    }
    (decls, comments)
}

/// The declarations and the comment lines that `import` writes for `state` are the ones the
/// prototype wrote into `oracle` (`scripts/gen-oracle.sh`), and the counts say what they are.
/// The prototypes before S2a write no note of its rules: `s2a` is the notes S2a adds after the
/// others (docs/compromise.md, S2a, Existing output).
fn assert_matches_prototype(
    state: PathBuf,
    oracle: &str,
    decls: usize,
    comments: usize,
    s2a: &[&str],
) {
    let oracle = read(
        repo_root()
            .join("crates/infracle-cli/tests/oracle/terraform")
            .join(oracle),
    );
    let (prototype, mut prototype_comments) = shared(&without_groups(&oracle));
    let notes = prototype_comments
        .iter()
        .take_while(|c| c.starts_with("// note:"))
        .count();
    prototype_comments.splice(
        notes..notes,
        s2a.iter()
            .map(|n| format!("// note: {n}").replace('"', "'")),
    );
    let run = infracle(&["import", "terraform", &state.display().to_string()]);
    assert_eq!(run.code, 0);
    let (rust, rust_comments) = shared(&without_groups(&with_hops_marked(&run.stdout)));
    assert_eq!(prototype.len(), decls, "the declarations of the prototype");
    assert_eq!(
        rust.keys().collect::<Vec<_>>(),
        prototype.keys().collect::<Vec<_>>(),
        "the same declarations"
    );
    for (name, decl) in &prototype {
        assert_eq!(&rust[name], decl, "{name}");
    }
    assert_eq!(
        rust_comments, prototype_comments,
        "the same comments, in the same order"
    );
    assert_eq!(rust_comments.len(), comments);
}

#[test]
fn import_makes_the_declarations_the_prototype_makes() {
    // Four notes (the dedicated line with no interface, two routes to the one connection of
    // the gateway, the typical switchover); nothing is left out of the table.
    // S2a adds a fifth: the listener's forward action names no target group.
    assert_matches_prototype(
        state_path(),
        "shop.tf_import.txt",
        23,
        5,
        &["aws_lb_listener.http: a forward action names no target group the state has"],
    );
}

#[test]
fn import_of_the_hybrid_state_makes_the_declarations_the_prototype_makes() {
    assert_matches_prototype(hybrid_state_path(), "hybrid.tf_import.txt", 28, 8, &[]);
}

/// Regenerate it with
/// `infracle import terraform prototype/terraform/hybrid.tfstate.json > samples/terraform-hybrid/generated.infra`.
#[test]
fn import_writes_the_generated_half_of_the_hybrid_sample() {
    let run = infracle(&[
        "import",
        "terraform",
        &hybrid_state_path().display().to_string(),
    ]);
    assert_eq!(run.code, 0);
    assert_eq!(
        run.stdout,
        read(repo_root().join("samples/terraform-hybrid/generated.infra"))
    );
}

#[test]
fn the_declarations_carry_their_terraform_address_and_the_presets_of_the_aws_module() {
    let out = import_fixture().stdout;
    assert!(
        out.contains(
            "const SubnetPrivateA: Subnet = { label: \"aws_subnet.private[\\\"a\\\"]\", in: ApNortheast1a, \
             partOf: VpcShop, routes: { default: NatGatewayNatA, Cidr192_168_0_0_16: VpnConnectionOnprem }, \
             terraform: \"aws_subnet.private[\\\"a\\\"]\" }"
        ),
        "{out}"
    );
    assert!(out.contains(
        "import { Ec2Instance, InternetGateway, NatGateway, RdsMultiAz, SiteToSiteVpn, Subnet, Vpc } from \"aws\""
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
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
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
            && found[0].contains("member zones: model [`ap-northeast-1a`, `ap-northeast-1c`], state [`ap-northeast-1a`, `oneOf(ap-northeast-1)`]"),
        "{}",
        found[0]
    );
}

#[test]
fn an_error_in_the_model_stops_the_comparison() {
    let (_dir, model) = model_with(|text| {
        text.edit(
            "partOf: VpcShop, routes: { default: NatGatewayNatA,",
            "partOf: Nowhere, routes: { default: NatGatewayNatA,",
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

/// The zone copies of a Transit Gateway table share its address: allowed only under a network
/// that a link is also part of, or under the declaration that wrote the address first.
#[test]
fn one_address_is_shared_only_by_the_copies_under_a_gateway() {
    let copies = r#"const R: Region = { label: "r" }
const G: Network = { label: "g", in: R, terraform: "aws_ec2_transit_gateway.g" }
const DefA: Network = { label: "default (a)", partOf: G, terraform: "aws_ec2_transit_gateway.g" }
const TA: Network = { label: "t (a)", partOf: G, terraform: "aws_ec2_transit_gateway_route_table.t" }
const TC: Network = { label: "t (c)", partOf: G, terraform: "aws_ec2_transit_gateway_route_table.t" }
const V: Network = { label: "v", in: R }
const Att: Link = { label: "att", partOf: G, between: [V, G], entersAt: TA }
"#;
    let check = |text: &str| {
        let (_dir, path) = fixture(text);
        infracle(&["check", &path])
    };
    let run = check(copies);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    // With no link part of G, G is a VPC and the copies are two declarations of one address.
    let run = check(&copies.edit(
        "const Att: Link = { label: \"att\", partOf: G, between: [V, G], entersAt: TA }\n",
        "",
    ));
    let errs: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| l.contains("error["))
        .collect();
    assert_eq!(errs.len(), 2, "{}", run.stdout);
    assert!(errs
        .iter()
        .all(|e| e.contains("InvalidClause") && e.contains("is already the `terraform` address")));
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

// ---- T2: hybrid connections and connections between VPCs --------------------------------------

fn hybrid_state() -> Value {
    serde_json::from_str(&read(hybrid_state_path())).unwrap()
}

fn import_of(state: &Value) -> String {
    let (_dir, path) = state_file(state);
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}", run.stdout);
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

#[test]
fn the_hybrid_declarations_are_typed_with_the_presets_and_carry_address_and_cidr() {
    let out = import_of(&hybrid_state());
    assert!(
        out.contains(
            "import { DirectConnect, Ec2Instance, SiteToSiteVpn, Subnet, TransitGateway, Vpc } from \"aws\""
        ),
        "{out}"
    );
    assert_eq!(
        decl_line(&out, "VpnConnectionTokyo"),
        "const VpnConnectionTokyo: SiteToSiteVpn = { label: \"aws_vpn_connection.tokyo\", in: ApNortheast1, \
         between: [VpcApp, CustomerGatewayTokyo], terraform: \"aws_vpn_connection.tokyo\" }"
    );
    assert_eq!(
        decl_line(&out, "DxConnectionTy2"),
        "const DxConnectionTy2: DirectConnect = { label: \"aws_dx_connection.ty2\", in: DxLocationEqTY2, \
         between: [VpcApp, VpnGatewayVgw], terraform: \"aws_dx_connection.ty2\" }"
    );
    assert_eq!(
        decl_line(&out, "DxLocationEqTY2"),
        "const DxLocationEqTY2: Domain = { label: \"EqTY2\" }"
    );
    assert_eq!(
        decl_line(&out, "Cidr192_168_0_0_16"),
        "const Cidr192_168_0_0_16: Network = { label: \"192.168.0.0/16\", partOf: VpnGatewayVgw, cidr: \"192.168.0.0/16\" }"
    );
    // The destination has no resource: no address. The far side of the gateway has one.
    assert_eq!(
        decl_line(&out, "VpnGatewayVgw"),
        "const VpnGatewayVgw: Network = { label: \"aws_vpn_gateway.vgw\", terraform: \"aws_vpn_gateway.vgw\" }"
    );
    assert_eq!(
        decl_line(&out, "PeerVpcVpc0partner"),
        "const PeerVpcVpc0partner: Network = { label: \"vpc-0partner\" }"
    );
    assert!(decl_line(&out, "Ec2TransitGatewayHub").contains(": TransitGateway = "));
    // The gateway `vgw2` shares the customer gateway of `vgw`: no declaration, one note.
    assert!(!out.contains("const VpnGatewayVgw2"), "{out}");
    // Every CIDR network is part of the far side and names its CIDR as its label.
    for line in out.lines().filter(|l| l.starts_with("const Cidr")) {
        let label = line
            .split("label: \"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        assert!(line.contains(&format!("cidr: \"{label}\"")), "{line}");
    }
}

#[test]
fn the_hybrid_sample_checks_with_no_error_and_no_warning() {
    let run = infracle(&["check", &sample("terraform-hybrid")]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(!run.stdout.contains("warning["), "{}", run.stdout);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
}

/// One flow of the block of `docs/terraform.md` (T2 example): its name and label, the cut sets on
/// the first line, and the paths below.
struct DocFlow {
    name: String,
    label: String,
    cuts: Vec<String>,
    paths: Vec<String>,
}

fn doc_block() -> Vec<DocFlow> {
    let doc = read(repo_root().join("docs/terraform.md"));
    let block = doc
        .split("```text\n")
        .find(|b| b.starts_with("ToLedger "))
        .and_then(|b| b.split("```").next())
        .expect("docs/terraform.md has the T2 block");
    let mut flows: Vec<DocFlow> = Vec::new();
    for line in block.lines() {
        if let Some(path) = line.strip_prefix("  ") {
            flows.last_mut().unwrap().paths.push(path.to_string());
            continue;
        }
        let (name, rest) = line.split_once("  ").unwrap();
        let at = rest.find('{').expect("the cut sets are on the first line");
        let cuts = rest[at..]
            .split("} ")
            .map(|s| format!("{}}}", s.trim_end_matches('}')))
            .collect();
        flows.push(DocFlow {
            name: name.to_string(),
            label: rest[..at].trim().to_string(),
            cuts,
            paths: Vec::new(),
        });
    }
    flows
}

#[test]
fn paths_and_cut_sets_of_the_hybrid_sample_are_the_block_of_the_document() {
    let flows = doc_block();
    assert_eq!(
        flows.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
        ["ToLedger", "ToBranch", "ToData", "ToShared"]
    );
    let paths = infracle(&["paths", &sample("terraform-hybrid")]).stdout;
    let cuts = infracle(&["cuts", &sample("terraform-hybrid")]).stdout;
    for f in &flows {
        let section = paths
            .split(&format!("\n{}  ", f.name))
            .nth(1)
            .unwrap_or_else(|| panic!("no flow {} in\n{paths}", f.name));
        let mut lines = section.lines();
        assert_eq!(lines.next().unwrap(), f.label, "{}", f.name);
        let mut actual: Vec<String> = lines
            .take_while(|l| l.starts_with("  "))
            .map(|l| l[2..].to_string())
            .collect();
        // The block lists the paths of a flow in the order that reads best; the command
        // prints the longer ones first. A flow the block lists no path for is left alone.
        if !f.paths.is_empty() {
            let mut expected = f.paths.clone();
            expected.sort();
            actual.sort();
            assert_eq!(actual, expected, "{}", f.name);
        }
        let section = cuts
            .split(&format!("flow {} ", f.name))
            .nth(1)
            .and_then(|s| s.split("\n\n").next())
            .unwrap();
        let sets: Vec<String> = section
            .lines()
            .filter(|l| l.trim_start().starts_with('{'))
            .map(|l| l.trim().to_string())
            .collect();
        assert_eq!(sets, f.cuts, "{}", f.name);
    }
}

#[test]
fn only_static_routes_make_connections_the_hops_of_a_destination_behind_the_gateway() {
    let paths = infracle(&["paths", &sample("terraform-hybrid")]).stdout;
    // Static routes prove the hops: both connections carry 192.168.0.0/16, only Osaka the other.
    assert!(
        paths.contains("SubnetAppA -> VpnConnectionTokyo -> CustomerGatewayTokyo"),
        "{paths}"
    );
    assert!(
        !paths.contains("Backup"),
        "the BGP connection is no hop: {paths}"
    );
    assert!(
        !paths.contains("DxConnectionTy2"),
        "the dedicated line is no hop: {paths}"
    );
    // A second gateway behind the same customer gateway reaches the same far side.
    assert!(
        paths.contains(
            "SubnetApp2 -> VpnConnectionApp2 -> CustomerGatewayTokyo -> local(VpnGatewayVgw) -> Cidr192_168_0_0_16"
        ),
        "{paths}"
    );
}

#[test]
fn a_route_to_the_one_connection_of_a_gateway_is_a_hop_only_when_it_is_a_bgp_vpn() {
    // The shop: the only connection of the gateway is a BGP VPN, so the route's only exit.
    let out = fs_import(&state_path());
    assert!(
        out.contains(
            "routes: { default: NatGatewayNatA, Cidr192_168_0_0_16: VpnConnectionOnprem }"
        ),
        "{out}"
    );
    assert!(
        notes(&out).iter().any(|n| n.contains("aws_vpn_connection.onprem is the gateway's only connection; that it carries the route is assumed")),
        "{out}"
    );
    // The dedicated line with no virtual interface moved from a line left out to a note.
    assert!(!out.contains("// not modeled:"), "{out}");
    assert!(
        notes(&out).contains(&"// note: aws_dx_connection.ty2: no private virtual interface reaches a VPC; no link is written"),
        "{out}"
    );
}

fn fs_import(path: &std::path::Path) -> String {
    let run = infracle(&["import", "terraform", &path.display().to_string()]);
    assert_eq!(run.code, 0);
    run.stdout
}

/// A Transit Gateway whose route tables the state cannot read keeps the component form: it is
/// declared and attached, no flow goes by it, a note on it says why, and each subnet route that
/// names it has a note of its own (docs/tgw-route-tables.md, Notes).
fn assert_transit_gateway_blocked(state: &Value, why: &str) {
    let out = import_of(state);
    let baseline = import_of(&hybrid_state());
    for line in out.lines().filter(|l| l.starts_with("const Subnet")) {
        let line = line.replace("uncertain(UnreadEc2TransitGatewayHub)", "");
        assert!(!line.contains("Ec2TransitGatewayHub"), "{why}: {line}");
    }
    assert!(decl_line(&out, "Ec2TransitGatewayHub")
        .contains("TransitGateway = { label: \"aws_ec2_transit_gateway.hub\", in: ApNortheast1, attaches: [SubnetAppA, SubnetAppC, SubnetShared]"));
    let about: Vec<&str> = notes(&out)
        .into_iter()
        .filter(|n| n.starts_with("// note: aws_ec2_transit_gateway.hub:"))
        .collect();
    assert_eq!(about.len(), 1, "{why}: {out}");
    assert!(about[0].contains(why), "{about:?}");
    // The hybrid state has three subnet routes to the gateway: app a and c to 10.2.0.0/16,
    // shared to 10.0.0.0/16.
    let per_route: Vec<&str> = notes(&out)
        .into_iter()
        .filter(|n| {
            n.contains(
                "-> aws_ec2_transit_gateway.hub: the Transit Gateway's route tables cannot be read",
            )
        })
        .collect();
    assert_eq!(per_route.len(), 3, "{why}: {out}");
    assert_eq!(
        notes(&out).len(),
        notes(&baseline).len() + 7,
        "{why}: one note on the gateway, and two per route: why no flow goes by it, and that an attacker may"
    );
}

#[test]
fn a_transit_gateway_whose_association_is_not_in_the_state_is_blocked() {
    let mut state = hybrid_state();
    remove_attr(
        &mut state,
        "aws_ec2_transit_gateway_vpc_attachment.app",
        "transit_gateway_default_route_table_association",
    );
    assert_transit_gateway_blocked(
        &state,
        "aws_ec2_transit_gateway_vpc_attachment.app is associated with no route table",
    );
    let mut state = hybrid_state();
    remove_attr(
        &mut state,
        "aws_ec2_transit_gateway.hub",
        "default_route_table_association",
    );
    assert_transit_gateway_blocked(
        &state,
        "aws_ec2_transit_gateway_vpc_attachment.app is associated with no route table",
    );
}

#[test]
fn a_transit_gateway_association_with_a_table_not_in_the_state_is_blocked() {
    let mut state = hybrid_state();
    resources(&mut state).push(json!({
        "address": "aws_ec2_transit_gateway_route_table_association.app",
        "mode": "managed",
        "type": "aws_ec2_transit_gateway_route_table_association",
        "name": "app",
        "values": {
            "id": "assoc-app",
            "transit_gateway_attachment_id": "ec2_transit_gateway_vpc_attachment-app",
            "transit_gateway_route_table_id": "tgw-rtb-elsewhere"
        }
    }));
    assert_transit_gateway_blocked(
        &state,
        "names the route table tgw-rtb-elsewhere, which is not in the state",
    );
}

/// An attachment that does not propagate to the default route table: the flags are not all on,
/// so the gateway is written in the network form, and the default table holds only the routes
/// that are propagated.
#[test]
fn a_transit_gateway_whose_attachment_does_not_propagate_is_written_as_networks() {
    let mut state = hybrid_state();
    set_attr(
        &mut state,
        "aws_ec2_transit_gateway_vpc_attachment.shared",
        "transit_gateway_default_route_table_propagation",
        json!(false),
    );
    let out = import_of(&state);
    // The shared attachment has one zone: the single preset.
    assert!(decl_line(&out, "Ec2TransitGatewayHub").contains(
        "TransitGatewayNetwork = { label: \"aws_ec2_transit_gateway.hub\", in: ApNortheast1, terraform: \"aws_ec2_transit_gateway.hub\" }"
    ));
    assert!(decl_line(&out, "Ec2TransitGatewayHubDefaultTableA")
        .contains("partOf: Ec2TransitGatewayHub, routes: { VpcApp: Ec2TransitGatewayVpcAttachmentAppA }, terraform: \"aws_ec2_transit_gateway.hub\""));
    assert!(decl_line(&out, "Ec2TransitGatewayVpcAttachmentSharedA").contains(
        "type: \"attachment\", partOf: Ec2TransitGatewayHub, between: [VpcShared, Ec2TransitGatewayHub], entersAt: [Ec2TransitGatewayHubDefaultTableA, SubnetShared]"
    ));
    // A subnet routes to its own VPC's attachment copy for its zone.
    assert!(decl_line(&out, "SubnetAppC").contains("VpcShared: Ec2TransitGatewayVpcAttachmentAppC"));
    assert!(
        decl_line(&out, "SubnetShared").contains("VpcApp: Ec2TransitGatewayVpcAttachmentSharedA")
    );
}

#[test]
fn a_route_table_no_attachment_uses_is_a_note_and_the_others_are_networks() {
    let mut state = hybrid_state();
    resources(&mut state).push(json!({
        "address": "aws_ec2_transit_gateway_route_table.own",
        "mode": "managed",
        "type": "aws_ec2_transit_gateway_route_table",
        "name": "own",
        "values": {
            "id": "tgw-rtb-own",
            "region": "ap-northeast-1",
            "transit_gateway_id": "ec2_transit_gateway-hub"
        }
    }));
    let out = import_of(&state);
    assert!(decl_line(&out, "Ec2TransitGatewayHubDefaultTableC").contains(
        "routes: { VpcApp: Ec2TransitGatewayVpcAttachmentAppC, VpcShared: Ec2TransitGatewayVpcAttachmentSharedA }"
    ), "a table copy for a zone the attachment has no subnet in names all its copies");
    assert!(notes(&out).contains(&"// note: aws_ec2_transit_gateway_route_table.own: no attachment is associated with it, so no packet is looked up in it; it is not written"), "{out}");
    assert!(!out.contains("// not modeled:"));
}

/// Each Transit Gateway is read on its own resources: a second gateway with a route table of its
/// own leaves the first in the component form, byte for byte.
#[test]
fn a_route_table_of_another_transit_gateway_leaves_this_one_a_component() {
    let baseline = import_of(&hybrid_state());
    let mut state = hybrid_state();
    resources(&mut state).push(json!({
        "address": "aws_ec2_transit_gateway.other",
        "mode": "managed",
        "type": "aws_ec2_transit_gateway",
        "name": "other",
        "values": {
            "id": "ec2_transit_gateway-other",
            "region": "ap-northeast-1",
            "default_route_table_association": "disable",
            "default_route_table_propagation": "disable"
        }
    }));
    resources(&mut state).push(json!({
        "address": "aws_ec2_transit_gateway_route_table.other",
        "mode": "managed",
        "type": "aws_ec2_transit_gateway_route_table",
        "name": "other",
        "values": {
            "id": "tgw-rtb-other",
            "region": "ap-northeast-1",
            "transit_gateway_id": "ec2_transit_gateway-other"
        }
    }));
    let out = import_of(&state);
    let unchanged = |name: &str| assert_eq!(decl_line(&out, name), decl_line(&baseline, name));
    for name in [
        "Ec2TransitGatewayHub",
        "SubnetAppA",
        "SubnetAppC",
        "SubnetShared",
    ] {
        unchanged(name);
    }
    assert!(!out.contains("Ec2TransitGatewayVpcAttachment"), "{out}");
}

/// The state of a TGW pattern, read as JSON.
fn pattern_state(name: &str) -> Value {
    serde_json::from_str(&read(
        repo_root().join(format!("prototype/terraform/patterns/{name}/state.json")),
    ))
    .unwrap()
}

/// The `## paths` section of a P41 expectation, as the CLI prints the paths: the flow's name,
/// then its paths.
fn expected_paths(name: &str) -> Vec<String> {
    let text = read(repo_root().join(format!(
        "prototype/terraform/patterns/p41-checks/{name}.expected"
    )));
    let section = text
        .split("## paths\n")
        .nth(1)
        .and_then(|s| s.split("\n## ").next())
        .expect("the expectation has a paths section");
    section.lines().map(str::to_string).collect()
}

/// Imports a TGW pattern beside its probe, as `p41-checks/run.sh` does, and gives the `paths`
/// of the probe as the expectation writes them.
fn probe_paths(pattern: &str, check: &str) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    let checks = repo_root().join("prototype/terraform/patterns/p41-checks");
    let (_s, state) = state_file(&pattern_state(pattern));
    let generated = infracle(&["import", "terraform", &state]);
    assert_eq!(generated.code, 0);
    std::fs::write(
        dir.path().join(format!("{check}.generated.infra")),
        generated.stdout,
    )
    .unwrap();
    let probe = format!("{check}.probe.infra");
    std::fs::copy(checks.join(&probe), dir.path().join(&probe)).unwrap();
    let run = infracle(&["paths", &dir.path().join(&probe).display().to_string()]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    run.stdout
        .lines()
        .skip_while(|l| !l.is_empty())
        .skip(1)
        .map(|l| match l.split_once("  ") {
            Some((flow, _)) if !l.starts_with(' ') => flow.to_string(),
            _ => l.to_string(),
        })
        .collect()
}

#[test]
fn the_hub_spoke_state_is_written_as_networks_whose_paths_are_the_expected_ones() {
    assert_eq!(
        probe_paths("aws-tgw-hub-spoke", "hub-spoke"),
        expected_paths("hub-spoke")
    );
    let out = import_of(&pattern_state("aws-tgw-hub-spoke"));
    // The default table holds the static default route and the propagated spoke CIDRs; the
    // egress VPC's own propagated CIDR is what `default` already says.
    assert!(decl_line(&out, "Ec2TransitGatewayHubDefaultTableA").contains(
        "routes: { default: Ec2TransitGatewayVpcAttachmentEgressA, VpcSpokeApp1: Ec2TransitGatewayVpcAttachmentSpokeApp1A, VpcSpokeApp2: Ec2TransitGatewayVpcAttachmentSpokeApp2A }"
    ));
    assert!(notes(&out).contains(&"// note: aws_ec2_transit_gateway_route.onprem: 192.168.0.0/16 -> ymqg2fm1: an attachment the import does not model; no flow goes to a network it is the longest prefix for"), "{out}");
}

#[test]
fn the_isolated_egress_state_is_written_as_networks_whose_paths_are_the_expected_ones() {
    assert_eq!(
        probe_paths("aws-tgw-isolated-egress", "isolated"),
        expected_paths("isolated")
    );
    let out = import_of(&pattern_state("aws-tgw-isolated-egress"));
    assert!(decl_line(&out, "Ec2TransitGatewayRouteTableSpokesA").contains(
        "routes: { default: Ec2TransitGatewayVpcAttachmentEgressA, VpcEgress: drop, VpcSpokeApp1: drop, VpcSpokeApp2: drop }, terraform: \"aws_ec2_transit_gateway_route_table.spokes\""
    ));
    assert!(decl_line(&out, "Ec2TransitGatewayRouteTableEgressC").contains(
        "routes: { VpcSpokeApp1: Ec2TransitGatewayVpcAttachmentSpokeApp1C, VpcSpokeApp2: Ec2TransitGatewayVpcAttachmentSpokeApp2C }"
    ));
}

#[test]
fn import_check_and_drift_of_the_tgw_patterns_are_clean() {
    for pattern in ["aws-tgw-hub-spoke", "aws-tgw-isolated-egress"] {
        let dir = tempfile::tempdir().unwrap();
        let (_s, state) = state_file(&pattern_state(pattern));
        let out = dir.path().join("generated.infra").display().to_string();
        assert_eq!(
            infracle(&["import", "terraform", &state, "-o", &out]).code,
            0
        );
        let check = infracle(&["import", "terraform", &state, "-o", &out, "--check"]);
        assert_eq!(check.code, 0, "{pattern}: {}", check.stdout);
        let run = infracle(&["drift", &out, &state]);
        assert_eq!(run.code, 0, "{pattern}: {}", run.stdout);
        assert!(
            findings(&run).iter().all(|f| f.contains("OrphanComponent")),
            "{pattern}: {}",
            run.stdout
        );
    }
}

/// The isolated-egress state with `edit` applied, imported.
fn isolated_with(edit: impl Fn(&mut Value)) -> String {
    let mut state = pattern_state("aws-tgw-isolated-egress");
    edit(&mut state);
    import_of(&state)
}

fn tgw_route(name: &str, table: &str, cidr: &str, attachment: &str) -> Value {
    json!({
        "address": format!("aws_ec2_transit_gateway_route.{name}"),
        "mode": "managed",
        "type": "aws_ec2_transit_gateway_route",
        "name": name,
        "values": {
            "id": format!("route-{name}"),
            "blackhole": false,
            "destination_cidr_block": cidr,
            "transit_gateway_attachment_id": attachment,
            "transit_gateway_route_table_id": table
        }
    })
}

/// A static route beats a propagated one of the same CIDR.
#[test]
fn a_static_route_beats_a_propagated_one() {
    let out = isolated_with(|s| {
        resources(s).push(tgw_route("pin", "gl0np97f", "10.1.0.0/16", "s0pgry7j"));
    });
    assert!(decl_line(&out, "Ec2TransitGatewayRouteTableEgressA").contains(
        "routes: { VpcSpokeApp1: Ec2TransitGatewayVpcAttachmentEgressA, VpcSpokeApp2: Ec2TransitGatewayVpcAttachmentSpokeApp2A }"
    ), "{out}");
}

/// A network whose longest prefix goes to an attachment the import does not model has a key that no flow goes by,
/// never left to a broader key, and a note says why.
#[test]
fn a_route_the_import_cannot_write_gives_no_flow_a_way_with_a_note() {
    let out = isolated_with(|s| {
        resources(s).push(tgw_route(
            "vpn",
            "gl0np97f",
            "10.1.0.0/16",
            "tgw-attach-vpn",
        ));
    });
    assert!(
        decl_line(&out, "Ec2TransitGatewayRouteTableEgressA").contains(
            "routes: { VpcSpokeApp1: uncertain(UnreadEc2TransitGatewayHub), VpcSpokeApp2: Ec2TransitGatewayVpcAttachmentSpokeApp2A }"
        ),
        "{out}"
    );
    let all = notes(&out);
    assert!(all.contains(&"// note: aws_ec2_transit_gateway_route.vpn: 10.1.0.0/16 -> tgw-attach-vpn: an attachment the import does not model; no flow goes to a network it is the longest prefix for"), "{out}");
    assert!(all.contains(&"// note: aws_ec2_transit_gateway_route_table.egress: aws_vpc.spoke[\"app1\"]: its longest prefix goes to an attachment the import does not model; no flow goes there, and an attacker may"), "{out}");
    // So does a route that covers only part of a network.
    let out = isolated_with(|s| {
        resources(s).push(tgw_route("part", "gl0np97f", "10.1.200.0/24", "s0pgry7j"));
    });
    assert!(
        decl_line(&out, "Ec2TransitGatewayRouteTableEgressA")
            .contains("VpcSpokeApp1: uncertain(UnreadEc2TransitGatewayHub)"),
        "{out}"
    );
    assert!(notes(&out).contains(&"// note: aws_ec2_transit_gateway_route_table.egress: aws_vpc.spoke[\"app1\"]: a route covers only part of it; no flow goes there, and an attacker may"), "{out}");
}

/// An attachment in appliance mode has no zone affinity: one declaration with no suffix that
/// lands in every copy of its table and in all its subnets.
#[test]
fn an_attachment_in_appliance_mode_is_one_link_with_no_zone() {
    let out = isolated_with(|s| {
        set_attr(
            s,
            "aws_ec2_transit_gateway_vpc_attachment.egress",
            "appliance_mode_support",
            json!("enable"),
        );
    });
    assert!(decl_line(&out, "Ec2TransitGatewayVpcAttachmentEgress").contains(
        "label: \"aws_ec2_transit_gateway_vpc_attachment.egress\", type: \"attachment\", partOf: Ec2TransitGatewayHub, between: [VpcEgress, Ec2TransitGatewayHub], entersAt: [Ec2TransitGatewayRouteTableEgressA, Ec2TransitGatewayRouteTableEgressC, SubnetEgressTgwA, SubnetEgressTgwC]"
    ), "{out}");
    assert!(
        !out.contains("const Ec2TransitGatewayVpcAttachmentEgressA:"),
        "{out}"
    );
    assert!(
        decl_line(&out, "Ec2TransitGatewayRouteTableSpokesC")
            .contains("default: Ec2TransitGatewayVpcAttachmentEgress,"),
        "{out}"
    );
    assert!(
        decl_line(&out, "SubnetEgressPublicC")
            .contains("VpcSpokeApp1: Ec2TransitGatewayVpcAttachmentEgress,"),
        "{out}"
    );
}

/// A subnet in a zone where its VPC's attachment has no subnet gets no route to the gateway, and
/// a note says why.
#[test]
fn a_subnet_in_a_zone_without_an_attachment_subnet_gets_a_note() {
    let out = isolated_with(|s| {
        let tgw_subnets =
            &mut resource(s, "aws_ec2_transit_gateway_vpc_attachment.spoke[\"app1\"]")["values"]
                ["subnet_ids"];
        let ids = tgw_subnets.as_array_mut().unwrap();
        assert_eq!(ids.len(), 2);
        ids.pop();
    });
    assert!(
        !out.contains("const Ec2TransitGatewayVpcAttachmentSpokeApp1C:"),
        "{out}"
    );
    assert!(
        !decl_line(&out, "SubnetSpokeApp1C").contains("routes:"),
        "{out}"
    );
    assert!(notes(&out).iter().any(|n| n.starts_with("// note: aws_subnet.spoke[\"app1-c\"]: route 0.0.0.0/0 -> aws_ec2_transit_gateway.hub: no attachment subnet in ap-northeast-1c")), "{out}");
    // Appliance mode chooses the destination's zone only: the source zone still needs an
    // attachment subnet.
    let out = isolated_with(|s| {
        let att = "aws_ec2_transit_gateway_vpc_attachment.spoke[\"app1\"]";
        set_attr(s, att, "appliance_mode_support", json!("enable"));
        resource(s, att)["values"]["subnet_ids"]
            .as_array_mut()
            .unwrap()
            .pop();
    });
    assert!(
        decl_line(&out, "SubnetSpokeApp1A")
            .contains("routes: { default: Ec2TransitGatewayVpcAttachmentSpokeApp1 }"),
        "{out}"
    );
    assert!(
        !decl_line(&out, "SubnetSpokeApp1C").contains("routes:"),
        "{out}"
    );
}

// ---- P41: drift of the network form ------------------------------------------------------------

/// The isolated-egress import in a temporary directory, with `edit` applied to its text.
fn isolated_model_with(edit: impl Fn(String) -> String) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let text = import_of(&pattern_state("aws-tgw-isolated-egress"));
    let path = dir.path().join("generated.infra");
    std::fs::write(&path, edit(text)).unwrap();
    let path = path.display().to_string();
    (dir, path)
}

fn drift_isolated(edit: impl Fn(String) -> String) -> Run {
    let (_dir, model) = isolated_model_with(edit);
    drift_with(&model, &pattern_state("aws-tgw-isolated-egress"))
}

fn drift_errors(run: &Run) -> Vec<&str> {
    findings(run)
        .into_iter()
        .filter(|f| f.contains(": error["))
        .collect()
}

#[test]
fn a_changed_table_route_is_a_mismatch_of_that_table_copy() {
    let run = drift_isolated(|t| {
        t.edit(
            "routes: { default: Ec2TransitGatewayVpcAttachmentEgressC, VpcEgress: drop, VpcSpokeApp1: drop, VpcSpokeApp2: drop }",
            "routes: { default: Ec2TransitGatewayVpcAttachmentEgressC, VpcEgress: drop, VpcSpokeApp1: drop, VpcSpokeApp2: Ec2TransitGatewayVpcAttachmentSpokeApp2C }",
        )
    });
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = drift_errors(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("error[DriftMismatch]")
            && found[0].contains("`Ec2TransitGatewayRouteTableSpokesC`")
            && found[0].contains("routes:")
            && found[0].contains("drop"),
        "{}",
        found[0]
    );
}

#[test]
fn a_changed_association_is_a_mismatch_of_the_attachment() {
    // The model lands app1's 1a copy in the egress table: the state associates it with spokes.
    let run = drift_isolated(|t| {
        t.edit(
            "entersAt: [Ec2TransitGatewayRouteTableSpokesA, SubnetSpokeApp1A]",
            "entersAt: [Ec2TransitGatewayRouteTableEgressA, SubnetSpokeApp1A]",
        )
    });
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = drift_errors(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("error[DriftMismatch]")
            && found[0].contains("`Ec2TransitGatewayVpcAttachmentSpokeApp1A`")
            && found[0].contains("entersAt: model")
            && found[0].contains("aws_ec2_transit_gateway_route_table.egress"),
        "{}",
        found[0]
    );
}

#[test]
fn a_changed_association_in_the_state_is_found_too() {
    let mut state = pattern_state("aws-tgw-isolated-egress");
    set_attr(
        &mut state,
        "aws_ec2_transit_gateway_route_table_association.spoke[\"app1\"]",
        "transit_gateway_route_table_id",
        json!("gl0np97f"),
    );
    let (_dir, model) = isolated_model_with(|t| t);
    let run = drift_with(&model, &state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = drift_errors(&run);
    assert!(
        found
            .iter()
            .any(|f| f.contains("`Ec2TransitGatewayVpcAttachmentSpokeApp1A`")
                && f.contains("entersAt:")),
        "{}",
        run.stdout
    );
}

/// Zone copies share an address: a model that leaves one out still writes the address, and the
/// missing copy is reported by its label.
#[test]
fn a_zone_copy_the_model_leaves_out_is_unmodeled() {
    let run = drift_isolated(|t| {
        let kept: Vec<&str> = t
            .lines()
            .filter(|l| !l.starts_with("const Ec2TransitGatewayRouteTableSpokesC:"))
            .collect();
        assert_eq!(kept.len() + 1, t.lines().count());
        kept.join("\n").replace(
            "Ec2TransitGatewayRouteTableSpokesC",
            "Ec2TransitGatewayRouteTableSpokesA",
        )
    });
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = drift_errors(&run);
    assert_eq!(found.len(), 0, "{}", run.stdout);
    let unmodeled: Vec<&str> = findings(&run)
        .into_iter()
        .filter(|f| f.contains("DriftUnmodeled"))
        .collect();
    assert_eq!(unmodeled.len(), 1, "{}", run.stdout);
    assert!(
        unmodeled[0].contains("`aws_ec2_transit_gateway_route_table.spokes (ap-northeast-1c)`"),
        "{}",
        unmodeled[0]
    );
}

#[test]
fn a_transit_gateway_in_the_other_form_or_preset_is_kind_drift() {
    // The network form written as the single preset while the state is Multi-AZ.
    let run =
        drift_isolated(|t| t.replace("TransitGatewayMultiAzNetwork", "TransitGatewayNetwork"));
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = drift_errors(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("error[DriftKind]")
            && found[0].contains("`Ec2TransitGatewayHub`")
            && found[0].contains("`TransitGatewayMultiAzNetwork`"),
        "{}",
        found[0]
    );
    // The component form against a state whose tables are of their own.
    let dir = tempfile::tempdir().unwrap();
    let model = dir.path().join("hybrid.infra");
    std::fs::write(&model, import_of(&hybrid_state())).unwrap();
    let mut state = hybrid_state();
    set_attr(
        &mut state,
        "aws_ec2_transit_gateway_vpc_attachment.shared",
        "transit_gateway_default_route_table_propagation",
        json!(false),
    );
    let run = drift_with(&model.display().to_string(), &state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    assert!(
        drift_errors(&run)
            .iter()
            .any(|f| f.contains("error[DriftKind]") && f.contains("`Ec2TransitGatewayHub`")),
        "{}",
        run.stdout
    );
}

// ---- T2: drift on the hybrid sample -----------------------------------------------------------

fn drift_hybrid(state: &Value) -> Run {
    drift_with(&sample("terraform-hybrid"), state)
}

/// The files of `samples/terraform-hybrid/` in a temporary directory, with `edit` applied to the
/// text of the generated one.
fn hybrid_model_with(edit: impl Fn(String) -> String) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    for name in ["generated.infra", "intent.infra"] {
        let text = read(repo_root().join("samples/terraform-hybrid").join(name));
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

/// A resource of the state as a mutable JSON value: the edits of the hybrid tests.
fn remove_route(state: &mut Value, address: &str, cidr: &str) {
    let routes = resource(state, address)["values"]["routes"]
        .as_array_mut()
        .unwrap();
    let before = routes.len();
    routes.retain(|r| r["destination_cidr_block"] != cidr);
    assert_eq!(
        routes.len(),
        before - 1,
        "{address} has no static route {cidr}"
    );
}

#[test]
fn the_state_the_hybrid_model_was_generated_from_has_no_drift() {
    let run = drift_hybrid(&hybrid_state());
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(findings(&run).is_empty(), "{}", run.stdout);
    assert!(run.stdout.ends_with("\nok\n"), "{}", run.stdout);
    let direct = infracle(&[
        "drift",
        &sample("terraform-hybrid"),
        &hybrid_state_path().display().to_string(),
    ]);
    assert_eq!(direct.code, 0, "{}", direct.stdout);
}

#[test]
fn a_destination_no_connection_is_proven_to_carry_is_a_routes_mismatch_on_each_subnet_that_has_it()
{
    let mut state = hybrid_state();
    remove_route(&mut state, "aws_vpn_connection.osaka", "172.16.0.0/12");
    let run = drift_hybrid(&state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 2, "{}", run.stdout);
    for (line, subnet) in found.iter().zip(["SubnetAppA", "SubnetAppC"]) {
        assert!(
            line.contains("error[DriftMismatch]")
                && line.contains(&format!("`{subnet}`"))
                && line.contains("routes: model { 172.16.0.0/12 behind `aws_vpn_gateway.vgw`: `aws_vpn_connection.osaka` }, state { 172.16.0.0/12 behind `aws_vpn_gateway.vgw`: not known }"),
            "{line}"
        );
        assert!(
            !line.contains("in:") && !line.contains("attaches:"),
            "{line}"
        );
    }
}

#[test]
fn a_static_route_resource_the_connection_does_not_list_proves_nothing() {
    // The connection's own `routes` is what the state says it carries.
    let mut state = hybrid_state();
    remove_resource(
        &mut state,
        "aws_vpn_connection_route.osaka[\"172.16.0.0/12\"]",
    );
    let run = drift_hybrid(&state);
    assert_eq!(run.code, 0, "{}", run.stdout);
}

#[test]
fn a_dedicated_line_at_another_location_is_one_mismatch_of_in() {
    let mut state = hybrid_state();
    set_attr(
        &mut state,
        "aws_dx_connection.ty2",
        "location",
        json!("EqOS1"),
    );
    let run = drift_hybrid(&state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("error[DriftMismatch]")
            && found[0].contains("`DxConnectionTy2`")
            && found[0].contains("in: model [`EqTY2`], state [`EqOS1`]"),
        "{}",
        found[0]
    );
}

#[test]
fn a_subnet_that_left_the_attachment_is_a_mismatch_of_the_gateway_and_of_the_subnet_that_lost_its_route(
) {
    let mut state = hybrid_state();
    set_attr(
        &mut state,
        "aws_ec2_transit_gateway_vpc_attachment.app",
        "subnet_ids",
        json!(["subnet-app-a"]),
    );
    let run = drift_hybrid(&state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 2, "{}", run.stdout);
    // The findings are in the order of the model's declarations: the subnet, then the gateway.
    // Zone 1c has no attachment: traffic from `app["c"]` cannot reach the gateway, so the
    // state proves no hop for the route to the shared VPC.
    assert!(
        found[0].contains("error[DriftMismatch]")
            && found[0].contains("`SubnetAppC`")
            && found[0].contains("routes: model { `aws_vpc.shared`: `aws_ec2_transit_gateway.hub` }, state { `aws_vpc.shared`: none }"),
        "{}",
        found[0]
    );
    assert!(
        found[1].contains("error[DriftMismatch]")
            && found[1].contains("`Ec2TransitGatewayHub`")
            && found[1].contains("attaches: model [`aws_subnet.app[\"a\"]`, `aws_subnet.app[\"c\"]`, `aws_subnet.shared`], state [`aws_subnet.app[\"a\"]`, `aws_subnet.shared`]"),
        "{}",
        found[1]
    );
}

#[test]
fn a_removed_vpn_connection_is_one_missing_declaration() {
    let mut state = hybrid_state();
    remove_resource(&mut state, "aws_vpn_connection.backup");
    let run = drift_hybrid(&state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("error[DriftMissing]")
            && found[0].contains("`VpnConnectionBackup`")
            && found[0].contains("`aws_vpn_connection.backup`"),
        "{}",
        found[0]
    );
}

#[test]
fn a_bgp_connection_of_the_gateway_may_be_added_to_a_destination_by_hand() {
    // The generated note says to: which destinations BGP carries is not in the state.
    let (_dir, model) = hybrid_model_with(|text| {
        text.edit(
            "routes: { Cidr172_16_0_0_12: VpnConnectionOsaka, VpcData: VpcPeeringConnectionData, Cidr192_168_0_0_16: [VpnConnectionOsaka, VpnConnectionTokyo], PeerVpcVpc0partner: VpcPeeringConnectionPartner, VpcShared: Ec2TransitGatewayHub }, terraform: \"aws_subnet.app[\\\"a\\\"]\"",
            "routes: { Cidr172_16_0_0_12: VpnConnectionOsaka, VpcData: VpcPeeringConnectionData, Cidr192_168_0_0_16: [VpnConnectionOsaka, VpnConnectionTokyo, VpnConnectionBackup, DxConnectionTy2], PeerVpcVpc0partner: VpcPeeringConnectionPartner, VpcShared: Ec2TransitGatewayHub }, terraform: \"aws_subnet.app[\\\"a\\\"]\"",
        )
    });
    let run = drift_with(&model, &hybrid_state());
    assert_eq!(run.code, 0, "{}", run.stdout);
}

#[test]
fn a_peering_added_to_a_destination_by_hand_is_a_routes_mismatch() {
    let (_dir, model) = hybrid_model_with(|text| {
        text.edit(
            "Cidr192_168_0_0_16: [VpnConnectionOsaka, VpnConnectionTokyo], PeerVpcVpc0partner: VpcPeeringConnectionPartner, VpcShared: Ec2TransitGatewayHub }, terraform: \"aws_subnet.app[\\\"a\\\"]\"",
            "Cidr192_168_0_0_16: [VpnConnectionOsaka, VpnConnectionTokyo, VpcPeeringConnectionData], PeerVpcVpc0partner: VpcPeeringConnectionPartner, VpcShared: Ec2TransitGatewayHub }, terraform: \"aws_subnet.app[\\\"a\\\"]\"",
        )
    });
    let run = drift_with(&model, &hybrid_state());
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("error[DriftMismatch]")
            && found[0].contains("`SubnetAppA`")
            && found[0].contains("routes:"),
        "{}",
        found[0]
    );
}

#[test]
fn a_static_connection_added_to_a_destination_it_does_not_carry_is_a_routes_mismatch() {
    // Only a BGP connection or a dedicated line may be added: the state says the static
    // connection `tokyo` carries 192.168.0.0/16 and not 172.16.0.0/12.
    let (_dir, model) = hybrid_model_with(|text| {
        text.edit(
            "routes: { Cidr172_16_0_0_12: VpnConnectionOsaka, VpcData: VpcPeeringConnectionData, Cidr192_168_0_0_16: [VpnConnectionOsaka, VpnConnectionTokyo], PeerVpcVpc0partner: VpcPeeringConnectionPartner, VpcShared: Ec2TransitGatewayHub }, terraform: \"aws_subnet.app[\\\"a\\\"]\"",
            "routes: { Cidr172_16_0_0_12: [VpnConnectionOsaka, VpnConnectionTokyo], VpcData: VpcPeeringConnectionData, Cidr192_168_0_0_16: [VpnConnectionOsaka, VpnConnectionTokyo], PeerVpcVpc0partner: VpcPeeringConnectionPartner, VpcShared: Ec2TransitGatewayHub }, terraform: \"aws_subnet.app[\\\"a\\\"]\"",
        )
    });
    let run = drift_with(&model, &hybrid_state());
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("`SubnetAppA`")
            && found[0].contains("172.16.0.0/12 behind `aws_vpn_gateway.vgw`: `aws_vpn_connection.osaka`, `aws_vpn_connection.tokyo`"),
        "{}",
        found[0]
    );
}

#[test]
fn a_transit_gateway_of_the_wrong_variant_is_a_kind_drift_both_ways() {
    // The model says Multi-AZ; the shared VPC's attachment is in one zone.
    let (_dir, model) = hybrid_model_with(|text| {
        text.edit(
            "import { DirectConnect, ",
            "import { DirectConnect, TransitGatewayMultiAz, ",
        )
        .edit(
            "const Ec2TransitGatewayHub: TransitGateway = ",
            "const Ec2TransitGatewayHub: TransitGatewayMultiAz = ",
        )
    });
    let run = drift_with(&model, &hybrid_state());
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("error[DriftKind]")
            && found[0].contains("`Ec2TransitGatewayHub` extends `TransitGatewayMultiAz`, but the state's `aws_ec2_transit_gateway.hub` is a `TransitGateway`"),
        "{}",
        found[0]
    );
    // The state has both VPCs' attachments in two zones; the model says the single-AZ type.
    let mut state = hybrid_state();
    set_attr(
        &mut state,
        "aws_ec2_transit_gateway_vpc_attachment.shared",
        "subnet_ids",
        json!(["subnet-shared", "subnet-app-c"]),
    );
    let run = drift_hybrid(&state);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("error[DriftKind]")
            && found[0].contains("`Ec2TransitGatewayHub` does not extend `TransitGatewayMultiAz`"),
        "{}",
        found[0]
    );
}

#[test]
fn a_transit_gateway_of_the_root_type_is_right_only_for_the_single_az_state() {
    // The root type extends no type of the group: it claims nothing the state can contradict
    // when the state calls for the default, `TransitGateway`, as before the groups of T3.
    let (_dir, model) = hybrid_model_with(|text| {
        text.edit(
            "const Ec2TransitGatewayHub: TransitGateway = { label: \"aws_ec2_transit_gateway.hub\",",
            "const Ec2TransitGatewayHub: Component = { label: \"aws_ec2_transit_gateway.hub\", type: \"tgw\",",
        )
    });
    let run = drift_with(&model, &hybrid_state());
    assert_eq!(run.code, 0, "{}", run.stdout);
    let mut state = hybrid_state();
    set_attr(
        &mut state,
        "aws_ec2_transit_gateway_vpc_attachment.shared",
        "subnet_ids",
        json!(["subnet-shared", "subnet-app-c"]),
    );
    let run = drift_with(&model, &state);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("error[DriftKind]")
            && found[0].contains("`Ec2TransitGatewayHub` does not extend `TransitGatewayMultiAz`, but the state's `aws_ec2_transit_gateway.hub` is a `TransitGatewayMultiAz`"),
        "{}",
        found[0]
    );
}

#[test]
fn a_model_written_before_t2_drifts_by_the_vpn_resources_it_does_not_declare() {
    // The T1 sample as it was: no gateway, customer gateway, connection or destination.
    let (_dir, model) = model_with(|text| {
        let kept: Vec<&str> = text
            .lines()
            .filter(|l| {
                [
                    "VpnGatewayVgw:",
                    "CustomerGatewayOnprem:",
                    "Cidr192_168_0_0_16:",
                    "VpnConnectionOnprem:",
                ]
                .iter()
                .all(|name| !l.starts_with(&format!("const {name}")))
            })
            .collect();
        kept.join("\n")
            .replace(", Cidr192_168_0_0_16: VpnConnectionOnprem", "")
            .replace("SiteToSiteVpn, ", "")
    });
    let run = drift_with(&model, &fixture_state());
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 3, "{}", run.stdout);
    // In the order of the state.
    for address in [
        "aws_vpn_gateway.vgw",
        "aws_customer_gateway.onprem",
        "aws_vpn_connection.onprem",
    ] {
        assert!(
            found
                .iter()
                .any(|l| l.contains("warning[DriftUnmodeled]")
                    && l.contains(&format!("`{address}`"))),
            "{address} in {found:?}"
        );
    }
}

#[test]
fn what_the_state_leaves_out_of_the_model_is_no_unmodeled_resource() {
    // The Transit Gateway VPN, the line with no interface and the second gateway of a group
    // have no declaration, and the model cannot write one: no warning, no difference.
    let run = drift_hybrid(&hybrid_state());
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(!run.stdout.contains("DriftUnmodeled"), "{}", run.stdout);
}

#[test]
fn a_route_removed_from_the_state_is_a_routes_mismatch_for_each_target() {
    // A key only the model has is compared too: a route the state no longer has must not pass
    // as no drift. One route each to a VPN gateway, a peering and a Transit Gateway.
    for (route, key) in [
        ("aws_route.app_onprem[\"a\"]", "192.168.0.0/16 behind"),
        ("aws_route.app_data[\"a\"]", "`aws_vpc.data`"),
        ("aws_route.app_shared[\"a\"]", "`aws_vpc.shared`"),
    ] {
        let mut state = hybrid_state();
        remove_resource(&mut state, route);
        let run = drift_hybrid(&state);
        assert_eq!(run.code, 1, "{route}: {}", run.stdout);
        let found = findings(&run);
        assert_eq!(found.len(), 1, "{route}: {}", run.stdout);
        assert!(
            found[0].contains("error[DriftMismatch]")
                && found[0].contains("`SubnetAppA`")
                && found[0].contains(key),
            "{route}: {}",
            found[0]
        );
    }
}

const HAND_KEY: &str =
    "const Cidr10_50_0_0_16: Network = { label: \"10.50.0.0/16\", partOf: VpnGatewayVgw, cidr: \"10.50.0.0/16\" }\n";

/// The hybrid model with a hand-written key 10.50.0.0/16 behind the gateway on `subnet`.
fn hybrid_model_with_hand_key(subnet: &str, hops: &str) -> (tempfile::TempDir, String) {
    let decl = format!("const {subnet}: Subnet = {{");
    let hops = hops.to_string();
    hybrid_model_with(move |text| {
        assert_eq!(text.matches(&decl).count(), 1, "{decl}");
        let at = text.find(&decl).unwrap();
        let routes = at + text[at..].find("routes: { ").unwrap() + "routes: { ".len();
        format!(
            "{}Cidr10_50_0_0_16: [{hops}], {}{HAND_KEY}",
            &text[..routes],
            &text[routes..]
        )
    })
}

#[test]
fn a_hand_written_key_behind_a_gateway_the_table_propagates_from_may_use_its_connections() {
    // app["c"] takes routes propagated from the gateway; their destinations are not in the state.
    let (_dir, model) =
        hybrid_model_with_hand_key("SubnetAppC", "VpnConnectionBackup, DxConnectionTy2");
    let run = drift_with(&model, &hybrid_state());
    assert_eq!(run.code, 0, "{}", run.stdout);
}

#[test]
fn a_hand_written_key_behind_a_gateway_is_a_mismatch_without_propagation_or_with_another_hop() {
    for (subnet, hops) in [
        ("SubnetAppA", "VpnConnectionBackup, DxConnectionTy2"),
        (
            "SubnetAppC",
            "VpnConnectionBackup, VpcPeeringConnectionData",
        ),
    ] {
        let (_dir, model) = hybrid_model_with_hand_key(subnet, hops);
        let run = drift_with(&model, &hybrid_state());
        assert_eq!(run.code, 1, "{subnet}: {}", run.stdout);
        let found = findings(&run);
        assert_eq!(found.len(), 1, "{subnet}: {}", run.stdout);
        assert!(
            found[0].contains("error[DriftMismatch]") && found[0].contains(&format!("`{subnet}`")),
            "{}",
            found[0]
        );
    }
}

// ---- T3: Google Cloud ------------------------------------------------------------------------

fn gshop_state_path() -> PathBuf {
    repo_root().join("prototype/terraform/gshop.tfstate.json")
}

fn gshop_state() -> Value {
    serde_json::from_str(&read(gshop_state_path())).unwrap()
}

#[test]
fn import_of_the_gcp_state_makes_the_declarations_the_prototype_makes() {
    // Four notes: the tagged route, the typical switchover, the zones asked for (P77), the managed group's instances.
    // Then S2b's additions (docs/compromise.md, S2b, Existing output), which the S2b prototype adds to
    // the T3 prototype's output: the two forwarding rules' `forwardsTo`, and a note for each
    // instance, whose network has no firewall rule in the state. Then P21's (docs/terraform.md,
    // Entry and forwarding targets), which its prototype adds to that: each forwarding rule's `requires` and its
    // entry, a role of its own.
    assert_matches_prototype(gshop_state_path(), "gshop.entry_import.txt", 21, 7, &[]);
}

/// Regenerate it with
/// `infracle import terraform prototype/terraform/gshop.tfstate.json > samples/terraform-gcp/generated.infra`.
#[test]
fn import_writes_the_generated_half_of_the_gcp_sample() {
    let run = infracle(&[
        "import",
        "terraform",
        &gshop_state_path().display().to_string(),
    ]);
    assert_eq!(run.code, 0);
    assert_eq!(
        run.stdout,
        read(repo_root().join("samples/terraform-gcp/generated.infra"))
    );
}

#[test]
fn the_gcp_declarations_are_typed_with_the_gcp_presets_and_the_global_ones_sit_nowhere() {
    let out = import_of(&gshop_state());
    assert!(
        out.contains(
            "import { CloudLoadBalancing, CloudNat, CloudSqlEnterpriseHa, GceInstance, Subnetwork, VpcNetwork } from \"gcp\"\n"
        ),
        "{out}"
    );
    assert!(!out.contains("from \"aws\""), "{out}");
    // The network and the global load balancer are global: no `in`; the balancer says so.
    assert_eq!(
        decl_line(&out, "NetworkShop"),
        "const NetworkShop: VpcNetwork = { label: \"google_compute_network.shop\", terraform: \"google_compute_network.shop\" }"
    );
    assert_eq!(
        decl_line(&out, "GlobalForwardingRuleApp"),
        "const GlobalForwardingRuleApp: CloudLoadBalancing = { label: \"google_compute_global_forwarding_rule.app\", \
         scope: \"global\", attaches: [Internet, SubnetworkApp], forwardsTo: [BackendServiceApp], \
         requires: [BackendServiceApp], fulfils: [GlobalForwardingRuleAppEntry], \
         account: GcpProjectShopSynthetic, terraform: \"google_compute_global_forwarding_rule.app\" }"
    );
    // A zone's region is its name without the last `-<letter>`; the instances have no region.
    assert_eq!(
        decl_line(&out, "AsiaNortheast1B"),
        "const AsiaNortheast1B: Zone = { label: \"asia-northeast1-b\", in: AsiaNortheast1 }"
    );
    // The instance with an external IP attaches to the Internet itself; the subnetwork's
    // default route is for the instances without one.
    assert!(decl_line(&out, "InstanceBastion").contains("attaches: [SubnetworkWeb, Internet]"));
    assert!(decl_line(&out, "InstanceAppA")
        .contains("attaches: [SubnetworkApp], fulfils: [BackendServiceApp]"));
    assert!(decl_line(&out, "SubnetworkApp").contains("routes: { default: RouterNatNat }"));
    assert!(!decl_line(&out, "SubnetworkWeb").contains("routes"));
    // GCP has no table of routes into a subnetwork from the Internet.
    assert_eq!(
        decl_line(&out, "Internet"),
        "const Internet: Network = { label: \"インターネット\" }"
    );
    assert!(decl_line(&out, "SqlDatabaseInstanceOrders")
        .contains("needs: 1, switchover: 60s, replication: \"sync\""));
    // The proxy and the URL map are read, and the managed group is a component with its template in it
    // (docs/compute-roles.md, P51c).
    assert!(!out.contains("// not modeled:"), "{out}");
    assert!(
        decl_line(&out, "RegionInstanceGroupManagerBatch")
            .contains("type: \"vm\", in: AsiaNortheast1"),
        "{out}"
    );
}

#[test]
fn the_gcp_sample_checks_with_no_error_and_no_warning() {
    let run = infracle(&["check", &sample("terraform-gcp")]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(!run.stdout.contains("warning["), "{}", run.stdout);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
}

#[test]
fn the_managed_groups_role_is_underfilled_until_a_member_is_written_by_hand() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    let generated = read(repo_root().join("samples/terraform-gcp/generated.infra"));
    std::fs::write(dir.path().join("generated.infra"), generated).unwrap();
    let run = infracle(&["check", &dir.path().display().to_string()]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let errors: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| l.contains("error["))
        .collect();
    assert_eq!(errors.len(), 1, "{}", run.stdout);
    assert!(
        errors[0].contains("error[RoleUnderfilled]")
            && errors[0].contains("`RegionBackendServiceBatch`"),
        "{}",
        errors[0]
    );
}

/// One row of the table of `docs/terraform.md` (T3 example): the flow's label, its one path, and
/// its minimal cut sets.
struct GcpRow {
    label: String,
    path: String,
    cuts: Vec<String>,
}

fn gcp_example_rows() -> Vec<GcpRow> {
    let doc = read(repo_root().join("docs/terraform.md"));
    let section = doc
        .split("### T3 example")
        .nth(1)
        .expect("docs/terraform.md has T3 example");
    let table = section
        .split("| Flow | Path | Minimal cut sets |\n|---|---|---|\n")
        .nth(1)
        .expect("the table of T3 example");
    table
        .lines()
        .take_while(|l| l.starts_with('|'))
        .map(|l| {
            let cells: Vec<&str> = l.trim_matches('|').split(" | ").map(str::trim).collect();
            let cuts = if cells[2] == "none" {
                Vec::new()
            } else {
                cells[2]
                    .split("}, {")
                    .map(|s| format!("{{{}}}", s.trim_matches(['{', '}'])))
                    .collect()
            };
            GcpRow {
                label: cells[0].to_string(),
                path: cells[1].trim_matches('`').to_string(),
                cuts,
            }
        })
        .collect()
}

#[test]
fn paths_and_cut_sets_of_the_gcp_sample_are_the_table_of_the_document() {
    let rows = gcp_example_rows();
    assert_eq!(rows.len(), 7);
    let paths = infracle(&["paths", &sample("terraform-gcp")]);
    assert_eq!(paths.code, 0, "{}", paths.stdout);
    let cuts = infracle(&["cuts", &sample("terraform-gcp")]);
    assert_eq!(cuts.code, 0, "{}", cuts.stdout);
    for row in &rows {
        // `paths`: `Name  label`, then one indented line per path.
        let mut lines = paths.stdout.lines();
        lines
            .find(|l| {
                l.split_once("  ")
                    .is_some_and(|(_, label)| label == row.label)
            })
            .unwrap_or_else(|| panic!("no flow {} in\n{}", row.label, paths.stdout));
        let found: Vec<&str> = lines
            .take_while(|l| l.starts_with("  "))
            .map(|l| &l[2..])
            .collect();
        assert_eq!(found, [row.path.as_str()], "{}", row.label);
        let block = cuts
            .stdout
            .split("\n\n")
            .find(|b| b.contains(&format!("\"{}\"\n", row.label)))
            .unwrap_or_else(|| panic!("no flow {} in\n{}", row.label, cuts.stdout));
        let sets: Vec<String> = block
            .lines()
            .filter(|l| l.trim_start().starts_with('{'))
            .map(|l| l.trim().to_string())
            .collect();
        assert_eq!(sets, row.cuts, "{}", row.label);
    }
}

#[test]
fn a_tagged_route_is_a_note_and_on_no_path() {
    let out = import_of(&gshop_state());
    assert!(notes(&out).contains(
        &"// note: google_compute_route.proxy: route 0.0.0.0/0 applies only to instances tagged proxy; not modeled"
    ));
    let paths = infracle(&["paths", &sample("terraform-gcp")]).stdout;
    assert!(!paths.contains("Proxy"), "{paths}");
}

#[test]
fn the_type_follows_the_machine_family_the_tier_the_edition_and_the_availability() {
    let mut state = gshop_state();
    set_attr(
        &mut state,
        "google_compute_instance.app[\"a\"]",
        "machine_type",
        json!("m3-ultramem-32"),
    );
    set_attr(
        &mut state,
        "google_compute_forwarding_rule.batch",
        "network_tier",
        json!("STANDARD"),
    );
    // A global forwarding rule is Premium Tier only: its tier does not choose the type.
    set_attr(
        &mut state,
        "google_compute_global_forwarding_rule.app",
        "network_tier",
        json!("STANDARD"),
    );
    set_setting(
        &mut state,
        "google_sql_database_instance.orders",
        "edition",
        json!("ENTERPRISE_PLUS"),
    );
    let out = import_of(&state);
    assert!(decl_line(&out, "InstanceAppA").contains(": GceMemoryOptimizedInstance = "));
    assert!(decl_line(&out, "InstanceAppB").contains(": GceInstance = "));
    assert!(decl_line(&out, "ForwardingRuleBatch").contains(": CloudLoadBalancingStandardTier = "));
    assert!(decl_line(&out, "GlobalForwardingRuleApp").contains(": CloudLoadBalancing = "));
    // The Enterprise Plus type gives no mode, so the role writes it.
    assert!(
        decl_line(&out, "SqlDatabaseInstanceOrders").contains(
            ": CloudSqlEnterprisePlusHa = { label: \"google_sql_database_instance.orders\", needs: 1, mode: \"failover\", switchover: 60s"
        ),
        "{out}"
    );
    let mut state = gshop_state();
    set_availability(&mut state, "google_sql_database_instance.orders", "ZONAL");
    let out = import_of(&state);
    assert!(decl_line(&out, "SqlDatabaseInstanceOrders").contains(
        ": Component = { label: \"google_sql_database_instance.orders\", type: \"rdbms\", in: AsiaNortheast1A, attaches: [NetworkShop]"
    ));
    assert!(!out.contains("SqlDatabaseInstanceOrdersPrimary"), "{out}");
}

#[test]
fn every_reference_the_state_cannot_resolve_is_a_note() {
    let mut state = gshop_state();
    // A full URL, a relative id and a bare name: one of each form, none in the state.
    let gone = "https://www.googleapis.com/compute/v1/projects/shop-synthetic/regions/asia-northeast1/subnetworks/gone";
    resource(&mut state, "google_compute_instance.bastion")["values"]["network_interface"][0]
        ["subnetwork"] = json!(gone);
    set_setting(
        &mut state,
        "google_sql_database_instance.orders",
        "ip_configuration",
        json!([{"ipv4_enabled": false, "private_network": "projects/shop-synthetic/global/networks/gone"}]),
    );
    set_attr(
        &mut state,
        "google_compute_router_nat.nat",
        "router",
        json!("gone-router"),
    );
    let baseline = import_of(&gshop_state());
    let out = import_of(&state);
    for note in [
        format!("// note: google_compute_instance.bastion: subnetwork {gone} is not in the state"),
        "// note: google_sql_database_instance.orders: private_network projects/shop-synthetic/global/networks/gone is not in the state".to_string(),
        "// note: google_compute_router_nat.nat: its router gone-router is not in the state".to_string(),
    ] {
        assert!(notes(&out).contains(&note.as_str()), "{note} in\n{out}");
    }
    // The instance has one more, on where it is then.
    assert_eq!(notes(&out).len(), notes(&baseline).len() + 4, "{out}");
    // Without its router, the NAT serves no subnetwork and attaches to the Internet only.
    assert!(
        !decl_line(&out, "SubnetworkApp").contains("routes"),
        "{out}"
    );
    assert!(decl_line(&out, "RouterNatNat").contains("in: AsiaNortheast1, attaches: [Internet]"));
    let bastion = decl_line(&out, "InstanceBastion");
    assert!(bastion.contains("attaches: [NetworkShop, "), "{bastion}");
    assert!(bastion.contains(", Internet]"), "{bastion}");
}

#[test]
fn a_nat_that_serves_only_secondary_ranges_is_no_default_route_and_a_note() {
    let mut state = gshop_state();
    resource(&mut state, "google_compute_router_nat.nat")["values"]["subnetwork"][0]
        ["source_ip_ranges_to_nat"] = json!(["LIST_OF_SECONDARY_IP_RANGES"]);
    let out = import_of(&state);
    assert!(
        !decl_line(&out, "SubnetworkApp").contains("routes"),
        "{out}"
    );
    assert!(notes(&out).contains(
        &"// note: google_compute_subnetwork.app: google_compute_router_nat.nat serves only secondary ranges, which are not modeled"
    ));
}

#[test]
fn a_private_cloud_nat_is_no_way_to_the_internet() {
    let mut state = gshop_state();
    set_attr(
        &mut state,
        "google_compute_router_nat.nat",
        "type",
        json!("PRIVATE"),
    );
    let out = import_of(&state);
    assert!(
        decl_line(&out, "RouterNatNat")
            .contains("attaches: [NetworkShop], account: GcpProjectShopSynthetic, terraform"),
        "{out}"
    );
    assert!(
        !decl_line(&out, "SubnetworkApp").contains("routes"),
        "{out}"
    );
    assert!(notes(&out).contains(
        &"// note: google_compute_router_nat.nat: a Private NAT does not reach the internet; it is not attached to Internet"
    ));
}

#[test]
fn a_default_route_to_a_private_nat_gateway_leads_to_no_internet_gateway() {
    let mut state = fixture_state();
    set_attr(
        &mut state,
        "aws_nat_gateway.nat[\"a\"]",
        "connectivity_type",
        json!("private"),
    );
    let out = import_of(&state);
    assert!(
        decl_line(&out, "SubnetPrivateA").contains("default: NatGatewayNatA, Internet: drop"),
        "{out}"
    );
    let other = decl_line(&out, "SubnetPrivateC");
    assert!(
        other.contains("default: NatGatewayNatC") && !other.contains("drop"),
        "{out}"
    );
}

#[test]
fn a_better_route_to_another_next_hop_takes_the_internet_from_the_network() {
    let mut state = gshop_state();
    resources(&mut state).push(ip_route(500));
    let out = import_of(&state);
    assert!(notes(&out).contains(
        &"// note: google_compute_network.shop: the best route to 0.0.0.0/0 is google_compute_route.appliance, which is not modeled; no default route is written"
    ));
    assert!(notes(&out).contains(
        &"// note: google_compute_subnetwork.app: google_compute_router_nat.nat serves it, but the network has no default route to the internet gateway"
    ));
    assert!(notes(&out).contains(
        &"// note: google_compute_instance.bastion: has an external IP, but its network has no default route to the internet gateway"
    ));
    assert!(decl_line(&out, "InstanceBastion")
        .contains("attaches: [SubnetworkWeb], account: GcpProjectShopSynthetic, terraform"));
}

/// An untagged route to every destination through an IP, at `priority`.
fn ip_route(priority: i64) -> Value {
    json!({
        "address": "google_compute_route.appliance",
        "mode": "managed",
        "type": "google_compute_route",
        "name": "appliance",
        "values": {
            "dest_range": "0.0.0.0/0",
            "id": "projects/shop-synthetic/global/routes/appliance",
            "name": "appliance",
            "network": "projects/shop-synthetic/global/networks/shop",
            "next_hop_gateway": null,
            "next_hop_ip": "10.0.0.5",
            "priority": priority,
            "project": "shop-synthetic",
            "self_link": "https://www.googleapis.com/compute/v1/projects/shop-synthetic/global/routes/appliance",
            "tags": []
        }
    })
}

/// Sets an attribute of the `settings` block of a Cloud SQL instance to a value it does not
/// have yet.
fn set_setting(state: &mut Value, address: &str, attr: &str, value: Value) {
    let settings = &mut resource(state, address)["values"]["settings"][0];
    assert!(settings.is_object(), "{address} has no settings");
    assert_ne!(
        settings[attr], value,
        "{address}.settings.{attr} already is {value}"
    );
    settings[attr] = value;
}

/// Sets both availability attributes of a Cloud SQL instance: the API's and the requested one.
fn set_availability(state: &mut Value, address: &str, availability: &str) {
    for attr in ["effective_availability_type", "availability_type"] {
        set_setting(state, address, attr, json!(availability));
    }
}

#[test]
fn a_state_with_aws_and_gcp_resources_makes_a_model_that_loads() {
    // Both modules have a subnet type: `Subnet` and `Subnetwork`, so one file imports both.
    let mut state = fixture_state();
    let gcp = gshop_state();
    let google = gcp["values"]["root_module"]["resources"]
        .as_array()
        .unwrap()
        .clone();
    resources(&mut state).extend(google);
    let out = import_of(&state);
    let imports: Vec<&str> = out.lines().filter(|l| l.starts_with("import ")).collect();
    assert_eq!(imports.len(), 2, "{out}");
    assert!(imports[0].ends_with(" from \"aws\"") && imports[0].contains(" Subnet,"));
    assert!(imports[1].ends_with(" from \"gcp\"") && imports[1].contains(" Subnetwork,"));
    let (_dir, path) = fixture(&out);
    let run = infracle(&["check", &path]);
    assert!(!run.stdout.contains("NameOverlap"), "{}", run.stdout);
    // The managed group's role is the one error a generated file has before the hand-written
    // half (as in the GCP sample alone).
    let errors: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| l.contains("error["))
        .collect();
    assert_eq!(errors.len(), 1, "{}", run.stdout);
    assert!(
        errors[0].contains("error[RoleUnderfilled]"),
        "{}",
        errors[0]
    );
}

// ---- T3: drift on the GCP sample --------------------------------------------------------------

fn drift_gcp(state: &Value) -> Run {
    drift_with(&sample("terraform-gcp"), state)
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

#[test]
fn the_state_the_gcp_model_was_generated_from_has_no_drift() {
    let run = infracle(&[
        "drift",
        &sample("terraform-gcp"),
        &gshop_state_path().display().to_string(),
    ]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(findings(&run).is_empty(), "{}", run.stdout);
    assert!(run.stdout.ends_with("\nok\n"), "{}", run.stdout);
}

#[test]
fn a_removed_instance_is_one_missing_declaration() {
    let mut state = gshop_state();
    remove_resource(&mut state, "google_compute_instance.bastion");
    let line = one_finding(&drift_gcp(&state), "DriftMissing", "InstanceBastion");
    assert!(line.contains("`google_compute_instance.bastion`"), "{line}");
}

#[test]
fn a_memory_optimized_machine_is_one_kind_drift() {
    let mut state = gshop_state();
    set_attr(
        &mut state,
        "google_compute_instance.app[\"a\"]",
        "machine_type",
        json!("m3-ultramem-32"),
    );
    let line = one_finding(&drift_gcp(&state), "DriftKind", "InstanceAppA");
    assert!(
        line.contains("`InstanceAppA` does not extend `GceMemoryOptimizedInstance`, but the state's `google_compute_instance.app[\"a\"]` is a `GceMemoryOptimizedInstance`"),
        "{line}"
    );
}

#[test]
fn an_enterprise_plus_database_is_one_kind_drift() {
    let mut state = gshop_state();
    set_setting(
        &mut state,
        "google_sql_database_instance.orders",
        "edition",
        json!("ENTERPRISE_PLUS"),
    );
    let line = one_finding(&drift_gcp(&state), "DriftKind", "SqlDatabaseInstanceOrders");
    assert!(
        line.contains("does not extend `CloudSqlEnterprisePlusHa`, but the state's `google_sql_database_instance.orders` is a `CloudSqlEnterprisePlusHa`"),
        "{line}"
    );
}

#[test]
fn a_zonal_database_is_one_kind_drift() {
    let mut state = gshop_state();
    set_availability(&mut state, "google_sql_database_instance.orders", "ZONAL");
    let line = one_finding(&drift_gcp(&state), "DriftKind", "SqlDatabaseInstanceOrders");
    assert!(
        line.contains("`SqlDatabaseInstanceOrders` is a role, but the state's `google_sql_database_instance.orders` is a component (`Component`)"),
        "{line}"
    );
}

#[test]
fn a_standard_tier_forwarding_rule_is_one_kind_drift() {
    let mut state = gshop_state();
    set_attr(
        &mut state,
        "google_compute_forwarding_rule.batch",
        "network_tier",
        json!("STANDARD"),
    );
    let line = one_finding(&drift_gcp(&state), "DriftKind", "ForwardingRuleBatch");
    assert!(
        line.contains("does not extend `CloudLoadBalancingStandardTier`"),
        "{line}"
    );
}

#[test]
fn a_type_of_the_group_the_state_does_not_choose_is_a_kind_drift_and_the_root_type_is_not() {
    // The model says memory-optimized; the state's machine is not.
    let (_dir, model) = gcp_model_with(|text| {
        text.edit(
            "import { CloudLoadBalancing, ",
            "import { GceMemoryOptimizedInstance, CloudLoadBalancing, ",
        )
        .edit(
            "const InstanceAppB: GceInstance = ",
            "const InstanceAppB: GceMemoryOptimizedInstance = ",
        )
    });
    let line = one_finding(
        &drift_with(&model, &gshop_state()),
        "DriftKind",
        "InstanceAppB",
    );
    assert!(
        line.contains("`InstanceAppB` extends `GceMemoryOptimizedInstance`, but the state's `google_compute_instance.app[\"b\"]` is a `GceInstance`"),
        "{line}"
    );
    // A root `Component` claims nothing of the group, so it is right for the default type.
    let (_dir, model) = gcp_model_with(|text| {
        text.edit(
            "const InstanceAppB: GceInstance = { label: \"google_compute_instance.app[\\\"b\\\"]\",",
            "const InstanceAppB: Component = { label: \"google_compute_instance.app[\\\"b\\\"]\", type: \"vm\",",
        )
    });
    let run = drift_with(&model, &gshop_state());
    assert_eq!(run.code, 0, "{}", run.stdout);
}

#[test]
fn a_nat_that_serves_every_subnetwork_is_one_routes_mismatch_of_the_other_subnetwork() {
    let mut state = gshop_state();
    set_attr(
        &mut state,
        "google_compute_router_nat.nat",
        "source_subnetwork_ip_ranges_to_nat",
        json!("ALL_SUBNETWORKS_ALL_IP_RANGES"),
    );
    let line = one_finding(&drift_gcp(&state), "DriftMismatch", "SubnetworkWeb");
    assert!(
        line.contains(
            "routes: model no default route, state { default: `google_compute_router_nat.nat` }"
        ),
        "{line}"
    );
}

/// The two differences a network that no longer sends `0.0.0.0/0` to the default internet
/// gateway makes: the subnetwork the NAT serves loses its default route, and the instance with
/// an external IP its way out.
fn assert_no_way_out(run: &Run) {
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(run);
    assert_eq!(found.len(), 2, "{}", run.stdout);
    assert!(
        found[0].contains("error[DriftMismatch]")
            && found[0].contains("`SubnetworkApp`")
            && found[0].contains("routes: model { default: `google_compute_router_nat.nat` }, state no default route"),
        "{}",
        found[0]
    );
    assert!(
        found[1].contains("error[DriftMismatch]")
            && found[1].contains("`InstanceBastion`")
            && found[1].contains("attaches: model [`google_compute_subnetwork.web`, Internet], state [`google_compute_subnetwork.web`]"),
        "{}",
        found[1]
    );
}

#[test]
fn a_network_without_its_default_routes_is_a_mismatch_of_the_served_subnetwork_and_the_external_instance(
) {
    let mut state = gshop_state();
    set_attr(
        &mut state,
        "google_compute_network.shop",
        "delete_default_routes_on_create",
        json!(true),
    );
    assert_no_way_out(&drift_gcp(&state));
}

#[test]
fn a_better_untagged_route_to_an_ip_is_the_same_two_mismatches() {
    let mut state = gshop_state();
    resources(&mut state).push(ip_route(500));
    assert_no_way_out(&drift_gcp(&state));
}

#[test]
fn a_worse_untagged_route_to_an_ip_is_no_difference() {
    // The system route, priority 1000, stays the best.
    let mut state = gshop_state();
    resources(&mut state).push(ip_route(1500));
    let run = drift_gcp(&state);
    assert_eq!(run.code, 0, "{}", run.stdout);
}

#[test]
fn an_instance_group_that_lost_its_instance_is_one_mismatch_of_the_member_zones() {
    let mut state = gshop_state();
    set_attr(
        &mut state,
        "google_compute_instance_group.app[\"b\"]",
        "instances",
        json!([]),
    );
    let line = one_finding(&drift_gcp(&state), "DriftMismatch", "BackendServiceApp");
    assert!(
        line.contains(
            "member zones: model [`asia-northeast1-a`, `asia-northeast1-b`], state [`asia-northeast1-a`]"
        ),
        "{line}"
    );
}

#[test]
fn an_instance_the_gcp_model_does_not_write_is_a_warning() {
    let mut state = gshop_state();
    let mut extra = resource(&mut state, "google_compute_instance.bastion").clone();
    extra["address"] = json!("google_compute_instance.extra");
    extra["name"] = json!("extra");
    extra["values"]["id"] =
        json!("projects/shop-synthetic/zones/asia-northeast1-a/instances/extra");
    extra["values"]["self_link"] = json!(
        "https://www.googleapis.com/compute/v1/projects/shop-synthetic/zones/asia-northeast1-a/instances/extra"
    );
    resources(&mut state).push(extra);
    let run = drift_gcp(&state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("warning[DriftUnmodeled]")
            && found[0].contains("`google_compute_instance.extra`"),
        "{}",
        found[0]
    );
}

#[test]
fn the_scope_and_the_figures_of_the_role_are_the_models_own() {
    let (_dir, model) = gcp_model_with(|text| {
        text.edit("scope: \"global\", ", "").edit(
            "switchover: 60s, replication: \"sync\"",
            "switchover: 30s, replication: \"async\", maxLag: 5s",
        )
    });
    let run = drift_with(&model, &gshop_state());
    assert_eq!(run.code, 0, "{}", run.stdout);
}

#[test]
fn a_global_load_balancer_given_a_region_is_a_mismatch_of_in() {
    // `in` that is absent is a value too.
    let (_dir, model) =
        gcp_model_with(|text| text.edit("scope: \"global\", ", "in: AsiaNortheast1, "));
    let line = one_finding(
        &drift_with(&model, &gshop_state()),
        "DriftMismatch",
        "GlobalForwardingRuleApp",
    );
    assert!(
        line.contains("in: model [`asia-northeast1`], state []"),
        "{line}"
    );
}

/// The files of `samples/terraform-gcp/` in a temporary directory, with `edit` applied to the
/// text of the generated one.
fn gcp_model_with(edit: impl Fn(String) -> String) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    for name in ["generated.infra", "intent.infra"] {
        let text = read(repo_root().join("samples/terraform-gcp").join(name));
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
fn an_aws_state_keeps_the_names_of_the_gcp_presets_for_its_declarations() {
    // The names of `gcp`'s types are taken only when the state has Google Cloud resources, so
    // the AWS output does not change: `aws_vpc.network` is still `VpcNetwork`.
    let mut state = fixture_state();
    let vpc = resource(&mut state, "aws_vpc.shop");
    vpc["address"] = json!("aws_vpc.network");
    vpc["name"] = json!("network");
    let out = import_of(&state);
    assert!(out.contains("const VpcNetwork: Vpc = "), "{out}");
    assert!(out.contains("partOf: VpcNetwork,"), "{out}");
}

#[test]
fn a_zone_whose_region_the_name_does_not_give_is_an_error_naming_the_resource() {
    let mut state = gshop_state();
    set_attr(
        &mut state,
        "google_compute_instance.bastion",
        "zone",
        json!("asia-northeast1"),
    );
    let (_dir, path) = state_file(&state);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_infracle"))
        .args(["import", "terraform", &path])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("google_compute_instance.bastion") && err.contains("`asia-northeast1`"),
        "{err}"
    );
}

#[test]
fn a_removed_member_instance_is_one_missing_declaration_and_no_member_zones_mismatch() {
    // The backend service loses the instance's zone in the state, and the model's member is
    // the missing declaration: the one cause, not a second finding at the role.
    let mut state = gshop_state();
    remove_resource(&mut state, "google_compute_instance.app[\"a\"]");
    let line = one_finding(&drift_gcp(&state), "DriftMissing", "InstanceAppA");
    assert!(
        line.contains("`google_compute_instance.app[\"a\"]`"),
        "{line}"
    );
}

// ---- the parts of a database role: their attachments ----------------------------------------

/// Sets an attribute of the `ip_configuration` of a Cloud SQL instance to a value it does not
/// have yet.
fn set_ip_configuration(state: &mut Value, address: &str, attr: &str, value: Value) {
    let ip = &mut resource(state, address)["values"]["settings"][0]["ip_configuration"][0];
    assert!(ip.is_object(), "{address} has no ip_configuration");
    assert_ne!(
        ip[attr], value,
        "{address}.ip_configuration.{attr} already is {value}"
    );
    ip[attr] = value;
}

#[test]
fn a_database_moved_to_other_subnets_is_one_mismatch_of_its_members_attachments() {
    // The primary and the standby carry no address; the role compares what they attach to,
    // or moving the database into the public subnets would pass as no drift.
    let mut state = fixture_state();
    let public: Vec<Value> = ["aws_subnet.public[\"a\"]", "aws_subnet.public[\"c\"]"]
        .iter()
        .map(|a| resource(&mut state, a)["values"]["id"].clone())
        .collect();
    set_attr(
        &mut state,
        "aws_db_subnet_group.db",
        "subnet_ids",
        json!(public),
    );
    let run = drift_sample(&state);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let found = findings(&run);
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(
        found[0].contains("error[DriftMismatch]")
            && found[0].contains("`DbInstanceOrders`")
            && found[0].contains("member attaches:"),
        "{}",
        found[0]
    );
}

#[test]
fn a_cloud_sql_instance_without_its_private_network_is_a_mismatch_of_its_members() {
    let mut state = gshop_state();
    set_ip_configuration(
        &mut state,
        "google_sql_database_instance.orders",
        "private_network",
        Value::Null,
    );
    let line = one_finding(
        &drift_gcp(&state),
        "DriftMismatch",
        "SqlDatabaseInstanceOrders",
    );
    assert!(
        line.contains("member attaches: model [`google_compute_network.shop`], state []"),
        "{line}"
    );
}

#[test]
fn a_cloud_sql_instance_given_a_public_ip_is_a_mismatch_of_its_members() {
    let mut state = gshop_state();
    set_ip_configuration(
        &mut state,
        "google_sql_database_instance.orders",
        "ipv4_enabled",
        json!(true),
    );
    let line = one_finding(
        &drift_gcp(&state),
        "DriftMismatch",
        "SqlDatabaseInstanceOrders",
    );
    assert!(
        line.contains("member attaches:") && line.contains("Internet"),
        "{line}"
    );
}

// ---- the entry of a load balancer (docs/terraform.md, Entry and forwarding targets) ----------------------------

/// A service that requires the entry of a generated load balancer stops when everything the
/// balancer forwards to stops, with no hand edit of the balancer: before P21, the balancer did not
/// depend on its backend, and losing both instances left the service up.
#[test]
fn a_service_on_the_entry_of_a_generated_load_balancer_needs_what_it_forwards_to() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("generated.infra"),
        import_of(&gshop_state()),
    )
    .unwrap();
    let intent = dir.path().join("intent.infra");
    std::fs::write(
        &intent,
        "extends \"./generated.infra\"\n\
         \n\
         // The managed group's instance the state does not hold (samples/terraform-gcp).\n\
         const BatchA: Component = { label: \"batch\", type: \"vm\", in: AsiaNortheast1A,\n\
         \x20 attaches: [SubnetworkApp], fulfils: [RegionBackendServiceBatch] }\n\
         const App: Service = { label: \"app\", requires: [GlobalForwardingRuleAppEntry] }\n\
         const LoseOne: Scenario = { label: \"lose app a\", fails: [InstanceAppA] }\n\
         const LoseBoth: Scenario = { label: \"lose app a and b\", fails: [InstanceAppA, InstanceAppB] }\n\
         \n\
         survives(App, LoseOne)\n\
         survives(App, LoseBoth)\n",
    )
    .unwrap();
    let run = infracle(&["verify", &intent.display().to_string()]);
    assert!(
        run.stdout.contains("survives(App, LoseOne): met"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("survives(App, LoseBoth): unmet"),
        "{}",
        run.stdout
    );
}

/// The entry takes its name after every declaration of the state has taken its own: a forwarding
/// rule whose own name is `<rule>Entry` keeps it, and the entry gets a number.
#[test]
fn an_entry_takes_a_name_no_declaration_of_the_state_has() {
    let mut state = gshop_state();
    let resources = state["values"]["root_module"]["resources"]
        .as_array_mut()
        .unwrap();
    let mut twin = resources
        .iter()
        .find(|r| r["address"] == "google_compute_global_forwarding_rule.app")
        .unwrap()
        .clone();
    twin["address"] = json!("google_compute_global_forwarding_rule.app_entry");
    twin["name"] = json!("app_entry");
    resources.push(twin);
    let out = import_of(&state);
    assert!(
        decl_line(&out, "GlobalForwardingRuleAppEntry")
            .contains("terraform: \"google_compute_global_forwarding_rule.app_entry\""),
        "{out}"
    );
    assert!(
        decl_line(&out, "GlobalForwardingRuleApp")
            .contains("fulfils: [GlobalForwardingRuleAppEntry2]"),
        "{out}"
    );
    assert_eq!(
        decl_line(&out, "GlobalForwardingRuleAppEntry2"),
        "const GlobalForwardingRuleAppEntry2: Role = { label: \"google_compute_global_forwarding_rule.app (entry)\", needs: 1 }"
    );
}

// ---- instances that serve nothing (audit C4) ---------------------------------------------------

fn gshop_values<'a>(state: &'a mut Value, address: &str) -> &'a mut Value {
    state["values"]["root_module"]["resources"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|r| r["address"] == address)
        .map(|r| &mut r["values"])
        .unwrap_or_else(|| panic!("no {address}"))
}

fn app_b_fulfils(text: &str) -> bool {
    decl_line(text, "InstanceAppB").contains("fulfils: [BackendServiceApp]")
}

/// "Stop operation: the compute instance state changes to TERMINATED": a stopped or suspended
/// instance is no member of the backend services of its group.
#[test]
fn a_terminated_or_suspended_instance_is_no_member_of_a_backend_service() {
    assert!(app_b_fulfils(&import_of(&gshop_state())));
    for (attr, status) in [
        ("current_status", "TERMINATED"),
        ("current_status", "SUSPENDED"),
        ("desired_status", "TERMINATED"),
    ] {
        let mut state = gshop_state();
        gshop_values(&mut state, "google_compute_instance.app[\"b\"]")[attr] = json!(status);
        let text = import_of(&state);
        assert!(!app_b_fulfils(&text), "{attr} {status}");
        assert!(
            text.contains(&format!("is {status}, so it is not a member")),
            "{text}"
        );
    }
    let mut state = gshop_state();
    gshop_values(&mut state, "google_compute_instance.app[\"b\"]")["current_status"] =
        json!("RUNNING");
    assert!(app_b_fulfils(&import_of(&state)));
}

/// "A setting of 0 means the group is completely drained": the group's instances are no members
/// of that backend service. The provider writes the number as `0` or `0.0`.
#[test]
fn a_drained_backend_gives_the_service_no_member() {
    for zero in [json!(0), json!(0.0)] {
        let mut state = gshop_state();
        let backends =
            &mut gshop_values(&mut state, "google_compute_backend_service.app")["backend"];
        let at = backends
            .as_array()
            .unwrap()
            .iter()
            .position(|b| b["group"].as_str().unwrap().ends_with("/app-b"))
            .unwrap();
        backends[at]["capacity_scaler"] = zero.clone();
        let text = import_of(&state);
        assert!(!app_b_fulfils(&text), "{zero}");
        assert!(
            text.contains("has capacity_scaler 0, so it is drained"),
            "{text}"
        );
    }
}

// ---- parts whose zone the state does not hold (audit C6) ---------------------------------------

/// Checks `intent` written beside the import of `state`.
fn verify_beside(state: &Value, intent: &str) -> Run {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("generated.infra"), import_of(state)).unwrap();
    let path = dir.path().join("intent.infra");
    std::fs::write(&path, format!("extends \"./generated.infra\"\n{intent}")).unwrap();
    infracle(&["verify", &path.display().to_string()])
}

/// The standby of a Multi-AZ RDS whose subnet group leaves its zone open is in the region, so
/// the loss of the region stops the database (F11).
#[test]
fn a_standby_with_no_zone_goes_down_with_its_region() {
    let mut state = fixture_state();
    set_attr(
        &mut state,
        "aws_db_subnet_group.db",
        "subnet_ids",
        json!(["subnet-private-a"]),
    );
    let text = import_of(&state);
    assert!(
        decl_line(&text, "DbInstanceOrdersStandby").contains("in: oneOf(ApNortheast1),"),
        "{text}"
    );
    assert!(text.contains(
        "the standby zone is not in the state, so the standby is in one zone of the region ap-northeast-1"
    ));
    let run = verify_beside(
        &state,
        "const Db: Service = { label: \"db\", requires: [DbInstanceOrders] }\n\
         const LoseR: Scenario = { label: \"region\", fails: [ApNortheast1] }\n\
         survives(Db, LoseR)\n",
    );
    assert!(
        run.stdout.contains("survives(Db, LoseR): unmet"),
        "{}",
        run.stdout
    );
}

/// A Cloud SQL instance whose state names no zone is in each zone that the state names in its region. Google keeps the
/// standby out of the zone of the primary, so the loss of one zone leaves one of the two (F12).
#[test]
fn a_cloud_sql_part_with_no_zone_is_in_one_zone_of_the_region() {
    const OPEN: &str = "in: oneOf(AsiaNortheast1),";
    let import = |location: Value, kind: &str| {
        let mut state = gshop_state();
        let own = gshop_values(&mut state, "google_sql_database_instance.orders");
        own["settings"][0]["location_preference"] = location;
        own["settings"][0]["availability_type"] = json!(kind);
        own["settings"][0]["effective_availability_type"] = json!(kind);
        state
    };
    let part = |state: &Value, part: &str| {
        decl_line(
            &import_of(state),
            &format!("SqlDatabaseInstanceOrders{part}"),
        )
        .to_string()
    };
    // The objective of five seconds is under the 60 seconds of a failover, so it is met where the primary stays up.
    let verdicts = |state: &Value, lost: &str| {
        let text = import_of(state);
        let mut lines = "const Batch: Component = { label: \"b\", type: \"vm\", fulfils: [RegionBackendServiceBatch] }\n".to_string();
        for zone in ["A", "B", "C"] {
            lines += &match text.contains(&format!("const AsiaNortheast1{zone}: Zone")) {
                true => format!("override AsiaNortheast1{zone} {{ maxRepair: 1h }}\n"),
                false => format!("const AsiaNortheast1{zone}: Zone = {{ label: \"asia-northeast1-{}\", in: AsiaNortheast1, maxRepair: 1h }}\n", zone.to_lowercase()),
            };
        }
        let lost: Vec<String> = lost.chars().map(|z| format!("AsiaNortheast1{z}")).collect();
        let run = verify_beside(
            state,
            &format!(
                "{lines}const Db: Service = {{ label: \"db\", requires: [SqlDatabaseInstanceOrders], rto: 5s }}\n\
                 const Lost: Scenario = {{ label: \"lost\", fails: [{}] }}\n\
                 survives(Db, Lost)\nmeetsRto(Db, Lost)\n",
                lost.join(", ")
            ),
        );
        let said = |check: &str| {
            let of = format!("{check}(Db, Lost): ");
            let line = run.stdout.lines().find_map(|l| l.strip_prefix(&of));
            let line = line.unwrap_or_else(|| panic!("{}", run.stdout));
            let words = ["met", "unmet", "not decided"];
            *words.iter().find(|w| line.starts_with(*w)).unwrap()
        };
        (said("survives"), said("meetsRto"))
    };

    const NOT: &str = "not decided";
    let none = import(json!([]), "REGIONAL");
    assert!(part(&none, "Primary").contains(OPEN) && part(&none, "Standby").contains(OPEN));
    for zone in ["A", "B", "C"] {
        assert_eq!(verdicts(&none, zone), ("met", NOT), "{zone}");
    }
    assert_eq!(verdicts(&none, "AB"), (NOT, NOT));
    assert!(import_of(&none).contains("the state names no zone, so the primary and the standby are each in one zone of the region asia-northeast1"));

    const SWAPS: &str = "a failover swaps the zones of `location_preference`";
    let blank = import(json!([{ "zone": "", "secondary_zone": "" }]), "REGIONAL");
    for state in [&none, &blank] {
        assert!(!import_of(state).contains(SWAPS));
    }

    // Both are known, and not which of them has the primary.
    let both = import(
        json!([{ "zone": "asia-northeast1-a", "secondary_zone": "asia-northeast1-c" }]),
        "REGIONAL",
    );
    for name in ["Primary", "Standby"] {
        assert!(part(&both, name).contains("in: oneOf(AsiaNortheast1A, AsiaNortheast1C),"));
    }
    assert!(import_of(&both).contains(SWAPS));
    assert_eq!(verdicts(&both, "A"), ("met", NOT));
    assert_eq!(verdicts(&both, "B"), ("met", "met"));
    assert_eq!(verdicts(&both, "AC"), ("unmet", "unmet"));

    // One of the two is known. That one of the parts is there cannot be written, so a loss of two others is open.
    for location in [
        json!([{ "zone": "asia-northeast1-a", "secondary_zone": "" }]),
        json!([{ "zone": "", "secondary_zone": "asia-northeast1-a" }]),
    ] {
        let one = import(location, "REGIONAL");
        assert!(part(&one, "Primary").contains(OPEN) && part(&one, "Standby").contains(OPEN));
        assert!(import_of(&one).contains(SWAPS));
        assert_eq!(verdicts(&one, "A"), ("met", NOT));
        assert_eq!(verdicts(&one, "BC"), (NOT, NOT));
    }

    // An instance without a standby.
    assert!(part(&import(json!([]), "ZONAL"), "").contains(OPEN));
}

/// The state of a Cloud SQL instance does not show a failover. Whoever knows of it writes where both parts are.
#[test]
fn the_parts_of_a_cloud_sql_instance_may_be_written_as_after_a_failover() {
    let state = gshop_state();
    let moved = "override SqlDatabaseInstanceOrdersPrimary { in: AsiaNortheast1B }\n\
                 override SqlDatabaseInstanceOrdersStandby { in: AsiaNortheast1A }\n";
    let as_asked = "override SqlDatabaseInstanceOrdersPrimary { in: AsiaNortheast1A }\n\
                    override SqlDatabaseInstanceOrdersStandby { in: AsiaNortheast1B }\n";
    let said = |written: &str| {
        let run = verify_beside(
            &state,
            &format!(
                "{written}override AsiaNortheast1B {{ maxRepair: 1h }}\n\
                 const Batch: Component = {{ label: \"b\", type: \"vm\", fulfils: [RegionBackendServiceBatch] }}\n\
                 const Db: Service = {{ label: \"db\", requires: [SqlDatabaseInstanceOrders], rto: 5s }}\n\
                 const Lost: Scenario = {{ label: \"lost\", fails: [AsiaNortheast1B] }}\n\
                 meetsRto(Db, Lost)\n"
            ),
        );
        assert!(
            run.stdout.contains("meetsRto(Db, Lost): "),
            "{}",
            run.stdout
        );
        let line = run
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("meetsRto(Db, Lost): "));
        line.unwrap()[..3].to_string()
    };
    assert_eq!(
        [said(""), said(as_asked), said(moved)],
        ["not", "met", "unm"]
    );
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("state.json"), state.to_string()).unwrap();
    let path = |name: &str| dir.path().join(name).display().to_string();
    let drift = |generated: &str, intent: &str| {
        let batch = "const Batch: Component = { label: \"b\", type: \"vm\", fulfils: [RegionBackendServiceBatch] }";
        std::fs::write(path("generated.infra"), generated).unwrap();
        let intent = format!("extends \"./generated.infra\"\n{batch}\n{intent}");
        std::fs::write(path("model.infra"), intent).unwrap();
        infracle(&["drift", &path("model.infra"), &path("state.json")]).stdout
    };
    let text = import_of(&state);
    for written in ["", as_asked, moved] {
        let said = drift(&text, written);
        assert!(!said.contains("error["), "{said}");
    }
    // An earlier import wrote the zones that were asked for.
    let (open, mut old) = ("in: oneOf(AsiaNortheast1A, AsiaNortheast1B)", text.clone());
    for zone in ["A", "B"] {
        old = old.replacen(open, &format!("marked: true, in: AsiaNortheast1{zone}"), 1);
    }
    assert!(old != text && !old.contains(open));
    let said = drift(&old, "");
    assert!(said.contains("member zones: model"), "{said}");
}

/// Where the state names no zone of the region, the parts are in the region, whose loss stops them.
#[test]
fn a_cloud_sql_instance_with_no_zone_in_the_state_is_in_one_zone_of_its_region() {
    let mut state = gshop_state();
    for name in ["orders", "cache"] {
        let own = gshop_values(&mut state, &format!("google_sql_database_instance.{name}"));
        own["region"] = json!("europe-west1");
        own["settings"][0]["location_preference"] = json!([]);
    }
    let text = import_of(&state);
    for name in ["OrdersPrimary", "OrdersStandby", "Cache"] {
        let line = decl_line(&text, &format!("SqlDatabaseInstance{name}"));
        assert!(line.contains("in: oneOf(EuropeWest1),"), "{line}");
    }
    assert!(text.contains(
        "the state has no zone, so the instance is in one zone of the region europe-west1"
    ));
}

/// A subnet group's name is unique only in its region: a group of the same name in another
/// region, first in the state, is not the database's (audit C7, F13).
#[test]
fn a_subnet_group_of_the_same_name_in_another_region_is_not_the_databases() {
    let mut state = fixture_state();
    let all = resources(&mut state);
    let at = all
        .iter()
        .position(|r| r["address"] == "aws_db_subnet_group.db")
        .unwrap();
    let mut other = all[at].clone();
    other["address"] = json!("aws_db_subnet_group.osaka");
    other["name"] = json!("osaka");
    other["values"]["region"] = json!("ap-northeast-3");
    other["values"]["subnet_ids"] = json!(["subnet-osaka-a"]);
    other["values"]["id"] = json!("shop-osaka");
    all.insert(at, other);
    let text = import_of(&state);
    assert!(
        decl_line(&text, "DbInstanceOrdersStandby").contains("in: ApNortheast1c,"),
        "{}",
        decl_line(&text, "DbInstanceOrdersStandby")
    );
}
