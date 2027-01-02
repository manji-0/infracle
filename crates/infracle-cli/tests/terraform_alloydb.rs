//! AlloyDB for PostgreSQL (docs/terraform.md, AlloyDB). `prototype/placement/imported.py` with `alloydb` checks the
//! verdicts of a zone loss over random instances, and `prototype/forwarding/gcp_peering.py` who gets to one.

mod common;
use common::*;
use serde_json::{json, Value};

const REGION: &str = "asia-northeast1";
const NET: &str = "projects/p/global/networks/app";
const CLUSTER: &str = "projects/p/locations/asia-northeast1/clusters/c";
const SUBNET: &str = "projects/p/regions/asia-northeast1/subnetworks/app";

fn res(address: &str, values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name,
           "schema_version": 0, "values": values})
}

fn with(mut values: Value, more: Value) -> Value {
    for (k, v) in more.as_object().unwrap() {
        values[k] = v.clone();
    }
    values
}

fn network() -> Vec<Value> {
    vec![
        res(
            "google_compute_network.app",
            json!({"id": NET, "name": "app", "project": "p"}),
        ),
        res(
            "google_compute_subnetwork.app",
            json!({"id": SUBNET, "name": "app", "project": "p", "region": REGION, "network": NET,
                   "ip_cidr_range": "10.0.0.0/24"}),
        ),
    ]
}

fn cluster(more: Value) -> Value {
    let own = json!({"id": CLUSTER, "name": CLUSTER, "cluster_id": "c", "location": REGION, "project": "p",
                     "network_config": [{"network": NET}]});
    res("google_alloydb_cluster.c", with(own, more))
}

fn instance(more: Value) -> Value {
    let id = format!("{CLUSTER}/instances/db");
    let own = json!({"id": id, "name": id, "cluster": CLUSTER, "instance_type": "PRIMARY",
                     "availability_type": "REGIONAL", "activation_policy": "ALWAYS", "state": "READY"});
    res("google_alloydb_instance.db", with(own, more))
}

fn pool(nodes: i64) -> Value {
    instance(
        json!({"instance_type": "READ_POOL", "availability_type": null,
                    "read_pool_config": [{"node_count": nodes}]}),
    )
}

struct Import {
    dir: tempfile::TempDir,
    text: String,
}

fn import(resources: &[Value]) -> Import {
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                       "values": {"root_module": {"resources": resources}}});
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    std::fs::write(&path, state.to_string()).unwrap();
    let run = infracle(&["import", "terraform", path.to_str().unwrap()]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    std::fs::write(dir.path().join("generated.infra"), &run.stdout).unwrap();
    let text = run.stdout;
    Import { dir, text }
}

/// A network, a cluster on it and this instance.
fn usual(instance: Value) -> Import {
    let mut all = network();
    all.extend([cluster(json!({})), instance]);
    import(&all)
}

impl Import {
    fn run(&self, command: &str, text: &str) -> String {
        let path = self.dir.path().join("intent.infra");
        std::fs::write(&path, format!("extends \"./generated.infra\"\n{text}")).unwrap();
        let state = self.dir.path().join("state.json").display().to_string();
        let mut args = vec![command, path.to_str().unwrap()];
        args.extend((command == "drift").then_some(state.as_str()));
        let run = infracle(&args);
        format!("{}{}", run.stdout, run.stderr)
    }

    fn line(&self, name: &str) -> &str {
        let start = format!("const {name}:");
        let mut lines = self.text.lines();
        lines
            .find(|l| l.starts_with(&start))
            .unwrap_or_else(|| panic!("{name}\n{}", self.text))
    }

    fn notes(&self, piece: &str) -> bool {
        let mut lines = self.text.lines();
        lines.any(|l| l.starts_with("// note") && l.contains(piece))
    }

    fn attaches(&self, name: &str) -> &str {
        let line = self.line(name).split_once("attaches: [");
        line.map_or("", |(_, r)| r.split_once(']').unwrap().0)
    }

    /// The verdicts of a loss of the zone a, and of the zones a and c, for a service that requires the instance and has
    /// 10 seconds to be back.
    fn losses(&self, more: &str) -> [String; 3] {
        let zone = |z: &str| {
            let name = format!("AsiaNortheast1{}", z.to_uppercase());
            match self.text.contains(&format!("const {name}: Zone")) {
                true => format!("override {name} {{ maxRepair: 1h }}\n"),
                false => format!(
                    "const {name}: Zone = {{ label: \"{REGION}-{z}\", in: AsiaNortheast1, maxRepair: 1h }}\n"
                ),
            }
        };
        let zones: String = ["a", "b", "c"].map(zone).concat();
        let said = self.run(
            "verify",
            &format!(
                "{zones}{more}\nconst App: Service = {{ label: \"app\", requires: [AlloydbInstanceDb], rto: 10s }}\n\
                 const One: Scenario = {{ label: \"one\", fails: [AsiaNortheast1A] }}\n\
                 const Two: Scenario = {{ label: \"two\", fails: [AsiaNortheast1A, AsiaNortheast1C] }}\n\
                 survives(App, One)\nmeetsRto(App, One)\nsurvives(App, Two)\n"
            ),
        );
        [
            "survives(App, One)",
            "meetsRto(App, One)",
            "survives(App, Two)",
        ]
        .map(|check| {
            let mut lines = said.lines();
            let found = lines.find_map(|l| l.strip_prefix(&format!("{check}: ")));
            let found = found.unwrap_or_else(|| panic!("{said}"));
            let end = found.find(" (").or(found.find("  ")).unwrap_or(found.len());
            found[..end].trim_end().to_string()
        })
    }

    /// Whether an attacker gets from `from` to the first node of the instance, and whether a flow does.
    fn reached(&self, from: &str, node: &str) -> (bool, bool) {
        let attack = format!("resistsCompromise({node}, 0).from({from})\n");
        let said = self.run("compromise", &attack);
        let mut lines = said.lines();
        let line = lines.find(|l| l.starts_with("resistsCompromise("));
        let line = line.unwrap_or_else(|| panic!("{said}"));
        let flow = format!("const F: Flow = {{ label: \"f\", from: {from}, to: {node} }}\n");
        let check = self.run("check", &flow);
        let has_path = !check.contains("flow `F` has no path") && !check.contains("[NotAttached]");
        (line.ends_with(": unmet"), has_path)
    }
}

const PRIMARY: &str = "AlloydbInstanceDbPrimary";
const STANDBY: &str = "AlloydbInstanceDbStandby";
const OPEN: &str = "in: oneOf(AsiaNortheast1),";

#[test]
fn a_primary_with_high_availability_fails_over_between_two_zones_that_the_state_does_not_name() {
    // The zone that it was asked for is not read: the two swap, and only a basic instance may ask for one.
    for asked in [json!(null), json!("asia-northeast1-a")] {
        let found = usual(instance(json!({"gce_zone": asked})));
        assert!(found.line("AlloydbInstanceDb").starts_with(
            "const AlloydbInstanceDb: AlloyDbHa = { label: \"google_alloydb_instance.db\", needs: 1, \
             switchover: 60s, replication: \"sync\", apart: \"zone\", "
        ));
        for (node, role) in [
            (PRIMARY, "fulfils: [primary(AlloydbInstanceDb)]"),
            (STANDBY, "fulfils: [AlloydbInstanceDb]"),
        ] {
            let line = found.line(node);
            assert!(line.contains(OPEN) && line.contains(role), "{line}");
            assert_eq!(found.attaches(node), "NetworkApp");
        }
        assert!(found.notes("switchover 60s is Google's typical failover time"));
        assert!(!found.run("drift", "").contains("Drift"));
        assert_eq!(found.losses(""), ["met", "not decided", "not decided"]);
        // Whoever knows the zones writes them, and two parts are in two zones.
        let at = |one: &str, other: &str| {
            format!(
                "const ZA: Zone = {{ label: \"asia-northeast1-a\", in: AsiaNortheast1 }}\n\
                 const ZB: Zone = {{ label: \"asia-northeast1-b\", in: AsiaNortheast1 }}\n\
                 override {PRIMARY} {{ in: {one} }}\noverride {STANDBY} {{ in: {other} }}\n"
            )
        };
        assert!(!found.run("drift", &at("ZA", "ZB")).contains("error"));
        assert!(found.run("drift", &at("ZA", "ZA")).contains("error"));
        // Nor are they in one zone in a model that does not say so.
        let unsaid = found.text.replace("apart: \"zone\", ", "");
        std::fs::write(found.dir.path().join("generated.infra"), unsaid).unwrap();
        assert!(!found.run("drift", &at("ZA", "ZB")).contains("error"));
        let said = found.run("drift", &at("ZA", "ZA"));
        assert!(said.contains("error[DriftMismatch]"), "{said}");
    }
}

#[test]
fn a_basic_primary_is_lost_with_its_zone() {
    let zonal = |zone: Value| {
        usual(instance(
            json!({"availability_type": "ZONAL", "gce_zone": zone}),
        ))
    };
    let known = zonal(json!("asia-northeast1-a"));
    assert!(known.line("AlloydbInstanceDb").starts_with(
        "const AlloydbInstanceDb: Role = { label: \"google_alloydb_instance.db\", needs: 1, replication: \"none\", \
         terraform"
    ));
    assert!(known.line(PRIMARY).contains("in: AsiaNortheast1A,"));
    assert!(!known.text.contains(STANDBY));
    assert_eq!(known.losses(""), ["unmet", "unmet", "unmet"]);
    let open = zonal(json!(null));
    assert!(open.line(PRIMARY).contains(OPEN));
    assert_eq!(open.losses("")[0], "not decided");
    // What the state does not say is no redundancy.
    let unsaid = usual(instance(json!({"availability_type": null})));
    assert!(unsaid.line("AlloydbInstanceDb").contains(": Role = "));
}

#[test]
fn a_read_pool_serves_while_one_of_its_nodes_does_and_is_no_standby() {
    for (nodes, is_redundant) in [(1, false), (2, true), (20, true)] {
        let found = usual(pool(nodes));
        let role = found.line("AlloydbInstanceDb");
        assert_eq!(role.contains(": AlloyDbReadPool = "), is_redundant);
        assert_eq!(role.contains("apart: \"zone\""), is_redundant);
        assert!(!role.contains("switchover"));
        assert_eq!(
            found.text.contains("const AlloydbInstanceDbNode2:"),
            is_redundant
        );
        assert!(!found.text.contains("const AlloydbInstanceDbNode3:"));
        assert_eq!(found.notes("nodes are written as two"), nodes > 2);
        assert!(!found.run("drift", "").contains("Drift"));
        let expected = match is_redundant {
            true => ["met", "met", "not decided"],
            false => ["not decided"; 3],
        };
        assert_eq!(found.losses(""), expected, "{nodes}");
    }
    // Beside a primary, each is a role of its own.
    let mut all = network();
    let mut beside = pool(2);
    beside["address"] = json!("google_alloydb_instance.pool");
    beside["name"] = json!("pool");
    beside["values"]["id"] = json!(format!("{CLUSTER}/instances/pool"));
    all.extend([cluster(json!({})), instance(json!({})), beside]);
    let found = import(&all);
    assert!(found
        .line("AlloydbInstancePoolNode1")
        .contains("fulfils: [AlloydbInstancePool]"));
    assert!(found.losses("")[1] == "not decided");
}

#[test]
fn an_instance_that_the_sla_leaves_out_has_no_type_of_it() {
    for more in [
        json!({"machine_config": [{"cpu_count": 1}]}),
        json!({"machine_config": [{"machine_type": "c4a-highmem-1"}]}),
        json!({"instance_type": "SECONDARY"}),
    ] {
        let found = usual(instance(more));
        let role = found.line("AlloydbInstanceDb");
        assert!(
            role.contains(": Role = ") && role.contains("mode: \"failover\", switchover: 60s"),
            "{role}"
        );
        assert_eq!(found.losses("")[0], "met");
    }
    let secondary = usual(instance(json!({"instance_type": "SECONDARY"})));
    assert!(secondary.notes("the replication from the primary cluster is not modeled"));
    let more = json!({"machine_config": [{"cpu_count": 16, "machine_type": "n2-highmem-16"}]});
    assert!(usual(instance(more))
        .line("AlloydbInstanceDb")
        .contains(": AlloyDbHa = "));
}

#[test]
fn a_stopped_instance_serves_nobody() {
    for more in [
        json!({"activation_policy": "NEVER"}),
        json!({"state": "STOPPED"}),
    ] {
        let found = usual(instance(more));
        assert!(!found.line(PRIMARY).contains("fulfils"));
        assert!(found.notes("it is stopped"));
        let said = found.run("check", "");
        assert!(said.contains("[RoleUnderfilled]"), "{said}");
        assert_eq!(said.matches("error[").count(), 1, "{said}");
    }
}

#[test]
fn an_instance_is_on_the_network_of_its_cluster() {
    let on = |cluster: Option<Value>, more: &[Value]| {
        let mut all = network();
        all.extend(cluster);
        all.extend(more.to_vec());
        all.push(instance(json!({})));
        import(&all)
    };
    let by_number = || {
        let net = "projects/123/global/networks/app";
        Some(cluster(json!({"network_config": [{"network": net}]})))
    };
    let project = res(
        "google_project.p",
        json!({"id": "projects/p", "project_id": "p", "number": "123", "name": "p"}),
    );
    // Before 6.0 of the provider.
    let old = cluster(json!({"network_config": [], "network": NET}));
    for found in [
        on(Some(cluster(json!({}))), &[]),
        on(Some(old), &[]),
        on(by_number(), std::slice::from_ref(&project)),
    ] {
        assert_eq!(found.attaches(PRIMARY), "NetworkApp");
        assert_eq!(found.reached("SubnetworkApp", PRIMARY), (true, true));
    }
    // The state does not say that the number is that of the project, or has no network at all.
    let bare = cluster(json!({"network_config": []}));
    for found in [on(by_number(), &[]), on(Some(bare), &[]), on(None, &[])] {
        assert_eq!(found.attaches(PRIMARY), "uncertain(NetworkApp)");
        assert_eq!(found.reached("SubnetworkApp", PRIMARY), (true, false));
    }
    // The region is in the name of the cluster too.
    let found = on(None, &[]);
    assert!(found.line(PRIMARY).contains(OPEN));
    assert!(found.notes("the state does not hold its cluster"));
    // A cluster of the same name in another region is another.
    let mut other = cluster(json!({"location": "us-east1"}));
    let id = CLUSTER.replace(REGION, "us-east1");
    other["values"]["id"] = json!(id);
    other["values"]["name"] = json!(id);
    assert!(on(Some(other), &[]).notes("the state does not hold its cluster"));
    // The cluster by the number of its project.
    let mut all = network();
    let named = CLUSTER.replace("projects/p/", "projects/123/");
    all.extend([
        project,
        cluster(json!({})),
        instance(json!({"cluster": named})),
    ]);
    assert_eq!(import(&all).attaches(PRIMARY), "NetworkApp");
}

#[test]
fn a_network_that_only_a_subnetwork_names_may_be_the_one() {
    let mut all = network();
    all.remove(0);
    all.push(instance(json!({})));
    let found = import(&all);
    assert_eq!(found.attaches(PRIMARY), "uncertain(OutsideNetworkApp)");
    assert_eq!(found.reached("SubnetworkApp", PRIMARY), (true, false));
    // And where the cluster names it, it is.
    all.push(cluster(json!({})));
    let found = import(&all);
    assert_eq!(found.attaches(PRIMARY), "OutsideNetworkApp");
    assert_eq!(found.reached("SubnetworkApp", PRIMARY), (true, true));
    // So may one of another project, as the host of a Shared VPC.
    let mut far = network();
    for (r, key) in [(0, "id"), (1, "id"), (1, "network")] {
        let own = far[r]["values"][key].as_str().unwrap();
        far[r]["values"][key] = json!(own.replace("projects/p/", "projects/q/"));
    }
    for r in &mut far {
        r["values"]["project"] = json!("q");
    }
    far.push(instance(json!({})));
    assert_eq!(import(&far).attaches(PRIMARY), "uncertain(NetworkApp)");
}

#[test]
fn private_service_connect_leads_to_it_where_an_endpoint_is() {
    const LINK: &str = "projects/t/regions/asia-northeast1/serviceAttachments/sa";
    let psc = || cluster(json!({"network_config": [], "psc_config": [{"psc_enabled": true}]}));
    let on = |made: Value, more: &[Value]| {
        let config = json!([{"service_attachment_link": format!("https://www.googleapis.com/compute/v1/{LINK}"),
                             "psc_auto_connections": made}]);
        let mut all = network();
        all.extend([psc(), instance(json!({"psc_instance_config": config}))]);
        all.extend(more.to_vec());
        import(&all)
    };
    let rule = |more: Value| {
        let id = format!("projects/p/regions/{REGION}/forwardingRules/ep");
        let own = json!({"id": id, "name": "ep", "project": "p", "region": REGION, "load_balancing_scheme": "",
                         "target": LINK, "subnetwork": SUBNET});
        res("google_compute_forwarding_rule.ep", with(own, more))
    };
    let made = json!([{"consumer_project": "p", "consumer_network": NET}]);
    for found in [
        on(made, &[]),
        on(json!([]), &[rule(json!({"network": NET}))]),
        on(json!([]), &[rule(json!({}))]),
    ] {
        assert_eq!(found.attaches(PRIMARY), "NetworkApp");
        assert_eq!(found.reached("SubnetworkApp", PRIMARY), (true, true));
    }
    let other = json!({"target": LINK.replace("/sa", "/other")});
    for found in [on(json!([]), &[]), on(json!([]), &[rule(other)])] {
        assert_eq!(found.attaches(PRIMARY), "uncertain(NetworkApp)");
        assert!(found.notes("no endpoint of Private Service Connect"));
    }
}

#[test]
fn a_public_address_is_on_the_internet() {
    for (open, expected) in [(true, "NetworkApp, Internet"), (false, "NetworkApp")] {
        let config = json!([{"enable_public_ip": open}]);
        let found = usual(instance(json!({"network_config": config})));
        assert_eq!(found.attaches(PRIMARY), expected);
    }
}

#[test]
fn that_the_rights_on_an_instance_are_not_read_has_a_note() {
    let unread = "may be `met` where one can";
    assert!(!usual(instance(json!({}))).notes(unread));
    let mut all = network();
    let email = "app@p.iam.gserviceaccount.com";
    all.extend([
        cluster(json!({})),
        instance(json!({})),
        res(
            "google_service_account.app",
            json!({"id": format!("projects/p/serviceAccounts/{email}"), "email": email, "account_id": "app", "project": "p"}),
        ),
    ]);
    assert!(import(&all).notes(unread));
}

/// It is behind a peering of its own, and the key of the whole network would take it.
#[test]
fn no_other_peering_gets_to_it() {
    let mut all = network();
    all.remove(0);
    let far = "projects/p/global/networks/far";
    all.extend([
        cluster(json!({})),
        instance(json!({})),
        res(
            "google_compute_network.far",
            json!({"id": far, "name": "far", "project": "p"}),
        ),
        res(
            "google_compute_subnetwork.far",
            json!({"id": SUBNET.replace("/app", "/far"), "name": "far", "project": "p", "region": REGION,
                   "network": far, "ip_cidr_range": "10.9.0.0/24"}),
        ),
        res(
            "google_compute_network_peering.far",
            json!({"id": "far/far", "name": "far", "network": far, "peer_network": NET, "state": "ACTIVE"}),
        ),
    ]);
    let found = import(&all);
    assert_eq!(found.reached("SubnetworkApp", PRIMARY), (true, true));
    assert!(!found.reached("SubnetworkFar", PRIMARY).1);
    let routes = found.line("SubnetworkFar");
    assert!(routes.contains("OutsideNetworkApp: uncertain("), "{routes}");
}

#[test]
fn drift_reports_another_type_than_the_state_calls_for() {
    let drift = |written: Value, now: Value, edit: &dyn Fn(String) -> String| {
        let (old, new) = (usual(written), usual(now));
        std::fs::write(
            old.dir.path().join("generated.infra"),
            edit(old.text.clone()),
        )
        .unwrap();
        std::fs::copy(
            new.dir.path().join("state.json"),
            old.dir.path().join("state.json"),
        )
        .unwrap();
        old.run("drift", "")
    };
    let same = |text: String| text;
    let high = || instance(json!({}));
    let zonal = || instance(json!({"availability_type": "ZONAL"}));
    let small = || instance(json!({"machine_config": [{"cpu_count": 1}]}));
    for (written, now) in [
        (high(), zonal()),
        (zonal(), high()),
        (high(), small()),
        (small(), high()),
        (pool(2), pool(1)),
        (pool(1), pool(2)),
    ] {
        let said = drift(written, now, &same);
        assert!(said.contains("error[DriftKind]"), "{said}");
    }
    // The one type for the other.
    let other = |text: String| {
        text.replace(
            "AlloydbInstanceDb: AlloyDbReadPool",
            "AlloydbInstanceDb: AlloyDbHa",
        )
        .replace("AlloyDbReadPool", "AlloyDbHa")
        .replace(
            "needs: 1, apart",
            "needs: 1, switchover: 60s, replication: \"sync\", apart",
        )
        .replacen(
            "fulfils: [AlloydbInstanceDb]",
            "fulfils: [primary(AlloydbInstanceDb)]",
            1,
        )
    };
    let said = drift(pool(2), pool(2), &other);
    assert!(said.contains("error[DriftKind]"), "{said}");
    // More nodes of a pool are no other type.
    assert!(!drift(pool(2), pool(5), &same).contains("Drift"));
}
