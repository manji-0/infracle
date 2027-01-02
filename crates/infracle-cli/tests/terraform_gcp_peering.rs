//! VPC Network Peering of Google Cloud (docs/terraform.md, Peerings of Google Cloud).
//! `prototype/forwarding/gcp_peering.py` checks the same over random states.

mod common;
use common::*;
use serde_json::{json, Value};

const URL: &str = "https://www.googleapis.com/compute/v1/";
const REGION: &str = "asia-northeast1";

fn res(address: &str, values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name,
           "schema_version": 0, "values": values})
}

fn net_id(n: &str) -> String {
    format!("projects/p/global/networks/{n}")
}

fn network(n: &str) -> Value {
    res(
        &format!("google_compute_network.{n}"),
        json!({"id": net_id(n), "self_link": format!("{URL}{}", net_id(n)), "name": n, "project": "p",
               "delete_default_routes_on_create": true}),
    )
}

fn subnetwork(s: &str, net: &str, range: &str) -> Value {
    let id = format!("projects/p/regions/{REGION}/subnetworks/{s}");
    res(
        &format!("google_compute_subnetwork.{s}"),
        json!({"id": id, "self_link": format!("{URL}{id}"), "name": s, "project": "p", "region": REGION,
               "ip_cidr_range": range, "network": format!("{URL}{}", net_id(net))}),
    )
}

/// The side of the network `own` of its peering with `peer`.
fn side(own: &str, peer: &str, state: &str, more: Value) -> Value {
    let mut values = json!({"id": format!("{own}/{own}-{peer}"), "name": format!("{own}-{peer}"),
        "network": format!("{URL}{}", net_id(own)), "peer_network": net_id(peer), "state": state});
    for (k, v) in more.as_object().unwrap() {
        values[k] = v.clone();
    }
    res(
        &format!("google_compute_network_peering.{own}{peer}"),
        values,
    )
}

/// Three networks: `a` with `a1`, `b` with `b1` and `b2`, and `c` with `c1`.
fn nets() -> Vec<Value> {
    let mut all: Vec<Value> = ["a", "b", "c"].map(network).into();
    all.extend([
        subnetwork("a1", "a", "10.1.1.0/24"),
        subnetwork("b1", "b", "10.2.1.0/24"),
        subnetwork("b2", "b", "10.2.2.0/24"),
        subnetwork("c1", "c", "10.3.1.0/24"),
    ]);
    all
}

/// The two sides, as an apply leaves them: the first was made when there was no other.
fn both(x: &str, y: &str) -> [Value; 2] {
    [
        side(x, y, "INACTIVE", json!({})),
        side(y, x, "ACTIVE", json!({})),
    ]
}

/// A connector of `net` with a range of its own, and a job that goes by it.
fn job(net: &str) -> [Value; 2] {
    let id = format!("projects/p/locations/{REGION}/connectors/con");
    let access = json!([{"connector": id, "egress": "ALL_TRAFFIC", "network_interfaces": []}]);
    [
        res(
            "google_vpc_access_connector.con",
            json!({"id": id, "self_link": id, "name": "con", "project": "p", "region": REGION, "network": net_id(net),
                   "ip_cidr_range": "10.99.0.0/28", "subnet": []}),
        ),
        res(
            "google_cloud_run_v2_job.job",
            json!({"id": format!("projects/p/locations/{REGION}/jobs/job"), "name": "job", "project": "p",
                   "location": REGION, "template": [{"template": [{"vpc_access": access}]}]}),
        ),
    ]
}

struct Import {
    dir: tempfile::TempDir,
    text: String,
}

/// The import passes `check`, and nothing drifts from the state.
fn import(parts: &[&[Value]]) -> Import {
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                       "values": {"root_module": {"resources": parts.concat()}}});
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("state.json"), state.to_string()).unwrap();
    let path = |name: &str| dir.path().join(name).display().to_string();
    let text = infracle(&["import", "terraform", &path("state.json")]).stdout;
    std::fs::write(path("generated.infra"), &text).unwrap();
    let run = infracle(&["check", &path("generated.infra")]);
    assert_eq!(run.code, 0, "{}{}\n{text}", run.stdout, run.stderr);
    let found = Import { dir, text };
    let said = found.drift("");
    assert!(!said.contains("DriftM"), "{said}\n{}", found.text);
    found
}

impl Import {
    fn run(&self, command: &str, text: &str) -> String {
        let path = self.dir.path().join("intent.infra");
        std::fs::write(&path, format!("extends \"./generated.infra\"\n{text}")).unwrap();
        let state = self.dir.path().join("state.json").display().to_string();
        let mut args = vec![command, path.to_str().unwrap()];
        if command == "drift" {
            args.push(&state);
        }
        let run = infracle(&args);
        format!("{}{}", run.stdout, run.stderr)
    }

    fn drift(&self, text: &str) -> String {
        self.run("drift", text)
    }

    fn line(&self, name: &str) -> &str {
        let start = format!("const {name}:");
        let mut lines = self.text.lines();
        lines
            .find(|l| l.starts_with(&start))
            .unwrap_or_else(|| panic!("{name}\n{}", self.text))
    }

    fn routes(&self, name: &str) -> &str {
        let line = self.line(name);
        line.split_once("routes: { ")
            .map_or("", |(_, r)| r.split_once(" }").unwrap().0)
    }

    /// Whether an attacker gets from the network `from` to the component `to`, and whether a flow does.
    fn reached(&self, from: &str, to: &str, more: &str) -> (bool, bool) {
        let said = self.run(
            "compromise",
            &format!("{more}\nresistsCompromise({to}, 0).from({from})\n"),
        );
        let line = said.lines().find(|l| l.starts_with("resistsCompromise("));
        let line = line.unwrap_or_else(|| panic!("{said}"));
        let flow = format!("{more}\nconst F: Flow = {{ label: \"f\", from: {from}, to: {to} }}\n");
        let check = self.run("check", &flow);
        (
            line.ends_with(": unmet"),
            !check.contains("flow `F` has no path") && !check.contains("[NotAttached]"),
        )
    }

    fn notes(&self, piece: &str) -> bool {
        let mut lines = self.text.lines();
        lines.any(|l| l.starts_with("// note") && l.contains(piece))
    }
}

fn on(net: &str) -> String {
    format!("const T: Component = {{ label: \"t\", type: \"vm\", scope: \"global\", attaches: [{net}] }}")
}

const SURE: (bool, bool) = (true, true);
const MAY: (bool, bool) = (true, false);
const NO: (bool, bool) = (false, false);

#[test]
fn a_peering_leads_to_each_subnetwork_of_the_peer_and_no_further() {
    let sql = res(
        "google_sql_database_instance.sql",
        json!({"id": "sql", "name": "sql", "project": "p", "region": REGION, "settings": [{"availability_type": "ZONAL",
            "location_preference": [{"zone": format!("{REGION}-a")}],
            "ip_configuration": [{"ipv4_enabled": false, "private_network": net_id("b")}]}]}),
    );
    let found = import(&[&nets(), &both("a", "b"), &both("b", "c"), &[sql]]);
    assert_eq!(
        found.routes("SubnetworkA1"),
        "SubnetworkB1: NetworkPeeringAb, SubnetworkB2: NetworkPeeringAb"
    );
    assert_eq!(
        found.routes("SubnetworkB1"),
        "SubnetworkA1: NetworkPeeringAb, SubnetworkC1: NetworkPeeringBc"
    );
    assert_eq!(found.routes("NetworkA"), "");
    // One link for both sides: two would be two ways.
    assert_eq!(found.text.matches("type: \"peering\"").count(), 2);
    assert!(found
        .line("NetworkPeeringAb")
        .contains("between: [NetworkA, NetworkB]"));
    for (from, to, expected) in [
        ("SubnetworkA1", "SubnetworkB2", SURE),
        ("SubnetworkB2", "SubnetworkA1", SURE),
        ("SubnetworkA1", "SubnetworkC1", NO),
        ("SubnetworkC1", "SubnetworkA1", NO),
    ] {
        assert_eq!(found.reached(from, "T", &on(to)), expected, "{from} {to}");
    }
    // It is behind a peering of its own.
    let sql = "SqlDatabaseInstanceSql";
    assert_eq!(found.reached("SubnetworkB1", sql, ""), SURE);
    assert_eq!(found.reached("SubnetworkA1", sql, ""), NO);
    // A file from before P82.
    let said = found.drift("override SubnetworkA1 { routes: {} }");
    assert!(said.contains("[DriftMismatch]: `SubnetworkA1`"), "{said}");
}

#[test]
fn a_side_alone_works_where_the_state_says_that_the_other_is_there() {
    let to_b = "SubnetworkB1: NetworkPeeringAb, SubnetworkB2: NetworkPeeringAb";
    let may =
        "SubnetworkB1: uncertain(NetworkPeeringAb), SubnetworkB2: uncertain(NetworkPeeringAb)";
    for (state, routes, reached) in [("ACTIVE", to_b, SURE), ("INACTIVE", may, MAY)] {
        let found = import(&[&nets(), &[side("a", "b", state, json!({}))]]);
        assert_eq!(found.routes("SubnetworkA1"), routes);
        assert_eq!(
            found.reached("SubnetworkB1", "T", &on("SubnetworkA1")),
            reached
        );
        assert_eq!(
            found.notes("does not show that both networks have set it up"),
            state != "ACTIVE"
        );
        // The user knows that it works.
        let settled = format!("override SubnetworkA1 {{ routes: {{ {to_b} }} }}");
        assert!(!found.drift(&settled).contains("DriftMismatch"), "{state}");
    }
}

#[test]
fn a_network_is_that_of_its_project() {
    // Each project has a `default`.
    let other = "projects/q/global/networks/default";
    let peer = json!({"peer_network": format!("{URL}{other}")});
    let mut all = vec![
        network("default"),
        subnetwork("d1", "default", "10.4.1.0/24"),
        side("a", "default", "ACTIVE", peer),
    ];
    let found = import(&[&nets(), &all]);
    assert_eq!(
        found.routes("SubnetworkA1"),
        "OutsideNetworkDefault: NetworkPeeringAdefault"
    );
    assert_eq!(found.routes("SubnetworkD1"), "");
    assert!(found
        .line("OutsideNetworkDefault")
        .contains(&format!("label: \"{other}\"")));
    // A name alone may be that of a network of any project.
    let bare = side("a", "b", "ACTIVE", json!({"peer_network": "b"}));
    assert_eq!(
        import(&[&nets(), &[bare]]).routes("SubnetworkA1"),
        "SubnetworkB1: uncertain(NetworkPeeringAb), SubnetworkB2: uncertain(NetworkPeeringAb)"
    );
    // A subnetwork that the state holds of it, by a range that is not exchanged, is not taken by the key of the whole.
    let id = format!("projects/q/regions/{REGION}/subnetworks/q1");
    all.push(res(
        "google_compute_subnetwork.q1",
        json!({"id": id, "name": "q1", "project": "q", "region": REGION,
        "ip_cidr_range": "20.0.0.0/24", "network": other}),
    ));
    let found = import(&[&nets(), &all]);
    assert_eq!(
        found.routes("SubnetworkA1"),
        "OutsideNetworkDefault: NetworkPeeringAdefault, SubnetworkQ1: drop"
    );
    assert_eq!(
        found.routes("SubnetworkQ1"),
        "SubnetworkA1: NetworkPeeringAdefault"
    );
    assert_eq!(found.reached("SubnetworkA1", "T", &on("SubnetworkQ1")), NO);
}

#[test]
fn a_range_of_public_addresses_is_exchanged_where_both_say_so() {
    let (imports, exports) = (
        "import_subnet_routes_with_public_ip",
        "export_subnet_routes_with_public_ip",
    );
    let public = [
        network("a"),
        network("b"),
        subnetwork("a1", "a", "10.1.1.0/24"),
        subnetwork("b1", "b", "20.0.0.0/24"),
    ];
    let routes = |sides: &[Value]| {
        let found = import(&[&public, sides]);
        assert_eq!(
            found.routes("SubnetworkB1").is_empty(),
            sides.is_empty(),
            "a private one always is"
        );
        found.routes("SubnetworkA1").to_string()
    };
    let (yes, may) = (
        "SubnetworkB1: NetworkPeeringAb",
        "SubnetworkB1: uncertain(NetworkPeeringAb)",
    );
    for (own, peer, expected) in [
        (json!({}), json!({}), ""),
        (json!({imports: false}), json!({}), ""),
        (json!({imports: true}), json!({}), yes),
        (json!({imports: true}), json!({exports: true}), yes),
        (json!({imports: true}), json!({exports: false}), ""),
        (json!({}), json!({imports: true}), ""),
    ] {
        let sides = [
            side("a", "b", "ACTIVE", own.clone()),
            side("b", "a", "ACTIVE", peer.clone()),
        ];
        assert_eq!(routes(&sides), expected, "{own} {peer}");
    }
    // What the other network says is in another state.
    let alone = side("a", "b", "ACTIVE", json!({imports: true}));
    assert_eq!(routes(&[alone]), may);
    let alone = side("b", "a", "ACTIVE", json!({}));
    assert_eq!(
        routes(&[alone]),
        "SubnetworkB1: uncertain(NetworkPeeringBa)"
    );
    // Another resource may change the flags.
    let config = |network: &str| {
        res(
            "google_compute_network_peering_routes_config.ab",
            json!({"id": "x", "peering": "a-b", "network": network, imports: true}),
        )
    };
    let [first, second] = both("a", "b");
    assert_eq!(routes(&[first.clone(), second.clone(), config("a")]), yes);
    assert_eq!(routes(&[first, second, config("b")]), "");
}

#[test]
fn what_is_in_no_subnetwork_of_the_state_gets_to_the_peer_and_no_flow_does() {
    let public = [subnetwork("a2", "a", "20.0.0.0/24")];
    let found = import(&[&nets(), &public, &both("a", "b"), &job("a")]);
    assert_eq!(
        found.routes("NetworkA"),
        "SubnetworkB1: uncertain(NetworkPeeringAb), SubnetworkB2: uncertain(NetworkPeeringAb)"
    );
    assert_eq!(found.routes("NetworkB"), "");
    assert_eq!(
        found.routes("SubnetworkB1"),
        "NetworkA: uncertain(NetworkPeeringAb), SubnetworkA1: NetworkPeeringAb, SubnetworkA2: drop"
    );
    assert_eq!(found.reached("NetworkA", "T", &on("SubnetworkB1")), MAY);
    assert_eq!(found.reached("SubnetworkB1", "T", &on("NetworkA")), MAY);
    assert_eq!(found.reached("SubnetworkB1", "T", &on("SubnetworkA2")), NO);
}

#[test]
fn a_rule_lets_in_a_range_of_the_peer_and_no_tag_of_it() {
    let instance = |name: &str, subnet: &str, net: &str, tag: &str| {
        let id = format!("projects/p/zones/{REGION}-a/instances/{name}");
        res(
            &format!("google_compute_instance.{name}"),
            json!({"id": id, "name": name, "project": "p", "zone": format!("{REGION}-a"), "machine_type": "e2-small",
                   "tags": [tag], "network_interface": [{"network": format!("{URL}{}", net_id(net)),
                       "subnetwork": format!("{URL}projects/p/regions/{REGION}/subnetworks/{subnet}"),
                       "access_config": []}]}),
        )
    };
    let machines = [
        instance("web", "b1", "b", "web"),
        instance("near", "b2", "b", "front"),
        instance("far", "a1", "a", "front"),
    ];
    let rule = |more: Value| {
        let mut values = json!({"id": "r", "name": "r", "project": "p", "network": net_id("b"), "direction": "INGRESS",
            "allow": [{"protocol": "tcp", "ports": ["443"]}]});
        for (k, v) in more.as_object().unwrap() {
            values[k] = v.clone();
        }
        [res("google_compute_firewall.r", values)]
    };
    let allows = |sides: &[Value], rule: [Value; 1]| {
        let found = import(&[&nets(), sides, &machines, &job("a"), &rule]);
        let line = found.line("FirewallR");
        line.split_once("allows: [")
            .map_or("", |(_, r)| r.split_once(']').unwrap().0)
            .to_string()
    };
    let connector = || rule(json!({"source_ranges": ["10.99.0.0/28"]}));
    assert!(allows(&both("a", "b"), connector()).contains("CloudRunV2JobJob"));
    assert!(allows(&both("b", "a"), connector()).contains("CloudRunV2JobJob"));
    assert!(!allows(&both("b", "c"), connector()).contains("CloudRunV2JobJob"));
    let tag = rule(json!({"source_tags": ["front"]}));
    assert_eq!(allows(&both("a", "b"), tag), "InstanceNear");
}

#[test]
fn custom_routes_are_noted_and_the_way_out_stays() {
    let router = format!("projects/p/regions/{REGION}/routers/r");
    let nat = [
        res(
            "google_compute_route.out",
            json!({"id": "o", "name": "out", "project": "p", "network": net_id("a"),
            "dest_range": "0.0.0.0/0", "priority": 1000, "tags": [], "next_hop_gateway": "default-internet-gateway"}),
        ),
        res(
            "google_compute_router.r",
            json!({"id": router, "name": "r", "project": "p", "region": REGION,
            "network": net_id("a")}),
        ),
        res(
            "google_compute_router_nat.n",
            json!({"id": "n", "name": "n", "project": "p", "region": REGION, "router": "r",
            "source_subnetwork_ip_ranges_to_nat": "ALL_SUBNETWORKS_ALL_IP_RANGES"}),
        ),
    ];
    let sides = [
        side("a", "b", "ACTIVE", json!({"import_custom_routes": true})),
        side("b", "a", "ACTIVE", json!({"export_custom_routes": true})),
    ];
    let found = import(&[&nets(), &nat, &sides]);
    assert_eq!(
        found.routes("SubnetworkA1"),
        "default: RouterNatN, SubnetworkB1: NetworkPeeringAb, SubnetworkB2: NetworkPeeringAb"
    );
    for (of, does) in [("ab", "imports"), ("ba", "exports")] {
        let piece = format!("google_compute_network_peering.{of}: it {does} custom routes");
        assert!(found.notes(&piece), "{}", found.text);
    }
    assert!(!import(&[&nets(), &both("a", "b")]).notes("custom routes"));
}

/// An instance on the network and the subnetwork that `card` names.
fn machine(name: &str, card: Value) -> Value {
    let id = format!("projects/p/zones/{REGION}-a/instances/{name}");
    res(
        &format!("google_compute_instance.{name}"),
        json!({"id": id, "name": name, "project": "p", "zone": format!("{REGION}-a"), "machine_type": "e2-small",
               "tags": [], "network_interface": [card]}),
    )
}

/// A subnetwork that no state here holds.
fn gone(project: &str) -> String {
    format!("{URL}projects/{project}/regions/{REGION}/subnetworks/gone")
}

fn attaches<'i>(found: &'i Import, name: &str) -> &'i str {
    let line = found.line(name);
    line.split_once("attaches: [")
        .map_or("", |(_, r)| r.split_once(']').unwrap().0)
}

#[test]
fn a_machine_is_on_the_network_that_it_names_where_the_state_lacks_its_subnetwork() {
    let subnets = [
        subnetwork("a1", "a", "10.1.1.0/24"),
        subnetwork("a2", "a", "10.1.2.0/24"),
        subnetwork("b1", "b", "10.2.1.0/24"),
    ];
    let full = format!("{URL}{}", net_id("a"));
    let held = "NetworkA, uncertain(SubnetworkA1), uncertain(SubnetworkA2)";
    let each = "uncertain(SubnetworkA1), uncertain(SubnetworkA2), uncertain(SubnetworkB1)";
    for (nets, network, expected, reached) in [
        (&[network("a")][..], json!(full), held, SURE),
        (&[], json!(full), "OutsideNetworkA", SURE),
        // By its name in the project of the instance.
        (&[], json!("a"), "OutsideNetworkA", SURE),
        (&[], json!(null), each, MAY),
    ] {
        let card = json!({"network": network, "subnetwork": gone("p"), "access_config": []});
        let found = import(&[nets, &subnets, &[machine("m", card)]]);
        assert_eq!(attaches(&found, "InstanceM"), expected, "{network}");
        assert_eq!(
            found.reached("SubnetworkA1", "InstanceM", ""),
            reached,
            "{network}"
        );
        assert!(found.notes("google_compute_instance.m: the state does not hold the subnetwork"));
    }
    // One of a shared network, in the project that the subnetwork is in.
    let id = format!("projects/q/regions/{REGION}/subnetworks/q1");
    let shared = [
        res(
            "google_compute_network.q",
            json!({"id": "projects/q/global/networks/q", "name": "q", "project": "q"}),
        ),
        res(
            "google_compute_subnetwork.q1",
            json!({"id": id, "name": "q1", "project": "q", "region": REGION,
            "ip_cidr_range": "10.7.0.0/24", "network": "projects/q/global/networks/q"}),
        ),
    ];
    let card = json!({"network": null, "subnetwork": gone("q"), "access_config": []});
    let found = import(&[&subnets, &shared, &[machine("m", card)]]);
    assert_eq!(attaches(&found, "InstanceM"), "uncertain(SubnetworkQ1)");
    // A template that may be that of the group.
    let card = json!({"network": net_id("a"), "subnetwork": null, "access_config": [], "ipv6_access_config": []});
    let template = res(
        "google_compute_instance_template.t",
        json!({"id": "t", "name": "t", "tags": [], "network_interface": [card]}),
    );
    let group = res(
        "google_compute_instance_group_manager.g",
        json!({"id": "g", "name": "g", "project": "p",
        "zone": format!("{REGION}-a"), "version": [{"instance_template": "t", "target_size": []}]}),
    );
    let found = import(&[&[template, group]]);
    assert!(
        attaches(&found, "InstanceGroupManagerG").contains("uncertain(OutsideNetworkA)"),
        "{}",
        found.text
    );
    // That of another project is not among those that it may mean.
    let card = json!({"network": null, "subnetwork": gone("q"), "access_config": []});
    let found = import(&[&subnets, &[machine("m", card)]]);
    assert_eq!(attaches(&found, "InstanceM"), "");
}

#[test]
fn machines_of_a_network_that_the_state_only_names_get_to_each_other() {
    let card = |net: &str, open: bool| {
        let address = if open { json!([{}]) } else { json!([]) };
        json!({"network": net_id(net), "subnetwork": gone("p"), "access_config": address})
    };
    // The same network by its name alone.
    let mut near = card("a", false);
    near["network"] = json!("a");
    let found = import(&[&[
        machine("web", card("a", true)),
        machine("near", near),
        machine("far", card("b", false)),
    ]]);
    let asked = |to: &str| {
        let text = format!("resistsCompromise({to}, 1).from(Internet)\n");
        let said = found.run("compromise", &text);
        let line = said.lines().find(|l| l.starts_with("resistsCompromise("));
        line.unwrap_or_else(|| panic!("{said}"))
            .ends_with(": unmet")
    };
    // By way of `web`, which is taken over from the Internet.
    assert!(asked("InstanceNear"));
    assert!(!asked("InstanceFar"));
}

#[test]
fn a_machine_in_a_network_that_the_state_only_names_goes_by_its_peerings() {
    let peered = [
        network("b"),
        subnetwork("b1", "b", "10.2.1.0/24"),
        side("b", "a", "ACTIVE", json!({})),
    ];
    let card = json!({"network": net_id("a"), "subnetwork": gone("p"), "access_config": []});
    let found = import(&[&peered, &[machine("m", card)]]);
    assert_eq!(
        found.routes("OutsideNetworkA"),
        "SubnetworkB1: NetworkPeeringBa"
    );
    assert_eq!(
        found.reached("OutsideNetworkA", "T", &on("SubnetworkB1")),
        SURE
    );
    // Its range may be one that is not exchanged.
    assert_eq!(
        found.routes("SubnetworkB1"),
        "OutsideNetworkA: uncertain(NetworkPeeringBa)"
    );
    assert_eq!(found.reached("SubnetworkB1", "InstanceM", ""), MAY);
    // So does what goes by a connector.
    let found = import(&[&peered, &job("a")]);
    assert_eq!(
        attaches(&found, "CloudRunV2JobJob"),
        "OutsideNetworkA, uncertain(Internet)"
    );
    assert_eq!(
        found.routes("OutsideNetworkA"),
        "SubnetworkB1: NetworkPeeringBa"
    );
    // Without such a machine nothing is there to go.
    let found = import(&[&peered]);
    assert_eq!(found.routes("OutsideNetworkA"), "");
    assert_eq!(
        found.routes("SubnetworkB1"),
        "OutsideNetworkA: NetworkPeeringBa"
    );
}

/// A Cloud SQL instance with a private address in the network `net`, and with a public one where `open`.
fn sql(net: &str, open: bool) -> Value {
    res(
        "google_sql_database_instance.sql",
        json!({"id": "sql", "name": "sql", "project": "p", "region": REGION, "settings": [{"availability_type": "ZONAL",
            "location_preference": [{"zone": format!("{REGION}-a")}],
            "ip_configuration": [{"ipv4_enabled": open, "private_network": net}]}]}),
    )
}

fn redis(net: &str) -> Value {
    let zone = format!("{REGION}-a");
    res(
        "google_redis_instance.redis",
        json!({"id": "redis", "name": "redis", "project": "p", "region": REGION, "tier": "BASIC", "location_id": zone,
               "current_location_id": zone, "authorized_network": net}),
    )
}

#[test]
fn a_store_is_on_the_network_that_it_names_and_no_peering_gets_to_it() {
    let here = [subnetwork("a1", "a", "10.1.1.0/24")];
    let peered = [
        network("b"),
        subnetwork("b1", "b", "10.2.1.0/24"),
        side("b", "a", "ACTIVE", json!({})),
    ];
    let full = format!("{URL}{}", net_id("a"));
    for (store, name, expected) in [
        (
            sql(&full, false),
            "SqlDatabaseInstanceSql",
            "OutsideNetworkA",
        ),
        (
            sql(&full, true),
            "SqlDatabaseInstanceSql",
            "OutsideNetworkA, Internet",
        ),
        (
            redis(&net_id("a")),
            "RedisInstanceRedisPrimary",
            "OutsideNetworkA",
        ),
        (redis("a"), "RedisInstanceRedisPrimary", "OutsideNetworkA"),
    ] {
        let found = import(&[&here, &peered, std::slice::from_ref(&store)]);
        assert_eq!(attaches(&found, name), expected);
        assert_eq!(found.reached("SubnetworkA1", name, ""), SURE, "{name}");
        // It is behind a peering of its own, and the key of the whole network would take it.
        assert!(!found.reached("SubnetworkB1", name, "").1, "{name}");
        assert_eq!(
            found.routes("SubnetworkB1"),
            "OutsideNetworkA: uncertain(NetworkPeeringBa), SubnetworkA1: NetworkPeeringBa"
        );
        assert_eq!(found.routes("OutsideNetworkA"), "");
        // Nor does it go by one where a machine there does.
        let card = json!({"network": net_id("a"), "subnetwork": gone("p"), "access_config": []});
        let found = import(&[&here, &peered, &[store, machine("m", card)]]);
        assert_eq!(
            found.routes("OutsideNetworkA"),
            "SubnetworkB1: uncertain(NetworkPeeringBa)"
        );
    }
    // Of a network that may be the one of the state.
    let found = import(&[
        &[network("a")],
        &here,
        &[redis("projects/123/global/networks/a")],
    ]);
    assert_eq!(
        attaches(&found, "RedisInstanceRedisPrimary"),
        "uncertain(NetworkA)"
    );
}

/// A forwarding rule to the instance `m`, by a backend service and an unmanaged group.
fn balancer(rule: Value) -> Vec<Value> {
    let of = |kind: &str| format!("projects/p/regions/{REGION}/{kind}/lb");
    let group = format!("projects/p/zones/{REGION}-a/instanceGroups/g");
    let mut values = json!({"id": of("forwardingRules"), "name": "lb", "project": "p", "region": REGION,
        "backend_service": of("backendServices")});
    for (k, v) in rule.as_object().unwrap() {
        values[k] = v.clone();
    }
    vec![
        res("google_compute_forwarding_rule.lb", values),
        res(
            "google_compute_region_backend_service.lb",
            json!({"id": of("backendServices"), "name": "lb", "project": "p",
            "region": REGION, "load_balancing_scheme": "EXTERNAL", "backend": [{"group": group}]}),
        ),
        res(
            "google_compute_instance_group.g",
            json!({"id": group, "name": "g", "project": "p", "zone": format!("{REGION}-a"),
            "instances": [format!("projects/p/zones/{REGION}-a/instances/m")]}),
        ),
    ]
}

#[test]
fn a_load_balancer_is_on_the_networks_that_it_and_its_instances_name() {
    let card = json!({"network": net_id("a"), "subnetwork": gone("p"), "access_config": []});
    let behind = machine("m", card);
    let found = import(&[
        &balancer(json!({"load_balancing_scheme": "EXTERNAL"})),
        std::slice::from_ref(&behind),
    ]);
    assert_eq!(
        attaches(&found, "ForwardingRuleLb"),
        "Internet, OutsideNetworkA"
    );
    let said = found.run(
        "compromise",
        "resistsCompromise(InstanceM, 1).from(Internet)\n",
    );
    assert!(
        said.contains("resistsCompromise(InstanceM, 1) from Internet: unmet"),
        "{said}"
    );
    // An internal one, which the peer of its network gets to, as the range of it may be exchanged.
    let here = [subnetwork("a1", "a", "10.1.1.0/24")];
    let peered = [
        network("b"),
        subnetwork("b1", "b", "10.2.1.0/24"),
        side("b", "a", "ACTIVE", json!({})),
    ];
    let named = json!({"load_balancing_scheme": "INTERNAL", "network": net_id("a"), "subnetwork": gone("p")});
    let found = import(&[&here, &peered, &balancer(named)[..1]]);
    assert_eq!(attaches(&found, "ForwardingRuleLb"), "OutsideNetworkA");
    assert_eq!(found.reached("SubnetworkA1", "ForwardingRuleLb", ""), SURE);
    assert_eq!(found.reached("SubnetworkB1", "ForwardingRuleLb", ""), MAY);
    assert_eq!(
        found.routes("OutsideNetworkA"),
        "SubnetworkB1: NetworkPeeringBa"
    );
    // The network alone, and it is in the state.
    let named = json!({"load_balancing_scheme": "INTERNAL", "network": net_id("a")});
    let found = import(&[&[network("a")], &here, &balancer(named)[..1]]);
    assert_eq!(
        attaches(&found, "ForwardingRuleLb"),
        "NetworkA, uncertain(SubnetworkA1)"
    );
    // One that only the proxies of a mesh read is at no address.
    let mesh = json!({"load_balancing_scheme": "INTERNAL_SELF_MANAGED", "network": net_id("a")});
    let found = import(&[&here, &balancer(mesh)[..1]]);
    assert_eq!(attaches(&found, "ForwardingRuleLb"), "");
}
