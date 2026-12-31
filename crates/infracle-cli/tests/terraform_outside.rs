//! `infracle import terraform` where a state names what it does not hold (docs/terraform.md, What a state only
//! names): the network of a subnet, an address on the Internet behind a backend service, the bucket behind a load
//! balancer.

mod common;
use common::*;
use serde_json::{json, Value};

const PROJECT: &str = "projects/shop";

fn resource(address: &str, values: Value) -> Value {
    let (ty, name) = address.split_once('.').unwrap();
    let provider = ty.split('_').next().unwrap();
    json!({"address": address, "mode": "managed", "type": ty, "name": name,
           "provider_name": format!("registry.terraform.io/hashicorp/{provider}"), "values": values})
}

struct Imported {
    dir: tempfile::TempDir,
    text: String,
}

fn import(resources: Vec<Value>) -> Imported {
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                       "values": {"root_module": {"resources": resources}}});
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    std::fs::write(&path, state.to_string()).unwrap();
    let run = infracle(&["import", "terraform", path.to_str().unwrap()]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    std::fs::write(dir.path().join("generated.infra"), &run.stdout).unwrap();
    Imported {
        dir,
        text: run.stdout,
    }
}

impl Imported {
    fn path(&self, name: &str) -> String {
        self.dir.path().join(name).display().to_string()
    }

    /// The import passes `check`, and nothing drifts from the state it was read from.
    fn stands(self) -> Self {
        let model = self.path("generated.infra");
        let run = infracle(&["check", &model]);
        assert_eq!(run.code, 0, "{}{}\n{}", run.stdout, run.stderr, self.text);
        let run = infracle(&["drift", &model, &self.path("state.json")]);
        assert_eq!(run.code, 0, "{}{}\n{}", run.stdout, run.stderr, self.text);
        assert!(!run.stderr.contains("Drift"), "{}", run.stderr);
        self
    }

    fn verdict(&self, intent: &str) -> String {
        let text = format!("extends \"./generated.infra\"\n{intent}");
        std::fs::write(self.path("intent.infra"), text).unwrap();
        let run = infracle(&["verify", &self.path("intent.infra")]);
        let found = run.stdout.lines().find(|l| l.starts_with("survives("));
        let line = found.unwrap_or_else(|| panic!("{}{}", run.stdout, run.stderr));
        line.split(": ").nth(1).unwrap()[..].trim().to_string()
    }

    #[track_caller]
    fn has(&self, piece: &str) -> &Self {
        assert!(self.text.contains(piece), "no {piece} in\n{}", self.text);
        self
    }

    #[track_caller]
    fn lacks(&self, piece: &str) -> &Self {
        assert!(!self.text.contains(piece), "{piece} in\n{}", self.text);
        self
    }
}

/// Whether nobody on the Internet gets to `part` with nothing taken over: `resistsCompromise` of the import, where
/// something else is on the Internet, so that the question has an answer.
fn resists(found: &Imported, part: &str) -> bool {
    let internet = match found.text.contains("const Internet: Network") {
        true => "",
        false => "const Internet: Network = { label: \"internet\" }\n",
    };
    let other = "const Other: Component = { label: \"other\", type: \"vm\", scope: \"global\", attaches: [Internet] }\n";
    let text = format!("extends \"./generated.infra\"\n{internet}{other}resistsCompromise({part}, 0).from(Internet)\n");
    std::fs::write(found.path("intent.infra"), text).unwrap();
    let run = infracle(&["compromise", &found.path("intent.infra")]);
    let line = run.stdout.lines().find(|l| l.starts_with("resists"));
    let line = line.unwrap_or_else(|| panic!("{}{}", run.stdout, run.stderr));
    match line.rsplit(": ").next().unwrap() {
        "met" => true,
        "unmet" => false,
        _ => panic!("{line}"),
    }
}

fn google_vm(network: Value, external: bool) -> Value {
    let mut nic = network;
    nic["access_config"] = match external {
        true => json!([{"nat_ip": "203.0.113.5"}]),
        false => json!([]),
    };
    let id = format!("{PROJECT}/zones/us-east4-a/instances/vm");
    let values = json!({"id": id, "name": "vm", "zone": "us-east4-a", "project": "shop", "tags": [],
                        "machine_type": "e2-small", "network_interface": [nic]});
    resource("google_compute_instance.vm", values)
}

#[test]
fn a_machine_with_an_external_ip_in_a_network_that_the_state_only_names_is_on_the_internet() {
    let id = format!("{PROJECT}/global/networks/default");
    let subnet = format!("{PROJECT}/regions/us-east4/subnetworks/a");
    let both = json!({"network": id, "subnetwork": subnet});
    for (nic, external) in [
        (both.clone(), true),
        (json!({"subnetwork": subnet}), true),
        (both, false),
    ] {
        let vm = google_vm(nic.clone(), external);
        let found = import(vec![subnetwork("a", &id), vm]).stands();
        assert_eq!(resists(&found, "InstanceVm"), !external, "{nic}");
    }
}

#[test]
fn a_part_with_a_public_address_in_a_vpc_that_the_state_only_names_is_on_the_internet() {
    let zone = json!("ap-northeast-1a");
    let vm = |values: Value| {
        let mut all = json!({"id": "i-1", "subnet_id": "subnet-a", "availability_zone": zone,
                             "region": "ap-northeast-1", "vpc_security_group_ids": ["sg-77"]});
        all.as_object_mut()
            .unwrap()
            .extend(values.as_object().unwrap().clone());
        vec![resource("aws_instance.vm", all)]
    };
    let group = resource(
        "aws_db_subnet_group.g",
        json!({"id": "g", "name": "g", "region": "ap-northeast-1", "subnet_ids": ["subnet-a"]}),
    );
    let database = |public: bool| {
        let values = json!({"id": "db", "availability_zone": zone, "region": "ap-northeast-1", "multi_az": false,
                            "db_subnet_group_name": "g", "publicly_accessible": public,
                            "vpc_security_group_ids": ["sg-77"]});
        vec![group.clone(), resource("aws_db_instance.vm", values)]
    };
    let aurora = |public: bool| {
        let cluster = json!({"id": "c", "cluster_identifier": "c", "db_subnet_group_name": "g",
                             "region": "ap-northeast-1", "vpc_security_group_ids": ["sg-77"]});
        let instance = json!({"id": "i", "cluster_identifier": "c", "availability_zone": zone,
                              "region": "ap-northeast-1", "publicly_accessible": public, "writer": true});
        vec![
            group.clone(),
            resource("aws_rds_cluster.c", cluster),
            resource("aws_rds_cluster_instance.vm", instance),
        ]
    };
    let cases = [
        ("InstanceVm", vm(json!({"public_ip": "203.0.113.5"})), true),
        (
            "InstanceVm",
            vm(json!({"associate_public_ip_address": true})),
            true,
        ),
        (
            "InstanceVm",
            vm(json!({"public_ip": "", "associate_public_ip_address": false})),
            false,
        ),
        ("DbInstanceVm", database(true), true),
        ("DbInstanceVm", database(false), false),
        ("RdsClusterInstanceVm", aurora(true), true),
        ("RdsClusterInstanceVm", aurora(false), false),
    ];
    for (name, parts, public) in cases {
        let mut all = vec![aws_subnet("a", "vpc-9")];
        all.extend(parts.clone());
        let found = import(all).stands();
        assert_eq!(resists(&found, name), !public, "{name} {parts:?}");
        // The routes of a VPC that the state holds are read, as before.
        let vpc = json!({"id": "vpc-9", "cidr_block": "10.0.0.0/16", "region": "ap-northeast-1"});
        let mut all = vec![resource("aws_vpc.main", vpc), aws_subnet("a", "vpc-9")];
        all.extend(parts);
        import(all).lacks("read as on the Internet");
    }
}

#[test]
fn a_gateway_of_a_vpc_that_the_state_only_names_carries_the_internet_to_its_public_subnets() {
    let region = json!("ap-northeast-1");
    let gateway = json!({"id": "igw-1", "vpc_id": "vpc-9", "region": region});
    let route = json!([{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}]);
    let vm = |subnet: &str| {
        let vm = json!({"id": "i-1", "subnet_id": subnet, "availability_zone": "ap-northeast-1a", "region": region,
                        "vpc_security_group_ids": ["sg-77"]});
        import(vec![
            aws_subnet("a", "vpc-9"),
            aws_subnet("b", "vpc-9"),
            resource("aws_internet_gateway.g", gateway.clone()),
            resource(
                "aws_route_table.t",
                json!({"id": "rtb-1", "vpc_id": "vpc-9", "region": region, "route": route}),
            ),
            resource(
                "aws_route_table_association.t",
                json!({"id": "x", "subnet_id": "subnet-a", "route_table_id": "rtb-1"}),
            ),
            resource("aws_instance.vm", vm),
        ])
        .stands()
    };
    let public = vm("subnet-a");
    public.has("attaches: [OutsideVpc9, Internet]");
    assert!(!resists(&public, "InstanceVm"));
    assert!(resists(&vm("subnet-b"), "InstanceVm"));
}

#[test]
fn a_public_address_that_a_machine_loses_or_gets_is_drift() {
    let state = |ip: &str| {
        let vm = json!({"id": "i-1", "subnet_id": "subnet-a", "availability_zone": "ap-northeast-1a",
                        "region": "ap-northeast-1", "vpc_security_group_ids": [], "public_ip": ip});
        import(vec![
            aws_subnet("a", "vpc-9"),
            resource("aws_instance.vm", vm),
        ])
    };
    let (with, without) = (state("203.0.113.5"), state(""));
    for (model, now) in [(&with, &without), (&without, &with)] {
        let run = infracle(&[
            "drift",
            &model.path("generated.infra"),
            &now.path("state.json"),
        ]);
        let said = format!("{}{}", run.stdout, run.stderr);
        assert!(
            said.contains("DriftMismatch") && said.contains("InstanceVm"),
            "{said}"
        );
    }
}

fn aws_subnet(name: &str, vpc: &str) -> Value {
    resource(
        &format!("aws_subnet.{name}"),
        json!({"id": format!("subnet-{name}"), "vpc_id": vpc, "availability_zone": "ap-northeast-1a",
               "region": "ap-northeast-1", "cidr_block": "10.0.0.0/24"}),
    )
}

fn subnetwork(name: &str, network: &str) -> Value {
    let id = format!("{PROJECT}/regions/us-east4/subnetworks/{name}");
    resource(
        &format!("google_compute_subnetwork.{name}"),
        json!({"id": id, "name": name, "region": "us-east4", "project": "shop", "network": network}),
    )
}

#[test]
fn a_subnet_is_part_of_a_vpc_that_the_state_only_names() {
    let found = import(vec![
        aws_subnet("a", "vpc-9"),
        aws_subnet("b", "vpc-9"),
        aws_subnet("c", "vpc-8"),
    ])
    .stands();
    found
        .has("const OutsideVpc9: Vpc = { label: \"vpc-9\", in: ApNortheast1 }")
        .has("const OutsideVpc8: Vpc")
        .has("aws_subnet.a: vpc_id vpc-9 is not in the state");
    assert_eq!(found.text.matches("partOf: OutsideVpc9").count(), 2);
}

#[test]
fn the_vpc_of_a_subnet_and_of_a_peering_is_one() {
    let vpc = json!({"id": "vpc-1", "cidr_block": "10.1.0.0/16", "region": "ap-northeast-1"});
    let peering = json!({"id": "pcx-1", "vpc_id": "vpc-1", "peer_vpc_id": "vpc-9", "region": "ap-northeast-1"});
    let found = import(vec![
        resource("aws_vpc.main", vpc),
        aws_subnet("a", "vpc-9"),
        resource("aws_vpc_peering_connection.p", peering),
    ])
    .stands();
    found
        .has("between: [VpcMain, OutsideVpc9]")
        .has("partOf: OutsideVpc9")
        .lacks("PeerVpc");
}

#[test]
fn a_subnetwork_is_part_of_a_network_that_the_state_only_names_in_either_form() {
    let id = format!("{PROJECT}/global/networks/default");
    let url = format!("https://www.googleapis.com/compute/v1/{id}");
    let found = import(vec![subnetwork("a", &id), subnetwork("b", &url)]).stands();
    found.has("const OutsideNetworkDefault: VpcNetwork = {");
    assert_eq!(found.text.matches("VpcNetwork = {").count(), 1);
    assert_eq!(
        found.text.matches("partOf: OutsideNetworkDefault").count(),
        2
    );
}

/// A global load balancer whose URL map names `default` and, on a path, `path`.
fn balancer(default: &str, path: &str) -> Vec<Value> {
    let id = |kind: &str| format!("{PROJECT}/global/{kind}/web");
    let matcher = json!([{"name": "m", "default_service": default,
                          "route_rules": [{"priority": 1, "service": path}]}]);
    vec![
        resource(
            "google_compute_url_map.web",
            json!({"id": id("urlMaps"), "name": "web", "default_service": default, "path_matcher": matcher}),
        ),
        resource(
            "google_compute_target_https_proxy.web",
            json!({"id": id("targetHttpsProxies"), "name": "web", "url_map": id("urlMaps")}),
        ),
        resource(
            "google_compute_global_forwarding_rule.web",
            json!({"id": id("forwardingRules"), "name": "web", "target": id("targetHttpsProxies"),
                   "load_balancing_scheme": "EXTERNAL_MANAGED", "project": "shop"}),
        ),
    ]
}

fn backend_bucket() -> (String, Value) {
    let id = format!("{PROJECT}/global/backendBuckets/files");
    let values = json!({"id": id, "name": "files", "bucket_name": "shop-files", "project": "shop"});
    (id, resource("google_compute_backend_bucket.files", values))
}

fn bucket() -> Value {
    let values = json!({"id": "shop-files", "name": "shop-files", "location": "US-EAST4", "project": "shop"});
    resource("google_storage_bucket.files", values)
}

fn backend_service(name: &str, group: &str) -> (String, Value) {
    let id = format!("{PROJECT}/global/backendServices/{name}");
    let values = json!({"id": id, "name": name, "project": "shop", "backend": [{"group": group}],
                        "load_balancing_scheme": "EXTERNAL_MANAGED"});
    (
        id,
        resource(&format!("google_compute_backend_service.{name}"), values),
    )
}

/// A group with an endpoint for each host, global or of a region.
fn group(kind: &str, region: Option<&str>, hosts: &[&str]) -> (String, Vec<Value>) {
    let (place, scope) = match region {
        Some(r) => (format!("regions/{r}"), "region"),
        None => ("global".to_string(), "global"),
    };
    let id = format!("{PROJECT}/{place}/networkEndpointGroups/partner");
    let mut values =
        json!({"id": id, "name": "partner", "project": "shop", "network_endpoint_type": kind});
    if let Some(r) = region {
        values["region"] = json!(r);
    }
    let ty = format!("google_compute_{scope}_network_endpoint");
    let mut all = vec![resource(&format!("{ty}_group.partner"), values)];
    for (i, host) in hosts.iter().enumerate() {
        let mut e = json!({"id": format!("e{i}"), "project": "shop", "fqdn": host, "port": 443});
        e[format!("{scope}_network_endpoint_group")] = json!("partner");
        if let Some(r) = region {
            e["region"] = json!(r);
        }
        all.push(resource(&format!("{ty}.e{i}"), e));
    }
    (id, all)
}

const SITE: &str =
    "const Site: Service = { label: \"site\", requires: [GlobalForwardingRuleWebEntry] }\n";

#[test]
fn a_load_balancer_needs_the_bucket_behind_it_and_connects_nobody_to_it() {
    let (files, backend) = backend_bucket();
    let mut all = balancer(&files, &files);
    all.extend([backend, bucket()]);
    let found = import(all).stands();
    found
        .has("requires: [BackendBucketFiles]")
        .has("fulfils: [BackendBucketFiles]")
        .has("reads what it serves of google_storage_bucket.files")
        .lacks("forwardsTo")
        .lacks("backendBuckets/files is not in the state")
        .lacks("which is not an google_compute_backend_service")
        .lacks("not modeled: google_compute_backend_bucket");
    let lose = "const Lose: Scenario = { label: \"lose the region\", fails: [UsEast4] }\nsurvives(Site, Lose)\n";
    assert!(found.verdict(&format!("{SITE}{lose}")).starts_with("unmet"));
}

#[test]
fn a_backend_bucket_whose_bucket_is_elsewhere_is_said_and_not_modeled() {
    let (files, backend) = backend_bucket();
    let mut all = balancer(&files, &files);
    all.push(backend);
    import(all)
        .stands()
        .has("its bucket shop-files is not in the state, so nothing requires it")
        .has("not modeled: google_compute_backend_bucket.files")
        .lacks("requires:");
}

#[test]
fn a_bucket_and_a_service_behind_one_load_balancer_are_both_needed() {
    let (files, backend) = backend_bucket();
    let (neg, group) = group("INTERNET_FQDN_PORT", None, &["api.example.com"]);
    let (api, service) = backend_service("api", &neg);
    let mut all = balancer(&api, &files);
    all.extend([service, backend, bucket()]);
    all.extend(group);
    let found = import(all).stands();
    found
        .has("forwardsTo: [BackendServiceApi], requires: [BackendServiceApi, BackendBucketFiles]")
        .has("it serves from BackendServiceApi, BackendBucketFiles, and which of them")
        .has("fulfils: [BackendServiceApi], address: \"api.example.com\"")
        .lacks("not modeled: google_compute_global_network_endpoint");
    for lost in ["GlobalNetworkEndpointGroupPartner", "StorageBucketFiles"] {
        let lose = format!(
            "const Lose: Scenario = {{ label: \"l\", fails: [{lost}] }}\nsurvives(Site, Lose)\n"
        );
        let verdict = found.verdict(&format!("{SITE}{lose}"));
        assert!(verdict.starts_with("unmet"), "{lost}: {verdict}");
    }
}

#[test]
fn a_group_of_a_region_with_two_hosts_is_one_part_of_each_backend_service() {
    let hosts = ["a.example.com", "b.example.com"];
    let (neg, group) = group("INTERNET_FQDN_PORT", Some("us-east4"), &hosts);
    let mut all = vec![
        backend_service("one", &neg).1,
        backend_service("two", &neg).1,
    ];
    all.extend(group);
    import(all)
        .stands()
        .has("fulfils: [BackendServiceOne, BackendServiceTwo]")
        .has("it sends to a.example.com, b.example.com, read as one component")
        .lacks("address:")
        .lacks("not modeled: google_compute_region_network_endpoint");
}

#[test]
fn an_endpoint_of_another_region_and_a_drained_group_are_not_read() {
    let (neg, mut parts) = group("INTERNET_FQDN_PORT", Some("us-east4"), &["a.example.com"]);
    let mut other = parts[1].clone();
    other["address"] = json!("google_compute_region_network_endpoint.other");
    other["values"]["region"] = json!("us-west1");
    other["values"]["fqdn"] = json!("b.example.com");
    parts.push(other);
    let (_, mut service) = backend_service("one", &neg);
    let mut all = vec![service.clone()];
    all.extend(parts.clone());
    import(all)
        .stands()
        .has("address: \"a.example.com\"")
        .has("not modeled: google_compute_region_network_endpoint.other");
    service["values"]["backend"][0]["capacity_scaler"] = json!(0);
    parts.insert(0, service);
    import(parts)
        .has("so it is drained")
        .lacks("scope: \"external\"");
}

#[test]
fn a_group_inside_the_cloud_is_not_read_as_one_on_the_internet() {
    let (neg, group) = group("PRIVATE_SERVICE_CONNECT", Some("us-east4"), &[]);
    let mut all = vec![backend_service("one", &neg).1];
    all.extend(group);
    import(all)
        .has("is not an instance group in the state")
        .has("not modeled: google_compute_region_network_endpoint_group.partner")
        .lacks("scope: \"external\"");
}
