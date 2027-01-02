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
        // The state shows no network of it.
        "not decided (the target attaches to no network)" => true,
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
        (both.clone(), false),
    ] {
        let vm = google_vm(nic.clone(), external);
        let found = import(vec![subnetwork("a", &id), vm]).stands();
        assert_eq!(resists(&found, "InstanceVm"), !external, "{nic}");
        let marked = found
            .text
            .contains("attaches: [SubnetworkA, uncertain(Internet)]");
        assert_eq!(marked, external, "{nic}");
    }
    let state = |external| {
        import(vec![
            subnetwork("a", &id),
            google_vm(both.clone(), external),
        ])
    };
    let (with, without) = (state(true), state(false));
    // An override settles it, and a file that is out of date is drift.
    for on in ["SubnetworkA", "SubnetworkA, Internet"] {
        let intent = format!("override InstanceVm {{ attaches: [{on}] }}");
        let said = drift(&with, &intent, &with);
        assert!(!said.contains("[Drift"), "{on}: {said}");
    }
    for (model, now) in [(&with, &without), (&without, &with)] {
        let said = drift(model, "", now);
        assert!(said.contains("DriftMismatch"), "{said}");
    }
}

/// What stands between a part and the Internet, by what the state holds of its VPC, its subnet and its routes: the
/// resources, and whether the state shows that no route of the subnet leads to an internet gateway.
fn routes() -> Vec<(&'static str, Vec<Value>, bool)> {
    let region = json!("ap-northeast-1");
    let vpc = resource(
        "aws_vpc.main",
        json!({"id": "vpc-9", "cidr_block": "10.0.0.0/16", "region": region}),
    );
    let gateway = resource(
        "aws_internet_gateway.g",
        json!({"id": "igw-1", "vpc_id": "vpc-9", "region": region}),
    );
    let table = |route: Value| {
        let values = json!({"id": "rtb-1", "vpc_id": "vpc-9", "region": region, "route": route});
        resource("aws_route_table.t", values)
    };
    let to = |key: &str, id: &str| {
        let mut route = json!({"cidr_block": "0.0.0.0/0"});
        route[key] = json!(id);
        json!([route])
    };
    let link = resource(
        "aws_route_table_association.t",
        json!({"id": "x", "subnet_id": "subnet-a", "route_table_id": "rtb-1"}),
    );
    let apart = |key: &str, id: &str| {
        let mut values = json!({"id": "r", "route_table_id": "rtb-1", "region": region, "destination_cidr_block": "0.0.0.0/0"});
        values[key] = json!(id);
        resource("aws_route.r", values)
    };
    let subnet = aws_subnet("a", "vpc-9");
    let with = |more: Vec<Value>| [vec![vpc.clone(), subnet.clone(), link.clone()], more].concat();
    // The firewall is in a subnet of its own, which goes on by `by`. Its endpoint is an attribute of it alone.
    let firewalled = |by: &str, id: &str| {
        let link = json!({"id": "f", "subnet_id": "subnet-f", "route_table_id": "rtb-f"});
        let beyond = json!({"id": "rtb-f", "vpc_id": "vpc-9", "route": [{"cidr_block": "0.0.0.0/0", by: id}]});
        let at = json!([{"endpoint_id": "vpce-9", "subnet_id": "subnet-f"}]);
        let status =
            json!([{"sync_states": [{"availability_zone": "ap-northeast-1a", "attachment": at}]}]);
        vec![
            table(to("vpc_endpoint_id", "vpce-9")),
            aws_subnet("f", "vpc-9"),
            resource("aws_route_table_association.f", link),
            resource("aws_route_table.f", beyond),
            resource(
                "aws_networkfirewall_firewall.f",
                json!({"id": "f", "firewall_status": status}),
            ),
        ]
    };
    vec![
        ("no subnet", vec![], false),
        ("no VPC and no route", vec![subnet.clone()], false),
        ("no association", vec![vpc.clone(), subnet.clone()], false),
        ("no table", with(vec![]), false),
        (
            "no table, and a route to a NAT gateway",
            with(vec![apart("nat_gateway_id", "nat-9")]),
            true,
        ),
        (
            "no gateway",
            with(vec![table(to("gateway_id", "igw-9"))]),
            false,
        ),
        (
            "no gateway, by a route apart",
            with(vec![table(json!([])), apart("gateway_id", "igw-9")]),
            false,
        ),
        (
            "no target",
            with(vec![table(json!([{"cidr_block": "0.0.0.0/0"}]))]),
            false,
        ),
        (
            "a gateway",
            with(vec![gateway.clone(), table(to("gateway_id", "igw-1"))]),
            false,
        ),
        ("no default route", with(vec![table(json!([]))]), true),
        (
            "a NAT gateway",
            with(vec![table(to("nat_gateway_id", "nat-9"))]),
            true,
        ),
        (
            "a virtual private gateway",
            with(vec![table(to("gateway_id", "vgw-9"))]),
            true,
        ),
        (
            "an endpoint",
            with(vec![table(to("vpc_endpoint_id", "vpce-9"))]),
            false,
        ),
        (
            "an endpoint before a gateway",
            with(firewalled("gateway_id", "igw-9")),
            false,
        ),
        (
            "an endpoint before a NAT gateway",
            with(firewalled("nat_gateway_id", "nat-9")),
            true,
        ),
        (
            "an endpoint before nothing",
            with(firewalled("gateway_id", "local")),
            true,
        ),
        (
            "an endpoint before a transit gateway",
            with(firewalled("transit_gateway_id", "tgw-9")),
            true,
        ),
        (
            "an endpoint before another",
            with(firewalled("vpc_endpoint_id", "vpce-8")),
            false,
        ),
        (
            "an endpoint before a gateway of the state",
            with([firewalled("gateway_id", "igw-1"), vec![gateway.clone()]].concat()),
            false,
        ),
        (
            "an endpoint in a subnet whose routes are not there",
            with(
                firewalled("gateway_id", "igw-9")
                    .into_iter()
                    .take(3)
                    .chain(firewalled("gateway_id", "igw-9").into_iter().skip(4))
                    .collect(),
            ),
            false,
        ),
        (
            "a carrier gateway",
            with(vec![table(to("carrier_gateway_id", "cagw-9"))]),
            true,
        ),
    ]
}

#[test]
fn a_machine_whose_routes_the_state_does_not_settle_is_on_the_internet() {
    let region = json!("ap-northeast-1");
    let zone = json!("ap-northeast-1a");
    for (what, around, private) in routes() {
        let vm = json!({"id": "i-1", "subnet_id": "subnet-a", "availability_zone": zone, "region": region,
                        "vpc_security_group_ids": ["sg-77"]});
        let found =
            import([around.clone(), vec![resource("aws_instance.vm", vm)]].concat()).stands();
        assert_eq!(resists(&found, "InstanceVm"), private, "{what}");
        // A service of ECS there is read alike.
        let network = json!([{"subnets": ["subnet-a"], "security_groups": ["sg-77"], "assign_public_ip": true}]);
        let arn = "arn:aws:ecs:ap-northeast-1:111111111111:service/c/s";
        let service = json!({"id": arn, "arn": arn, "name": "s", "cluster": "c", "launch_type": "FARGATE",
                             "region": region, "network_configuration": network});
        let found =
            import([around, vec![resource("aws_ecs_service.s", service)]].concat()).stands();
        assert_eq!(resists(&found, "EcsServiceS"), private, "{what}: a service");
    }
}

#[test]
fn a_public_database_and_a_public_balancer_are_read_by_the_same_routes() {
    let region = json!("ap-northeast-1");
    let zone = json!("ap-northeast-1a");
    let group = resource(
        "aws_db_subnet_group.g",
        json!({"id": "g", "name": "g", "region": region, "subnet_ids": ["subnet-a"]}),
    );
    let database = |public: bool| {
        let values = json!({"id": "db", "availability_zone": zone, "region": region, "multi_az": false,
                            "db_subnet_group_name": "g", "publicly_accessible": public,
                            "vpc_security_group_ids": ["sg-77"]});
        vec![resource("aws_db_instance.db", values)]
    };
    let aurora = |public: bool| {
        let cluster = json!({"id": "c", "cluster_identifier": "c", "db_subnet_group_name": "g", "region": region,
                             "vpc_security_group_ids": ["sg-77"]});
        let instance = json!({"id": "i", "cluster_identifier": "c", "availability_zone": zone, "region": region,
                              "publicly_accessible": public, "writer": true});
        vec![
            resource("aws_rds_cluster.c", cluster),
            resource("aws_rds_cluster_instance.db", instance),
        ]
    };
    let balancer = |public: bool| {
        let arn =
            |rest: &str| format!("arn:aws:elasticloadbalancing:ap-northeast-1:111111111111:{rest}");
        let (lb, tg) = (arn("loadbalancer/app/w/1"), arn("targetgroup/t/1"));
        // The machine admits the balancer alone.
        let rule = |from: Value, groups: Value| json!([{"cidr_blocks": from, "security_groups": groups, "self": false, "from_port": 0, "to_port": 0, "protocol": "-1"}]);
        let sg = |name: &str, ingress: Value| {
            resource(
                &format!("aws_security_group.{name}"),
                json!({"id": format!("sg-{name}"), "name": name, "vpc_id": "vpc-9", "region": region, "ingress": ingress}),
            )
        };
        vec![
            sg("lb", rule(json!(["0.0.0.0/0"]), json!([]))),
            sg("vm", rule(json!([]), json!(["sg-lb"]))),
            resource(
                "aws_lb.w",
                json!({"id": lb, "arn": lb, "name": "w", "internal": !public, "region": region,
                "load_balancer_type": "application", "subnets": ["subnet-a"], "security_groups": ["sg-lb"]}),
            ),
            resource(
                "aws_lb_target_group.t",
                json!({"id": tg, "arn": tg, "name": "t", "vpc_id": "vpc-9", "region": region}),
            ),
            resource(
                "aws_lb_listener.l",
                json!({"id": "l", "load_balancer_arn": lb, "region": region,
                "default_action": [{"type": "forward", "target_group_arn": tg}]}),
            ),
            resource(
                "aws_lb_target_group_attachment.a",
                json!({"id": "a", "target_group_arn": tg, "target_id": "i-1", "region": region}),
            ),
            resource(
                "aws_instance.vm",
                json!({"id": "i-1", "subnet_id": "subnet-a", "availability_zone": zone,
                "region": region, "vpc_security_group_ids": ["sg-vm"]}),
            ),
        ]
    };
    for (what, around, private) in routes() {
        for public in [true, false] {
            let of = |more: Vec<Value>| {
                import([around.clone(), vec![group.clone()], more].concat()).stands()
            };
            // A subnet with a route to the gateway is public, whatever the flag says.
            let open = what == "a gateway" || (public && !private);
            assert_eq!(
                resists(&of(database(public)), "DbInstanceDb"),
                !open,
                "{what}, {public}: a database"
            );
            assert_eq!(
                resists(&of(aurora(public)), "RdsClusterInstanceDb"),
                !open,
                "{what}, {public}: Aurora"
            );
            assert_eq!(
                resists(&of(balancer(public)), "InstanceVm"),
                !open,
                "{what}, {public}: behind a balancer"
            );
        }
    }
}

#[test]
fn a_public_database_whose_subnet_group_the_state_does_not_hold_is_on_the_internet() {
    for (public, group) in [(true, json!("g")), (true, json!(null)), (false, json!("g"))] {
        let values = json!({"id": "db", "availability_zone": "ap-northeast-1a", "region": "ap-northeast-1",
                            "multi_az": true, "db_subnet_group_name": group, "publicly_accessible": public,
                            "vpc_security_group_ids": ["sg-77"]});
        let found = import(vec![resource("aws_db_instance.db", values)]);
        assert_eq!(resists(&found, "DbInstanceDbPrimary"), !public, "{group}");
    }
}

/// What `drift` says of `intent` on top of the import of `model`, against the state of `now`.
fn drift(model: &Imported, intent: &str, now: &Imported) -> String {
    let text = format!("extends \"./generated.infra\"\n{intent}\n");
    std::fs::write(model.path("intent.infra"), text).unwrap();
    let run = infracle(&[
        "drift",
        &model.path("intent.infra"),
        &now.path("state.json"),
    ]);
    format!("{}{}", run.stdout, run.stderr)
}

#[test]
fn an_override_settles_whether_a_machine_is_on_the_internet_without_drift() {
    let vm = json!({"id": "i-1", "subnet_id": "subnet-a", "availability_zone": "ap-northeast-1a",
                    "region": "ap-northeast-1", "vpc_security_group_ids": ["sg-77"]});
    let found = import(vec![
        aws_subnet("a", "vpc-9"),
        resource("aws_instance.vm", vm),
    ]);
    found.has("attaches: [SubnetA, uncertain(Internet)]");
    for on in [
        "SubnetA",
        "SubnetA, Internet",
        "SubnetA, uncertain(Internet)",
    ] {
        let intent = format!("override InstanceVm {{ attaches: [{on}] }}");
        let said = drift(&found, &intent, &found);
        assert!(!said.contains("[Drift"), "{on}: {said}");
    }
    // A generated file from before the mark is out of date: its flows would take the way for certain.
    let old = found.text.replace("uncertain(Internet)", "Internet");
    std::fs::write(found.path("generated.infra"), old).unwrap();
    let said = drift(&found, "", &found);
    assert!(
        said.contains("[DriftMismatch]") && said.contains("uncertain(Internet)"),
        "{said}"
    );
    std::fs::write(found.path("generated.infra"), &found.text).unwrap();
    let said = drift(
        &found,
        "override InstanceVm { attaches: [Internet] }",
        &found,
    );
    assert!(said.contains("[DriftMismatch]"), "{said}");
}

#[test]
fn a_public_address_that_a_database_loses_or_gets_is_drift() {
    let region = json!("ap-northeast-1");
    let group = resource(
        "aws_db_subnet_group.g",
        json!({"id": "g", "name": "g", "region": region, "subnet_ids": ["subnet-a"]}),
    );
    // One that is a component, and one whose parts are.
    for multi in [false, true] {
        let state = |public: bool| {
            let values = json!({"id": "db", "availability_zone": "ap-northeast-1a", "region": region, "multi_az": multi,
                                "db_subnet_group_name": "g", "publicly_accessible": public,
                                "vpc_security_group_ids": ["sg-77"]});
            import(vec![
                aws_subnet("a", "vpc-9"),
                group.clone(),
                resource("aws_db_instance.db", values),
            ])
            .stands()
        };
        let (with, without) = (state(true), state(false));
        for (model, now) in [(&with, &without), (&without, &with)] {
            let said = drift(model, "", now);
            assert!(
                said.contains("DriftMismatch") && said.contains("uncertain(Internet)"),
                "{multi}: {said}"
            );
        }
    }
}

#[test]
fn a_flow_needs_the_routes_that_the_state_does_not_settle() {
    // The attacker is read as let in, and a user is not (docs/terraform.md, Routes that the state does not settle).
    let region = json!("ap-northeast-1");
    let arn = "arn:aws:elasticloadbalancing:ap-northeast-1:111111111111:loadbalancer/app/w/1";
    let balancer = json!({"id": arn, "arn": arn, "name": "w", "internal": false, "region": region,
                          "load_balancer_type": "application", "subnets": ["subnet-a"], "security_groups": ["sg-77"]});
    let vm = json!({"id": "i-1", "subnet_id": "subnet-a", "availability_zone": "ap-northeast-1a", "region": region,
                    "vpc_security_group_ids": ["sg-77"]});
    let task = "arn:aws:ecs:ap-northeast-1:111111111111:service/c/s";
    let network =
        json!([{"subnets": ["subnet-a"], "security_groups": ["sg-77"], "assign_public_ip": true}]);
    let service = json!({"id": task, "arn": task, "name": "s", "cluster": "c", "launch_type": "FARGATE",
                         "region": region, "network_configuration": network});
    let parts = vec![
        resource("aws_lb.w", balancer),
        resource("aws_instance.vm", vm),
        resource("aws_ecs_service.s", service),
    ];
    for (what, around, private) in routes() {
        let found = import([around, parts.clone()].concat()).stands();
        let ways = [
            "Internet, to: LbW",
            "InstanceVm, to: Internet",
            "EcsServiceS, to: Internet",
        ];
        for way in ways {
            let internet = match found.text.contains("const Internet:") {
                true => "",
                false => "const Internet: Network = { label: \"i\" }\n",
            };
            let text = format!(
                "extends \"./generated.infra\"\n{internet}const Way: Flow = {{ label: \"w\", from: {way} }}\n"
            );
            std::fs::write(found.path("intent.infra"), text).unwrap();
            let run = infracle(&["check", &found.path("intent.infra")]);
            let said = format!("{}{}", run.stdout, run.stderr);
            let none = ["[Unreachable]", "[NotAttached]"]
                .iter()
                .any(|c| said.contains(c));
            let open = what == "a gateway" && !private;
            assert_eq!(none, !open, "{what}, {way}: {said}");
        }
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
    public
        .has("attaches: [OutsideVpc9, Internet]")
        .has("const InstanceVm: Ec2Instance = { label: \"aws_instance.vm\", in: ApNortheast1a, attaches: [SubnetA],");
    assert!(!resists(&public, "InstanceVm"));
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

/// A balancer in subnets of which the state holds `held`, and a machine of the VPC behind it, by its subnet.
fn balanced(held: &[&str], more: Value) -> Imported {
    let region = json!("ap-northeast-1");
    let arn =
        |rest: &str| format!("arn:aws:elasticloadbalancing:ap-northeast-1:111111111111:{rest}");
    let (lb, tg) = (arn("loadbalancer/app/w/1"), arn("targetgroup/t/1"));
    let mut balancer = json!({"id": lb, "arn": lb, "name": "w", "internal": false, "region": region, "vpc_id": "vpc-9",
                              "load_balancer_type": "application", "subnets": ["subnet-a", "subnet-b"], "security_groups": []});
    for (key, value) in more.as_object().unwrap() {
        balancer[key] = value.clone();
    }
    let vpc = |name: &str, id: &str| {
        let values = json!({"id": id, "cidr_block": "10.0.0.0/16", "region": region});
        resource(&format!("aws_vpc.{name}"), values)
    };
    let mut all = vec![vpc("main", "vpc-9"), vpc("other", "vpc-8")];
    all.extend(["p", "q"].map(|s| aws_subnet(s, "vpc-9")));
    all.push(aws_subnet("far", "vpc-8"));
    all.extend(held.iter().map(|s| aws_subnet(s, "vpc-9")));
    // No route of the VPC leads to a gateway.
    for s in ["p", "q", "far"].iter().chain(held) {
        let subnet = format!("subnet-{s}");
        let link = json!({"id": s, "subnet_id": subnet, "route_table_id": "rtb-1"});
        all.push(resource(&format!("aws_route_table_association.{s}"), link));
    }
    let table = json!({"id": "rtb-1", "vpc_id": "vpc-9", "region": region, "route": []});
    all.push(resource("aws_route_table.t", table));
    let rule = json!([{"cidr_blocks": ["10.0.0.0/16"], "security_groups": [], "self": false, "from_port": 0, "to_port": 0, "protocol": "-1"}]);
    let group =
        json!({"id": "sg-vm", "name": "vm", "vpc_id": "vpc-9", "region": region, "ingress": rule});
    all.push(resource("aws_security_group.vm", group));
    all.push(resource("aws_lb.w", balancer));
    let target = json!({"id": tg, "arn": tg, "name": "t", "vpc_id": "vpc-9", "region": region});
    all.push(resource("aws_lb_target_group.t", target));
    let action = json!([{"type": "forward", "target_group_arn": tg}]);
    let listener =
        json!({"id": "l", "load_balancer_arn": lb, "region": region, "default_action": action});
    all.push(resource("aws_lb_listener.l", listener));
    let member = json!({"id": "a", "target_group_arn": tg, "target_id": "i-1", "region": region});
    all.push(resource("aws_lb_target_group_attachment.a", member));
    let vm = json!({"id": "i-1", "subnet_id": "subnet-p", "availability_zone": "ap-northeast-1a", "region": region,
                    "vpc_security_group_ids": ["sg-vm"]});
    all.push(resource("aws_instance.vm", vm));
    import(all).stands()
}

#[test]
fn a_balancer_whose_subnets_the_state_does_not_hold_passes_an_attacker_on() {
    let unknown = "attaches: [uncertain(SubnetP), uncertain(SubnetQ), uncertain(VpcMain), uncertain(Internet)]";
    for more in [json!({}), json!({"subnets": null}), json!({"subnets": []})] {
        let found = balanced(&[], more.clone());
        found.has(unknown);
        assert!(!resists(&found, "InstanceVm"), "{more}");
    }
    // One of its two subnets is known, and is the only network that a flow uses.
    let found = balanced(&["a"], json!({}));
    found.has("attaches: [SubnetA, uncertain(SubnetP), uncertain(SubnetQ), uncertain(VpcMain), uncertain(Internet)]");
    assert!(!resists(&found, "InstanceVm"));
    // Where all are known, nothing is added.
    balanced(&["a", "b"], json!({}))
        .has("attaches: [SubnetA, SubnetB], ")
        .lacks("uncertain(");
    // One that is internal may be anywhere in the VPC as well, and not on the Internet.
    let found = balanced(&[], json!({"internal": true}));
    let inside = "attaches: [uncertain(SubnetP), uncertain(SubnetQ), uncertain(VpcMain)], ";
    assert!(resists(found.has(inside), "InstanceVm"));
}

#[test]
fn the_vpc_of_a_balancer_is_that_of_a_subnet_or_any_there() {
    let one = balanced(&["a"], json!({"vpc_id": null}));
    one.lacks("uncertain(SubnetFar)").has("uncertain(SubnetP)");
    balanced(&[], json!({"vpc_id": null})).has("uncertain(SubnetFar), uncertain(SubnetP)");
}

#[test]
fn a_mark_that_the_state_has_come_to_settle_is_drift() {
    let (before, after) = (
        balanced(&["a"], json!({})),
        balanced(
            &["a"],
            json!({"subnets": ["subnet-a", "subnet-b", "subnet-p"]}),
        ),
    );
    let said = drift(&before, "", &after);
    assert!(said.contains("uncertain(`aws_subnet.p`)"), "{said}");
    let settled = "override LbW { attaches: [SubnetA, SubnetP] }";
    for now in [&before, &after] {
        let said = drift(&before, settled, now);
        assert!(!said.contains("attaches: model"), "{said}");
    }
}

#[test]
fn an_attacker_on_a_machine_whose_subnet_the_state_does_not_hold_goes_on_in_its_vpc() {
    let region = json!("ap-northeast-1");
    let vpc = |name: &str, id: &str| {
        let values = json!({"id": id, "cidr_block": "10.0.0.0/16", "region": region});
        resource(&format!("aws_vpc.{name}"), values)
    };
    // `open` admits anybody, and `inner` the VPC alone.
    let group = |name: &str, from: &str| {
        let rule = json!([{"cidr_blocks": [from], "security_groups": [], "self": false, "from_port": 0, "to_port": 0, "protocol": "-1"}]);
        let values = json!({"id": format!("sg-{name}"), "name": name, "vpc_id": "vpc-9", "region": region, "ingress": rule});
        resource(&format!("aws_security_group.{name}"), values)
    };
    let link = json!({"id": "p", "subnet_id": "subnet-p", "route_table_id": "rtb-1"});
    let table = json!({"id": "rtb-1", "vpc_id": "vpc-9", "region": region, "route": []});
    let vm = |name: &str, subnet: Value, group: &str| {
        let values = json!({"id": format!("i-{name}"), "subnet_id": subnet, "region": region,
                            "availability_zone": "ap-northeast-1a", "vpc_security_group_ids": [group]});
        resource(&format!("aws_instance.{name}"), values)
    };
    let state = |subnet: Value, group_of_edge: &str| {
        import(vec![
            vpc("main", "vpc-9"),
            vpc("other", "vpc-8"),
            aws_subnet("p", "vpc-9"),
            aws_subnet("far", "vpc-8"),
            resource("aws_route_table_association.p", link.clone()),
            resource("aws_route_table.t", table.clone()),
            group("open", "0.0.0.0/0"),
            group("inner", "10.0.0.0/16"),
            vm("edge", subnet, group_of_edge),
            vm("vm", json!("subnet-p"), "sg-inner"),
        ])
        .stands()
    };
    let one = |found: &Imported| -> bool {
        let text =
            "extends \"./generated.infra\"\nresistsCompromise(InstanceVm, 1).from(Internet)\n";
        std::fs::write(found.path("intent.infra"), text).unwrap();
        let said = infracle(&["compromise", &found.path("intent.infra")]).stdout;
        assert!(said.contains(": met") || said.contains(": unmet"), "{said}");
        said.contains(": met")
    };
    let found = state(json!("subnet-gone"), "sg-open");
    found
        .has("attaches: [uncertain(SubnetP), uncertain(VpcMain), uncertain(Internet)]")
        .has("aws_instance.edge: the state does not hold every subnet of it");
    assert!(!one(&found));
    // Its VPC is that of its security group, and any there where the state does not hold that either.
    state(json!("subnet-gone"), "sg-gone")
        .has("attaches: [uncertain(SubnetFar), uncertain(SubnetP), uncertain(VpcMain), uncertain(VpcOther), uncertain(Internet)]");
    // One whose subnet is known is there alone.
    state(json!("subnet-p"), "sg-open").lacks("attaches: [uncertain(");
}

#[test]
fn a_public_database_whose_subnets_the_state_does_not_hold_is_reached_from_its_vpc() {
    let region = json!("ap-northeast-1");
    let zone = json!("ap-northeast-1a");
    let group = |name: &str, from: &str| {
        let rule = json!([{"cidr_blocks": [from], "security_groups": [], "self": false, "from_port": 0, "to_port": 0, "protocol": "-1"}]);
        let values = json!({"id": format!("sg-{name}"), "name": name, "vpc_id": "vpc-9", "region": region, "ingress": rule});
        resource(&format!("aws_security_group.{name}"), values)
    };
    let database = |public: bool, multi: bool| {
        let values = json!({"id": "db", "availability_zone": zone, "region": region, "multi_az": multi,
                            "db_subnet_group_name": "g", "publicly_accessible": public,
                            "vpc_security_group_ids": ["sg-inner"]});
        vec![resource("aws_db_instance.db", values)]
    };
    let aurora = |public: bool| {
        let cluster = json!({"id": "c", "cluster_identifier": "c", "db_subnet_group_name": "g", "region": region,
                             "vpc_security_group_ids": ["sg-inner"]});
        let instance = json!({"id": "i", "cluster_identifier": "c", "availability_zone": zone, "region": region,
                              "publicly_accessible": public, "writer": true});
        vec![
            resource("aws_rds_cluster.c", cluster),
            resource("aws_rds_cluster_instance.db", instance),
        ]
    };
    let subnets = |ids: Value| {
        let values = json!({"id": "g", "name": "g", "region": region, "subnet_ids": ids});
        vec![resource("aws_db_subnet_group.g", values)]
    };
    let state = |store: Vec<Value>, group_of_it: Vec<Value>| {
        let vpc = json!({"id": "vpc-9", "cidr_block": "10.0.0.0/16", "region": region});
        let other = json!({"id": "vpc-8", "cidr_block": "10.1.0.0/16", "region": region});
        let table = json!({"id": "rtb-1", "vpc_id": "vpc-9", "region": region, "route": []});
        let link = |s: &str| {
            let values =
                json!({"id": s, "subnet_id": format!("subnet-{s}"), "route_table_id": "rtb-1"});
            resource(&format!("aws_route_table_association.{s}"), values)
        };
        let vm = json!({"id": "i-1", "subnet_id": "subnet-p", "availability_zone": zone, "region": region,
                        "vpc_security_group_ids": ["sg-inner"]});
        let all = vec![
            resource("aws_vpc.main", vpc),
            resource("aws_vpc.other", other),
            aws_subnet("p", "vpc-9"),
            link("p"),
            resource("aws_route_table.t", table),
            group("open", "0.0.0.0/0"),
            group("inner", "10.0.0.0/16"),
            resource("aws_instance.vm", vm),
        ];
        import([all, store, group_of_it].concat())
    };
    let verdict = |found: &Imported, name: &str| {
        let internet = match found.text.contains("const Internet:") {
            true => "",
            false => "const Internet: Network = { label: \"i\" }\n",
        };
        let text = format!("extends \"./generated.infra\"\n{internet}const Other: Component = {{ label: \"o\", type: \"vm\", scope: \"global\", attaches: [Internet] }}\nresistsCompromise({name}, 0).from(SubnetP)\n");
        std::fs::write(found.path("intent.infra"), text).unwrap();
        let said = infracle(&["compromise", &found.path("intent.infra")]).stdout;
        let line = said.lines().find(|l| l.starts_with("resists"));
        let line = line.unwrap_or_else(|| panic!("{said}"));
        line.rsplit("SubnetP: ").next().unwrap().to_string()
    };
    let around = "attaches: [uncertain(SubnetP), uncertain(VpcMain), uncertain(Internet)]";
    for (name, public, private) in [
        (
            "DbInstanceDb",
            database(true, false),
            database(false, false),
        ),
        (
            "DbInstanceDbPrimary",
            database(true, true),
            database(false, true),
        ),
        ("RdsClusterInstanceDb", aurora(true), aurora(false)),
    ] {
        // The group is not there, or its subnets are not.
        for more in [vec![], subnets(json!(["subnet-x", "subnet-y"]))] {
            let found = state(public.clone(), more.clone());
            found.has(around);
            assert_eq!(verdict(&found, name), "unmet", "{name}");
            // A private one is on no network that the state shows, and the check says so.
            let found = state(private.clone(), more);
            found.lacks("uncertain(");
            let said = verdict(&found, name);
            assert_eq!(
                said, "not decided (the target attaches to no network)",
                "{name}"
            );
        }
        // Where the subnet of its zone is known, it is there alone.
        let found = state(public, subnets(json!(["subnet-p", "subnet-y"])));
        found.lacks("uncertain(VpcMain)");
    }
    // The subnet of the standby is known, and that of the primary is not: each is where it can be.
    let mut far = aws_subnet("q", "vpc-9");
    far["values"]["availability_zone"] = json!("ap-northeast-1c");
    let group_of_it = [subnets(json!(["subnet-x", "subnet-q"])), vec![far]].concat();
    let found = state(database(true, true), group_of_it.clone());
    let on = |suffix: &str| {
        let start = format!("const DbInstanceDb{suffix}:");
        let line = found.text.lines().find(|l| l.starts_with(&start)).unwrap();
        let list = line.split("attaches: [").nth(1).unwrap();
        list.split(']').next().unwrap().to_string()
    };
    assert_eq!(
        on("Primary"),
        "uncertain(SubnetP), uncertain(VpcMain), uncertain(Internet)"
    );
    assert_eq!(on("Standby"), "uncertain(SubnetQ), uncertain(Internet)");
    assert_eq!(verdict(&found, "DbInstanceDbPrimary"), "unmet");
    let left = "override DbInstanceDbStandby { attaches: [SubnetP] }";
    let said = drift(&found, left, &found);
    assert!(said.contains("[Drift"), "{said}");
    let found = state(aurora(true), group_of_it);
    found.has(around);
    // An override of a member that is no resource settles it as well.
    let found = state(database(true, true), vec![]);
    let settled = "override DbInstanceDbPrimary { attaches: [SubnetP] }\noverride DbInstanceDbStandby { attaches: [SubnetP] }";
    let said = drift(&found, settled, &found);
    assert!(!said.contains("[Drift"), "{said}");
}

/// A machine in a private subnet whose way out is a NAT gateway with the attributes `nat`.
fn behind_a_nat_gateway(nat: Value, more: Vec<Value>) -> Imported {
    let region = json!("ap-northeast-1");
    let table = |name: &str, route: Value| {
        let values = json!({"id": format!("rtb-{name}"), "vpc_id": "vpc-9", "region": region, "route": [route]});
        resource(&format!("aws_route_table.{name}"), values)
    };
    let link = |s: &str| {
        let values = json!({"id": s, "subnet_id": format!("subnet-{s}"), "route_table_id": format!("rtb-{s}")});
        resource(&format!("aws_route_table_association.{s}"), values)
    };
    let mut values = json!({"id": "nat-1", "region": region});
    let given = nat.as_object().unwrap().clone();
    values.as_object_mut().unwrap().extend(given);
    let vm = json!({"id": "i-1", "subnet_id": "subnet-p", "availability_zone": "ap-northeast-1a", "region": region,
                    "vpc_security_group_ids": []});
    let vpc = json!({"id": "vpc-9", "cidr_block": "10.0.0.0/16", "region": region});
    let all = vec![
        resource("aws_vpc.main", vpc),
        resource(
            "aws_internet_gateway.g",
            json!({"id": "igw-1", "vpc_id": "vpc-9", "region": region}),
        ),
        aws_subnet("p", "vpc-9"),
        link("p"),
        table(
            "p",
            json!({"cidr_block": "0.0.0.0/0", "nat_gateway_id": "nat-1"}),
        ),
        table(
            "u",
            json!({"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}),
        ),
        link("u"),
        resource("aws_nat_gateway.n", values),
        resource("aws_instance.vm", vm),
    ];
    import([all, more].concat())
}

#[test]
fn a_nat_gateway_whose_subnet_the_state_does_not_hold_is_on_that_subnet() {
    let ask = |found: &Imported, more: &str, ask: &str| {
        let text = format!(
            "extends \"./generated.infra\"\n{more}\nconst Site: Component = {{ label: \"x\", type: \"vm\", scope: \"external\", attaches: [Internet] }}\n{ask}\n"
        );
        std::fs::write(found.path("intent.infra"), text).unwrap();
        found.path("intent.infra")
    };
    let gets_out = |found: &Imported| {
        let intent = ask(
            found,
            "",
            "const Far: Component = { label: \"f\", type: \"vm\", scope: \"global\", attaches: [Internet] }\nresistsCompromise(Far, 0).from(SubnetP)",
        );
        let said = infracle(&["compromise", &intent]).stdout;
        said.contains("resistsCompromise(Far, 0) from SubnetP: unmet")
    };
    let flow = |found: &Imported, more: &str| {
        let out = "const Out: Flow = { label: \"o\", from: InstanceVm, to: Site }\nconst App: Service = { label: \"a\", requires: [Out] }\nconst Lost: Scenario = { label: \"l\", fails: [NatGatewayN] }\nsurvives(App, Lost)";
        let run = infracle(&["verify", &ask(found, more, out)]);
        format!("{}{}", run.stdout, run.stderr)
    };

    let here = behind_a_nat_gateway(
        json!({"subnet_id": "subnet-u"}),
        vec![aws_subnet("u", "vpc-9")],
    );
    let here = here.stands();
    here.has("in: ApNortheast1a, attaches: [SubnetU]");
    assert!(gets_out(&here));

    // Its subnet is known by the id alone. An attacker goes on to the Internet, and no flow does.
    let found = behind_a_nat_gateway(json!({"subnet_id": "subnet-u"}), vec![]).stands();
    found.has("in: ApNortheast1, attaches: [OutsideSubnetU, uncertain(Internet)]");
    found.has("const OutsideSubnetU: Network = { label: \"subnet-u\" }");
    found.has("routes: { default: NatGatewayN }");
    assert!(gets_out(&found));
    let said = flow(&found, "");
    assert!(said.contains("error[Unreachable]"), "{said}");
    let settled = "override NatGatewayN { attaches: [OutsideSubnetU, Internet] }";
    let said = flow(&found, settled);
    assert!(said.contains("survives(App, Lost): unmet"), "{said}");
    // Its zone has to be written as well, or the loss of it is not seen (docs/terraform.md, What a state only names).
    let without_zone = |more: &str| {
        let zone = "const ApNortheast1c: Zone = { label: \"c\", in: ApNortheast1 }\nconst Gone: Scenario = { label: \"z\", fails: [ApNortheast1c] }";
        flow(&found, &format!("{zone}\n{more}\nsurvives(App, Gone)"))
    };
    let said = without_zone(settled);
    assert!(said.contains("survives(App, Gone): met"), "{said}");
    let said = without_zone(&settled.replace("{ ", "{ in: ApNortheast1c, "));
    assert!(said.contains("survives(App, Gone): unmet"), "{said}");
    let zone_1c = "const ApNortheast1c: Zone = { label: \"ap-northeast-1c\", in: ApNortheast1 }\n";
    let with_zone = format!(
        "{zone_1c}{}",
        settled.replace("{ ", "{ in: ApNortheast1c, ")
    );
    for written in [settled, &with_zone] {
        let said = drift(&found, written, &found);
        assert!(!said.contains("[Drift"), "{said}");
    }
    // Once the state holds the subnet, the zone is compared with it: 1a.
    let said = drift(&found, &with_zone, &here);
    assert!(
        said.contains("in: model [`ap-northeast-1c`], state [`ap-northeast-1a`]"),
        "{said}"
    );
    // The state comes to hold the subnet.
    let said = drift(&found, "", &here);
    assert!(said.contains("`NatGatewayN`"), "{said}");

    // Two of one subnet share it.
    let second = json!({"id": "nat-2", "subnet_id": "subnet-u", "region": "ap-northeast-1"});
    let second = resource("aws_nat_gateway.second", second);
    let found = behind_a_nat_gateway(json!({"subnet_id": "subnet-u"}), vec![second]).stands();
    assert_eq!(found.text.matches("const OutsideSubnet").count(), 1);

    // A private one has no mark: it has no way to the Internet of its own.
    let private = json!({"subnet_id": "subnet-u", "connectivity_type": "private"});
    let found = behind_a_nat_gateway(private, vec![]).stands();
    found.has("attaches: [OutsideSubnetU]");
    found.has("default: NatGatewayN");
    assert!(!gets_out(&found));

    // One that names neither a subnet nor a VPC is on none, and the check says so.
    let found = behind_a_nat_gateway(json!({"subnet_id": null}), vec![]);
    let said = infracle(&["check", &found.path("generated.infra")]);
    assert!(
        said.stdout.contains("error[NotAttached]"),
        "{}",
        said.stdout
    );

    // One for the whole VPC has no subnet.
    let regional = json!({"subnet_id": null, "availability_mode": "regional", "vpc_id": "vpc-9"});
    let found = behind_a_nat_gateway(regional, vec![]).stands();
    found.has("in: ApNortheast1, attaches: [VpcMain, uncertain(Internet)]");
    assert!(gets_out(&found));
    // The state says that it is in no one zone.
    let said = drift(&found, "override NatGatewayN { in: ApNortheast1a }", &found);
    assert!(said.contains("[DriftMismatch]"), "{said}");
}

#[test]
fn an_attacker_leaves_a_subnet_whose_default_route_the_state_does_not_show() {
    let region = json!("ap-northeast-1");
    let vpc = || {
        let values = json!({"id": "vpc-9", "cidr_block": "10.0.0.0/16", "region": region});
        resource("aws_vpc.main", values)
    };
    let gateway = || {
        let values = json!({"id": "igw-1", "vpc_id": "vpc-9", "region": region});
        resource("aws_internet_gateway.g", values)
    };
    let nat = |name: &str, subnet: &str, kind: &str| {
        let values = json!({"id": format!("nat-{name}"), "subnet_id": format!("subnet-{subnet}"), "region": region,
                            "connectivity_type": kind});
        resource(&format!("aws_nat_gateway.{name}"), values)
    };
    let table = |name: &str, route: Value| {
        let values = json!({"id": format!("rtb-{name}"), "vpc_id": "vpc-9", "region": region, "route": route});
        resource(&format!("aws_route_table.{name}"), values)
    };
    let link = |s: &str, table: &str| {
        let values = json!({"id": s, "subnet_id": format!("subnet-{s}"), "route_table_id": format!("rtb-{table}")});
        resource(&format!("aws_route_table_association.{s}"), values)
    };
    let to = |attr: &str, id: &str| json!([{"cidr_block": "0.0.0.0/0", attr: id}]);
    let out = |found: &Imported| {
        let text = "extends \"./generated.infra\"\nconst Far: Component = { label: \"f\", type: \"vm\", scope: \"global\", attaches: [Internet] }\nresistsCompromise(Far, 0).from(SubnetP)\n";
        std::fs::write(found.path("intent.infra"), text).unwrap();
        let said = infracle(&["compromise", &found.path("intent.infra")]);
        said.stdout.contains("from SubnetP: unmet")
    };
    let public = || {
        vec![
            vpc(),
            gateway(),
            aws_subnet("p", "vpc-9"),
            aws_subnet("u", "vpc-9"),
            link("u", "u"),
            table("u", to("gateway_id", "igw-1")),
            nat("n", "u", "public"),
        ]
    };

    // The main table is not read: through each NAT gateway of the VPC that has a way out, or the internet gateway.
    let mut all = public();
    all.push(nat("inner", "u", "private"));
    all.push(nat("own", "p", "public"));
    all.push(aws_subnet("far", "vpc-8"));
    all.push(nat("far", "far", "public"));
    let found = import(all).stands();
    found.has("routes: { default: [uncertain(NatGatewayN), uncertain(InternetGatewayG)] }");
    assert!(out(&found));

    // No flow goes there, until somebody writes the route. That is no drift.
    let flow = |found: &Imported, more: &str| {
        let text = format!("extends \"./generated.infra\"\n{more}\nconst Site: Component = {{ label: \"x\", scope: \"external\", attaches: [Internet] }}\nconst Out: Flow = {{ label: \"o\", from: SubnetP, to: Site }}\n");
        std::fs::write(found.path("intent.infra"), text).unwrap();
        infracle(&["check", &found.path("intent.infra")]).stdout
    };
    let found = import(public()).stands();
    assert!(flow(&found, "").contains("error[Unreachable]"));
    let settled = "override SubnetP { routes: { default: NatGatewayN } }";
    assert!(!flow(&found, settled).contains("error["));
    for written in [settled, "override SubnetP { routes: {} }"] {
        let said = drift(&found, written, &found);
        assert!(!said.contains("[Drift"), "{written}: {said}");
    }
    // A hop that the route cannot have is none of them, with the mark as without it. A private NAT gateway is not
    // written, and may be the hop all the same.
    let beside = vec![nat("inner", "u", "private"), nat("own", "p", "private")];
    let inner = import([public(), beside].concat()).stands();
    for (hop, drifts) in [
        ("default: NatGatewayInner", false),
        ("default: NatGatewayInner, Internet: drop", false),
        ("default: uncertain(NatGatewayInner)", false),
        ("default: NatGatewayOwn", true),
        ("default: uncertain(NatGatewayOwn)", true),
    ] {
        let written = format!("override SubnetP {{ routes: {{ {hop} }} }}");
        let said = drift(&inner, &written, &inner);
        let found = said.contains("[DriftMismatch]: `SubnetP`");
        assert_eq!(found, drifts, "{hop}: {said}");
    }
    // The state comes to show the route, or that there is none.
    for route in [to("nat_gateway_id", "nat-n"), json!([])] {
        let now = [public(), vec![link("p", "p"), table("p", route)]].concat();
        let now = import(now).stands();
        now.lacks("uncertain(NatGatewayN)");
        let said = drift(&found, "", &now);
        assert!(said.contains("`SubnetP`"), "{said}");
        assert!(said.contains("uncertain(`aws_nat_gateway.n`)"), "{said}");
    }

    // The table is in another state, and so are the gateways: the one of the VPC is declared, once.
    let mut alone = vec![vpc(), aws_subnet("p", "vpc-9"), aws_subnet("q", "vpc-9")];
    alone.extend([link("p", "x"), link("q", "x")]);
    let found = import(alone).stands();
    found.has("routes: { default: uncertain(OutsideGateway9) }");
    found.has("attaches: [VpcMain, Internet]");
    assert_eq!(found.text.matches("const OutsideGateway").count(), 1);
    let shown = vec![
        vpc(),
        aws_subnet("p", "vpc-9"),
        aws_subnet("q", "vpc-9"),
        table("x", json!([])),
    ];
    let shown = import([shown, vec![link("p", "x"), link("q", "x")]].concat()).stands();
    let said = drift(&found, "", &shown);
    assert!(said.contains("[DriftMismatch]: `SubnetP`"), "{said}");
    assert!(out(&found));

    // The route names a gateway that the state does not hold: that one, and no NAT gateway.
    let mut named = public();
    named.extend([link("p", "p"), table("p", to("gateway_id", "igw-7"))]);
    let found = import(named).stands();
    found.has("default: uncertain(OutsideGateway9)");
    found.has("label: \"igw-7\"");
    assert!(out(&found));

    // Or a NAT gateway that it does not hold: the route is there, and what is on the subnet has no public address.
    let mut named = public();
    named.extend([link("p", "p"), table("p", to("nat_gateway_id", "nat-7"))]);
    let vm = json!({"id": "i-1", "subnet_id": "subnet-p", "availability_zone": "ap-northeast-1a", "region": region});
    named.push(resource("aws_instance.vm", vm));
    let found = import(named.clone()).stands();
    found.has("routes: { default: OutsideNat7 }");
    found.has("const OutsideNat7: NatGateway = { label: \"nat-7\", in: ApNortheast1, attaches: [VpcMain, uncertain(Internet)]");
    found.has("attaches: [SubnetP], ");
    assert!(out(&found));
    assert!(flow(&found, "").contains("error[Unreachable]"));
    let settled = "override OutsideNat7 { attaches: [VpcMain, Internet] }";
    assert!(!flow(&found, settled).contains("error["));
    let held = json!({"id": "nat-7", "subnet_id": "subnet-u", "region": region});
    named.push(resource("aws_nat_gateway.held", held));
    let said = drift(&found, "", &import(named).stands());
    assert!(
        said.contains("[DriftUnmodeled]: `aws_nat_gateway.held`"),
        "{said}"
    );

    // One of which the state gives neither a subnet nor a VPC may carry nothing.
    let nowhere = resource(
        "aws_nat_gateway.z",
        json!({"id": "nat-z", "subnet_id": null, "region": region}),
    );
    let found = import([public(), vec![nowhere]].concat()).stands();
    found.lacks("uncertain(NatGatewayZ)");

    // A route that the state shows, or a table without one, is no such route.
    let mut shut = public();
    shut.extend([link("p", "p"), table("p", json!([]))]);
    let found = import(shut).stands();
    found.lacks("uncertain(").lacks("Outside");
    assert!(!out(&found));

    // Nor does the state hold the VPC.
    let found = import(vec![aws_subnet("p", "vpc-9")]).stands();
    found.has("attaches: [OutsideVpc9, Internet]");
    assert!(out(&found));
}

/// A default route to a Transit Gateway, a network interface or a VPN gateway that the state does not hold.
#[test]
fn an_attacker_goes_on_by_what_the_state_does_not_hold_and_no_flow_does() {
    let region = json!("ap-northeast-1");
    let vpc = |n: &str| {
        let values =
            json!({"id": format!("vpc-{n}"), "cidr_block": "10.0.0.0/16", "region": region});
        resource(&format!("aws_vpc.{n}"), values)
    };
    let table = |n: &str, cidr: &str, attr: &str, id: &str| {
        let route = json!([{"cidr_block": cidr, attr: id}]);
        let values = json!({"id": format!("rtb-{n}"), "vpc_id": format!("vpc-{n}"), "region": region, "route": route});
        resource(&format!("aws_route_table.{n}"), values)
    };
    let link = |n: &str| {
        let values = json!({"id": n, "subnet_id": format!("subnet-{n}"), "route_table_id": format!("rtb-{n}")});
        resource(&format!("aws_route_table_association.{n}"), values)
    };
    // A subnet in a VPC of its own, by the same name, with a machine that lets everybody in.
    let site = |n: &str| {
        let open = json!([{"cidr_blocks": ["0.0.0.0/0"], "security_groups": [], "self": false, "from_port": 0,
                           "to_port": 0, "protocol": "-1"}]);
        let group = json!({"id": format!("sg-{n}"), "name": n, "vpc_id": format!("vpc-{n}"), "region": region, "ingress": open});
        let vm = json!({"id": format!("i-{n}"), "subnet_id": format!("subnet-{n}"), "region": region,
                        "availability_zone": "ap-northeast-1a", "vpc_security_group_ids": [format!("sg-{n}")]});
        vec![
            vpc(n),
            aws_subnet(n, &format!("vpc-{n}")),
            link(n),
            resource(&format!("aws_security_group.{n}"), group),
            resource(&format!("aws_instance.{n}"), vm),
        ]
    };
    let gets = |found: &Imported, from: &str, to: &str| {
        let text = format!("extends \"./generated.infra\"\nconst Far: Component = {{ label: \"f\", type: \"vm\", scope: \"global\", attaches: [Internet] }}\nresistsCompromise({to}, 0).from({from})\n");
        std::fs::write(found.path("intent.infra"), text).unwrap();
        let said = infracle(&["compromise", &found.path("intent.infra")]).stdout;
        let (met, unmet) = (format!("from {from}: met"), format!("from {from}: unmet"));
        assert!(said.contains(&met) != said.contains(&unmet), "{said}");
        said.contains(&unmet)
    };
    let flow = |found: &Imported, more: &str, from: &str, to: &str| {
        let text = format!("extends \"./generated.infra\"\n{more}\nconst Site: Component = {{ label: \"x\", scope: \"external\", attaches: [Internet] }}\nconst Out: Flow = {{ label: \"o\", from: {from}, to: {to} }}\n");
        std::fs::write(found.path("intent.infra"), text).unwrap();
        infracle(&["check", &found.path("intent.infra")]).stdout
    };

    let core = "arn:aws:networkmanager::111111111111:core-network/core-network-7";
    for (attr, id, name, kind) in [
        (
            "transit_gateway_id",
            "tgw-7",
            "OutsideTransitGateway7",
            Some("aws_ec2_transit_gateway"),
        ),
        (
            "network_interface_id",
            "eni-7",
            "OutsideNetworkInterface7",
            Some("aws_network_interface"),
        ),
        (
            "gateway_id",
            "vgw-7",
            "OutsideVpnGateway7",
            Some("aws_vpn_gateway"),
        ),
        (
            "vpc_endpoint_id",
            "vpce-7",
            "OutsideEndpoint7",
            Some("aws_vpc_endpoint"),
        ),
        ("core_network_arn", core, "OutsideCoreNetwork7", None),
        (
            "carrier_gateway_id",
            "cagw-7",
            "OutsideCarrierGateway7",
            None,
        ),
        ("local_gateway_id", "lgw-7", "OutsideLocalGateway7", None),
    ] {
        let all = [site("p"), vec![table("p", "0.0.0.0/0", attr, id)]].concat();
        let found = import(all).stands();
        found.has(&format!("routes: {{ default: uncertain({name}) }}"));
        found.has(&format!(
            "label: \"{id}\", in: ApNortheast1, attaches: [VpcP, uncertain(Internet)]"
        ));
        // What is on the subnet has no public address by it, unless it is a firewall before an internet gateway.
        assert!(gets(&found, "SubnetP", "Far"), "{name}");
        let public = attr == "vpc_endpoint_id";
        assert_eq!(gets(&found, "Internet", "InstanceP"), public, "{name}");
        assert!(flow(&found, "", "SubnetP", "Site").contains("error[Unreachable]"));

        // Whoever knows where it leads writes that, or that it leads nowhere. Neither is drift.
        let settled = format!("override SubnetP {{ routes: {{ default: {name} }} }}\noverride {name} {{ attaches: [VpcP, Internet] }}");
        assert!(!flow(&found, &settled, "SubnetP", "Site").contains("error["));
        for written in [settled.as_str(), "override SubnetP { routes: {} }"] {
            let said = drift(&found, written, &found);
            assert!(!said.contains("[Drift"), "{written}: {said}");
        }
        // The state comes to hold the target, which does not show where it sends on.
        let Some(kind) = kind else {
            continue;
        };
        let values =
            json!({"id": id, "vpc_id": "vpc-p", "subnet_id": "subnet-p", "region": region});
        let held = [
            site("p"),
            vec![
                table("p", "0.0.0.0/0", attr, id),
                resource(&format!("{kind}.held"), values),
            ],
        ]
        .concat();
        let held = import(held).stands();
        held.lacks("Outside");
        held.has("routes: { default: uncertain(Unread");
        assert!(gets(&held, "SubnetP", "Far"), "{name}");
        assert!(flow(&held, "", "SubnetP", "Site").contains("error[Unreachable]"));
        let said = drift(&found, "", &held);
        assert!(!said.contains("[DriftMismatch]"), "{said}");
        // The state comes to show that the route goes elsewhere.
        let gone = [site("p"), vec![table("p", "10.9.0.0/16", attr, id)]].concat();
        let gone = import(gone).stands();
        gone.lacks("Outside");
        gone.lacks("uncertain(");
        let said = drift(&found, "", &gone);
        assert!(said.contains("[DriftMismatch]: `SubnetP`"), "{said}");
    }

    // One Transit Gateway is on each VPC that sends to it or has an attachment to it, and on no other.
    let to = |n: &str, cidr: &str| table(n, cidr, "transit_gateway_id", "tgw-7");
    let attachment = json!({"id": "at-r", "vpc_id": "vpc-r", "transit_gateway_id": "tgw-7", "subnet_ids": ["subnet-r"], "region": region});
    let separate = json!({"id": "r-s", "route_table_id": "rtb-s", "destination_cidr_block": "10.0.0.0/8",
                          "transit_gateway_id": "tgw-7", "region": region});
    let bare = |n: &str| {
        let values = json!({"id": format!("rtb-{n}"), "vpc_id": format!("vpc-{n}"), "region": region, "route": []});
        resource(&format!("aws_route_table.{n}"), values)
    };
    let mut all = ["p", "q", "r", "s", "t", "u"].map(site).concat();
    all.extend([
        to("p", "0.0.0.0/0"),
        to("q", "10.0.0.0/8"),
        bare("r"),
        bare("s"),
        table("t", "0.0.0.0/0", "transit_gateway_id", "tgw-8"),
    ]);
    // The table of `u` is in another state, and its route in this one.
    let apart = json!({"id": "r-u", "route_table_id": "rtb-u", "destination_cidr_block": "0.0.0.0/0",
                       "transit_gateway_id": "tgw-7", "region": region});
    all.extend([
        resource("aws_ec2_transit_gateway_vpc_attachment.r", attachment),
        resource("aws_route.s", separate),
        resource("aws_route.u", apart),
    ]);
    let found = import(all).stands();
    assert_eq!(found.text.matches("const OutsideTransitGateway").count(), 2);
    for n in ["Q", "R", "S", "U"] {
        assert!(gets(&found, "SubnetP", &format!("Instance{n}")), "{n}");
    }
    assert!(!gets(&found, "SubnetP", "InstanceT"));
    assert!(gets(&found, "SubnetU", "Far"));
    // Whoever writes the route without the mark says that the gateway sends on to each of them.
    let written = "override SubnetP { routes: { default: OutsideTransitGateway7 } }";
    assert!(!flow(&found, written, "SubnetP", "InstanceQ").contains("error["));
    // Another VPC gets no way to it that a flow could use.
    for (from, to) in [("SubnetP", "InstanceQ"), ("SubnetU", "InstanceP")] {
        let said = flow(&found, "", from, to);
        assert!(
            said.contains("error[Unreachable]"),
            "{from} to {to}: {said}"
        );
    }
}

/// A route to another destination than `0.0.0.0/0` by a Transit Gateway that the state does not hold.
#[test]
fn an_attacker_goes_on_by_a_route_for_a_part_of_the_addresses() {
    let region = json!("ap-northeast-1");
    let vpc = |n: &str, cidr: &str| {
        let values = json!({"id": format!("vpc-{n}"), "cidr_block": cidr, "region": region});
        resource(&format!("aws_vpc.{n}"), values)
    };
    let subnet = |n: &str, vpc: &str, cidr: &str| {
        let values = json!({"id": format!("subnet-{n}"), "vpc_id": format!("vpc-{vpc}"), "cidr_block": cidr,
                            "availability_zone": "ap-northeast-1a", "region": region});
        resource(&format!("aws_subnet.{n}"), values)
    };
    let table = |n: &str, routes: &[(&str, &str, &str)]| {
        let route: Vec<Value> = routes
            .iter()
            .map(|(cidr, attr, id)| json!({"cidr_block": cidr, *attr: id}))
            .collect();
        let values = json!({"id": format!("rtb-{n}"), "vpc_id": format!("vpc-{n}"), "region": region, "route": route});
        resource(&format!("aws_route_table.{n}"), values)
    };
    let link = |n: &str| {
        let values = json!({"id": n, "subnet_id": format!("subnet-{n}"), "route_table_id": format!("rtb-{n}")});
        resource(&format!("aws_route_table_association.{n}"), values)
    };
    let (by, one, two) = ("transit_gateway_id", "tgw-1", "tgw-2");
    // `p` sends, `q` and `r` are on the gateway, and `s` is on none that the state shows.
    let around = |routes: &[(&str, &str, &str)]| {
        vec![
            vpc("p", "10.0.0.0/16"),
            subnet("p", "p", "10.0.1.0/24"),
            link("p"),
            table("p", routes),
            vpc("q", "10.1.0.0/16"),
            subnet("q", "q", "10.1.1.0/24"),
            subnet("q2", "q", "10.1.2.0/24"),
            link("q"),
            table("q", &[("10.0.0.0/8", by, one)]),
            vpc("r", "192.168.0.0/16"),
            subnet("r", "r", "192.168.1.0/24"),
            link("r"),
            table("r", &[("10.0.0.0/8", by, one)]),
            vpc("s", "10.3.0.0/16"),
            subnet("s", "s", "10.3.1.0/24"),
        ]
    };
    let routes_of_p = |found: &Imported| {
        let line = found
            .text
            .lines()
            .find(|l| l.starts_with("const SubnetP:"))
            .unwrap();
        let from = line.find("routes: {").map(|i| &line[i..]);
        from.map(|l| l[..l.find(" }").unwrap() + 2].to_string())
            .unwrap_or_default()
    };
    let to_one = "uncertain(OutsideTransitGateway1)";
    for (routes, expected) in [
        // Only a VPC that the route covers and that is on the gateway.
        (
            vec![("10.0.0.0/8", by, one)],
            format!("routes: {{ VpcQ: {to_one} }}"),
        ),
        (vec![("172.16.0.0/12", by, one)], String::new()),
        // The route of a part of the VPC.
        (
            vec![("10.1.2.0/24", by, one)],
            format!("routes: {{ SubnetQ2: {to_one} }}"),
        ),
        // The longest prefix decides, whatever it goes to.
        (
            vec![
                ("10.0.0.0/8", by, one),
                ("10.1.0.0/16", "network_interface_id", "eni-1"),
            ],
            String::new(),
        ),
        // The default route by the same gateway says it already.
        (
            vec![("0.0.0.0/0", by, one), ("10.0.0.0/8", by, one)],
            format!("routes: {{ default: {to_one} }}"),
        ),
        // Another gateway is not the one that `q` is on.
        (vec![("10.0.0.0/8", by, two)], String::new()),
    ] {
        let found = import(around(&routes)).stands();
        assert_eq!(routes_of_p(&found), expected, "{routes:?}");
    }

    let found = import(around(&[("10.0.0.0/8", by, one)])).stands();
    found.has("attaches: [VpcP, VpcQ, VpcR, uncertain(Internet)]");
    let ask = |more: &str, command: &str| {
        let text = format!("extends \"./generated.infra\"\nconst Inner: Component = {{ label: \"i\", type: \"vm\", scope: \"global\", attaches: [SubnetQ] }}\nconst Far: Component = {{ label: \"f\", type: \"vm\", scope: \"global\", attaches: [Internet] }}\n{more}\n");
        std::fs::write(found.path("intent.infra"), text).unwrap();
        infracle(&[command, &found.path("intent.infra")]).stdout
    };
    let said = ask(
        "resistsCompromise(Inner, 0).from(SubnetP)\nresistsCompromise(Far, 0).from(SubnetP)",
        "compromise",
    );
    assert!(
        said.contains("resistsCompromise(Inner, 0) from SubnetP: unmet"),
        "{said}"
    );
    assert!(
        said.contains("resistsCompromise(Far, 0) from SubnetP: met"),
        "{said}"
    );
    let way = "const Way: Flow = { label: \"w\", from: SubnetP, to: Inner }";
    assert!(ask(way, "check").contains("error[Unreachable]"));
    let settled = "override SubnetP { routes: { VpcQ: OutsideTransitGateway1 } }";
    assert!(!ask(&format!("{settled}\n{way}"), "check").contains("error["));
    for written in [settled, "override SubnetP { routes: {} }"] {
        let said = drift(&found, written, &found);
        assert!(!said.contains("[Drift"), "{written}: {said}");
    }
    // `q` is on both gateways, and each route has its own. One of them is in the state twice.
    let attached = |vpc: &str, gateway: &str| {
        let values = json!({"id": format!("at-{vpc}"), "vpc_id": format!("vpc-{vpc}"), "transit_gateway_id": gateway, "region": region});
        resource(
            &format!("aws_ec2_transit_gateway_vpc_attachment.{vpc}"),
            values,
        )
    };
    let again = json!({"id": "r", "route_table_id": "rtb-p", "destination_cidr_block": "10.0.0.0/8",
                       "transit_gateway_id": one, "region": region});
    let mut both = around(&[("10.0.0.0/8", by, one), ("10.1.2.0/24", by, two)]);
    both.extend([attached("q", two), resource("aws_route.again", again)]);
    let to_both =
        format!("routes: {{ VpcQ: {to_one}, SubnetQ2: uncertain(OutsideTransitGateway2) }}");
    assert_eq!(routes_of_p(&import(both).stands()), to_both);
    // The local route of `p` keeps what is in its own addresses.
    let mut inside = around(&[("10.0.0.0/8", by, one)]);
    inside.extend([vpc("t", "10.0.64.0/24"), attached("t", one)]);
    let only_q = format!("routes: {{ VpcQ: {to_one} }}");
    assert_eq!(routes_of_p(&import(inside).stands()), only_q);
    // The state holds the gateway, and not its attachments.
    let mut held = around(&[("10.0.0.0/8", by, one)]);
    held.push(resource(
        "aws_ec2_transit_gateway.held",
        json!({"id": one, "region": region}),
    ));
    let held = import(held).stands();
    held.lacks("OutsideTransitGateway");
    let unread = "routes: { VpcQ: uncertain(UnreadEc2TransitGatewayHeld) }";
    assert_eq!(routes_of_p(&held), unread);
    // A core network is read alike. Its attachment names the VPC by its ARN.
    let core = "arn:aws:networkmanager::111111111111:core-network/core-network-1";
    let mut all = around(&[("10.0.0.0/8", "core_network_arn", core)]);
    let link = json!({"id": "at-s", "core_network_id": "core-network-1", "region": region,
                      "vpc_arn": "arn:aws:ec2:ap-northeast-1:111111111111:vpc/vpc-s"});
    all.push(resource("aws_networkmanager_vpc_attachment.s", link));
    let only_s = "routes: { VpcS: uncertain(OutsideCoreNetwork1) }";
    assert_eq!(routes_of_p(&import(all).stands()), only_s);
    // The note is that of the default route alone.
    let found = import(around(&[("0.0.0.0/0", by, one)])).stands();
    found.lacks("aws_subnet.p: the state does not hold tgw-1, where a route of it goes");

    // A flow over a peering ends where a longer prefix goes to the gateway, as the packets do.
    let peering = json!({"id": "pcx-1", "vpc_id": "vpc-p", "peer_vpc_id": "vpc-q", "accept_status": "active", "region": region});
    let over = |more: &[(&str, &str, &str)]| {
        let mut all = around(
            &[
                &[("10.1.0.0/16", "vpc_peering_connection_id", "pcx-1")],
                more,
            ]
            .concat(),
        );
        all.push(resource("aws_vpc_peering_connection.x", peering.clone()));
        let found = import(all).stands();
        let text = "extends \"./generated.infra\"\nconst Way: Flow = { label: \"w\", from: SubnetP, to: SubnetQ2 }\n";
        std::fs::write(found.path("intent.infra"), text).unwrap();
        infracle(&["check", &found.path("intent.infra")]).stdout
    };
    assert!(!over(&[]).contains("error["));
    assert!(over(&[("10.1.2.0/24", by, one)]).contains("error[Unreachable]"));

    // The state only names the VPC: its subnets alone are keys, unless the default route says so.
    for (routes, expected) in [
        (
            vec![("10.0.0.0/8", by, one)],
            format!("routes: {{ SubnetQ: {to_one}, SubnetQ2: {to_one} }}"),
        ),
        (
            vec![("0.0.0.0/0", by, one), ("10.0.0.0/8", by, one)],
            format!("routes: {{ default: {to_one} }}"),
        ),
    ] {
        let mut all = around(&routes);
        all.retain(|r| r["address"] != "aws_vpc.q");
        let found = import(all).stands();
        assert_eq!(routes_of_p(&found), expected);
        found.has("OutsideVpcQ");
    }

    // The route is gone.
    let gone = import(around(&[])).stands();
    let said = drift(&found, "", &gone);
    assert!(said.contains("[DriftMismatch]: `SubnetP`"), "{said}");
}

/// A Transit Gateway that the state holds, whose attachments, associations or targets it may not hold.
#[test]
fn a_held_gateway_closes_only_what_the_state_shows_it_to_close() {
    let region = json!("ap-northeast-1");
    let hub = |kind: &str, name: &str, values: Value| {
        let mut values = values;
        values["region"] = region.clone();
        resource(&format!("aws_ec2_transit_gateway{kind}.{name}"), values)
    };
    // Three VPCs that send everything to the gateway.
    let site = |i: usize, n: &str| {
        let values = json!({"id": format!("vpc-{n}"), "cidr_block": format!("10.{i}.0.0/16"), "region": region});
        let subnet = json!({"id": format!("subnet-{n}"), "vpc_id": format!("vpc-{n}"), "cidr_block": format!("10.{i}.1.0/24"),
                            "availability_zone": "ap-northeast-1a", "region": region});
        let link = json!({"id": n, "subnet_id": format!("subnet-{n}"), "route_table_id": format!("rtb-{n}")});
        let route = json!([{"cidr_block": "0.0.0.0/0", "transit_gateway_id": "tgw-1"}]);
        let table = json!({"id": format!("rtb-{n}"), "vpc_id": format!("vpc-{n}"), "region": region, "route": route});
        vec![
            resource(&format!("aws_vpc.{n}"), values),
            resource(&format!("aws_subnet.{n}"), subnet),
            resource(&format!("aws_route_table_association.{n}"), link),
            resource(&format!("aws_route_table.{n}"), table),
        ]
    };
    let sites = || [site(0, "p"), site(1, "q"), site(2, "r")].concat();
    let gateway = || {
        let on = "enable";
        hub(
            "",
            "hub",
            json!({"id": "tgw-1", "default_route_table_association": on, "default_route_table_propagation": on,
                   "association_default_route_table_id": "rt-0", "propagation_default_route_table_id": "rt-0"}),
        )
    };
    let attached_by = |n: &str, subnet: &str, default: bool| {
        let values = json!({"id": format!("at-{n}"), "vpc_id": format!("vpc-{n}"), "transit_gateway_id": "tgw-1",
                            "subnet_ids": [subnet], "transit_gateway_default_route_table_association": default,
                            "transit_gateway_default_route_table_propagation": default});
        hub("_vpc_attachment", n, values)
    };
    let attached = |n: &str| attached_by(n, &format!("subnet-{n}"), true);
    let sends = |name: &str, to: &str, by: Option<&str>| {
        let values = json!({"id": name, "destination_cidr_block": to, "transit_gateway_route_table_id": "rt-0",
                            "transit_gateway_attachment_id": by, "blackhole": by.is_none()});
        hub("_route", name, values)
    };
    let with = |more: Vec<Value>| import([sites(), vec![gateway()], more].concat()).stands();
    let line = |found: &Imported, name: &str| {
        let start = format!("const {name}:");
        let mut lines = found.text.lines();
        lines.find(|l| l.starts_with(&start)).unwrap().to_string()
    };
    // Who gets from `p` to `q`, to `r` and to the Internet: an attacker, and a flow.
    let reached = |found: &Imported| {
        let parts = "const Q: Component = { label: \"q\", type: \"vm\", scope: \"global\", attaches: [SubnetQ] }\nconst R: Component = { label: \"r\", type: \"vm\", scope: \"global\", attaches: [SubnetR] }\n";
        let net = match found.text.contains("const Internet:") {
            true => "",
            false => "const Internet: Network = { label: \"i\" }\n",
        };
        let ask = |far: &str, more: &str, command: &str| {
            let text = format!("extends \"./generated.infra\"\n{net}{parts}const Far: Component = {{ label: \"f\", {far}, attaches: [Internet] }}\n{more}\n");
            std::fs::write(found.path("intent.infra"), text).unwrap();
            infracle(&[command, &found.path("intent.infra")]).stdout
        };
        ["Q", "R", "Far"].map(|to| {
            let asked = format!("resistsCompromise({to}, 0).from(SubnetP)");
            let said = ask("type: \"vm\", scope: \"global\"", &asked, "compromise");
            let taken = said.contains("from SubnetP: unmet");
            assert!(taken != said.contains("from SubnetP: met"), "{said}");
            let way = format!("const Way: Flow = {{ label: \"w\", from: SubnetP, to: {to} }}");
            let said = ask("scope: \"external\"", &way, "check");
            (taken, !said.contains("error[Unreachable]"))
        })
    };
    let (yes, no, maybe) = ((true, true), (false, false), (true, false));

    // Its default route table, which the state shows, sends to each attached VPC and nowhere else.
    let all = || vec![attached("p"), attached("q"), attached("r")];
    let found = with(all());
    let way = "routes: { VpcQ: Ec2TransitGatewayHub, VpcR: Ec2TransitGatewayHub }";
    assert!(line(&found, "SubnetP").contains(way), "{}", found.text);
    assert_eq!(reached(&found), [yes, yes, no]);
    // `q` sends to the gateway, so it has an attachment, which the state does not hold.
    let found = with(vec![attached("p"), attached("r")]);
    assert_eq!(reached(&found), [maybe, yes, no]);
    let found = with(vec![
        attached("p"),
        attached("r"),
        sends("x", "10.9.0.0/16", Some("at-r")),
    ]);
    let table = line(&found, "Ec2TransitGatewayHubDefaultTableA");
    assert!(
        table.contains("VpcQ: uncertain(UnreadEc2TransitGatewayHub)"),
        "{table}"
    );
    assert_eq!(reached(&found), [maybe, yes, no]);
    // A route for a part of the addresses beside the default one changes nothing.
    let inner = json!({"id": "r-p", "route_table_id": "rtb-p", "destination_cidr_block": "10.0.0.0/8",
                       "transit_gateway_id": "tgw-1", "region": region});
    let found = with(vec![
        attached("p"),
        attached("r"),
        resource("aws_route.p", inner),
    ]);
    assert_eq!(reached(&found), [maybe, yes, no]);
    // A static route for all of `q` comes before what its attachment propagates.
    let found = with(vec![
        attached("p"),
        attached("r"),
        sends("x", "10.1.0.0/16", None),
    ]);
    assert_eq!(reached(&found), [no, yes, no]);
    // One for more than that does not.
    let found = with(vec![
        attached("p"),
        attached("r"),
        sends("x", "10.0.0.0/8", None),
    ]);
    assert_eq!(reached(&found), [maybe, yes, no]);

    // The attachment of `p` itself is not there, nor is any, or it is with no table.
    for more in [
        vec![attached("q"), attached("r")],
        vec![],
        vec![attached_by("p", "subnet-p", false), attached("q")],
        // Its tables are written, and `p` is not seen to be on one.
        vec![
            attached("q"),
            attached("r"),
            sends("x", "10.9.0.0/16", Some("at-r")),
        ],
    ] {
        let found = with(more);
        let way = "routes: { default: uncertain(UnreadEc2TransitGatewayHub) }";
        assert!(line(&found, "SubnetP").contains(way), "{}", found.text);
        assert_eq!(reached(&found), [maybe; 3]);
    }
    // It has no subnet in the zone of `p`, so the gateway takes nothing from there, or one that the state does not hold.
    let other = json!({"id": "subnet-c", "vpc_id": "vpc-p", "cidr_block": "10.0.2.0/24",
                       "availability_zone": "ap-northeast-1c", "region": region});
    let apart = |subnet: &str| {
        let links = vec![attached_by("p", subnet, true), attached("q"), attached("r")];
        with([vec![resource("aws_subnet.c", other.clone())], links].concat())
    };
    assert_eq!(reached(&apart("subnet-c")), [no; 3]);
    assert_eq!(reached(&apart("subnet-x")), [maybe; 3]);

    // The default route of the table goes to an attachment that the import does not write, such as a VPN.
    let found = with([all(), vec![sends("x", "0.0.0.0/0", Some("at-vpn"))]].concat());
    assert_eq!(reached(&found), [yes, yes, maybe]);
    // That nothing gets on by it, as a file from before says, is the word of the user.
    let table = "Ec2TransitGatewayHubDefaultTableA";
    let routes = line(&found, table);
    let routes = &routes[routes.find("routes: {").unwrap()..];
    let routes = &routes[..routes.find('}').unwrap() + 1];
    let dropped = routes.replace("uncertain(UnreadEc2TransitGatewayHub)", "drop");
    assert!(routes != dropped, "{routes}");
    let said = drift(&found, &format!("override {table} {{ {dropped} }}"), &found);
    assert!(!said.contains("[Drift"), "{said}");
    // A route to a blackhole is no such route, and a way by it is drift.
    let shut = with([all(), vec![sends("x", "0.0.0.0/0", None)]].concat());
    assert_eq!(reached(&shut), [yes, yes, no]);
    let said = drift(&found, "", &shut);
    assert!(
        said.contains(&format!("[DriftMismatch]: `{table}`")),
        "{said}"
    );
}

/// Whether `drift` finds nothing in `intent` on top of the import `found`. The zones that it names and that the import
/// does not declare are declared as the import would.
fn agrees(found: &Imported, intent: &str) -> bool {
    let zones = [
        ("ApNortheast1a", "ap-northeast-1a", "ApNortheast1"),
        ("ApNortheast1c", "ap-northeast-1c", "ApNortheast1"),
        ("ApNortheast1d", "ap-northeast-1d", "ApNortheast1"),
        ("ApNortheast1e", "ap-northeast-1e", "ApNortheast1"),
        ("ByHand", "d", "ApNortheast1"),
        ("Osaka1a", "ap-northeast-3a", "Osaka"),
    ];
    let mut text = String::from("const Osaka: Region = { label: \"ap-northeast-3\" }\n");
    for (name, label, region) in zones {
        if !found.text.contains(&format!("const {name}: Zone")) {
            text += &format!("const {name}: Zone = {{ label: \"{label}\", in: {region} }}\n");
        }
    }
    let said = drift(found, &format!("{text}{intent}"), found);
    // The role says that its members are apart, and these zones say that they are not.
    if said.contains("error[ApartBroken]") {
        return false;
    }
    let others = said.matches("error[").count() - said.matches("error[Drift").count();
    assert_eq!(others, 0, "{said}");
    !said.contains("[Drift")
}

fn subnet_in(name: &str, zone: &str) -> Value {
    let values = json!({"id": format!("subnet-{name}"), "vpc_id": "vpc-9", "availability_zone": zone,
                        "region": "ap-northeast-1", "map_public_ip_on_launch": false});
    resource(&format!("aws_subnet.{name}"), values)
}

fn group_of(kind: &str, names: &[&str]) -> Value {
    let ids: Vec<String> = names.iter().map(|n| format!("subnet-{n}")).collect();
    let values = json!({"id": "g", "name": "g", "region": "ap-northeast-1", "subnet_ids": ids});
    resource(&format!("{kind}.g"), values)
}

#[test]
fn the_zone_of_a_standby_that_the_state_does_not_hold_may_be_written() {
    let database = |named: &[&str], held: &[(&str, &str)]| {
        let values = json!({"id": "db", "availability_zone": "ap-northeast-1a", "region": "ap-northeast-1",
                            "multi_az": true, "db_subnet_group_name": "g", "publicly_accessible": false,
                            "vpc_security_group_ids": []});
        let mut all = vec![
            group_of("aws_db_subnet_group", named),
            resource("aws_db_instance.db", values),
        ];
        all.extend(held.iter().map(|(n, z)| subnet_in(n, z)));
        import(all).stands()
    };
    let standby = |fields: &str| format!("override DbInstanceDbStandby {{ {fields} }}");
    let three = [
        ("a", "ap-northeast-1a"),
        ("c", "ap-northeast-1c"),
        ("d", "ap-northeast-1d"),
    ];
    let found = database(&["a", "c", "d"], &three);
    assert!(agrees(
        &found,
        &standby("in: ApNortheast1c, attaches: [SubnetC]")
    ));
    assert!(agrees(
        &found,
        &standby("in: ApNortheast1d, attaches: [SubnetD]")
    ));
    for (fields, why) in [
        ("in: ApNortheast1c", "it is on the subnet of its zone"),
        (
            "in: ApNortheast1c, attaches: [SubnetD]",
            "that subnet is in another zone",
        ),
        (
            "in: ApNortheast1a, attaches: [SubnetA]",
            "the zone of the primary",
        ),
        (
            "in: ApNortheast1e, attaches: []",
            "the group has no subnet there",
        ),
        ("in: Osaka1a, attaches: []", "another region"),
        ("in: ByHand, attaches: []", "no zone of AWS has this name"),
        ("in: []", "it is in the region"),
        (
            "in: [ApNortheast1c, ApNortheast1e], attaches: [SubnetC]",
            "it is in one zone",
        ),
    ] {
        assert!(!agrees(&found, &standby(fields)), "{fields}: {why}");
    }
    let moved = "override DbInstanceDbPrimary { in: ApNortheast1c, attaches: [SubnetC] }";
    assert!(
        !agrees(&found, moved),
        "the state holds the zone of the primary"
    );

    // The state does not show every subnet of the group, so the zone may be one that it does not name.
    let found = database(&["a", "c", "d", "x"], &three);
    assert!(agrees(&found, &standby("in: ApNortheast1e, attaches: []")));
    assert!(agrees(
        &found,
        &standby("in: ApNortheast1c, attaches: [SubnetC]")
    ));
    assert!(!agrees(&found, &standby("in: ApNortheast1c")));
    assert!(!agrees(
        &found,
        &standby("in: ApNortheast1a, attaches: [SubnetA]")
    ));
    assert!(!agrees(&found, &standby("in: Osaka1a, attaches: []")));
    assert!(!agrees(&found, &standby("in: ByHand, attaches: []")));
    // A subnet that no declaration writes is the one finding of its cause.
    let before = database(&["a", "c", "d", "x"], &three[..1]);
    let zone = "const ApNortheast1d: Zone = { label: \"ap-northeast-1d\", in: ApNortheast1 }\n";
    let intent = format!("{zone}{}", standby("in: ApNortheast1d"));
    let said = drift(&before, &intent, &found);
    assert!(
        said.contains("[DriftUnmodeled]") && !said.contains("[DriftMismatch]"),
        "{said}"
    );
    // A member that the model adds is compared as before: the zones are not taken.
    let more = "\nconst More: Component = { label: \"m\", type: \"rdbms\", in: ApNortheast1e, fulfils: [DbInstanceDb] }";
    assert!(!agrees(
        &found,
        &(standby("in: ApNortheast1e, attaches: []") + more)
    ));
}

#[test]
fn the_zones_of_cache_nodes_that_the_state_does_not_hold_may_be_written() {
    let cache = |more: Value| {
        let mut values = json!({"id": "c", "replication_group_id": "c", "region": "ap-northeast-1",
                                "engine": "redis", "subnet_group_name": "g", "security_group_ids": [],
                                "automatic_failover_enabled": true, "multi_az_enabled": true});
        let given = more.as_object().unwrap().clone();
        values.as_object_mut().unwrap().extend(given);
        import(vec![
            subnet_in("a", "ap-northeast-1a"),
            subnet_in("c", "ap-northeast-1c"),
            group_of("aws_elasticache_subnet_group", &["a", "c"]),
            resource("aws_elasticache_replication_group.c", values),
        ])
    };
    let node = |name: &str, fields: &str| {
        format!("override ElasticacheReplicationGroupC{name} {{ {fields} }}\n")
    };
    let (a, c) = (
        "in: ApNortheast1a, attaches: [SubnetA]",
        "in: ApNortheast1c, attaches: [SubnetC]",
    );

    // The switchover, which the state does not hold, has to be written for the check.
    let stands = |found: &Imported, intent: &str| {
        let roles = found
            .text
            .lines()
            .filter(|l| l.contains("mode: \"failover\"") || l.contains(": ElastiCacheMultiAz ="));
        let names = roles.map(|l| l.split([' ', ':']).nth(1).unwrap());
        let written: String = names
            .map(|n| format!("override {n} {{ switchover: 30s }}\n"))
            .collect();
        agrees(found, &format!("{written}{intent}"))
    };
    let found =
        cache(json!({"num_cache_clusters": 3, "preferred_cache_cluster_azs": ["ap-northeast-1a"]}));
    assert!(stands(&found, ""));
    assert!(stands(&found, &node("Node2", c)));
    // Two nodes may be in one zone, and with Multi-AZ not all three.
    assert!(stands(&found, &(node("Node2", c) + &node("Node3", a))));
    assert!(!stands(&found, &(node("Node2", a) + &node("Node3", a))));
    assert!(!stands(
        &found,
        &(node("Node2", c) + &node("Node3", "in: ApNortheast1d"))
    ));
    // The one whose zone the state holds has moved.
    assert!(!stands(&found, &(node("Node1", c) + &node("Node2", c))));

    // With shards.
    let shard = |id: &str, zones: Value| json!({"node_group_id": id, "slots": "", "replica_count": 1, "primary_availability_zone": zones[0], "replica_availability_zones": zones[1]});
    let found = cache(json!({
        "cluster_mode": "enabled", "num_node_groups": 2, "replicas_per_node_group": 1, "num_cache_clusters": 4,
        "node_group_configuration": [shard("0001", json!(["ap-northeast-1a", ["ap-northeast-1c"]])), shard("0002", json!(["", []]))]
    }));
    assert!(found.text.contains("Shard0002Node1"), "{}", found.text);
    assert!(stands(&found, ""));
    let both = node("Shard0002Node1", c) + &node("Shard0002Node2", a);
    assert!(stands(&found, &both));
    assert!(stands(&found, &node("Shard0002Node2", a)));
    // Then no shard of the model has both zones, as one of the state does.
    let moved = node("Shard0002Node1", c) + &node("Shard0002Node2", c) + &node("Shard0001Node1", c);
    assert!(!stands(&found, &moved));
    // Here one has, and the other is then the one without zones: Multi-AZ does not put both of its nodes in one.
    let shard = |id: &str, first: &str, last: &str| {
        node(&format!("Shard{id}Node1"), first) + &node(&format!("Shard{id}Node2"), last)
    };
    assert!(stands(
        &found,
        &(shard("0001", c, a) + &shard("0002", a, c))
    ));
    let swapped = shard("0001", c, c) + &shard("0002", a, c);
    assert!(!stands(&found, &swapped));
    assert!(!stands(
        &found,
        &node("Shard0002Node2", "in: ApNortheast1d")
    ));
}

/// A node without a zone is in each zone of its subnet group, and in each that the state names where a part of the group
/// is not there. Multi-AZ keeps the nodes of a group, and of each shard, out of one zone.
#[test]
fn a_cache_node_is_in_one_of_the_zones_it_may_be_in() {
    let cache = |named: &[&str], held: &[(&str, &str)], more: Value| {
        let mut values = json!({"id": "c", "replication_group_id": "c", "region": "ap-northeast-1",
                                "engine": "redis", "subnet_group_name": "g", "security_group_ids": [],
                                "automatic_failover_enabled": true, "multi_az_enabled": true});
        let given = more.as_object().unwrap().clone();
        values.as_object_mut().unwrap().extend(given);
        let mut all = vec![
            group_of("aws_elasticache_subnet_group", named),
            resource("aws_elasticache_replication_group.c", values),
        ];
        all.extend(held.iter().map(|(name, zone)| subnet_in(name, zone)));
        import(all)
    };
    let place = |found: &Imported, node: &str| {
        let start = format!("const ElasticacheReplicationGroupC{node}:");
        let line = found.text.lines().find(|l| l.starts_with(&start)).unwrap();
        let place = line.split(" in: ").nth(1).unwrap();
        place.split(", attaches").next().unwrap().to_string()
    };
    const A: (&str, &str) = ("a", "ap-northeast-1a");
    const C: (&str, &str) = ("c", "ap-northeast-1c");
    const D: (&str, &str) = ("d", "ap-northeast-1d");
    const LOCAL: (&str, &str) = ("tpe", "ap-northeast-1-tpe-1a");
    let nodes =
        |zones: &[&str]| json!({"num_cache_clusters": 3, "preferred_cache_cluster_azs": zones});

    // The other two are in two zones, so the third may be in any.
    let known = cache(
        &["a", "c"],
        &[A, C],
        nodes(&["ap-northeast-1a", "ap-northeast-1c"]),
    );
    assert_eq!(
        place(&known, "Node3"),
        "oneOf(ApNortheast1a, ApNortheast1c)"
    );
    // Where a part of the group is not there, it may be in any zone of the region.
    let whole = cache(&["a", "c"], &[A, C, D], nodes(&[]));
    assert_eq!(
        place(&whole, "Node1"),
        "oneOf(ApNortheast1a, ApNortheast1c)"
    );
    let part = cache(&["a", "x"], &[A, D, LOCAL], nodes(&[]));
    assert_eq!(place(&part, "Node1"), "oneOf(ApNortheast1)");

    // Multi-AZ takes no group of one zone, so what the state shows of it is not all.
    let one = cache(&["a"], &[A], nodes(&[]));
    let said = drift(
        &one,
        "override ElasticacheReplicationGroupC { switchover: 30s }",
        &one,
    );
    assert!(!said.contains("error["), "{said}");
    assert_eq!(place(&one, "Node1"), "oneOf(ApNortheast1)");

    let shards = |multi_az: bool| {
        cache(
            &["a", "c"],
            &[A, C],
            json!({"num_node_groups": 2, "replicas_per_node_group": 1, "num_cache_clusters": 4,
                   "multi_az_enabled": multi_az}),
        )
    };
    for shard in ["0001", "0002"] {
        let (first, last) = (format!("Shard{shard}Node1"), format!("Shard{shard}Node2"));
        let (apart, free) = (shards(true), shards(false));
        assert_eq!(place(&apart, &first), "oneOf(ApNortheast1a, ApNortheast1c)");
        assert_eq!(place(&apart, &last), "oneOf(ApNortheast1a, ApNortheast1c)");
        for (found, is_apart) in [(&apart, true), (&free, false)] {
            let start = format!("const ElasticacheReplicationGroupCShard{shard}: ");
            let role = found.text.lines().find(|l| l.starts_with(&start)).unwrap();
            assert_eq!(role.contains("apart: \"zone\""), is_apart, "{role}");
        }
        assert_eq!(place(&free, &last), "oneOf(ApNortheast1a, ApNortheast1c)");
    }

    // Without Multi-AZ nothing keeps the nodes apart, and a file that says so is out of date.
    let switchover: String = ["0001", "0002"]
        .iter()
        .map(|s| format!("override ElasticacheReplicationGroupCShard{s} {{ switchover: 30s }}\n"))
        .collect();
    let (apart, free) = (shards(true), shards(false));
    let said = drift(&apart, &switchover, &free);
    assert!(
        said.contains("[DriftMismatch]") && said.contains("apart: model \"zone\", state none"),
        "{said}"
    );
    for (model, state) in [(&apart, &apart), (&free, &free), (&free, &apart)] {
        let said = drift(model, &switchover, state);
        assert!(!said.contains("error["), "{said}");
    }
}

#[test]
fn the_zone_of_a_google_part_that_the_state_does_not_hold_may_be_written() {
    let sql = |kind: &str| {
        let zone = if kind == "ZONAL" {
            ""
        } else {
            "asia-northeast1-a"
        };
        let settings = json!([{"availability_type": kind, "tier": "db-f1-micro", "edition": "ENTERPRISE",
                               "location_preference": [{"zone": zone, "secondary_zone": ""}],
                               "ip_configuration": []}]);
        let values =
            json!({"id": "db", "name": "db", "region": "asia-northeast1", "settings": settings});
        import(vec![resource("google_sql_database_instance.db", values)])
    };
    let redis = |region: Value| {
        let values = json!({"id": "r", "name": "r", "region": region, "tier": "STANDARD_HA",
                            "location_id": "asia-northeast1-a", "alternative_location_id": ""});
        import(vec![resource("google_redis_instance.r", values)])
    };
    let agrees = |found: &Imported, part: &str, zone: &str| {
        let region = match found.text.contains("const AsiaNortheast1: Region") {
            true => "",
            false => "const AsiaNortheast1: Region = { label: \"asia-northeast1\" }\n",
        };
        let first = match found.text.contains("const AsiaNortheast1A: Zone") {
            true => "",
            false => "const AsiaNortheast1A: Zone = { label: \"asia-northeast1-a\", in: AsiaNortheast1 }\n",
        };
        let zones = "const B: Zone = { label: \"asia-northeast1-b\", in: AsiaNortheast1 }
const C: Zone = { label: \"asia-northeast1-c\", in: AsiaNortheast1 }
const ByHand: Zone = { label: \"b\", in: AsiaNortheast1 }
const Us: Region = { label: \"us-east1\" }
const Far: Zone = { label: \"us-east1-b\", in: Us }";
        let intent = format!("{region}{first}{zones}\noverride {part} {{ in: {zone} }}");
        let said = drift(found, &intent, found);
        if said.contains("error[ApartBroken]") {
            return false;
        }
        let others = said.matches("error[").count() - said.matches("error[Drift").count();
        assert_eq!(others, 0, "{said}");
        !said.contains("[Drift")
    };
    let one = sql("ZONAL");
    assert!(agrees(&one, "SqlDatabaseInstanceDb", "AsiaNortheast1A"));
    let two = sql("REGIONAL");
    let cache = redis(json!("asia-northeast1"));
    // The state does not even name the region.
    let nowhere = redis(Value::Null);
    for (found, part) in [
        (&one, "SqlDatabaseInstanceDb"),
        (&two, "SqlDatabaseInstanceDbStandby"),
        (&cache, "RedisInstanceRReplica"),
        (&nowhere, "RedisInstanceRReplica"),
    ] {
        assert!(agrees(found, part, "B"), "{part}\n{}", found.text);
        assert!(!agrees(found, part, "ByHand"), "{part}\n{}", found.text);
    }
    for (found, part) in [
        (&two, "SqlDatabaseInstanceDbStandby"),
        (&cache, "RedisInstanceRReplica"),
    ] {
        assert!(!agrees(found, part, "Far"), "another region: {part}");
    }
    assert!(
        !agrees(&cache, "RedisInstanceRReplica", "AsiaNortheast1A"),
        "the zone of the primary"
    );
    // A failover may have swapped the two, but one of them is in the zone that `location_preference` names.
    assert!(agrees(
        &two,
        "SqlDatabaseInstanceDbStandby",
        "AsiaNortheast1A"
    ));
    let both = |primary: &str, standby: &str| {
        let other = format!("{standby} }}\noverride SqlDatabaseInstanceDbPrimary {{ in: {primary}");
        agrees(&two, "SqlDatabaseInstanceDbStandby", &other)
    };
    assert!(both("AsiaNortheast1A", "B") && both("B", "AsiaNortheast1A"));
    assert!(!both("B", "C") && !both("B", "B"));
    assert!(both("oneOf(AsiaNortheast1A, B)", "B") && !both("B", "oneOf(B, C)"));

    // Without a `region` the zones tell it. With neither, no part has an `in`, and its role is not `apart`.
    let nameless = |zones: Value| {
        let settings = json!([{"availability_type": "REGIONAL", "tier": "db-f1-micro", "edition": "ENTERPRISE",
                               "location_preference": [zones], "ip_configuration": []}]);
        let values = json!({"id": "db", "name": "db", "settings": settings});
        import(vec![resource("google_sql_database_instance.db", values)]).stands()
    };
    nameless(json!({"zone": "asia-northeast1-a", "secondary_zone": "asia-northeast1-b"}))
        .has("in: oneOf(AsiaNortheast1A, AsiaNortheast1B)");
    nameless(json!({"zone": "asia-northeast1-a", "secondary_zone": ""}))
        .has("in: oneOf(AsiaNortheast1)");
    nameless(json!({"zone": "", "secondary_zone": ""})).lacks("apart:");
    nowhere.stands().lacks("apart:");
    assert!(!agrees(&one, "SqlDatabaseInstanceDb", "Far"));
}

/// The standby is in a zone of the subnet group, and the state does not say which: the database stops when the zone of
/// the primary and any zone that may be the standby's are lost.
#[test]
fn a_standby_is_in_one_of_the_zones_it_may_be_in() {
    let import = |named: &[&str], held: &[&str]| {
        let values = json!({"id": "db", "availability_zone": "ap-northeast-1a", "region": "ap-northeast-1",
                            "multi_az": true, "db_subnet_group_name": "g", "publicly_accessible": false,
                            "vpc_security_group_ids": []});
        let mut all = vec![
            group_of("aws_db_subnet_group", named),
            resource("aws_db_instance.db", values),
            // A zone of another region is none that it may be in.
            resource(
                "aws_subnet.far",
                json!({"id": "subnet-far", "vpc_id": "vpc-8", "availability_zone": "ap-northeast-3a",
                       "region": "ap-northeast-3"}),
            ),
        ];
        all.extend(
            held.iter()
                .map(|z| subnet_in(z, &format!("ap-northeast-1{z}"))),
        );
        import(all).stands()
    };
    let survives = |found: &Imported, settled: &str, lost: &str| {
        let zones: String = ["a", "c", "d"]
            .iter()
            .filter(|z| !found.text.contains(&format!("const ApNortheast1{z}: Zone")))
            .map(|z| format!("const ApNortheast1{z}: Zone = {{ label: \"ap-northeast-1{z}\", in: ApNortheast1 }}\n"))
            .collect();
        let lost: Vec<String> = lost.chars().map(|z| format!("ApNortheast1{z}")).collect();
        let lost = lost.join(", ");
        let said = found.verdict(&format!(
            "{zones}{settled}\nconst App: Service = {{ label: \"a\", requires: [DbInstanceDb] }}\nconst Lost: Scenario = {{ label: \"l\", fails: [{lost}] }}\nsurvives(App, Lost)\n"
        ));
        let end = said.find("  ").or(said.find(" (")).unwrap_or(said.len());
        said[..end].to_string()
    };
    let settled = "override DbInstanceDbStandby { in: ApNortheast1c, attaches: [SubnetC] }";

    let three = import(&["a", "c", "d"], &["a", "c", "d"]);
    three.has(
        "in: oneOf(ApNortheast1c, ApNortheast1d), attaches: [uncertain(SubnetC), uncertain(SubnetD)]",
    );
    three.has("so the standby is in one of ap-northeast-1c, ap-northeast-1d");
    for (lost, met) in [
        ("a", "met"),
        ("c", "met"),
        ("cd", "met"),
        ("ac", "not decided"),
        ("ad", "not decided"),
        ("acd", "unmet"),
    ] {
        assert_eq!(survives(&three, "", lost), met, "{lost}");
    }
    assert!(survives(&three, settled, "ad") == "met" && survives(&three, settled, "ac") == "unmet");
    // A file from before this has the region there, or both zones.
    for old in [
        "in: ApNortheast1",
        "in: [ApNortheast1c, ApNortheast1d], attaches: [uncertain(SubnetC), uncertain(SubnetD)]",
    ] {
        let open = "in: oneOf(ApNortheast1c, ApNortheast1d), attaches: [uncertain(SubnetC), uncertain(SubnetD)]";
        let old = three.text.replace(open, old);
        assert_ne!(old, three.text);
        std::fs::write(three.path("generated.infra"), &old).unwrap();
        assert!(drift(&three, "", &three).contains("member zones"));
    }

    // One subnet of the group is not there: the standby may be in any other zone of the region.
    let part = import(&["a", "c", "x"], &["a", "c"]);
    part.has("in: oneOf(ApNortheast1), attaches: [uncertain(SubnetC)]");
    part.has("apart: \"zone\"");
    part.has(
        "so the standby is in one zone of the region ap-northeast-1, and a check that depends on",
    );
    for (lost, verdict) in [("a", "met"), ("c", "met"), ("ac", "not decided")] {
        assert_eq!(survives(&part, "", lost), verdict, "{lost}");
    }
    assert!(agrees(
        &part,
        "override DbInstanceDbStandby { in: ApNortheast1d, attaches: [] }"
    ));
    assert!(agrees(
        &part,
        "override DbInstanceDbStandby { in: oneOf(ApNortheast1c, ApNortheast1d), attaches: [uncertain(SubnetC)] }"
    ));
    assert!(!agrees(
        &part,
        "override DbInstanceDbStandby { in: oneOf(ApNortheast1c, Osaka1a), attaches: [uncertain(SubnetC)] }"
    ));
    // A file from before this says the one other zone that the state names, which nobody knew.
    let old = part.text.replace(
        "in: oneOf(ApNortheast1), attaches",
        "in: ApNortheast1c, attaches",
    );
    assert_ne!(old, part.text);
    std::fs::write(part.path("generated.infra"), &old).unwrap();
    assert!(drift(&part, "", &part).contains("member zones"));
    let none = import(&["x", "y"], &["d"]);
    none.has("in: oneOf(ApNortheast1), fulfils");
    assert_eq!(survives(&none, "", "a"), "met");

    // The whole group is there, and one zone is left.
    let two = import(&["a", "c"], &["a", "c"]);
    two.has("in: ApNortheast1c, attaches: [SubnetC]");
    two.lacks("the standby zone is not in the state");
}
