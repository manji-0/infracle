//! `infracle import terraform` of route tables by longest prefix: peerings, and NAT gateways that send on by the table of
//! their own subnet (docs/terraform.md, Peerings and NAT gateways by longest prefix).

mod common;
use common::*;
use serde_json::{json, Value};

const REGION: &str = "ap-northeast-1";

fn resource(address: &str, mut values: Value) -> Value {
    let (ty, name) = address.split_once('.').unwrap();
    values["region"] = json!(REGION);
    json!({"address": address, "mode": "managed", "type": ty, "name": name,
           "provider_name": "registry.terraform.io/hashicorp/aws", "values": values})
}

/// The VPCs `a`, `b` and `c` with two subnets each, `p` and `n`, a peering of `a` and `b`, a Transit Gateway that all
/// three are on, an internet gateway in each, and a VPN at `a`. The NAT gateway `nat-1` is in `an`.
struct World {
    resources: Vec<Value>,
}

impl World {
    /// `tables` has the routes of subnets, each by the id that it goes to.
    fn new(nat: &str, tables: &[(&str, &[(&str, &str)])]) -> World {
        let mut all = Vec::new();
        for (i, v) in [(1, "a"), (2, "b"), (3, "c")] {
            let vpc = format!("vpc-{v}");
            all.push(resource(
                &format!("aws_vpc.{v}"),
                json!({"id": vpc, "cidr_block": format!("10.{i}.0.0/16")}),
            ));
            all.push(resource(
                &format!("aws_internet_gateway.{v}"),
                json!({"id": format!("igw-{v}"), "vpc_id": vpc}),
            ));
            for (k, s) in [(1, "p"), (129, "n")] {
                let n = format!("{v}{s}");
                let routes = tables
                    .iter()
                    .find(|(t, _)| *t == n)
                    .map_or(&[][..], |(_, r)| r);
                let routes: Vec<Value> = routes
                    .iter()
                    .map(|(to, id)| json!({"cidr_block": to, attribute(id): id}))
                    .collect();
                all.extend([
                    resource(&format!("aws_subnet.{n}"), json!({"id": format!("subnet-{n}"), "vpc_id": vpc,
                        "availability_zone": "ap-northeast-1a", "cidr_block": format!("10.{i}.{k}.0/24")})),
                    resource(&format!("aws_route_table.{n}"), json!({"id": format!("rtb-{n}"), "vpc_id": vpc, "route": routes})),
                    resource(&format!("aws_route_table_association.{n}"),
                        json!({"id": format!("as-{n}"), "subnet_id": format!("subnet-{n}"), "route_table_id": format!("rtb-{n}")})),
                ]);
            }
            all.push(resource(&format!("aws_ec2_transit_gateway_vpc_attachment.{v}"), json!({"id": format!("at-{v}"),
                "transit_gateway_id": "tgw-1", "vpc_id": vpc, "subnet_ids": [format!("subnet-{v}p")],
                "transit_gateway_default_route_table_association": true, "transit_gateway_default_route_table_propagation": true})));
        }
        all.extend([
            resource("aws_ec2_transit_gateway.t", json!({"id": "tgw-1", "default_route_table_association": "enable",
                "default_route_table_propagation": "enable"})),
            resource("aws_vpc_peering_connection.ab", json!({"id": "pcx-ab", "vpc_id": "vpc-a", "peer_vpc_id": "vpc-b"})),
            resource("aws_nat_gateway.n", json!({"id": "nat-1", "subnet_id": "subnet-an", "connectivity_type": nat})),
            resource("aws_vpn_gateway.g", json!({"id": "vgw-a", "vpc_id": "vpc-a"})),
            resource("aws_customer_gateway.c", json!({"id": "cgw-1", "ip_address": "198.51.100.20", "type": "ipsec.1"})),
            resource("aws_vpn_connection.v", json!({"id": "vpn-1", "customer_gateway_id": "cgw-1", "vpn_gateway_id": "vgw-a",
                "static_routes_only": true, "type": "ipsec.1",
                "routes": [{"destination_cidr_block": "192.168.0.0/16", "source": "Static", "state": "available"}]})),
        ]);
        World { resources: all }
    }

    fn without(mut self, address: &str) -> World {
        let before = self.resources.len();
        self.resources.retain(|r| r["address"] != address);
        assert_eq!(self.resources.len() + 1, before, "{address}");
        self
    }

    fn with(mut self, address: &str, values: Value) -> World {
        self.resources.push(resource(address, values));
        self
    }

    /// The VPN gateway `gateway` propagates into the table of `subnet`.
    fn propagate(mut self, subnet: &str, gateway: &str) -> World {
        let address = format!("aws_route_table.{subnet}");
        let table = self.resources.iter_mut().find(|r| r["address"] == *address);
        table.unwrap()["values"]["propagating_vgws"] = json!([gateway]);
        self
    }

    /// The import passes `check`, and nothing drifts from the state.
    fn import(self) -> Imported {
        let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                           "values": {"root_module": {"resources": self.resources}}});
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("state.json"), state.to_string()).unwrap();
        let path = |name: &str| dir.path().join(name).display().to_string();
        let text = infracle(&["import", "terraform", &path("state.json")]).stdout;
        std::fs::write(path("generated.infra"), &text).unwrap();
        let run = infracle(&["check", &path("generated.infra")]);
        assert_eq!(run.code, 0, "{}{}\n{text}", run.stdout, run.stderr);
        let found = Imported { dir, text };
        let said = found.drift("");
        assert!(!said.contains("DriftM"), "{said}\n{}", found.text);
        found
    }
}

fn attribute(id: &str) -> &'static str {
    match id.split_once('-').unwrap().0 {
        "pcx" => "vpc_peering_connection_id",
        "nat" => "nat_gateway_id",
        "tgw" => "transit_gateway_id",
        "eni" => "network_interface_id",
        _ => "gateway_id",
    }
}

struct Imported {
    dir: tempfile::TempDir,
    text: String,
}

impl Imported {
    fn intent(&self, text: &str) -> String {
        let path = self.dir.path().join("intent.infra");
        std::fs::write(&path, format!("extends \"./generated.infra\"\n{text}")).unwrap();
        path.display().to_string()
    }

    fn routes(&self, subnet: &str) -> &str {
        let line = self
            .text
            .lines()
            .find(|l| l.starts_with(&format!("const {subnet}:")))
            .unwrap();
        line.split_once("routes: { ")
            .map_or("", |(_, r)| r.split_once(" }").unwrap().0)
    }

    fn drift(&self, text: &str) -> String {
        let run = infracle(&[
            "drift",
            &self.intent(text),
            &self.dir.path().join("state.json").display().to_string(),
        ]);
        format!("{}{}", run.stdout, run.stderr)
    }

    /// Those of `to` that an attacker in the subnet `from` gets to, and those that a flow from there does.
    fn reached<'t>(&self, from: &str, to: &[&'t str]) -> (Vec<&'t str>, Vec<&'t str>) {
        let mut text = match self.text.contains("const Internet: Network") {
            true => String::new(),
            false => "const Internet: Network = { label: \"internet\" }\n".to_string(),
        };
        for n in to {
            text += &format!("const T{n}: Component = {{ label: \"t{n}\", type: \"vm\", scope: \"global\", attaches: [{n}] }}\n");
        }
        let asked: String = to
            .iter()
            .map(|n| format!("resistsCompromise(T{n}, 0).from({from})\n"))
            .collect();
        let said = infracle(&["compromise", &self.intent(&format!("{text}{asked}"))]).stdout;
        let attacked = |n: &&&str| {
            let line = said
                .lines()
                .find(|l| l.starts_with(&format!("resistsCompromise(T{n}, 0)")));
            line.unwrap_or_else(|| panic!("{said}"))
                .ends_with(": unmet")
        };
        let flows: String = to
            .iter()
            .map(|n| format!("const F{n}: Flow = {{ label: \"f{n}\", from: {from}, to: T{n} }}\n"))
            .collect();
        let check = infracle(&["check", &self.intent(&format!("{text}{flows}"))]).stdout;
        let flows = |n: &&&str| !check.contains(&format!("flow `F{n}` has no path"));
        (
            to.iter().filter(attacked).copied().collect(),
            to.iter().filter(flows).copied().collect(),
        )
    }

    #[track_caller]
    fn reaches(&self, from: &str, expected: &[&str]) {
        const ALL: [&str; 7] = [
            "SubnetAp", "SubnetAn", "SubnetBp", "SubnetBn", "SubnetCp", "SubnetCn", "Internet",
        ];
        let others: Vec<&str> = ALL
            .into_iter()
            .filter(|n| *n != from && n[..7] != from[..7])
            .collect();
        let (attacked, flows) = self.reached(from, &others);
        assert_eq!(attacked, expected, "an attacker\n{}", self.text);
        assert_eq!(flows, expected, "a flow\n{}", self.text);
    }

    #[track_caller]
    fn notes(&self, piece: &str) {
        assert!(
            self.text
                .lines()
                .any(|l| l.starts_with("// note") && l.contains(piece)),
            "{piece}\n{}",
            self.text
        );
    }
}

const B: [&str; 2] = ["SubnetBp", "SubnetBn"];
const C: [&str; 2] = ["SubnetCp", "SubnetCn"];

#[test]
fn a_peering_takes_each_network_of_the_peer_that_a_route_is_the_longest_prefix_for() {
    let by = "VpcPeeringConnectionAb";
    for (routes, written, reached) in [
        // Wider than the peer, as all that is: it ends in the peer, and `default` would say more.
        (
            &[("10.0.0.0/8", "pcx-ab")][..],
            format!("VpcB: {by}"),
            &B[..],
        ),
        (&[("0.0.0.0/0", "pcx-ab")], format!("VpcB: {by}"), &B),
        (&[("10.2.0.0/16", "pcx-ab")], format!("VpcB: {by}"), &B),
        // A part of it with whole subnets, one of them, and none.
        (
            &[("10.2.0.0/17", "pcx-ab")],
            format!("SubnetBp: {by}"),
            &B[..1],
        ),
        (
            &[("10.2.129.0/24", "pcx-ab")],
            format!("SubnetBn: {by}"),
            &B[1..],
        ),
        (&[("10.2.1.0/25", "pcx-ab")], String::new(), &[]),
        (&[("10.3.0.0/16", "pcx-ab")], String::new(), &[]),
        // The longer prefix is another way to the same peer.
        (
            &[("10.0.0.0/8", "pcx-ab"), ("10.2.0.0/17", "pcx-ab")],
            format!("VpcB: {by}"),
            &B,
        ),
    ] {
        let found = World::new("public", &[("ap", routes)]).import();
        assert_eq!(found.routes("SubnetAp"), written, "{routes:?}");
        found.reaches("SubnetAp", reached);
        if written.is_empty() {
            found.notes(&format!(
                "{} is not the CIDR of one network of VpcB in the state",
                routes[0].0
            ));
        }
    }
    // From the side of the accepter.
    let found = World::new("public", &[("bp", &[("10.0.0.0/8", "pcx-ab")])]).import();
    assert_eq!(found.routes("SubnetBp"), format!("VpcA: {by}"));
    found.reaches("SubnetBp", &["SubnetAp", "SubnetAn"]);
}

#[test]
fn a_nat_gateway_sends_on_by_the_table_of_its_own_subnet() {
    for nat in ["private", "public"] {
        let to = |on: &[(&str, &str)], routes: &[(&str, &str)]| {
            World::new(nat, &[("ap", routes), ("an", on)]).import()
        };
        // To a peer, to VPCs on the Transit Gateway, and only as far as both tables go.
        let found = to(&[("10.0.0.0/8", "pcx-ab")], &[("10.0.0.0/8", "nat-1")]);
        assert_eq!(found.routes("SubnetAp"), "VpcB: NatGatewayN");
        found.reaches("SubnetAp", &B);
        let found = to(&[("10.0.0.0/8", "tgw-1")], &[("10.0.0.0/8", "nat-1")]);
        assert_eq!(
            found.routes("SubnetAp"),
            "VpcB: NatGatewayN, VpcC: NatGatewayN"
        );
        found.reaches("SubnetAp", &[B, C].concat());
        let found = to(&[("10.0.0.0/8", "tgw-1")], &[("10.3.0.0/17", "nat-1")]);
        assert_eq!(found.routes("SubnetAp"), "SubnetCp: NatGatewayN");
        let found = to(&[("10.3.0.0/17", "tgw-1")], &[("10.0.0.0/8", "nat-1")]);
        assert_eq!(found.routes("SubnetAp"), "SubnetCp: NatGatewayN");
        found.reaches("SubnetAp", &C[..1]);
        // To what is behind a VPN gateway.
        let found = to(
            &[("192.168.0.0/16", "vgw-a")],
            &[("192.168.0.0/16", "nat-1")],
        );
        assert_eq!(found.routes("SubnetAp"), "Cidr192_168_0_0_16: NatGatewayN");
        let on_premises = ["Cidr192_168_0_0_16"];
        assert_eq!(
            found.reached("SubnetAp", &on_premises),
            (on_premises.to_vec(), on_premises.to_vec())
        );
        // The NAT gateway has no way on.
        let found = to(&[], &[("10.0.0.0/8", "nat-1")]);
        assert_eq!(found.routes("SubnetAp"), "");
        found.notes("10.0.0.0/8 is the longest prefix of no network in the state that it leads to");
    }
}

#[test]
fn a_private_nat_gateway_leads_to_the_internet_only_through_another_way_out() {
    let everything = "0.0.0.0/0";
    let to_nat = ("ap", &[(everything, "nat-1")][..]);
    // "the internet gateway drops the traffic"
    let found = World::new(
        "private",
        &[
            to_nat,
            ("an", &[(everything, "igw-a"), ("10.2.0.0/16", "pcx-ab")]),
        ],
    )
    .import();
    assert_eq!(
        found.routes("SubnetAp"),
        "default: NatGatewayN, Internet: drop"
    );
    found.notes("drops what a private NAT gateway sends to it");
    found.reaches("SubnetAp", &B);
    for (written, drifts) in [
        ("", false),
        ("default: NatGatewayN", true),
        ("Internet: drop", true),
        ("default: NatGatewayN, Internet: NatGatewayN", true),
    ] {
        let said = match written {
            "" => found.drift(""),
            _ => found.drift(&format!("override SubnetAp {{ routes: {{ {written} }} }}")),
        };
        assert_eq!(
            said.contains("[DriftMismatch]: `SubnetAp`"),
            drifts,
            "{written}: {said}"
        );
    }
    // One that the state only names drops it too.
    let found = World::new("private", &[to_nat, ("an", &[(everything, "igw-a")])])
        .without("aws_internet_gateway.a")
        .import();
    assert_eq!(
        found.routes("SubnetAp"),
        "default: NatGatewayN, Internet: drop"
    );
    // A public one does not.
    let found = World::new("public", &[to_nat, ("an", &[(everything, "igw-a")])]).import();
    assert_eq!(found.routes("SubnetAp"), "default: NatGatewayN");
    found.reaches("SubnetAp", &["Internet"]);
    // A `drop` from when it was private would hide that. Another entry is the user's own.
    for (written, drifts) in [
        ("default: NatGatewayN, Internet: drop", true),
        ("default: NatGatewayN, Internet: NatGatewayN", false),
    ] {
        let said = found.drift(&format!("override SubnetAp {{ routes: {{ {written} }} }}"));
        assert_eq!(
            said.contains("[DriftMismatch]: `SubnetAp`"),
            drifts,
            "{written}: {said}"
        );
    }
    // Out by a public NAT gateway behind the private one.
    let second = json!({"id": "nat-2", "subnet_id": "subnet-o", "connectivity_type": "public"});
    let out = json!({"id": "subnet-o", "vpc_id": "vpc-a", "availability_zone": "ap-northeast-1a", "cidr_block": "10.1.200.0/24"});
    let table = json!({"id": "rtb-o", "vpc_id": "vpc-a", "route": [{"cidr_block": everything, "gateway_id": "igw-a"}]});
    let link = json!({"id": "as-o", "subnet_id": "subnet-o", "route_table_id": "rtb-o"});
    let found = World::new("private", &[to_nat, ("an", &[(everything, "nat-2")])])
        .with("aws_nat_gateway.second", second)
        .with("aws_subnet.o", out)
        .with("aws_route_table.o", table)
        .with("aws_route_table_association.o", link)
        .import();
    assert_eq!(found.routes("SubnetAp"), "default: NatGatewayN");
    found.reaches("SubnetAp", &["Internet"]);
    // The public address of another VPC's machine is behind the gateway that drops.
    let public = ("cn", &[(everything, "igw-c")][..]);
    let found = World::new(
        "private",
        &[to_nat, public, ("an", &[(everything, "igw-a")])],
    )
    .import();
    found.reaches("SubnetAp", &[]);
    let found = World::new(
        "public",
        &[to_nat, public, ("an", &[(everything, "igw-a")])],
    )
    .import();
    found.reaches("SubnetAp", &["SubnetCn", "Internet"]);
}

#[test]
fn what_a_longer_prefix_takes_does_not_go_by_a_broader_route() {
    let hub = "Ec2TransitGatewayT";
    // To a peering of which it is no side, and to a NAT gateway that has no way on.
    for (to, rest) in [("pcx-ab", ""), ("nat-1", "")] {
        let found = World::new(
            "private",
            &[
                ("ap", &[("10.0.0.0/8", "tgw-1"), ("10.3.0.0/16", to)]),
                ("an", &[]),
            ],
        )
        .import();
        assert_eq!(found.routes("SubnetAp"), format!("VpcB: {hub}{rest}"));
        found.reaches("SubnetAp", &B);
        let found = World::new(
            "private",
            &[
                ("ap", &[("10.0.0.0/8", "tgw-1"), ("10.3.0.0/17", to)]),
                ("an", &[]),
            ],
        )
        .import();
        assert_eq!(
            found.routes("SubnetAp"),
            format!("VpcB: {hub}, VpcC: {hub}, SubnetCp: drop")
        );
        found.reaches("SubnetAp", &[B[0], B[1], C[1]]);
        found.notes("what is for aws_subnet.cp goes to");
        let said = found.drift(&format!(
            "override SubnetAp {{ routes: {{ VpcB: {hub}, VpcC: {hub} }} }}"
        ));
        assert!(said.contains("[DriftMismatch]: `SubnetAp`"), "{said}");
    }
    // `default` by a NAT gateway that gets there.
    let tables: &[(&str, &[(&str, &str)])] = &[
        ("ap", &[("0.0.0.0/0", "nat-1"), ("10.3.0.0/16", "pcx-ab")]),
        ("an", &[("0.0.0.0/0", "tgw-1")]),
    ];
    let found = World::new("private", tables).import();
    assert_eq!(found.routes("SubnetAp"), "default: NatGatewayN, VpcC: drop");
    found.reaches("SubnetAp", &B);
    // What is public keeps its other address: from a subnet on the Internet, a route to its private one says nothing of it.
    let tables: &[(&str, &[(&str, &str)])] = &[
        ("bn", &[("0.0.0.0/0", "igw-b"), ("10.3.0.0/16", "pcx-ab")]),
        ("cn", &[("0.0.0.0/0", "igw-c")]),
    ];
    let found = World::new("public", tables).import();
    found.reaches("SubnetBn", &["SubnetCn", "Internet"]);
    // So does one that a NAT gateway leads to both ways. Its neighbor has the one address.
    let tables: &[(&str, &[(&str, &str)])] = &[
        ("ap", &[("0.0.0.0/0", "nat-1"), ("10.3.0.0/16", "pcx-ab")]),
        ("an", &[("0.0.0.0/0", "igw-a"), ("10.0.0.0/8", "tgw-1")]),
        ("cn", &[("0.0.0.0/0", "igw-c")]),
    ];
    let found = World::new("public", tables).import();
    assert_eq!(
        found.routes("SubnetAp"),
        "default: NatGatewayN, SubnetCp: drop"
    );
    found.reaches(
        "SubnetAp",
        &["SubnetBp", "SubnetBn", "SubnetCn", "Internet"],
    );
}

#[test]
fn a_longer_prefix_to_what_the_state_does_not_show_may_lead_there() {
    for (route, gone) in [
        ("nat-9", None),
        ("eni-9", None),
        ("pcx-ab", Some("aws_vpc_peering_connection.ab")),
    ] {
        let routes = [
            ("10.0.0.0/8", "tgw-1"),
            ("10.3.0.0/17", route),
            ("10.2.1.0/25", "pcx-ab"),
        ];
        let mut world = World::new("private", &[("ap", &routes)]);
        if let Some(gone) = gone {
            world = world.without(gone);
        }
        let found = world.import();
        let hub = "Ec2TransitGatewayT";
        assert_eq!(
            found.routes("SubnetAp"),
            format!("VpcB: {hub}, VpcC: {hub}, SubnetCp: uncertain({hub})"),
            "{route}"
        );
        let (attacked, flows) = found.reached("SubnetAp", &C);
        assert_eq!((attacked, flows), (C.to_vec(), vec!["SubnetCn"]), "{route}");
        // The user's word settles it.
        for settled in ["drop", hub] {
            let said = found.drift(&format!("override SubnetAp {{ routes: {{ VpcB: {hub}, VpcC: {hub}, SubnetCp: {settled} }} }}"));
            assert!(!said.contains("DriftMismatch"), "{settled}: {said}");
        }
    }
    // A NAT gateway whose own table the state does not hold is where the packets go, for certain.
    let found = World::new("private", &[("ap", &[("10.2.0.0/16", "nat-1")])])
        .without("aws_route_table_association.an")
        .import();
    assert_eq!(found.routes("SubnetAp"), "VpcB: NatGatewayN");
}

#[test]
fn nat_gateways_that_send_to_each_other_lead_nowhere() {
    let back = json!({"id": "nat-2", "subnet_id": "subnet-ap", "connectivity_type": "private"});
    let tables: &[(&str, &[(&str, &str)])] = &[
        ("ap", &[("10.0.0.0/8", "nat-1")]),
        ("an", &[("10.0.0.0/8", "nat-2")]),
    ];
    let found = World::new("private", tables)
        .with("aws_nat_gateway.back", back)
        .import();
    assert_eq!(found.routes("SubnetAp"), "");
    found.reaches("SubnetAp", &[]);
}

/// A `drop` closes the way for an attacker too, so it is written only for what the state shows to lead nowhere.
#[test]
fn what_the_state_does_not_show_is_no_drop() {
    let hub = "Ec2TransitGatewayT";
    let private = |tables: &[(&str, &[(&str, &str)])]| World::new("private", tables);
    // Whether another VPC is on the gateway, where neither a route nor an attachment shows it.
    let tables: &[(&str, &[(&str, &str)])] = &[
        ("ap", &[("0.0.0.0/0", "nat-1"), ("10.2.0.0/16", "tgw-1")]),
        ("an", &[("10.0.0.0/8", "pcx-ab")]),
    ];
    let found = private(tables)
        .without("aws_ec2_transit_gateway_vpc_attachment.b")
        .import();
    assert_eq!(
        found.routes("SubnetAp"),
        "default: NatGatewayN, VpcB: uncertain(NatGatewayN)"
    );
    assert_eq!(found.reached("SubnetAp", &B), (B.to_vec(), vec![]));
    // What is behind a VPN gateway may have a way of its own to another VPC.
    let tables: &[(&str, &[(&str, &str)])] = &[
        ("ap", &[("0.0.0.0/0", "nat-1"), ("10.2.0.0/16", "vgw-a")]),
        ("an", &[("10.0.0.0/8", "pcx-ab")]),
    ];
    let found = private(tables).import();
    assert!(
        found
            .routes("SubnetAp")
            .ends_with("VpcB: uncertain(NatGatewayN)"),
        "{}",
        found.text
    );
    // Nor is a table that the state does not hold, behind the NAT gateway.
    let tables: &[(&str, &[(&str, &str)])] =
        &[("ap", &[("10.0.0.0/8", "tgw-1"), ("10.3.0.0/17", "nat-1")])];
    let found = private(tables)
        .without("aws_route_table_association.an")
        .import();
    assert_eq!(
        found.routes("SubnetAp"),
        format!("VpcB: {hub}, VpcC: {hub}, SubnetCp: uncertain({hub})")
    );
    let reached = found.reached("SubnetAp", &C);
    assert_eq!(reached, (C.to_vec(), vec!["SubnetCn"]));
    // What is said of a VPC holds for its subnets, but for one that a longer prefix settles.
    let tables: &[(&str, &[(&str, &str)])] = &[
        (
            "ap",
            &[
                ("0.0.0.0/0", "nat-1"),
                ("10.3.0.0/16", "nat-2"),
                ("10.3.0.0/17", "pcx-ab"),
            ],
        ),
        ("an", &[("10.0.0.0/8", "tgw-1")]),
    ];
    let elsewhere = json!({"id": "nat-2", "subnet_id": "subnet-x", "connectivity_type": "private"});
    let found = private(tables)
        .with("aws_nat_gateway.far", elsewhere)
        .import();
    let expected = "default: NatGatewayN, VpcC: uncertain(NatGatewayN), SubnetCp: drop";
    assert_eq!(found.routes("SubnetAp"), expected);
    assert_eq!(found.reached("SubnetAp", &C), (vec!["SubnetCn"], vec![]));
    // The peering has no declaration without its requester, so no key goes by it or takes another way.
    let tables: &[(&str, &[(&str, &str)])] =
        &[("bp", &[("10.0.0.0/8", "tgw-1"), ("10.1.0.0/16", "pcx-ab")])];
    let found = private(tables).without("aws_vpc.a").import();
    assert!(!found.routes("SubnetBp").contains("drop"), "{}", found.text);
    assert!(
        !found.routes("SubnetBp").contains("Peering"),
        "{}",
        found.text
    );
    // A key that may lead nowhere does not take the public address from what has one.
    let tables: &[(&str, &[(&str, &str)])] = &[
        ("ap", &[("0.0.0.0/0", "igw-a"), ("10.3.0.0/16", "nat-1")]),
        ("cn", &[("0.0.0.0/0", "igw-c")]),
    ];
    let found = private(tables)
        .without("aws_route_table_association.an")
        .import();
    assert_eq!(
        found.routes("SubnetAp"),
        "default: InternetGatewayA, SubnetCp: NatGatewayN"
    );
    let (attacked, _) = found.reached("SubnetAp", &["SubnetCn"]);
    assert_eq!(attacked, ["SubnetCn"]);
}

/// A gateway takes nothing from a subnet in a zone where its attachment has none.
#[test]
fn a_transit_gateway_that_does_not_take_the_traffic_drops_it() {
    let far = json!({"id": "subnet-az", "vpc_id": "vpc-a", "availability_zone": "ap-northeast-1c", "cidr_block": "10.1.250.0/24"});
    let table = json!({"id": "rtb-az", "vpc_id": "vpc-a", "route": [
        {"cidr_block": "0.0.0.0/0", "nat_gateway_id": "nat-1"}, {"cidr_block": "10.2.0.0/16", "transit_gateway_id": "tgw-1"}]});
    let link = json!({"id": "as-az", "subnet_id": "subnet-az", "route_table_id": "rtb-az"});
    let found = World::new("private", &[("an", &[("10.0.0.0/8", "pcx-ab")])])
        .with("aws_subnet.az", far)
        .with("aws_route_table.az", table)
        .with("aws_route_table_association.az", link)
        .import();
    assert_eq!(found.routes("SubnetAz"), "default: NatGatewayN, VpcB: drop");
    found.reaches("SubnetAz", &[]);
}

fn vpn(id: &str, customer: &str, gateway: &str, statics: Option<&[&str]>) -> Value {
    let routes: Vec<Value> = (statics.unwrap_or_default().iter())
        .map(|c| json!({"destination_cidr_block": c, "source": "Static", "state": "available"}))
        .collect();
    json!({"id": id, "customer_gateway_id": customer, "vpn_gateway_id": gateway, "type": "ipsec.1",
           "static_routes_only": statics.is_some(), "routes": routes})
}

/// The VPN of the world, `v`, has the static route 192.168.0.0/16.
#[test]
fn a_vpn_connection_carries_each_destination_that_a_static_route_of_it_has() {
    let world = |tables: &[(&str, &[(&str, &str)])]| World::new("private", tables);
    // A part of the static route.
    let found = world(&[("ap", &[("192.168.1.0/24", "vgw-a")])]).import();
    assert_eq!(
        found.routes("SubnetAp"),
        "Cidr192_168_1_0_24: VpnConnectionV"
    );
    let part = ["Cidr192_168_1_0_24"];
    assert_eq!(
        found.reached("SubnetAp", &part),
        (part.to_vec(), part.to_vec())
    );
    // More than it: what it carries is a network of its own, and the rest goes nowhere.
    let found = world(&[("ap", &[("192.0.0.0/8", "vgw-a")])]).import();
    assert_eq!(
        found.routes("SubnetAp"),
        "Cidr192_168_0_0_16: VpnConnectionV"
    );
    found.notes("no connection is proven to carry all of it; static routes carry 192.168.0.0/16");
    let both = ["Cidr192_0_0_0_8", "Cidr192_168_0_0_16"];
    assert_eq!(
        found.reached("SubnetAp", &both),
        (vec![both[1]], vec![both[1]])
    );
    // Nothing of it.
    let found = world(&[("ap", &[("172.16.0.0/12", "vgw-a")])]).import();
    assert_eq!(found.routes("SubnetAp"), "");
    found.notes("no connection is proven to carry it");
}

#[test]
fn a_shorter_static_route_stands_in_for_a_longer_one() {
    let second = vpn("vpn-2", "cgw-1", "vgw-a", Some(&["192.168.1.0/24"]));
    let tables: &[(&str, &[(&str, &str)])] = &[
        ("ap", &[("192.168.0.0/16", "vgw-a")]),
        ("an", &[("192.168.1.0/24", "vgw-a")]),
    ];
    let found = World::new("private", tables)
        .with("aws_vpn_connection.w", second)
        .import();
    let part = "Cidr192_168_1_0_24: [VpnConnectionV, VpnConnectionW]";
    assert_eq!(found.routes("SubnetAn"), part);
    // The other table names the part, and this route is the longest prefix for it too.
    assert_eq!(
        found.routes("SubnetAp"),
        format!("Cidr192_168_0_0_16: VpnConnectionV, {part}")
    );
    for (lost, whole, part) in [
        ("VpnConnectionV", "unmet", "met"),
        ("VpnConnectionW", "met", "met"),
    ] {
        let text = format!(
            "const TWhole: Component = {{ label: \"w\", scope: \"external\", attaches: [Cidr192_168_0_0_16] }}\n\
             const TPart: Component = {{ label: \"p\", scope: \"external\", attaches: [Cidr192_168_1_0_24] }}\n\
             const ToWhole: Flow = {{ label: \"tw\", from: SubnetAp, to: TWhole }}\n\
             const ToPart: Flow = {{ label: \"tp\", from: SubnetAp, to: TPart }}\n\
             const Whole: Service = {{ label: \"sw\", requires: [ToWhole] }}\n\
             const Part: Service = {{ label: \"sp\", requires: [ToPart] }}\n\
             const Lost: Scenario = {{ label: \"l\", fails: [{lost}] }}\nsurvives(Whole, Lost)\nsurvives(Part, Lost)\n"
        );
        let said = infracle(&["verify", &found.intent(&text)]).stdout;
        for (service, expected) in [("Whole", whole), ("Part", part)] {
            let line = said
                .lines()
                .find(|l| l.starts_with(&format!("survives({service}, Lost)")));
            let line = line.unwrap_or_else(|| panic!("{said}"));
            assert!(line.contains(&format!(": {expected}")), "{lost}: {line}");
        }
    }
    // No table names the part, and a connection carries the whole: it is no network of its own.
    let second = vpn("vpn-2", "cgw-1", "vgw-a", Some(&["192.168.1.0/24"]));
    let found = World::new("private", &tables[..1])
        .with("aws_vpn_connection.w", second)
        .import();
    assert_eq!(
        found.routes("SubnetAp"),
        "Cidr192_168_0_0_16: VpnConnectionV"
    );
}

#[test]
fn a_destination_behind_a_gateway_goes_by_the_longest_prefix_of_the_table() {
    // To a peer, which hands nothing on.
    let tables: &[(&str, &[(&str, &str)])] = &[
        (
            "ap",
            &[("192.168.0.0/16", "vgw-a"), ("192.168.1.0/24", "pcx-ab")],
        ),
        ("an", &[("192.168.1.0/24", "vgw-a")]),
    ];
    let found = World::new("private", tables).import();
    assert_eq!(
        found.routes("SubnetAp"),
        "Cidr192_168_0_0_16: VpnConnectionV"
    );
    // By a NAT gateway, as far as the table and the static route behind it go.
    let tables: &[(&str, &[(&str, &str)])] = &[
        ("ap", &[("192.168.0.0/16", "nat-1")]),
        ("an", &[("192.0.0.0/8", "vgw-a")]),
    ];
    let found = World::new("private", tables).import();
    assert_eq!(found.routes("SubnetAp"), "Cidr192_168_0_0_16: NatGatewayN");
    let there = ["Cidr192_168_0_0_16"];
    assert_eq!(
        found.reached("SubnetAp", &there),
        (there.to_vec(), there.to_vec())
    );
    // What BGP may carry beside a static route.
    let tables: &[(&str, &[(&str, &str)])] = &[(
        "ap",
        &[("192.168.0.0/16", "vgw-a"), ("172.16.0.0/12", "vgw-a")],
    )];
    let found = World::new("private", tables)
        .with("aws_vpn_connection.w", vpn("vpn-2", "cgw-1", "vgw-a", None))
        .import();
    let expected =
        "Cidr192_168_0_0_16: VpnConnectionV, Cidr172_16_0_0_12: uncertain(VpnConnectionW)";
    assert_eq!(found.routes("SubnetAp"), expected);
}

/// What another VPC's table names is the same place only behind the same customer gateway.
#[test]
fn a_destination_is_shared_by_the_gateways_of_one_far_side() {
    for (customer, expected) in [
        (
            "cgw-1",
            "Cidr192_168_0_0_16: VpnConnectionV, Cidr192_168_1_0_24: VpnConnectionV",
        ),
        ("cgw-2", "Cidr192_168_0_0_16: VpnConnectionV"),
    ] {
        let tables: &[(&str, &[(&str, &str)])] = &[
            ("ap", &[("192.168.0.0/16", "vgw-a")]),
            ("bp", &[("192.168.1.0/24", "vgw-b")]),
        ];
        let other = json!({"id": "cgw-2", "ip_address": "198.51.100.21", "type": "ipsec.1"});
        let found = World::new("private", tables)
            .with("aws_customer_gateway.d", other)
            .with(
                "aws_vpn_gateway.h",
                json!({"id": "vgw-b", "vpc_id": "vpc-b"}),
            )
            .with(
                "aws_vpn_connection.w",
                vpn("vpn-2", customer, "vgw-b", Some(&["192.168.1.0/24"])),
            )
            .import();
        assert_eq!(found.routes("SubnetAp"), expected, "{customer}");
    }
}

#[test]
fn a_vpn_gateway_propagates_the_static_routes_of_its_connections() {
    type Routes<'r> = &'r [(&'r str, &'r str)];
    let whole = "Cidr192_168_0_0_16: VpnConnectionV";
    let world = |routes: Routes<'_>| World::new("private", &[("ap", routes)]);
    for (routes, expected) in [
        (&[][..], whole.to_string()),
        // "the static route takes priority", and a longer prefix before it.
        (&[("192.168.0.0/16", "pcx-ab")], String::new()),
        (&[("192.0.0.0/8", "pcx-ab")], whole.to_string()),
        (
            &[("10.0.0.0/8", "pcx-ab")],
            format!("VpcB: VpcPeeringConnectionAb, {whole}"),
        ),
    ] {
        let found = world(routes).propagate("ap", "vgw-a").import();
        assert_eq!(found.routes("SubnetAp"), expected, "{routes:?}");
        assert!(
            !found.text.contains("routes propagated from"),
            "{}",
            found.text
        );
        let there = ["Cidr192_168_0_0_16"];
        if expected.contains(whole) {
            assert_eq!(
                found.reached("SubnetAp", &there),
                (there.to_vec(), there.to_vec())
            );
            let said = found.drift("override SubnetAp { routes: {} }");
            assert!(said.contains("[DriftMismatch]: `SubnetAp`"), "{said}");
        }
    }
    // As a resource of its own, and not into the table of another VPC.
    let beside = json!({"id": "p", "route_table_id": "rtb-ap", "vpn_gateway_id": "vgw-a"});
    let found = world(&[])
        .with("aws_vpn_gateway_route_propagation.p", beside)
        .import();
    assert_eq!(found.routes("SubnetAp"), whole);
    let found = world(&[]).propagate("bp", "vgw-a").import();
    assert_eq!(found.routes("SubnetBp"), "");
    // "the local route is most preferred even if the propagated routes are more specific"
    let inside = vpn("vpn-2", "cgw-1", "vgw-a", Some(&["10.1.5.0/24"]));
    let found = world(&[])
        .with("aws_vpn_connection.w", inside)
        .propagate("ap", "vgw-a")
        .import();
    assert_eq!(found.routes("SubnetAp"), whole);
    // A NAT gateway sends on by them.
    let found = world(&[("192.0.0.0/8", "nat-1")])
        .propagate("an", "vgw-a")
        .import();
    assert_eq!(found.routes("SubnetAp"), "Cidr192_168_0_0_16: NatGatewayN");
}

#[test]
fn what_bgp_propagates_may_be_any_destination_behind_the_gateway() {
    let bgp = |tables: &[(&str, &[(&str, &str)])]| {
        let world = World::new("private", tables).without("aws_vpn_connection.v");
        world.with("aws_vpn_connection.w", vpn("vpn-2", "cgw-1", "vgw-a", None))
    };
    let may = "VpnGatewayG: uncertain(VpnConnectionW)";
    let there = ["Cidr192_168_1_0_24"];
    let found = bgp(&[("an", &[("192.168.1.0/24", "vgw-a")])])
        .propagate("ap", "vgw-a")
        .import();
    assert_eq!(found.routes("SubnetAp"), may);
    found.notes("aws_subnet.ap: routes propagated from aws_vpn_gateway.g are not in the state");
    assert_eq!(found.reached("SubnetAp", &there), (there.to_vec(), vec![]));
    // The user knows the destination, or that there is none.
    for (written, drifts) in [
        ("Cidr192_168_1_0_24: VpnConnectionW", false),
        ("VpnGatewayG: VpnConnectionW", false),
        ("VpnGatewayG: InternetGatewayA", true),
    ] {
        let said = found.drift(&format!("override SubnetAp {{ routes: {{ {written} }} }}"));
        assert_eq!(
            said.contains("[DriftMismatch]: `SubnetAp`"),
            drifts,
            "{written}: {said}"
        );
    }
    assert!(!found
        .drift("override SubnetAp { routes: {} }")
        .contains("DriftMismatch"));
    // Behind a NAT gateway: the packets go there, and may get on.
    let far = json!({"id": "subnet-az", "vpc_id": "vpc-a", "availability_zone": "ap-northeast-1a", "cidr_block": "10.1.250.0/24"});
    let table = json!({"id": "rtb-az", "vpc_id": "vpc-a", "route": [{"cidr_block": "192.168.1.0/24", "gateway_id": "vgw-a"}]});
    let link = json!({"id": "as-az", "subnet_id": "subnet-az", "route_table_id": "rtb-az"});
    let found = bgp(&[("ap", &[("192.168.0.0/16", "nat-1")])])
        .with("aws_subnet.az", far)
        .with("aws_route_table.az", table)
        .with("aws_route_table_association.az", link)
        .propagate("an", "vgw-a")
        .import();
    assert_eq!(
        found.routes("SubnetAp"),
        "Cidr192_168_0_0_16: NatGatewayN, Cidr192_168_1_0_24: NatGatewayN"
    );
    assert_eq!(found.reached("SubnetAp", &there), (there.to_vec(), vec![]));
    // Also where no table names the destination, and beside a default route, which BGP comes before.
    let there = ["Cidr192_168_0_0_16"];
    let out: &[(&str, &str)] = &[("0.0.0.0/0", "igw-a")];
    for own in [&[][..], out] {
        let found = bgp(&[("ap", &[("192.168.0.0/16", "nat-1")]), ("an", own)])
            .propagate("an", "vgw-a")
            .import();
        assert_eq!(
            found.routes("SubnetAp"),
            "Cidr192_168_0_0_16: NatGatewayN",
            "{own:?}"
        );
        assert_eq!(
            found.reached("SubnetAp", &there),
            (there.to_vec(), vec![]),
            "{own:?}"
        );
    }
    // By two NAT gateways.
    let far = json!({"id": "subnet-az", "vpc_id": "vpc-a", "availability_zone": "ap-northeast-1a", "cidr_block": "10.1.250.0/24"});
    let table =
        json!({"id": "rtb-az", "vpc_id": "vpc-a", "route": [], "propagating_vgws": ["vgw-a"]});
    let link = json!({"id": "as-az", "subnet_id": "subnet-az", "route_table_id": "rtb-az"});
    let second = json!({"id": "nat-2", "subnet_id": "subnet-az", "connectivity_type": "private"});
    let found = bgp(&[
        ("ap", &[("192.168.0.0/16", "nat-1")]),
        ("an", &[("192.0.0.0/8", "nat-2")]),
    ])
    .with("aws_subnet.az", far)
    .with("aws_route_table.az", table)
    .with("aws_route_table_association.az", link)
    .with("aws_nat_gateway.second", second)
    .import();
    assert_eq!(found.reached("SubnetAp", &there), (there.to_vec(), vec![]));
    // A broader route that gets there for sure is not hidden by what BGP may bring.
    let there = ["Cidr192_168_1_0_24"];
    let found = bgp(&[
        ("ap", &[("0.0.0.0/0", "nat-1")]),
        ("an", &[("192.168.1.0/24", "vgw-a")]),
    ])
    .propagate("ap", "vgw-a")
    .import();
    assert_eq!(
        found.reached("SubnetAp", &there),
        (there.to_vec(), there.to_vec())
    );
    assert!(
        found
            .routes("SubnetAp")
            .contains("Cidr192_168_1_0_24: NatGatewayN, VpnGatewayG: uncertain(VpnConnectionW)"),
        "{}",
        found.text
    );
    // The local route comes before BGP, and a gateway of another VPC brings nothing.
    let found = bgp(&[
        ("ap", &[("10.1.5.0/24", "nat-1")]),
        ("an", &[("10.0.0.0/8", "vgw-a")]),
    ])
    .propagate("an", "vgw-a")
    .import();
    assert!(!found.text.contains("Cidr10_1_5_0_24"), "{}", found.text);
    found.notes("10.1.5.0/24 is the longest prefix of no network in the state that it leads to");
    // Nor is the default route a destination behind it.
    let found = bgp(&[("ap", &[("0.0.0.0/0", "nat-1")])])
        .propagate("an", "vgw-a")
        .import();
    assert!(!found.text.contains("Cidr0_0_0_0_0"), "{}", found.text);
    let found = bgp(&[]).propagate("bp", "vgw-a").import();
    assert_eq!(found.routes("SubnetBp"), "");
}
