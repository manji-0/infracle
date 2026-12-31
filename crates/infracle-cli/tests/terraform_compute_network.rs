//! Where the compute that runs as a role is in the networks and what guards it (docs/compute-roles.md, Implemented
//! (P51f)). What the state gives is written as it is; what it does not give is never without a network or a guard, and
//! has a note. `prototype/permissions/compute/net.py` asks the same of random states.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";
const R: &str = "ap-northeast-1";
const P: &str = "shop";
const L: &str = "asia-northeast1";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    let v = values.as_object_mut().unwrap();
    v.entry("id").or_insert(json!(name));
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name,
           "schema_version": 0, "values": values})
}

fn arn(service: &str, rest: &str) -> String {
    format!("arn:aws:{service}:{R}:{A}:{rest}")
}

/// `r` with the attribute at `path` (`a.b`, through the first block of each list) set, or taken out by `None`.
fn put(r: &Value, path: &str, value: Option<Value>) -> Value {
    let mut out = r.clone();
    let mut at = &mut out["values"];
    let mut keys = path.split('.').peekable();
    while let Some(key) = keys.next() {
        if keys.peek().is_some() {
            at = &mut at[key][0];
        } else if let Some(value) = &value {
            at[key] = value.clone();
        } else {
            at.as_object_mut().unwrap().remove(key);
        }
    }
    out
}

struct Import {
    dir: tempfile::TempDir,
    /// Without the marks.
    out: String,
    marked: String,
    state: String,
}

fn import(resources: Vec<Value>) -> Import {
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                       "values": {"root_module": {"resources": resources}}});
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json").display().to_string();
    std::fs::write(&path, state.to_string()).unwrap();
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    std::fs::write(dir.path().join("generated.infra"), &run.stdout).unwrap();
    Import {
        dir,
        out: unmarked(&path, &run.stdout),
        marked: run.stdout,
        state: path,
    }
}

impl Import {
    fn line(&self, name: &str) -> &str {
        let front = format!("const {name}: ");
        let mut lines = self.out.lines();
        let line = lines.find(|l| l.starts_with(&front));
        line.unwrap_or_else(|| panic!("no {name} in {}", self.out))
    }

    /// The names of a list of the declaration, in order.
    fn list(&self, name: &str, field: &str) -> Vec<String> {
        let line = self.line(name);
        let list = line
            .split_once(&format!(" {field}: ["))
            .map_or("", |(_, r)| r.split(']').next().unwrap());
        let list = list.split(", ").filter(|s| !s.is_empty());
        let mut list: Vec<String> = list.map(str::to_string).collect();
        list.sort();
        list
    }

    fn attaches(&self, name: &str) -> String {
        self.list(name, "attaches").join(" ")
    }

    fn guards(&self, name: &str) -> String {
        self.list(name, "guardedBy").join(" ")
    }

    fn noted(&self, owner: &str, text: &str) {
        let front = format!("// note: {owner}: ");
        let mut notes = self.out.lines().filter(|l| l.starts_with(&front));
        assert!(notes.any(|n| n.contains(text)), "{text}\n{}", self.out);
    }

    fn run(&self, command: &str, model: &str) -> Run {
        let path = self.dir.path().join("intent.infra");
        std::fs::write(&path, format!("extends \"./generated.infra\"\n{model}")).unwrap();
        let path = path.display().to_string();
        match command {
            "drift" => infracle(&["drift", &path, &self.state]),
            _ => infracle(&[command, &path]),
        }
    }

    fn verdict(&self, target: &str, n: u32) -> String {
        let run = self.run(
            "verify",
            &format!("resistsCompromise({target}, {n}).from(Internet)\n"),
        );
        let front = format!("resistsCompromise({target}, {n}) from Internet: ");
        let mut lines = run.stdout.lines();
        let line = lines.find_map(|l| l.strip_prefix(&front));
        line.unwrap_or_else(|| panic!("{}{}", run.stdout, run.stderr))
            .to_string()
    }
}

// ---- AWS ------------------------------------------------------------------------------------------------

/// A VPC with a public and a private subnet, whose route tables the state shows, and three groups. Another VPC of
/// the Region has a subnet too.
fn vpc() -> Vec<Value> {
    let vpc = |id: &str, cidr: &str| {
        res(
            &format!("aws_vpc.{id}"),
            json!({"id": id, "arn": arn("ec2", &format!("vpc/{id}")), "cidr_block": cidr, "region": R,
                   "default_security_group_id": format!("default-{id}")}),
        )
    };
    let mut out = vec![
        vpc("own", "10.0.0.0/16"),
        vpc("far", "10.1.0.0/16"),
        res(
            "aws_internet_gateway.gate",
            json!({"id": "igw", "vpc_id": "own", "region": R, "arn": arn("ec2", "internet-gateway/igw")}),
        ),
    ];
    for (name, vpc, cidr, public) in [
        ("open", "own", "10.0.0.0/24", true),
        ("shut", "own", "10.0.1.0/24", false),
        ("far", "far", "10.1.0.0/24", false),
    ] {
        let route = match public {
            true => json!([{"cidr_block": "0.0.0.0/0", "gateway_id": "igw"}]),
            false => json!([]),
        };
        out.extend([
            res(
                &format!("aws_subnet.{name}"),
                json!({"id": name, "vpc_id": vpc, "cidr_block": cidr, "availability_zone": "ap-northeast-1a",
                       "region": R, "arn": arn("ec2", &format!("subnet/{name}"))}),
            ),
            res(
                &format!("aws_route_table.{name}"),
                json!({"id": format!("rtb-{name}"), "vpc_id": vpc, "region": R, "route": route}),
            ),
            res(
                &format!("aws_route_table_association.{name}"),
                json!({"subnet_id": name, "route_table_id": format!("rtb-{name}"), "region": R}),
            ),
        ]);
    }
    let any = json!([{"cidr_blocks": ["0.0.0.0/0"], "security_groups": [], "self": false}]);
    let from_web =
        json!([{"cidr_blocks": ["10.0.9.0/24"], "security_groups": ["web"], "self": false}]);
    for (name, id, vpc, ingress) in [
        ("web", "web", "own", any),
        ("db", "db", "own", from_web),
        ("default", "default-own", "own", json!([])),
        ("far", "far-group", "far", json!([])),
    ] {
        out.push(res(
            &format!("aws_security_group.{name}"),
            json!({"id": id, "name": name, "vpc_id": vpc, "ingress": ingress, "egress": [], "region": R,
                   "arn": arn("ec2", &format!("security-group/{id}"))}),
        ));
    }
    out
}

fn role() -> Value {
    let trust = json!({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": ["ecs-tasks.amazonaws.com", "ec2.amazonaws.com", "codebuild.amazonaws.com",
                                  "glue.amazonaws.com"]}}]});
    res(
        "aws_iam_role.run",
        json!({"name": "run", "arn": format!("arn:aws:iam::{A}:role/run"), "assume_role_policy": trust.to_string()}),
    )
}

fn run_arn() -> String {
    format!("arn:aws:iam::{A}:role/run")
}

fn definition(mode: Value) -> Value {
    res(
        "aws_ecs_task_definition.app",
        json!({"family": "app", "revision": 1, "arn": arn("ecs", "task-definition/app:1"), "region": R,
               "task_role_arn": run_arn(), "network_mode": mode, "requires_compatibilities": ["EC2"],
               "container_definitions": "[]"}),
    )
}

fn service(network: Value) -> Value {
    res(
        "aws_ecs_service.app",
        json!({"name": "app", "cluster": "main", "arn": arn("ecs", "service/main/app"), "region": R,
               "task_definition": "app:1", "launch_type": "FARGATE", "capacity_provider_strategy": [],
               "deployment_controller": [], "load_balancer": [], "network_configuration": network}),
    )
}

fn template() -> Value {
    res(
        "aws_launch_template.t",
        json!({"id": "lt", "name": "t", "latest_version": 1, "default_version": 1, "region": R,
               "arn": arn("ec2", "launch-template/lt"), "iam_instance_profile": [{"name": "run"}],
               "vpc_security_group_ids": ["web"], "security_group_names": [], "network_interfaces": []}),
    )
}

fn profile() -> Value {
    res(
        "aws_iam_instance_profile.run",
        json!({"name": "run", "role": "run", "arn": format!("arn:aws:iam::{A}:instance-profile/run")}),
    )
}

fn group() -> Value {
    res(
        "aws_autoscaling_group.g",
        json!({"name": "g", "region": R, "arn": arn("autoscaling", "autoScalingGroup:1:autoScalingGroupName/g"),
               "launch_template": [{"id": "lt", "version": "$Latest"}], "vpc_zone_identifier": ["open"]}),
    )
}

/// Of a kind: its declaration, what stands beside it, itself with a network that the state gives in full, and by which
/// paths its subnets and its groups are given.
struct Kind {
    name: &'static str,
    beside: Vec<Value>,
    own: Value,
    subnets: &'static str,
    groups: &'static str,
}

fn of_aws() -> Vec<Kind> {
    let run = run_arn();
    let within = json!([{"subnets": ["open"], "security_groups": ["web"]}]);
    let express = json!({"service_name": "x", "cluster": "main", "region": R, "primary_container": [],
        "service_arn": arn("ecs", "service/main/x"), "task_role_arn": run, "network_configuration": within});
    let build = json!({"name": "x", "region": R, "arn": arn("codebuild", "project/x"), "service_role": run,
        "environment": [{"fleet": [], "docker_server": []}], "vpc_config": [{"subnets": ["open"], "security_group_ids": ["web"], "vpc_id": "own"}]});
    let connection = json!({"name": "link", "region": R, "arn": arn("glue", "connection/link"),
        "physical_connection_requirements": [{"subnet_id": "open", "security_group_id_list": ["web"]}]});
    let glue = json!({"name": "x", "region": R, "arn": arn("glue", "job/x"), "role_arn": run, "connections": ["link"]});
    vec![
        Kind {
            name: "EcsServiceApp",
            beside: vec![role(), definition(json!("awsvpc"))],
            own: service(within),
            subnets: "network_configuration.subnets",
            groups: "network_configuration.security_groups",
        },
        Kind {
            name: "EcsExpressGatewayServiceX",
            beside: vec![role()],
            own: res("aws_ecs_express_gateway_service.x", express),
            subnets: "network_configuration.subnets",
            groups: "network_configuration.security_groups",
        },
        Kind {
            name: "AutoscalingGroupG",
            beside: vec![role(), profile(), template()],
            own: group(),
            subnets: "vpc_zone_identifier",
            groups: "",
        },
        Kind {
            name: "CodebuildProjectX",
            beside: vec![role()],
            own: res("aws_codebuild_project.x", build),
            subnets: "vpc_config.subnets",
            groups: "vpc_config.security_group_ids",
        },
        Kind {
            name: "GlueJobX",
            beside: vec![role(), res("aws_glue_connection.link", connection.clone())],
            own: res("aws_glue_job.x", glue),
            subnets: "",
            groups: "",
        },
    ]
}

fn state_of(kind: &Kind, own: Value) -> Vec<Value> {
    [vpc(), kind.beside.clone(), vec![own]].concat()
}

const EVERY_SUBNET: &str = "Internet SubnetOpen SubnetShut VpcOwn";

#[test]
fn what_the_state_gives_is_written_as_it_is() {
    for kind in of_aws() {
        let out = import(state_of(&kind, kind.own.clone()));
        assert_eq!(out.attaches(kind.name), "SubnetOpen", "{}", out.out);
        let guards = match kind.name {
            // ECS makes a load balancer for it.
            "EcsExpressGatewayServiceX" => "SecurityGroupWeb UnknownRules",
            _ => "SecurityGroupWeb",
        };
        assert_eq!(out.guards(kind.name), guards, "{}", out.out);
    }
}

/// The attribute that names the subnets, in each form that does not say which they are.
#[test]
fn a_subnet_that_the_state_does_not_settle_may_be_any_of_the_vpc_and_public() {
    for kind in of_aws().into_iter().filter(|k| !k.subnets.is_empty()) {
        let address = kind.own["address"].as_str().unwrap().to_string();
        for (form, value) in [
            ("null", Some(Value::Null)),
            ("absent", None),
            ("empty", Some(json!([]))),
            ("partial", Some(json!([null]))),
            ("not held", Some(json!(["gone"]))),
        ] {
            let out = import(state_of(&kind, put(&kind.own, kind.subnets, value)));
            // The group tells the VPC.
            assert_eq!(out.attaches(kind.name), EVERY_SUBNET, "{form}: {}", out.out);
            assert!(out.guards(kind.name).contains("SecurityGroupWeb"), "{form}");
            out.noted(&address, "an override of its attaches narrows it");
        }
        // One that the state holds stays beside one that it does not.
        let both = put(&kind.own, kind.subnets, Some(json!(["open", "gone"])));
        assert_eq!(
            import(state_of(&kind, both)).attaches(kind.name),
            EVERY_SUBNET
        );
    }
}

/// The attribute that names the groups. An empty list is the default group of the VPC where the kind says so.
#[test]
fn a_group_that_the_state_does_not_settle_lets_in_whoever_gets_there() {
    for kind in of_aws().into_iter().filter(|k| !k.groups.is_empty()) {
        let address = kind.own["address"].as_str().unwrap().to_string();
        for (form, value) in [
            ("null", Some(Value::Null)),
            ("absent", None),
            ("partial", Some(json!(["web", null]))),
            ("not held", Some(json!(["web", "gone"]))),
        ] {
            let out = import(state_of(&kind, put(&kind.own, kind.groups, value)));
            let guards = out.guards(kind.name);
            assert!(guards.contains("UnknownRules"), "{form}: {}", out.out);
            assert_eq!(out.attaches(kind.name), "SubnetOpen", "{form}");
            out.noted(&address, "an override of its guardedBy narrows it");
        }
    }
    let ecs = &of_aws()[0];
    let none = put(&ecs.own, ecs.groups, Some(json!([])));
    let out = import(state_of(ecs, none));
    assert_eq!(out.guards(ecs.name), "SecurityGroupDefault");
}

/// The whole block of the network, null or absent, and where it is empty.
#[test]
fn a_block_that_the_state_does_not_give_is_not_none() {
    for kind in of_aws() {
        let Some((block, _)) = kind.subnets.split_once('.') else {
            continue;
        };
        for value in [Some(Value::Null), None] {
            let out = import(state_of(&kind, put(&kind.own, block, value)));
            assert!(out.attaches(kind.name).contains("Internet"), "{}", out.out);
            assert!(
                out.guards(kind.name).contains("UnknownRules"),
                "{}",
                out.out
            );
        }
        let out = import(state_of(&kind, put(&kind.own, block, Some(json!([])))));
        let (attaches, guards) = (out.attaches(kind.name), out.guards(kind.name));
        if kind.name == "CodebuildProjectX" {
            // Outside every VPC: it gets out, and nobody gets in.
            assert_eq!((&attaches[..], &guards[..]), ("Internet", "NoConnection"));
            assert!(out.line("NoConnection").contains("no connection is let in"));
        } else {
            assert!(attaches.contains("Internet"), "{}", out.out);
            assert!(guards.contains("UnknownRules"), "{}", out.out);
        }
    }
}

#[test]
fn a_glue_job_is_where_its_connections_are() {
    let kind = of_aws().pop().unwrap();
    let with = |r: Value| import(state_of(&kind, r));
    for none in [json!(null), json!([])] {
        let out = with(put(&kind.own, "connections", Some(none)));
        assert_eq!(out.attaches(kind.name), "Internet");
        assert_eq!(out.guards(kind.name), "NoConnection");
    }
    for unknown in [None, Some(json!([null])), Some(json!(["gone"]))] {
        let out = with(put(&kind.own, "connections", unknown));
        assert_eq!(
            out.attaches(kind.name),
            "Internet SubnetFar SubnetOpen SubnetShut VpcFar VpcOwn"
        );
        out.noted("aws_glue_job.x", "does not settle the network");
    }
}

#[test]
fn a_task_without_a_network_of_its_own_is_on_its_hosts() {
    let provider = res(
        "aws_ecs_capacity_provider.cp",
        json!({"name": "cp", "region": R, "arn": arn("ecs", "capacity-provider/cp"),
               "auto_scaling_group_provider": [{"auto_scaling_group_arn":
                   arn("autoscaling", "autoScalingGroup:1:autoScalingGroupName/g")}]}),
    );
    let on_hosts = put(
        &put(&service(json!([])), "launch_type", Some(Value::Null)),
        "capacity_provider_strategy",
        Some(json!([{"capacity_provider": "cp"}])),
    );
    let base = |mode: Value, more: Vec<Value>| {
        let own = vec![role(), profile(), definition(mode), on_hosts.clone()];
        import([vpc(), own, more].concat())
    };
    // "If no network mode is specified, the default is bridge."
    for mode in [json!("bridge"), json!("host"), Value::Null] {
        let out = base(mode, vec![provider.clone(), template(), group()]);
        assert_eq!(out.attaches("EcsServiceApp"), "SubnetOpen", "{}", out.out);
        assert_eq!(out.guards("EcsServiceApp"), "SecurityGroupWeb");
    }
    // Hosts that the state does not show, and a task with an interface that nobody configures.
    let out = base(json!("bridge"), vec![]);
    assert!(out.attaches("EcsServiceApp").contains("Internet"));
    assert!(out.guards("EcsServiceApp").contains("UnknownRules"));
    let out = base(json!("awsvpc"), vec![provider, template(), group()]);
    assert!(out.attaches("EcsServiceApp").contains("Internet"));
    // A definition that no service names says nothing of where it runs.
    let out = import([vpc(), vec![role(), definition(json!("awsvpc"))]].concat());
    assert!(out.attaches("EcsTaskDefinitionApp").contains("Internet"));
    out.noted(
        "aws_ecs_task_definition.app",
        "no service of the state runs it",
    );
}

/// The `attaches` of `name`, with its marks.
fn marks(found: &Import, name: &str) -> String {
    let front = format!("const {name}: ");
    let line = found.marked.lines().find(|l| l.starts_with(&front));
    let (_, list) = line.unwrap().split_once(" attaches: [").unwrap();
    list.split(']').next().unwrap().to_string()
}

#[test]
fn a_task_is_surely_on_what_all_of_its_hosts_are_on() {
    let provider = |name: &str| {
        let group = arn(
            "autoscaling",
            &format!("autoScalingGroup:1:autoScalingGroupName/{name}"),
        );
        res(
            &format!("aws_ecs_capacity_provider.{name}"),
            json!({"name": name, "region": R, "arn": arn("ecs", &format!("capacity-provider/{name}")),
                   "auto_scaling_group_provider": [{"auto_scaling_group_arn": group}]}),
        )
    };
    let hosts = |name: &str, subnets: Value| {
        let mut out = group();
        out["address"] = json!(format!("aws_autoscaling_group.{name}"));
        for (key, value) in [
            ("name", json!(name)),
            ("id", json!(name)),
            ("vpc_zone_identifier", subnets),
        ] {
            out["values"][key] = value;
        }
        out["values"]["arn"] = json!(arn(
            "autoscaling",
            &format!("autoScalingGroup:1:autoScalingGroupName/{name}")
        ));
        out["name"] = json!(name);
        out
    };
    let on = |providers: Value, more: Vec<Value>| {
        let task = put(&service(json!([])), "launch_type", Some(Value::Null));
        let task = put(&task, "capacity_provider_strategy", Some(providers));
        let own = vec![
            role(),
            profile(),
            template(),
            definition(json!("bridge")),
            task,
        ];
        import([vpc(), own, more].concat())
    };
    let one = json!([{"capacity_provider": "g"}]);
    let two = json!([{"capacity_provider": "g"}, {"capacity_provider": "h"}]);
    let g = || vec![provider("g"), hosts("g", json!(["open"]))];
    let app = "EcsServiceApp";
    let found = on(one.clone(), g());
    assert_eq!(marks(&found, app), "SubnetOpen");
    // So a flow of it goes as one of its hosts does.
    let flow = "const F: Flow = { label: \"f\", from: EcsServiceApp, to: SubnetShut }\n";
    let run = found.run("check", flow);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    let h = |subnets: Value| [g(), vec![provider("h"), hosts("h", subnets)]].concat();
    let found = on(two.clone(), h(json!(["open", "shut"])));
    assert_eq!(marks(&found, app), "SubnetOpen, uncertain(SubnetShut)");
    let found = on(two.clone(), h(json!(["shut"])));
    assert_eq!(
        marks(&found, app),
        "uncertain(SubnetOpen), uncertain(SubnetShut)"
    );
    // A host that the state does not show may be anywhere.
    let found = on(two, g());
    assert!(marks(&found, app).contains("uncertain(SubnetOpen)"));
    assert!(marks(&found, app).contains("uncertain(Internet)"));
    let run = found.run("check", flow);
    assert!(run.stdout.contains("error[NotAttached]"), "{}", run.stdout);
}

#[test]
fn a_network_that_the_state_does_not_prove_is_marked() {
    let network = |subnets: Value| json!([{"subnets": subnets, "security_groups": ["web"], "assign_public_ip": false}]);
    let of = |subnets: Value| {
        let own = vec![
            role(),
            definition(json!("awsvpc")),
            service(network(subnets)),
        ];
        import([vpc(), own].concat())
    };
    let app = "EcsServiceApp";
    assert_eq!(marks(&of(json!(["shut"])), app), "SubnetShut");
    let one = of(json!(["shut", "gone"]));
    assert_eq!(
        marks(&one, app),
        "SubnetShut, uncertain(VpcOwn), uncertain(SubnetOpen), uncertain(Internet)"
    );
    // A file from before the marks is out of date, and an override settles them.
    let marked = "uncertain(VpcOwn), uncertain(SubnetOpen), uncertain(Internet)";
    let old = one.marked.replace(marked, "VpcOwn, SubnetOpen, Internet");
    assert_ne!(old, one.marked);
    std::fs::write(one.dir.path().join("generated.infra"), old).unwrap();
    let run = one.run("drift", "");
    assert!(
        run.stdout.contains("[DriftMismatch]") || run.stderr.contains("[DriftMismatch]"),
        "{}{}",
        run.stdout,
        run.stderr
    );
    std::fs::write(one.dir.path().join("generated.infra"), &one.marked).unwrap();
    for on in ["SubnetShut", "SubnetShut, SubnetOpen"] {
        let run = one.run("drift", &format!("override {app} {{ attaches: [{on}] }}\n"));
        assert!(
            !format!("{}{}", run.stdout, run.stderr).contains("[Drift"),
            "{on}: {}{}",
            run.stdout,
            run.stderr
        );
    }
}

#[test]
fn a_group_is_where_its_template_and_its_subnets_are() {
    let card = |values: Value| {
        let cards = put(&template(), "network_interfaces", Some(json!([values])));
        put(&cards, "vpc_security_group_ids", Some(json!([])))
    };
    let with = |t: Vec<Value>| import([vpc(), vec![role(), profile(), group()], t].concat());
    let name = "AutoscalingGroupG";
    let made =
        json!({"security_groups": ["db"], "subnet_id": "shut", "network_interface_id": null});
    // "Amazon EC2 Auto Scaling ignores the subnets defined in the launch template".
    let out = with(vec![card(made)]);
    assert_eq!(out.attaches(name), "SubnetOpen");
    assert_eq!(out.guards(name), "SecurityGroupDb");
    // The template that the state does not hold, one of its versions, and groups by their names.
    let stale = put(&template(), "latest_version", Some(json!(2)));
    let old = put(
        &group(),
        "launch_template",
        Some(json!([{"id": "lt", "version": "1"}])),
    );
    let old = import([vpc(), vec![role(), profile(), old, stale]].concat());
    let named = put(&template(), "security_group_names", Some(json!(["web"])));
    for out in [with(vec![]), old, with(vec![named])] {
        assert_eq!(out.attaches(name), "SubnetOpen", "{}", out.out);
        assert_eq!(
            out.guards(name),
            "SecurityGroupDb SecurityGroupDefault SecurityGroupWeb UnknownRules"
        );
    }
}

#[test]
fn a_batch_job_may_run_in_an_environment_that_the_state_does_not_hold() {
    let container = json!({"image": "x", "jobRoleArn": run_arn()}).to_string();
    let job = res(
        "aws_batch_job_definition.x",
        json!({"name": "x", "region": R, "type": "container", "revision": 1, "eks_properties": [],
               "platform_capabilities": ["FARGATE"], "container_properties": container,
               "arn": arn("batch", "job-definition/x:1")}),
    );
    let environment = res(
        "aws_batch_compute_environment.e",
        json!({"name": "e", "region": R, "arn": arn("batch", "compute-environment/e"),
               "compute_resources": [{"type": "FARGATE", "subnets": ["shut"], "security_group_ids": ["db"]}]}),
    );
    let out = import([vpc(), vec![role(), job, environment]].concat());
    let name = "BatchJobDefinitionX";
    assert!(out.attaches(name).contains("Internet"), "{}", out.out);
    assert!(out.guards(name).contains("SecurityGroupDb"));
    assert!(out.guards(name).contains("UnknownRules"));
    // The one it runs in is what an override says.
    let run = out.run(
        "drift",
        &format!("override {name} {{ attaches: [SubnetShut], guardedBy: [SecurityGroupDb] }}\nresistsCompromise({name}, 1)\n"),
    );
    assert_eq!(run.code, 0, "{}", run.stdout);
}

fn eks() -> (Value, Value) {
    let vpc_config = json!({"subnet_ids": ["shut"], "security_group_ids": ["db"], "vpc_id": "own",
        "cluster_security_group_id": "default-own", "endpoint_public_access": false, "public_access_cidrs": []});
    let cluster = json!({"name": "c", "region": R, "arn": arn("eks", "cluster/c"), "compute_config": [],
        "access_config": [], "vpc_config": [vpc_config]});
    let nodes = json!({"cluster_name": "c", "node_group_name": "n", "region": R, "node_role_arn": run_arn(),
        "arn": arn("eks", "nodegroup/c/n/1"), "subnet_ids": ["open"], "launch_template": [], "remote_access": []});
    (
        res("aws_eks_cluster.c", cluster),
        res("aws_eks_node_group.n", nodes),
    )
}

#[test]
fn a_cluster_is_its_endpoint_its_control_plane_and_its_nodes() {
    let with = |c: Value, n: Value| import([vpc(), vec![role(), c, n]].concat());
    let (c, n) = eks();
    let (cluster, nodes) = ("EksClusterC", "EksNodeGroupN");
    let out = with(c.clone(), n.clone());
    assert_eq!(
        out.attaches(cluster),
        "SubnetOpen SubnetShut",
        "{}",
        out.out
    );
    assert_eq!(out.guards(cluster), "SecurityGroupDb SecurityGroupDefault");
    assert_eq!(out.attaches(nodes), "SubnetOpen");
    assert_eq!(out.guards(nodes), "SecurityGroupDefault");
    for owner in ["aws_eks_cluster.c", "aws_eks_node_group.n"] {
        out.noted(owner, "in the cluster and not in the state");
    }
    // The public endpoint, by the ranges that it lets in.
    let public = put(&c, "vpc_config.endpoint_public_access", Some(json!(true)));
    let some = put(
        &public,
        "vpc_config.public_access_cidrs",
        Some(json!(["203.0.113.0/24"])),
    );
    let out = with(some, n.clone());
    assert_eq!(out.attaches(cluster), "Internet SubnetOpen SubnetShut");
    assert!(out
        .line("EksClusterCPublicEndpoint")
        .contains("allows: [External203_0_113_0_24]"));
    for (path, value) in [
        ("vpc_config.public_access_cidrs", Some(json!([]))),
        ("vpc_config.public_access_cidrs", None),
        ("vpc_config.endpoint_public_access", Some(Value::Null)),
        ("vpc_config.endpoint_public_access", None),
    ] {
        let out = with(put(&public, path, value), n.clone());
        assert!(out.attaches(cluster).contains("Internet"), "{path}");
        assert!(out.guards(cluster).contains("UnknownRules"), "{path}");
    }
    // SSH: "opened to the internet" with a key and no group.
    for (access, field) in [
        (
            json!([{"ec2_ssh_key": "k", "source_security_group_ids": []}]),
            "allowsAll: true",
        ),
        (
            json!([{"ec2_ssh_key": "k", "source_security_group_ids": ["web"]}]),
            "allows: [SecurityGroupWeb]",
        ),
    ] {
        let out = with(c.clone(), put(&n, "remote_access", Some(access)));
        assert!(
            out.line("EksNodeGroupNRemoteAccess").contains(field),
            "{}",
            out.out
        );
    }
    let out = with(c.clone(), put(&n, "remote_access", Some(Value::Null)));
    assert!(out.guards(nodes).contains("UnknownRules"));
    // Nodes that EKS makes itself, whose subnets are in the cluster.
    let auto = json!([{"enabled": true, "node_role_arn": run_arn(), "node_pools": ["system"]}]);
    let out = with(put(&c, "compute_config", Some(auto)), n.clone());
    assert_eq!(out.attaches(cluster), EVERY_SUBNET);
    out.noted("aws_eks_cluster.c", "Auto Mode makes nodes of it");
    // The group of a cluster that the state does not hold may be one that it holds.
    let out = import([vpc(), vec![role(), n]].concat());
    assert_eq!(
        out.guards(nodes),
        "SecurityGroupDb SecurityGroupDefault SecurityGroupWeb UnknownRules"
    );
}

/// A subnet has the main route table of its VPC where it has none of its own, and the state may not say which.
#[test]
fn a_subnet_without_its_route_table_may_be_public() {
    let kind = &of_aws()[0];
    let own = put(&kind.own, kind.subnets, Some(json!(["shut"])));
    let mut state = state_of(kind, own);
    assert_eq!(import(state.clone()).attaches(kind.name), "SubnetShut");
    state.retain(|r| r["address"] != "aws_route_table_association.shut");
    let out = import(state);
    assert_eq!(out.attaches(kind.name), "Internet SubnetShut");
    out.noted(
        "aws_ecs_service.app",
        "does not show whether aws_subnet.shut has a route to an internet gateway",
    );
}

/// A rule that lets in a private range lets in what may have an address there, and nothing of another VPC.
#[test]
fn a_private_range_lets_in_what_may_be_in_a_subnet_that_the_state_does_not_hold() {
    let kind = &of_aws()[0];
    let gone = |g: &str| {
        let own = put(&kind.own, kind.subnets, Some(json!(["gone"])));
        put(&own, kind.groups, Some(json!([g])))
    };
    let db = |out: &Import| out.list("SecurityGroupDb", "allows").join(" ");
    let out = import(state_of(kind, gone("web")));
    assert!(db(&out).contains("EcsServiceApp"), "{}", out.out);
    let out = import(state_of(kind, gone("far-group")));
    assert!(!db(&out).contains("EcsServiceApp"), "{}", out.out);
    let out = import(state_of(kind, kind.own.clone()));
    assert!(!db(&out).contains("EcsServiceApp"), "{}", out.out);
}

/// Decision 1, the scene of `prototype/permissions/compute/availability.py`: a service in a public subnet behind a
/// group that lets in every address is a foothold, and what it may connect to is one step further.
#[test]
fn a_service_in_a_public_subnet_is_a_foothold() {
    let kind = &of_aws()[0];
    let store = res(
        "aws_instance.db",
        json!({"id": "i-db", "arn": arn("ec2", "instance/i-db"), "subnet_id": "shut", "region": R,
               "vpc_security_group_ids": ["db"], "availability_zone": "ap-northeast-1a"}),
    );
    let mut state = state_of(kind, kind.own.clone());
    state.push(store.clone());
    let out = import(state);
    assert_eq!(out.verdict("EcsServiceApp", 0), "unmet");
    assert_eq!(out.verdict("InstanceDb", 0), "met");
    assert_eq!(out.verdict("InstanceDb", 1), "unmet");
    // In the private subnet nobody gets to it, nor by it to the store.
    let shut = put(&kind.own, kind.subnets, Some(json!(["shut"])));
    let mut state = state_of(kind, shut);
    state.push(store);
    let out = import(state);
    assert!(!out.verdict("EcsServiceApp", 1).starts_with("unmet"));
    assert!(!out.verdict("InstanceDb", 1).starts_with("unmet"));
}

#[test]
fn what_a_balancer_sends_to_a_service_is_a_note() {
    let kind = &of_aws()[0];
    let target = arn("elasticloadbalancing", "targetgroup/t/1");
    let sends =
        json!([{"target_group_arn": target, "container_name": "app", "container_port": 80}]);
    let mut state = state_of(kind, put(&kind.own, "load_balancer", Some(sends)));
    let out = import(state.clone());
    out.noted("aws_ecs_service.app", "through a load balancer");
    state.push(res(
        "aws_lb_target_group.t",
        json!({"name": "t", "arn": target, "vpc_id": "own", "region": R}),
    ));
    let out = import(state);
    out.noted(
        "aws_ecs_service.app",
        "it serves aws_lb_target_group.t; whoever",
    );
}

// ---- Google Cloud ------------------------------------------------------------------------------------------

fn network() -> Vec<Value> {
    let net = format!("projects/{P}/global/networks/main");
    let mut out = vec![res(
        "google_compute_network.main",
        json!({"id": net, "self_link": net, "name": "main", "project": P, "delete_default_routes_on_create": false}),
    )];
    for (name, cidr) in [("apps", "10.0.0.0/24"), ("jobs", "10.0.1.0/24")] {
        let own = subnetwork(name);
        out.push(res(
            &format!("google_compute_subnetwork.{name}"),
            json!({"id": own, "self_link": own, "name": name, "project": P, "region": L, "network": net,
                   "ip_cidr_range": cidr, "purpose": null}),
        ));
    }
    for (name, sources, from_tags, to) in [
        ("web", json!(["0.0.0.0/0"]), json!([]), json!(["web"])),
        ("db", json!([]), json!(["web"]), json!(["db"])),
    ] {
        out.push(res(
            &format!("google_compute_firewall.{name}"),
            json!({"name": name, "project": P, "network": net, "direction": "INGRESS", "deny": [],
                   "allow": [{"protocol": "tcp"}], "source_ranges": sources, "source_tags": from_tags,
                   "target_tags": to}),
        ));
    }
    let email = format!("run@{P}.iam.gserviceaccount.com");
    out.push(res(
        "google_service_account.run",
        json!({"account_id": "run", "project": P, "email": email}),
    ));
    out
}

fn subnetwork(name: &str) -> String {
    format!("projects/{P}/regions/{L}/subnetworks/{name}")
}

fn account() -> String {
    format!("run@{P}.iam.gserviceaccount.com")
}

fn machines() -> Value {
    res(
        "google_compute_instance_template.t",
        json!({"name": "t", "project": P, "id": format!("projects/{P}/global/instanceTemplates/t"), "tags": ["web"],
               "service_account": [{"email": account()}],
               "network_interface": [{"network": null, "subnetwork": subnetwork("apps"),
                                      "access_config": [{"nat_ip": ""}], "ipv6_access_config": []}]}),
    )
}

fn google(t: Vec<Value>) -> Import {
    let manager = res(
        "google_compute_region_instance_group_manager.g",
        json!({"name": "g", "project": P, "region": L, "update_policy": [{"type": "PROACTIVE"}],
               "stateful_external_ip": [], "version": [{"instance_template": format!("projects/{P}/global/instanceTemplates/t")}]}),
    );
    import([network(), vec![manager], t].concat())
}

#[test]
fn a_managed_group_is_where_its_template_is() {
    let name = "RegionInstanceGroupManagerG";
    let out = google(vec![machines()]);
    assert_eq!(out.attaches(name), "Internet SubnetworkApps", "{}", out.out);
    assert_eq!(out.guards(name), "FirewallWeb");
    // Its tag lets it in elsewhere, as that of an instance does.
    assert_eq!(out.list("FirewallDb", "allows"), [name]);
    assert_eq!(out.verdict(name, 0), "unmet");
    let none = put(
        &machines(),
        "network_interface.access_config",
        Some(json!([])),
    );
    assert_eq!(google(vec![none.clone()]).attaches(name), "SubnetworkApps");
    // No tag is null, and no rule lets it in.
    let out = google(vec![put(&none, "tags", Some(Value::Null))]);
    assert_eq!(out.guards(name), "NetworkMainImpliedDeny");
    // Without a template, an interface, its network or its tags the state does not say.
    for (path, value) in [
        ("network_interface", Some(Value::Null)),
        ("network_interface", Some(json!([]))),
        ("network_interface", None),
        ("network_interface.subnetwork", Some(Value::Null)),
        ("network_interface.subnetwork", None),
        (
            "network_interface.subnetwork",
            Some(json!(subnetwork("gone"))),
        ),
        ("network_interface.access_config", Some(Value::Null)),
        ("network_interface.access_config", None),
    ] {
        let out = google(vec![put(&machines(), path, value)]);
        assert!(
            out.attaches(name).contains("Internet"),
            "{path}: {}",
            out.out
        );
        assert!(!out.guards(name).is_empty(), "{path}");
        out.noted(
            "google_compute_region_instance_group_manager.g",
            "narrows it",
        );
    }
    let out = google(vec![put(&machines(), "tags", None)]);
    assert_eq!(out.guards(name), "FirewallDb FirewallWeb UnknownRules");
    let out = google(vec![]);
    assert_eq!(
        out.attaches(name),
        "Internet NetworkMain SubnetworkApps SubnetworkJobs"
    );
    assert!(out.guards(name).contains("UnknownRules"));
}

#[test]
fn nothing_connects_to_a_job_and_its_tags_let_it_in() {
    let job = |access: Option<Value>| {
        let mut inner = json!({"service_account": account(), "containers": []});
        if let Some(access) = access {
            inner["vpc_access"] = access;
        }
        let job = res(
            "google_cloud_run_v2_job.j",
            json!({"name": "j", "project": P, "location": L, "template": [{"template": [inner]}]}),
        );
        import([network(), vec![job]].concat())
    };
    let name = "CloudRunV2JobJ";
    let direct = |egress: Value| {
        job(Some(
            json!([{"egress": egress, "connector": null, "network_interfaces": [
            {"network": null, "subnetwork": subnetwork("jobs"), "tags": ["web"]}]}]),
        ))
    };
    for (out, attaches) in [
        (job(Some(json!([]))), "Internet"),
        (direct(json!("ALL_TRAFFIC")), "SubnetworkJobs"),
        (
            direct(json!("PRIVATE_RANGES_ONLY")),
            "Internet SubnetworkJobs",
        ),
        (direct(Value::Null), "Internet SubnetworkJobs"),
        (
            job(None),
            "Internet NetworkMain SubnetworkApps SubnetworkJobs",
        ),
        (
            job(Some(Value::Null)),
            "Internet NetworkMain SubnetworkApps SubnetworkJobs",
        ),
    ] {
        assert_eq!(out.attaches(name), attaches, "{}", out.out);
        assert_eq!(out.guards(name), "NoConnection");
        let lets_in = attaches.contains("SubnetworkJobs");
        assert_eq!(!out.list("FirewallDb", "allows").is_empty(), lets_in);
    }
}

fn gke() -> Value {
    res(
        "google_container_cluster.c",
        json!({"name": "c", "project": P, "location": L, "id": format!("projects/{P}/locations/{L}/clusters/c"),
               "network": "main", "subnetwork": subnetwork("apps"), "node_pool": [], "cluster_autoscaling": [],
               "workload_identity_config": [],
               "node_config": [{"service_account": account(), "tags": ["db"]}],
               "private_cluster_config": [{"enable_private_nodes": true, "enable_private_endpoint": true}],
               "master_authorized_networks_config": [{"cidr_blocks": [{"cidr_block": "203.0.113.0/24"}],
                   "gcp_public_cidrs_access_enabled": false, "private_endpoint_enforcement_enabled": false}],
               "control_plane_endpoints_config": []}),
    )
}

#[test]
fn a_gke_cluster_is_as_open_as_its_endpoints() {
    let name = "ContainerClusterC";
    let with = |r: Value| import([network(), vec![r]].concat());
    let out = with(gke());
    assert_eq!(out.attaches(name), "SubnetworkApps", "{}", out.out);
    let public = "private_cluster_config.enable_private_endpoint";
    let out = with(put(&gke(), public, Some(json!(false))));
    assert_eq!(out.attaches(name), "Internet SubnetworkApps");
    let guards = out.guards(name);
    assert!(guards.contains("ContainerClusterCControlPlane"), "{guards}");
    assert_eq!(out.verdict(name, 0), "met");
    assert_eq!(out.verdict(name, 1), "unmet");
    let open = put(&gke(), public, Some(json!(false)));
    for (path, value) in [
        ("master_authorized_networks_config", Some(json!([]))),
        ("master_authorized_networks_config", None),
        (
            "master_authorized_networks_config.cidr_blocks",
            Some(Value::Null),
        ),
        (
            "master_authorized_networks_config.gcp_public_cidrs_access_enabled",
            Some(Value::Null),
        ),
        ("control_plane_endpoints_config", Some(Value::Null)),
        ("private_cluster_config", Some(json!([]))),
        ("private_cluster_config", None),
    ] {
        let mut r = put(&open, path, value);
        if path == "private_cluster_config" {
            r = put(&r, "master_authorized_networks_config", Some(json!([])));
        }
        let out = with(r);
        assert!(
            out.guards(name).contains("UnknownRules"),
            "{path}: {}",
            out.out
        );
        assert_eq!(out.verdict(name, 0), "unmet", "{path}");
    }
}

#[test]
fn a_node_pool_is_public_where_the_state_does_not_say_that_it_is_not() {
    let name = "ContainerNodePoolN";
    let with = |net: Value| {
        let pool = json!({"name": "n", "project": P, "location": L, "network_config": net,
            "cluster": format!("projects/{P}/locations/{L}/clusters/c"),
            "node_config": [{"service_account": account(), "tags": ["db"]}]});
        import(
            [
                network(),
                vec![gke(), res("google_container_node_pool.n", pool)],
            ]
            .concat(),
        )
    };
    let config = |private: Value| json!([{"subnetwork": subnetwork("jobs"), "enable_private_nodes": private}]);
    assert_eq!(with(json!([])).attaches(name), "SubnetworkApps");
    assert_eq!(with(config(json!(true))).attaches(name), "SubnetworkJobs");
    assert_eq!(
        with(config(json!(false))).attaches(name),
        "Internet SubnetworkJobs"
    );
    // The provider writes what the API gives: null is not that it is as its cluster.
    assert_eq!(
        with(config(Value::Null)).attaches(name),
        "Internet SubnetworkJobs"
    );
    assert!(with(Value::Null).attaches(name).contains("Internet"));
}

#[test]
fn a_composer_environment_is_its_nodes_and_its_web_server() {
    let name = "ComposerEnvironmentE";
    let with = |version: &str, node: Value, more: Value| {
        let mut config = json!({"node_config": [node], "software_config": [{"image_version": version}],
            "private_environment_config": [{"enable_private_endpoint": true}],
            "web_server_network_access_control": [{"allowed_ip_range": [{"value": "203.0.113.0/24"}]}]});
        for (k, v) in more.as_object().unwrap() {
            config[k] = v.clone();
        }
        let r = json!({"name": "e", "project": P, "region": L, "config": [config]});
        import([network(), vec![res("google_composer_environment.e", r)]].concat())
    };
    let node = |subnetwork: Value| {
        json!({"service_account": account(), "network": null, "subnetwork": subnetwork, "tags": null,
               "composer_network_attachment": null})
    };
    let two = "composer-2.9.7-airflow-2.9.3";
    let three = "composer-3-airflow-2.9.3-build.7";
    let apps = json!(subnetwork("apps"));
    let out = with(two, node(apps.clone()), json!({}));
    assert_eq!(out.attaches(name), "Internet SubnetworkApps", "{}", out.out);
    assert_eq!(out.verdict(name, 0), "met");
    let out = with(
        two,
        node(apps),
        json!({"web_server_network_access_control": []}),
    );
    assert_eq!(out.verdict(name, 0), "unmet");
    // The third generation runs in a network of Google's, where the state names none.
    let private = json!({"enable_private_environment": true});
    let out = with(three, node(Value::Null), private.clone());
    assert_eq!(out.attaches(name), "Internet");
    out.noted("google_composer_environment.e", "no network of yours");
    // The state leaves it out: that is not that there is none.
    let mut unsaid = node(Value::Null);
    unsaid.as_object_mut().unwrap().remove("subnetwork");
    let out = with(three, unsaid, private);
    assert!(out.attaches(name).contains("NetworkMain"), "{}", out.out);
}

// ---- drift -------------------------------------------------------------------------------------------------

/// What `drift` says where an `override` gives `name` this list.
fn overridden(out: &Import, name: &str, field: &str, list: &[&str]) -> bool {
    let mut more = "const Hand: Firewall = { label: \"by hand\" }\n".to_string();
    if !out.out.contains("const Internet: ") {
        more += "const Internet: Network = { label: \"the Internet\" }\n";
    }
    let text = format!(
        "{more}override {name} {{ {field}: [{}] }}\nresistsCompromise({name}, 1).from(Internet)\n",
        list.join(", ")
    );
    let run = out.run("drift", &text);
    let said = run.code == 1 && run.stdout.contains(&format!("{field}: model"));
    assert!(run.code == 0 || said, "{text}{}{}", run.stdout, run.stderr);
    said
}

#[test]
fn an_override_may_leave_out_a_network_that_is_assumed_and_none_that_is_proved() {
    let kind = &of_aws()[0];
    let own = put(&kind.own, kind.subnets, Some(json!(["open", "gone"])));
    let out = import(state_of(kind, own));
    let differs = |list: &[&str]| overridden(&out, kind.name, "attaches", list);
    assert!(!differs(&[
        "VpcOwn",
        "SubnetOpen",
        "SubnetShut",
        "Internet"
    ]));
    assert!(!differs(&["SubnetOpen"]));
    assert!(!differs(&["SubnetOpen", "SubnetShut"]));
    assert!(
        differs(&["SubnetShut", "Internet"]),
        "the proved one is gone"
    );
    assert!(
        differs(&["SubnetOpen", "SubnetFar"]),
        "one that it is not in"
    );
    // All of them assumed: some are to stay.
    let own = put(&kind.own, kind.subnets, None);
    let out = import(state_of(kind, own));
    let differs = |list: &[&str]| overridden(&out, kind.name, "attaches", list);
    assert!(!differs(&["SubnetShut"]));
    assert!(differs(&[]));
    // What the state proves is compared whole.
    let out = import(state_of(kind, kind.own.clone()));
    let differs = |list: &[&str]| overridden(&out, kind.name, "attaches", list);
    assert!(!differs(&["SubnetOpen"]));
    assert!(differs(&["SubnetShut"]));
    assert!(differs(&["SubnetOpen", "SubnetShut"]));
}

#[test]
fn an_override_may_leave_out_a_guard_that_is_assumed_and_none_that_is_proved() {
    let kind = &of_aws()[0];
    let with = |groups: Value| import(state_of(kind, put(&kind.own, kind.groups, Some(groups))));
    // A group whose rules the state does not hold may let in anybody, or whomever a firewall by hand lets in.
    let out = with(json!(["web", "gone"]));
    let differs = |list: &[&str]| overridden(&out, kind.name, "guardedBy", list);
    assert!(!differs(&["SecurityGroupWeb", "UnknownRules"]));
    assert!(!differs(&["SecurityGroupWeb"]));
    assert!(!differs(&["SecurityGroupWeb", "Hand"]));
    assert!(differs(&["Hand"]), "the proved one is gone");
    assert!(differs(&[]));
    let out = with(json!(["web"]));
    let differs = |list: &[&str]| overridden(&out, kind.name, "guardedBy", list);
    assert!(!differs(&["SecurityGroupWeb"]));
    assert!(differs(&["SecurityGroupWeb", "Hand"]));
    assert!(differs(&["SecurityGroupDb"]));
    assert!(differs(&[]));
}

/// The door of a cluster has the ranges in its label, so another range is a difference.
#[test]
fn a_range_of_an_endpoint_that_changes_is_a_difference() {
    let (c, n) = eks();
    let with = |cidr: &str| {
        let c = put(&c, "vpc_config.endpoint_public_access", Some(json!(true)));
        let c = put(&c, "vpc_config.public_access_cidrs", Some(json!([cidr])));
        import([vpc(), vec![role(), c, n.clone()]].concat())
    };
    let (old, new) = (with("203.0.113.0/24"), with("198.51.100.0/24"));
    std::fs::write(&old.state, std::fs::read_to_string(&new.state).unwrap()).unwrap();
    let run = old.run(
        "drift",
        "resistsCompromise(EksClusterC, 1).from(Internet)\n",
    );
    assert_eq!(run.code, 1);
    assert!(run.stdout.contains("guardedBy: model"), "{}", run.stdout);
}

// ---- one form at a time -------------------------------------------------------------------------------------

/// Takes `address` out of the state and puts `with` in its place.
fn swap(state: &[Value], address: &str, with: Option<Value>) -> Vec<Value> {
    let mut out: Vec<Value> = state
        .iter()
        .filter(|r| r["address"] != address)
        .cloned()
        .collect();
    assert_eq!(out.len() + 1, state.len(), "{address}");
    out.extend(with);
    out
}

fn found(state: &[Value], address: &str) -> Value {
    let mut all = state.iter();
    all.find(|r| r["address"] == address).unwrap().clone()
}

/// An association that names a table the state does not hold says nothing of its routes.
#[test]
fn a_route_table_that_the_state_does_not_hold_may_be_public() {
    let kind = &of_aws()[0];
    let own = put(&kind.own, kind.subnets, Some(json!(["shut"])));
    let state = swap(&state_of(kind, own), "aws_route_table.shut", None);
    assert_eq!(import(state).attaches(kind.name), "Internet SubnetShut");
}

/// A private range that is no part of the VPC of the rule: who may be in a network that the state does not hold has
/// an address there, and who is in another VPC of the state has none.
#[test]
fn a_range_of_no_network_of_the_state_lets_in_what_may_be_in_one_that_it_does_not_hold() {
    let kind = &of_aws()[0];
    let with = |range: &str, group: &str| {
        let own = put(&kind.own, kind.subnets, Some(json!(["gone"])));
        let own = put(&own, kind.groups, Some(json!([group])));
        let state = state_of(kind, own);
        let db = put(
            &found(&state, "aws_security_group.db"),
            "ingress.cidr_blocks",
            Some(json!([range])),
        );
        let out = import(swap(&state, "aws_security_group.db", Some(db)));
        let allows = out.list("SecurityGroupDb", "allows");
        allows.iter().any(|a| a == "EcsServiceApp")
    };
    assert!(with("172.16.0.0/16", "gone"));
    assert!(!with("172.16.0.0/16", "far-group"));
    // The build names a VPC that the state does not hold.
    let kind = &of_aws()[3];
    let block = json!([{"subnets": ["gone"], "security_group_ids": ["gone"], "vpc_id": "gone"}]);
    let state = state_of(kind, put(&kind.own, "vpc_config", Some(block)));
    let mut db = found(&state, "aws_security_group.db");
    db = put(&db, "ingress.cidr_blocks", Some(json!(["172.16.0.0/16"])));
    let out = import(swap(&state, "aws_security_group.db", Some(db)));
    let allows = out.list("SecurityGroupDb", "allows");
    assert!(allows.iter().any(|a| a == kind.name), "{}", out.out);
    // A subnet that the state holds has only what is in it.
    assert!(with("10.0.9.0/24", "web"));
    assert!(!with("10.0.1.0/24", "web"));
}

#[test]
fn a_template_that_does_not_settle_its_groups_lets_in_whoever_gets_there() {
    let kind = &of_aws()[2];
    let state = state_of(kind, kind.own.clone());
    let made = json!([{"security_groups": ["db"], "network_interface_id": "eni-1"}]);
    for (key, value) in [
        ("network_interfaces", Some(Value::Null)),
        ("network_interfaces", Some(made)),
        ("security_group_names", None),
    ] {
        let t = put(&template(), key, value);
        let out = import(swap(&state, "aws_launch_template.t", Some(t)));
        assert_eq!(out.attaches(kind.name), "SubnetOpen", "{key}");
        assert!(out.guards(kind.name).contains("UnknownRules"), "{key}");
    }
    // A configuration that the state does not hold.
    let own = put(&kind.own, "launch_template", Some(json!([])));
    let own = put(&own, "launch_configuration", Some(json!("gone")));
    let out = import(swap(&state, "aws_autoscaling_group.g", Some(own)));
    assert_eq!(out.attaches(kind.name), "SubnetOpen");
    assert!(out.guards(kind.name).contains("UnknownRules"));
}

/// A build in a VPC has no public address: whoever connects to it is inside, whatever its groups say.
#[test]
fn a_build_in_a_vpc_is_reached_from_inside() {
    let kind = &of_aws()[3];
    let own = put(&kind.own, kind.subnets, None);
    let own = put(&own, kind.groups, None);
    let out = import(state_of(kind, own));
    assert!(out.attaches(kind.name).contains("Internet"));
    let guards = out.guards(kind.name);
    assert!(guards.ends_with("UnknownRulesWithin"), "{guards}");
    let within = out.list("UnknownRulesWithin", "allows");
    assert!(within.iter().any(|a| a == "VpcOwn"), "{within:?}");
    assert!(!within.iter().any(|a| a == "Internet"), "{within:?}");
}

#[test]
fn a_batch_job_is_in_a_subnet_that_another_account_shares_with_an_environment() {
    let job = |on_eks: Value| {
        let container = json!({"image": "x", "jobRoleArn": run_arn()}).to_string();
        res(
            "aws_batch_job_definition.x",
            json!({"name": "x", "region": R, "type": "container", "revision": 1, "eks_properties": on_eks,
                   "platform_capabilities": ["FARGATE"], "container_properties": container,
                   "arn": arn("batch", "job-definition/x:1")}),
        )
    };
    let shared = res(
        "aws_subnet.shared",
        json!({"id": "shared", "vpc_id": "theirs", "cidr_block": "10.9.0.0/24", "region": R,
               "availability_zone": "ap-northeast-1a",
               "arn": format!("arn:aws:ec2:{R}:222222222222:subnet/shared")}),
    );
    let environment = res(
        "aws_batch_compute_environment.e",
        json!({"name": "e", "region": R, "arn": arn("batch", "compute-environment/e"),
               "compute_resources": [{"type": "FARGATE", "subnets": ["shared"], "security_group_ids": ["db"]}]}),
    );
    let theirs = res(
        "aws_vpc.theirs",
        json!({"id": "theirs", "arn": format!("arn:aws:ec2:{R}:222222222222:vpc/theirs"), "region": R,
               "cidr_block": "10.9.0.0/16"}),
    );
    let beside = vec![role(), theirs, shared, environment];
    let name = "BatchJobDefinitionX";
    let out = import([vpc(), beside.clone(), vec![job(json!([]))]].concat());
    assert!(out.attaches(name).contains("SubnetShared"), "{}", out.out);
    // It only may be the one.
    assert!(!overridden(&out, name, "attaches", &["SubnetOpen"]));
    assert!(!overridden(&out, name, "guardedBy", &["SecurityGroupWeb"]));
    let pods = json!([{"pod_properties": []}]);
    let out = import([vpc(), beside, vec![job(pods)]].concat());
    assert_eq!(
        out.attaches(name),
        "Internet SubnetFar SubnetOpen SubnetShut VpcFar VpcOwn"
    );
    out.noted(
        "aws_batch_job_definition.x",
        "its jobs run in an EKS cluster",
    );
}

#[test]
fn a_cluster_may_be_left_out_of_the_places_of_its_nodes() {
    let (c, n) = eks();
    let out = import([vpc(), vec![role(), c, n]].concat());
    let differs = |list: &[&str]| overridden(&out, "EksClusterC", "attaches", list);
    assert!(!differs(&["SubnetShut"]));
    assert!(differs(&["SubnetOpen"]));
}

#[test]
fn a_model_keeps_a_guard_where_each_is_assumed() {
    let kind = &of_aws()[0];
    let out = import(state_of(kind, put(&kind.own, kind.groups, None)));
    let differs = |list: &[&str]| overridden(&out, kind.name, "guardedBy", list);
    assert!(differs(&[]));
    assert!(!differs(&["SecurityGroupDb"]));
    // The group of its hosts is no unknown rule, for which a firewall by hand could stand.
    let provider = json!({"name": "cp", "region": R, "arn": arn("ecs", "capacity-provider/cp"),
        "auto_scaling_group_provider": [{"auto_scaling_group_arn":
            arn("autoscaling", "autoScalingGroup:1:autoScalingGroupName/g")}]});
    let own = put(&service(json!([])), "launch_type", Some(Value::Null));
    let on = json!([{"capacity_provider": "cp"}]);
    let own = put(&own, "capacity_provider_strategy", Some(on));
    let more = vec![
        role(),
        profile(),
        definition(json!("bridge")),
        own,
        res("aws_ecs_capacity_provider.cp", provider),
        template(),
        group(),
    ];
    let out = import([vpc(), more].concat());
    assert_eq!(out.guards(kind.name), "SecurityGroupWeb");
    assert!(overridden(&out, kind.name, "guardedBy", &["Hand"]));
}

/// A rule of the network `main` by these fields.
fn rule(name: &str, fields: Value) -> Value {
    let mut out = json!({"name": name, "project": P, "network": format!("projects/{P}/global/networks/main"),
        "direction": "INGRESS", "deny": [], "allow": [{"protocol": "tcp"}], "source_ranges": []});
    for (k, v) in fields.as_object().unwrap() {
        out[k] = v.clone();
    }
    res(&format!("google_compute_firewall.{name}"), out)
}

#[test]
fn a_rule_names_a_managed_group_by_its_account() {
    let by_account = rule(
        "mine",
        json!({"target_service_accounts": [account()], "source_ranges": ["10.0.0.0/24"]}),
    );
    let from_account = rule(
        "from",
        json!({"source_service_accounts": [account()], "target_tags": ["x"]}),
    );
    let out = google(vec![machines(), by_account, from_account]);
    let name = "RegionInstanceGroupManagerG";
    assert_eq!(out.guards(name), "FirewallMine FirewallWeb");
    assert_eq!(out.list("FirewallFrom", "allows"), [name]);
}

#[test]
fn a_network_without_a_rule_in_the_state_has_unknown_ones() {
    let manager = res(
        "google_compute_region_instance_group_manager.g",
        json!({"name": "g", "project": P, "region": L, "update_policy": [{"type": "PROACTIVE"}],
               "version": [{"instance_template": format!("projects/{P}/global/instanceTemplates/t")}]}),
    );
    let mut state = [network(), vec![manager, machines()]].concat();
    state.retain(|r| r["type"] != "google_compute_firewall");
    let out = import(state);
    assert_eq!(out.guards("RegionInstanceGroupManagerG"), "UnknownRules");
}

/// GKE gives a node the tag `gke-NAME-HASH-node`, and a connector has `vpc-connector-REGION-NAME`.
#[test]
fn a_rule_names_a_node_and_a_connector_by_the_tags_that_google_makes() {
    let nodes = rule(
        "nodes",
        json!({"target_tags": ["gke-c-1a2b3c4d-node"], "source_ranges": ["10.0.1.0/24"]}),
    );
    let other = rule(
        "other",
        json!({"target_tags": ["gke-d-1a2b3c4d-node"], "source_ranges": ["10.0.1.0/24"]}),
    );
    let out = import([network(), vec![gke(), nodes, other]].concat());
    let guards = out.guards("ContainerClusterC");
    assert!(guards.contains("FirewallNodes"), "{guards}");
    assert!(!guards.contains("FirewallOther"), "{guards}");

    let job = |connector: &str| {
        let access =
            json!([{"egress": "ALL_TRAFFIC", "connector": connector, "network_interfaces": []}]);
        let inner = json!({"service_account": account(), "containers": [], "vpc_access": access});
        let job =
            json!({"name": "j", "project": P, "location": L, "template": [{"template": [inner]}]});
        let own = format!("projects/{P}/locations/{L}/connectors/link");
        let link = json!({"name": "link", "project": P, "region": L, "id": own, "self_link": own,
                          "network": null, "subnet": [{"name": "jobs", "project_id": P}]});
        let tag = format!("vpc-connector-{L}-link");
        import(
            [
                network(),
                vec![
                    res("google_cloud_run_v2_job.j", job),
                    res("google_vpc_access_connector.link", link),
                    rule(
                        "linked",
                        json!({"source_tags": [tag], "target_tags": ["db"]}),
                    ),
                ],
            ]
            .concat(),
        )
    };
    let name = "CloudRunV2JobJ";
    let out = job(&format!("projects/{P}/locations/{L}/connectors/link"));
    assert_eq!(out.attaches(name), "SubnetworkJobs", "{}", out.out);
    assert_eq!(out.list("FirewallLinked", "allows"), [name]);
    let out = job(&format!("projects/{P}/locations/{L}/connectors/gone"));
    assert!(out.attaches(name).contains("NetworkMain"), "{}", out.out);
    out.noted("google_cloud_run_v2_job.j", "narrows it");
}

#[test]
fn a_node_pool_is_in_its_additional_networks() {
    let more = json!([{"network": "main", "subnetwork": subnetwork("jobs")}]);
    let net = json!([{"subnetwork": null, "enable_private_nodes": true, "additional_node_network_configs": more}]);
    let pool = json!({"name": "n", "project": P, "location": L, "network_config": net,
        "cluster": format!("projects/{P}/locations/{L}/clusters/c"),
        "node_config": [{"service_account": account(), "tags": ["db"]}]});
    let out = import(
        [
            network(),
            vec![gke(), res("google_container_node_pool.n", pool)],
        ]
        .concat(),
    );
    assert_eq!(
        out.attaches("ContainerNodePoolN"),
        "SubnetworkApps SubnetworkJobs"
    );
    for owner in ["google_container_cluster.c", "google_container_node_pool.n"] {
        out.noted(owner, "in the cluster and not in the state");
    }
}

/// `Internet` has no address, and is compared by its name where the state settles it.
#[test]
fn a_model_that_leaves_out_the_internet_differs_where_the_state_proves_it() {
    let (c, n) = eks();
    let cluster = |public: Option<Value>| {
        let c = put(&c, "vpc_config.endpoint_public_access", public);
        import([vpc(), vec![role(), c, n.clone()]].concat())
    };
    let both = ["SubnetShut", "Internet"];
    let on = cluster(Some(json!(true)));
    assert!(overridden(&on, "EksClusterC", "attaches", &["SubnetShut"]));
    assert!(!overridden(&on, "EksClusterC", "attaches", &both));
    let off = cluster(Some(json!(false)));
    assert!(overridden(&off, "EksClusterC", "attaches", &both));
    let unsaid = cluster(None);
    assert!(!overridden(
        &unsaid,
        "EksClusterC",
        "attaches",
        &["SubnetShut"]
    ));
    assert!(!overridden(&unsaid, "EksClusterC", "attaches", &both));

    let kind = &of_aws()[3];
    let out = import(state_of(
        kind,
        put(&kind.own, "vpc_config", Some(json!([]))),
    ));
    assert!(overridden(&out, kind.name, "attaches", &["SubnetShut"]));

    let name = "RegionInstanceGroupManagerG";
    let out = google(vec![machines()]);
    assert!(overridden(&out, name, "attaches", &["SubnetworkApps"]));
    let config =
        |v: Option<Value>| google(vec![put(&machines(), "network_interface.access_config", v)]);
    let both = ["SubnetworkApps", "Internet"];
    assert!(overridden(
        &config(Some(json!([]))),
        name,
        "attaches",
        &both
    ));
    let unsaid = config(None);
    assert!(!overridden(&unsaid, name, "attaches", &["SubnetworkApps"]));
    assert!(!overridden(&unsaid, name, "attaches", &both));
}

#[test]
fn an_override_of_a_managed_group_may_leave_out_what_is_assumed_alone() {
    let name = "RegionInstanceGroupManagerG";
    // Without its template every network and rule is one that it may have.
    let out = google(vec![]);
    let attaches = |list: &[&str]| overridden(&out, name, "attaches", list);
    let guards = |list: &[&str]| overridden(&out, name, "guardedBy", list);
    assert!(!attaches(&["SubnetworkApps"]));
    assert!(attaches(&[]));
    assert!(!guards(&["FirewallDb"]));
    assert!(guards(&[]));
    // The subnetwork is proved, and which rules its tags match is not.
    let out = google(vec![put(&machines(), "tags", None)]);
    let attaches = |list: &[&str]| overridden(&out, name, "attaches", list);
    let guards = |list: &[&str]| overridden(&out, name, "guardedBy", list);
    assert!(attaches(&["Internet"]));
    assert!(!guards(&["FirewallWeb"]));
    assert!(!guards(&["Hand"]));
    // The network is proved, and which subnetwork of it is not.
    let main = json!(format!("projects/{P}/global/networks/main"));
    let t = put(&machines(), "network_interface.network", Some(main));
    let out = google(vec![put(
        &t,
        "network_interface.subnetwork",
        Some(Value::Null),
    )]);
    let attaches = |list: &[&str]| overridden(&out, name, "attaches", list);
    assert!(!attaches(&["NetworkMain", "SubnetworkApps", "Internet"]));
    assert!(attaches(&["SubnetworkApps", "Internet"]));
    // All of it is given.
    let out = google(vec![machines()]);
    let guards = |list: &[&str]| overridden(&out, name, "guardedBy", list);
    assert!(!guards(&["FirewallWeb"]));
    assert!(guards(&["Hand"]));
    assert!(guards(&["FirewallWeb", "FirewallDb"]));
}

// ---- what else of the state says where something runs ------------------------------------------------------

/// A project on a fleet of reserved machines: "connect your fleet to a VPC to access private resources during usage".
#[test]
fn a_build_on_a_fleet_is_in_the_vpc_of_the_fleet() {
    let kind = &of_aws()[3];
    let of = arn("codebuild", "fleet/f:1");
    let fleet = |vpc: Value| {
        res(
            "aws_codebuild_fleet.f",
            json!({"name": "f", "region": R, "arn": of, "vpc_config": vpc}),
        )
    };
    let within = json!([{"subnets": ["open"], "security_group_ids": ["web"], "vpc_id": "own"}]);
    let own = put(&kind.own, "vpc_config", Some(json!([])));
    let on = put(&own, "environment.fleet", Some(json!([{"fleet_arn": of}])));
    let run = |own: &Value, more: Vec<Value>| import([state_of(kind, own.clone()), more].concat());
    assert_eq!(run(&own, vec![]).guards(kind.name), "NoConnection");
    let out = run(&on, vec![fleet(within)]);
    assert_eq!(out.attaches(kind.name), "SubnetOpen", "{}", out.out);
    assert_eq!(out.guards(kind.name), "SecurityGroupWeb");
    assert!(!out.out.contains("outside every VPC"), "{}", out.out);
    assert_eq!(
        run(&on, vec![fleet(json!([]))]).guards(kind.name),
        "NoConnection"
    );
    // A fleet that the state does not hold, or whose network it does not give, and a project of which it does not say
    // whether it has one.
    let unsaid = [
        run(&on, vec![]),
        run(&on, vec![fleet(Value::Null)]),
        run(&put(&own, "environment.fleet", None), vec![]),
        run(&put(&own, "environment.fleet", Some(Value::Null)), vec![]),
        run(&put(&own, "environment", None), vec![]),
        run(
            &put(&on, "environment.fleet.fleet_arn", Some(Value::Null)),
            vec![],
        ),
    ];
    for out in unsaid {
        assert_eq!(out.attaches(kind.name), ANY_SUBNET, "{}", out.out);
        assert!(out.guards(kind.name).contains("UnknownRules"));
        out.noted("aws_codebuild_project.x", "narrows it");
    }
}

const ANY_SUBNET: &str = "Internet SubnetFar SubnetOpen SubnetShut VpcFar VpcOwn";

/// "This structure specifies the VPC subnets and security groups associated with the task": what starts a task says where
/// it runs, whatever the service of the definition says.
#[test]
fn a_task_is_also_where_what_starts_it_says() {
    let inside = json!([{"subnets": ["shut"], "security_groups": ["db"]}]);
    let service = service(inside);
    let named = arn("ecs", "task-definition/app:1");
    let cluster = arn("ecs", "cluster/main");
    let open = json!([{"subnets": ["open"], "security_groups": ["web"]}]);
    let target = |of: Value, net: Value| {
        res(
            "aws_cloudwatch_event_target.t",
            json!({"rule": "r", "arn": cluster, "region": R,
                   "ecs_target": [{"task_definition_arn": of, "network_configuration": net}]}),
        )
    };
    let schedule = res(
        "aws_scheduler_schedule.s",
        json!({"name": "s", "region": R, "arn": arn("scheduler", "schedule/default/s"),
               "target": [{"arn": cluster, "ecs_parameters": [{"task_definition_arn": named,
                                                               "network_configuration": open}]}]}),
    );
    let pipe = res(
        "aws_pipes_pipe.p",
        json!({"name": "p", "region": R, "arn": arn("pipes", "pipe/p"), "target": cluster,
               "target_parameters": [{"ecs_task_parameters": [{"task_definition_arn": named,
                   "network_configuration": [{"aws_vpc_configuration": open}]}]}]}),
    );
    let machine = |parameters: Value| {
        let states = json!({"StartAt": "Go", "States": {"Go": {"Type": "Map", "ItemProcessor": {"States": {"Run": {
            "Type": "Task", "Resource": "arn:aws:states:::ecs:runTask.sync", "Parameters": parameters}}}}}});
        res(
            "aws_sfn_state_machine.m",
            json!({"name": "m", "region": R, "arn": arn("states", "stateMachine:m"), "role_arn": run_arn(),
                   "definition": states.to_string()}),
        )
    };
    let net = json!({"AwsvpcConfiguration": {"Subnets": ["open"], "SecurityGroups": ["web"]}});
    let started = machine(json!({"TaskDefinition": named, "NetworkConfiguration": net}));
    let run = |more: Vec<Value>| {
        let beside = vec![role(), definition(json!("awsvpc")), service.clone()];
        import([vpc(), beside, more].concat())
    };
    let name = "EcsServiceApp";
    assert_eq!(run(vec![]).attaches(name), "SubnetShut");
    assert_eq!(run(vec![]).guards(name), "SecurityGroupDb");
    // By its family alone, and where the state does not say which definition.
    let family = json!(arn("ecs", "task-definition/app"));
    // The service may have another revision by now.
    let earlier = json!(arn("ecs", "task-definition/app:7"));
    for start in [
        target(json!(named), open.clone()),
        target(family, open.clone()),
        target(earlier, open.clone()),
        target(Value::Null, open.clone()),
        schedule,
        pipe,
        started,
    ] {
        let address = start["address"].as_str().unwrap().to_string();
        let out = run(vec![start]);
        assert_eq!(out.attaches(name), "SubnetOpen SubnetShut", "{address}");
        assert_eq!(
            out.guards(name),
            "SecurityGroupDb SecurityGroupWeb",
            "{address}"
        );
        out.noted("aws_ecs_service.app", &format!("{address} starts"));
    }
    // Another definition is none of its tasks.
    let other = target(json!(arn("ecs", "task-definition/other:1")), open.clone());
    assert_eq!(run(vec![other]).attaches(name), "SubnetShut");
    // The state does not say where.
    for start in [
        target(json!(named), Value::Null),
        target(json!(named), json!([])),
        machine(json!({"TaskDefinition": named})),
        machine(json!({"TaskDefinition.$": "$.task", "NetworkConfiguration.$": "$.net"})),
        machine(json!({"TaskDefinition": named, "NetworkConfiguration": {
            "AwsvpcConfiguration": {"Subnets.$": "$.subnets", "SecurityGroups": ["web"]}}})),
        machine(json!({"TaskDefinition": named, "NetworkConfiguration": {
            "AwsvpcConfiguration": {"Subnets": ["shut", "{% $given %}"], "SecurityGroups": ["web"]}}})),
    ] {
        let out = run(vec![start]);
        assert!(out.attaches(name).contains("Internet"), "{}", out.out);
        assert!(out.guards(name).contains("SecurityGroupWeb"), "{}", out.out);
    }
}

/// The nodes that a cluster makes by itself run as the account of its `auto_provisioning_defaults`.
#[test]
fn a_rule_names_the_nodes_that_a_cluster_makes_by_their_account() {
    let auto = format!("auto@{P}.iam.gserviceaccount.com");
    let to = rule(
        "to",
        json!({"target_service_accounts": [auto], "source_ranges": ["0.0.0.0/0"]}),
    );
    let from = rule(
        "from",
        json!({"source_service_accounts": [auto], "target_tags": ["x"]}),
    );
    let run = |scaling: Option<Value>, autopilot: bool| {
        let own = put(&gke(), "cluster_autoscaling", scaling);
        let own = put(&own, "enable_autopilot", Some(json!(autopilot)));
        import([network(), vec![to.clone(), from.clone(), own]].concat())
    };
    let name = "ContainerClusterC";
    let by = |enabled: bool| {
        Some(
            json!([{"enabled": enabled, "auto_provisioning_defaults": [{"service_account": auto}]}]),
        )
    };
    for (scaling, autopilot, is) in [
        (by(true), false, true),
        (by(false), false, false),
        // "Autopilot has it whatever `enabled` says".
        (by(false), true, true),
        (Some(json!([])), false, false),
        (Some(Value::Null), false, true),
        (None, false, true),
    ] {
        let out = run(scaling, autopilot);
        assert_eq!(out.guards(name).contains("FirewallTo"), is, "{}", out.out);
        let lets = out
            .list("FirewallFrom", "allows")
            .contains(&name.to_string());
        assert_eq!(lets, is, "{}", out.out);
    }
}

/// "For existing instances without external IP addresses, the MIG assigns and reserves static IP addresses".
#[test]
fn a_managed_group_that_keeps_an_external_address_has_one() {
    let name = "RegionInstanceGroupManagerG";
    let none = put(
        &machines(),
        "network_interface.access_config",
        Some(json!([])),
    );
    let run = |kept: Option<Value>, more: Vec<Value>| {
        let mut state = vec![none.clone()];
        state.extend(more);
        let manager = json!({"name": "g", "project": P, "region": L, "update_policy": [{"type": "PROACTIVE"}],
            "version": [{"instance_template": format!("projects/{P}/global/instanceTemplates/t")}]});
        let manager = res("google_compute_region_instance_group_manager.g", manager);
        state.push(put(&manager, "stateful_external_ip", kept));
        import([network(), state].concat())
    };
    let config = |of: &str, ip: Value| {
        res(
            "google_compute_region_per_instance_config.one",
            json!({"name": "g-1", "project": P, "region": L, "region_instance_group_manager": of,
                   "preserved_state": [{"external_ip": ip}]}),
        )
    };
    let kept = json!([{"interface_name": "nic0", "delete_rule": "NEVER"}]);
    let given = json!([{"interface_name": "nic0", "ip_address": [{"address": "x"}]}]);
    let shut = "SubnetworkApps";
    let open = "Internet SubnetworkApps";
    let empty = || Some(json!([]));
    for (out, want) in [
        (run(empty(), vec![]), shut),
        (run(Some(kept), vec![]), open),
        (run(Some(json!([{"interface_name": "nic1"}])), vec![]), shut),
        (run(Some(Value::Null), vec![]), open),
        (run(None, vec![]), open),
        (run(empty(), vec![config("g", given.clone())]), open),
        (run(empty(), vec![config("g", json!([]))]), shut),
        (run(empty(), vec![config("other", given)]), shut),
    ] {
        assert_eq!(out.attaches(name), want, "{}", out.out);
    }
}

#[test]
fn a_managed_group_may_have_an_address_of_ipv6() {
    let name = "RegionInstanceGroupManagerG";
    let none = put(
        &machines(),
        "network_interface.access_config",
        Some(json!([])),
    );
    for (value, want) in [
        (Some(json!([])), "SubnetworkApps"),
        (
            Some(json!([{"network_tier": "PREMIUM"}])),
            "Internet SubnetworkApps",
        ),
        (Some(Value::Null), "Internet SubnetworkApps"),
        (None, "Internet SubnetworkApps"),
    ] {
        let out = google(vec![put(
            &none,
            "network_interface.ipv6_access_config",
            value,
        )]);
        assert_eq!(out.attaches(name), want, "{}", out.out);
    }
}

/// A rule that names a group outside the state lets in what may carry it: compute whose groups the state does not say.
#[test]
fn a_group_outside_the_state_may_be_one_that_compute_does_not_say() {
    let kind = &of_aws()[0];
    let with = |groups: Value| {
        let state = state_of(kind, put(&kind.own, kind.groups, Some(groups)));
        let db = put(
            &found(&state, "aws_security_group.db"),
            "ingress.security_groups",
            Some(json!(["elsewhere"])),
        );
        let out = import(swap(&state, "aws_security_group.db", Some(db)));
        out.list("SecurityGroupDb", "allows")
            .contains(&kind.name.to_string())
    };
    assert!(with(Value::Null));
    assert!(with(json!(["elsewhere"])));
    assert!(!with(json!(["web"])));
}

/// A rule of Google that lets in a private range in which the state shows no subnetwork.
#[test]
fn a_range_of_google_lets_in_what_may_be_in_a_subnetwork_that_the_state_does_not_hold() {
    let name = "RegionInstanceGroupManagerG";
    let with = |range: &str, on: &str| {
        let t = put(
            &machines(),
            "network_interface.subnetwork",
            Some(json!(subnetwork(on))),
        );
        let from = rule(
            "from",
            json!({"source_ranges": [range], "target_tags": ["x"]}),
        );
        google(vec![t, from])
            .list("FirewallFrom", "allows")
            .contains(&name.to_string())
    };
    assert!(with("172.16.0.0/16", "gone"));
    // It is in a subnetwork of the state, and the range is that of another one.
    assert!(!with("172.16.0.0/16", "apps"));
    assert!(!with("10.0.1.0/24", "gone"));
}

/// "The node IP address range or a superset of this node IP address range" gets to the nodes of a cluster.
#[test]
fn the_nodes_of_a_cluster_get_to_each_other() {
    let out = import([network(), vec![gke()]].concat());
    let guards = out.guards("ContainerClusterC");
    assert!(guards.contains("ContainerClusterCNodeRules"), "{}", out.out);
    let allows = out.list("ContainerClusterCNodeRules", "allows");
    assert_eq!(allows, ["SubnetworkApps"], "{}", out.out);
}
