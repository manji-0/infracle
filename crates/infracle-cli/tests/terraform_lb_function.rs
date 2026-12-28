//! A load balancer whose target is a function (docs/callers.md, Decision 2): the function fulfils the target
//! group, so the model is valid and the balancer goes down with it.

mod common;
use common::*;
use serde_json::{json, Value};

const FN: &str = "arn:aws:lambda:ap-northeast-1:111111111111:function:api";
const TG: &str = "arn:aws:elasticloadbalancing:ap-northeast-1:111111111111:targetgroup/api/1";
const LB: &str = "arn:aws:elasticloadbalancing:ap-northeast-1:111111111111:loadbalancer/app/web/1";

fn res(address: &str, values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name, "schema_version": 0, "values": values})
}

/// A balancer that forwards to a target group in which `target` is registered.
fn state(target: &str) -> Value {
    let resources = json!([
        res(
            "aws_vpc.v",
            json!({"id": "vpc-1", "arn": "arn:aws:ec2:ap-northeast-1:111111111111:vpc/vpc-1",
                                "region": "ap-northeast-1", "cidr_block": "10.0.0.0/16"})
        ),
        res(
            "aws_subnet.a",
            json!({"id": "subnet-a", "vpc_id": "vpc-1", "availability_zone": "ap-northeast-1a",
                                   "region": "ap-northeast-1", "cidr_block": "10.0.0.0/24"})
        ),
        res(
            "aws_subnet.c",
            json!({"id": "subnet-c", "vpc_id": "vpc-1", "availability_zone": "ap-northeast-1c",
                                   "region": "ap-northeast-1", "cidr_block": "10.0.1.0/24"})
        ),
        res(
            "aws_lb.web",
            json!({"id": LB, "arn": LB, "region": "ap-northeast-1", "load_balancer_type": "application",
                                 "subnets": ["subnet-a", "subnet-c"], "security_groups": []})
        ),
        res(
            "aws_lb_target_group.api",
            json!({"id": TG, "arn": TG, "region": "ap-northeast-1", "target_type": "lambda"})
        ),
        res(
            "aws_lb_target_group_attachment.api",
            json!({"id": "a", "target_group_arn": TG, "target_id": target})
        ),
        res(
            "aws_lb_listener.web",
            json!({"id": "l", "arn": "arn:l", "load_balancer_arn": LB,
            "default_action": [{"type": "forward", "target_group_arn": TG, "forward": []}]})
        ),
        res(
            "aws_lambda_function.api",
            json!({"id": "api", "function_name": "api", "arn": FN, "region": "ap-northeast-1",
            "role": "arn:aws:iam::111111111111:role/api", "vpc_config": [], "environment": []})
        ),
        res(
            "aws_lambda_function.api2",
            json!({"id": "api2", "function_name": "api2", "arn": format!("{FN}2"),
            "region": "ap-northeast-1", "role": "arn:aws:iam::111111111111:role/api", "vpc_config": [], "environment": []})
        ),
    ]);
    json!({"format_version": "1.0", "terraform_version": "1.17.0", "values": {"root_module": {"resources": resources}}})
}

fn write(state: &Value) -> (tempfile::TempDir, String) {
    fixture(&state.to_string())
}

fn import(state: &Value) -> String {
    let (_dir, path) = write(state);
    let r = infracle(&["import", "terraform", &path]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    r.stdout
}

/// "Specify the ARN of the Lambda function", which may "include the alias in the function ARN".
#[test]
fn the_balancer_goes_down_with_the_function_it_calls() {
    for target in [FN.to_string(), format!("{FN}:live")] {
        let model = import(&state(&target))
            + "const Shop: Service = { label: \"shop\", requires: [LbWebEntry] }\n\
               const Lost: Scenario = { label: \"lost\", fails: [LambdaFunctionApi] }\n\
               const Other: Scenario = { label: \"other\", fails: [LambdaFunctionApi2] }\n\
               survives(Shop, Lost)\nsurvives(Shop, Other)\n";
        let (_dir, path) = fixture(&model);
        let r = infracle(&["verify", &path]);
        assert!(!r.stderr.contains("error["), "{}\n{model}", r.stderr);
        assert!(
            r.stdout.contains("survives(Shop, Lost): unmet"),
            "{}",
            r.stdout
        );
        assert!(
            r.stdout.contains("survives(Shop, Other): met"),
            "{}",
            r.stdout
        );
    }
}

/// A balancer of another state may forward to the group as well, and the file says so.
#[test]
fn a_note_says_which_balancers_are_read() {
    let note = "// note: aws_lambda_function.api: a load balancer calls it through aws_lb_target_group.api; \
                resistsCompromise reads that of the load balancers that this state holds";
    assert!(import(&state(FN)).contains(note), "{}", import(&state(FN)));
    assert!(!import(&state(FN)).contains("aws_lambda_function.api2: a load balancer"));
}

/// The balancer calls the function, whatever the security group of the function admits and whoever is said to be all who
/// call. The security group of the balancer says who gets to it.
#[test]
fn the_call_of_the_balancer_passes_the_security_group_of_the_function() {
    let rule = |from: &str| {
        json!([{"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": [from], "ipv6_cidr_blocks": [],
                "prefix_list_ids": [], "security_groups": [], "self": false, "description": ""}])
    };
    let asked = |from: &str| {
        let mut state = state(FN);
        let resources = state["values"]["root_module"]["resources"]
            .as_array_mut()
            .unwrap();
        for r in resources.iter_mut() {
            match r["address"].as_str().unwrap() {
                "aws_lb.web" => r["values"]["security_groups"] = json!(["sg-lb"]),
                "aws_lambda_function.api" => {
                    r["values"]["vpc_config"] = json!([{"vpc_id": "vpc-1", "subnet_ids": ["subnet-a"], "security_group_ids": ["sg-fn"]}])
                }
                _ => {}
            }
        }
        let group = |name: &str, ingress: Value| {
            res(
                &format!("aws_security_group.{name}"),
                json!({"id": format!("sg-{name}"), "name": name, "vpc_id": "vpc-1", "region": "ap-northeast-1",
                       "ingress": ingress, "egress": []}),
            )
        };
        let vpc = json!({"id": "igw-1", "vpc_id": "vpc-1", "region": "ap-northeast-1"});
        let table = json!({"id": "rtb-1", "vpc_id": "vpc-1", "region": "ap-northeast-1",
                           "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}]});
        let joined = json!({"id": "rtb-a", "subnet_id": "subnet-a", "route_table_id": "rtb-1", "region": "ap-northeast-1"});
        resources.extend([
            res("aws_internet_gateway.g", vpc),
            res("aws_route_table.p", table),
            res("aws_route_table_association.a", joined),
            group("lb", rule(from)),
            group("fn", json!([])),
        ]);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("generated.infra"), import(&state)).unwrap();
        let intent = dir.path().join("intent.infra");
        let text = "extends \"./generated.infra\"\n\
                    override AwsAccount111111111111 { noUnseenCallers: true }\n\
                    resistsCompromise(LambdaFunctionApi, 0).from(Internet)\n\
                    resistsCompromise(LambdaFunctionApi, 0).from(Internet).withPermissions()\n";
        std::fs::write(&intent, text).unwrap();
        let r = infracle(&["verify", intent.to_str().unwrap()]);
        assert!(!r.stdout.contains("error["), "{}", r.stdout);
        let lines = r
            .stdout
            .lines()
            .filter(|l| l.starts_with("resistsCompromise("));
        lines
            .map(|l| l.split_once(": ").unwrap().1.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(asked("0.0.0.0/0"), ["unmet", "unmet"]);
    assert_eq!(asked("10.0.0.0/16"), ["met", "met"]);
}

#[test]
fn drift_compares_the_target_group_of_a_function() {
    let (_m, model) = fixture(&import(&state(FN)));
    for (target, code) in [
        (FN.to_string(), 0),
        (format!("{FN}:live"), 0),
        (format!("{FN}2"), 1),
    ] {
        let (_s, path) = write(&state(&target));
        let r = infracle(&["drift", &model, &path]);
        assert_eq!(r.code, code, "{target}: {}{}", r.stdout, r.stderr);
    }
}
