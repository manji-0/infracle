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

/// The way in is not read yet (P54c), and the file says so.
#[test]
fn a_note_says_that_the_call_is_not_read() {
    let note = "// note: aws_lambda_function.api: a load balancer calls it through aws_lb_target_group.api; \
                resistsCompromise reads connections alone and says nothing of that way in";
    assert!(import(&state(FN)).contains(note), "{}", import(&state(FN)));
    assert!(!import(&state(FN)).contains("aws_lambda_function.api2: a load balancer"));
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
