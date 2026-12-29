//! Who may call a function of a state (docs/callers.md, Decision 5 and Implemented (P54b)): what the import writes for
//! its URLs, its permissions and the rights of the state, and that no trace of a caller is lost.

mod common;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";
const B: &str = "222222222222";
const X: &str = "999999999999";
const FN: &str = "arn:aws:lambda:ap-northeast-1:111111111111:function:worker";
const TOPIC: &str = "arn:aws:sns:ap-northeast-1:111111111111:news";
const TG: &str = "arn:aws:elasticloadbalancing:ap-northeast-1:111111111111:targetgroup/fn/1";
const LB: &str = "arn:aws:elasticloadbalancing:ap-northeast-1:111111111111:loadbalancer/app/web/1";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    let v = values.as_object_mut().unwrap();
    v.entry("id").or_insert(json!(name));
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name, "schema_version": 0, "values": values})
}

fn arn_of(role: &str, account: &str) -> String {
    format!("arn:aws:iam::{account}:role/{role}")
}

fn doc(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn service(name: &str) -> Value {
    json!([{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": name}}])
}

fn role_of(name: &str, account: &str, trust: Value, statements: Value) -> Value {
    let own = match statements.as_array().unwrap().is_empty() {
        true => json!([]),
        false => json!([{"name": "p", "policy": doc(statements)}]),
    };
    res(
        &format!("aws_iam_role.{name}"),
        json!({"name": name, "arn": arn_of(name, account), "assume_role_policy": doc(trust),
               "permissions_boundary": "", "managed_policy_arns": [], "inline_policy": own}),
    )
}

fn role(name: &str, service_of: &str, statements: Value) -> Value {
    role_of(name, A, service(service_of), statements)
}

fn may(action: &str, on: &str) -> Value {
    json!([{"Effect": "Allow", "Action": action, "Resource": on}])
}

fn function(name: &str, arn: &str) -> Value {
    res(
        &format!("aws_lambda_function.{name}"),
        json!({"function_name": arn.rsplit(':').next().unwrap(), "arn": arn, "region": arn.split(':').nth(3).unwrap(),
               "role": arn_of("none", A), "environment": [], "vpc_config": [], "kms_key_arn": ""}),
    )
}

/// An instance that runs as the role `who`.
fn machine(who: &str) -> Vec<Value> {
    machine_in(who, A)
}

fn machine_in(who: &str, account: &str) -> Vec<Value> {
    vec![
        res(
            &format!("aws_iam_instance_profile.{who}"),
            json!({"name": who, "role": who, "arn": format!("arn:aws:iam::{account}:instance-profile/{who}")}),
        ),
        res(
            "aws_instance.app",
            json!({"arn": format!("arn:aws:ec2:ap-northeast-1:{account}:instance/i-1"), "id": "i-1", "subnet_id": "",
                   "availability_zone": "ap-northeast-1a", "iam_instance_profile": who, "region": "ap-northeast-1",
                   "vpc_security_group_ids": [], "user_data": ""}),
        ),
    ]
}

fn permission(name: &str, mut values: Value) -> Value {
    let v = values.as_object_mut().unwrap();
    v.entry("action").or_insert(json!("lambda:InvokeFunction"));
    v.entry("function_name").or_insert(json!("worker"));
    res(&format!("aws_lambda_permission.{name}"), values)
}

fn url(auth: Value, qualifier: Value) -> Value {
    res(
        "aws_lambda_function_url.worker",
        json!({"function_name": "worker", "authorization_type": auth, "qualifier": qualifier, "function_arn": FN,
               "region": "ap-northeast-1"}),
    )
}

fn policy(on: &str, statements: Value) -> Value {
    res(
        "aws_lambda_resource_policy.p",
        json!({"resource_arn": on, "policy": doc(statements)}),
    )
}

fn imported(resources: &[Value]) -> String {
    let state = json!({"format_version": "1.0", "terraform_version": "1.17.0",
                       "values": {"root_module": {"resources": resources}}});
    let (_dir, path) = fixture(&state.to_string());
    let r = infracle(&["import", "terraform", &path]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    r.stdout
}

/// The import of a function and `more`.
fn import(more: &[Value]) -> String {
    let mut all = vec![function("worker", FN)];
    all.extend(more.iter().cloned());
    imported(&all)
}

fn line<'m>(model: &'m str, name: &str) -> Option<&'m str> {
    model
        .lines()
        .find(|l| l.starts_with(&format!("const {name}: ")))
}

/// Who may send to the channel `name`, as the import writes it.
fn senders(model: &str, name: &str) -> String {
    let Some(l) = line(model, name) else {
        return "none".to_string();
    };
    let from = l.find("senders").unwrap();
    let to = l.find(", deliversTo").unwrap();
    l[from..to].to_string()
}

fn calls(more: &[Value]) -> String {
    senders(&import(more), "LambdaFunctionWorkerCalls")
}

/// The model with somewhere for the attacker to be.
fn asked(model: &str) -> String {
    match model.contains("const Internet: ") {
        true => model.to_string(),
        false => format!("{model}\nconst Internet: Network = {{ label: \"internet\" }}\n\
             const Edge: Component = {{ label: \"edge\", type: \"vm\", attaches: [Internet], compromisable: false }}\n"),
    }
}

/// The verdict of a check on a model whose user says that he knows of every other caller.
fn claimed(model: &str, check: &str) -> String {
    let account = format!("const AwsAccount{A}: Account = {{ label: \"{A}\"");
    assert!(model.contains(&account), "{model}");
    let model = asked(&model.replace(&account, &format!("{account}, noUnseenCallers: true")));
    let (_dir, path) = fixture(&format!("{model}\n{check}\n"));
    let r = infracle(&["compromise", &path]);
    assert!(!r.stderr.contains("error["), "{}\n{model}", r.stderr);
    let l = r.stdout.lines().find(|l| l.starts_with(check));
    let l = l.unwrap_or_else(|| panic!("{}", r.stdout));
    l[check.len()..].split_once(": ").unwrap().1.to_string()
}

const ASK: &str = "resistsCompromise(LambdaFunctionWorker, 0)";
const UNREAD: &str = "senders: [], sendersUnread: true";
const ALL: &str = "sendersAll: true";

/// A function that nobody of the state may call has no channel, and with the user's word the check is met.
#[test]
fn a_function_that_nobody_calls_gets_no_channel() {
    let model = import(&[role("app", "ec2.amazonaws.com", may("s3:GetObject", "*"))]);
    assert!(!model.contains("(calls)"), "{model}");
    assert_eq!(claimed(&model, ASK), "met");
    assert!(!model.contains("noUnseenCallers"));
}

#[test]
fn a_part_that_may_invoke_is_a_sender_and_its_role_writes_the_channel() {
    for (action, on) in [
        ("lambda:InvokeFunction", FN),
        ("lambda:*", "*"),
        ("lambda:Invoke*", &format!("{FN}:*")),
        ("lambda:InvokeFunction", &format!("{FN}:live")),
        ("lambda:AddPermission", FN),
        ("lambda:CreateFunctionUrlConfig", FN),
        ("lambda:CreateEventSourceMapping", "*"),
    ] {
        let mut all = machine("app");
        all.push(role("app", "ec2.amazonaws.com", may(action, on)));
        let model = import(&all);
        let at = "LambdaFunctionWorkerCalls";
        assert_eq!(
            senders(&model, at),
            "senders: [InstanceApp]",
            "{action} {on}\n{model}"
        );
        let app = line(&model, "IamRoleApp").unwrap();
        assert!(app.contains(at), "{action} {on}: {app}");
        // To call it changes nothing of the function (P45).
        if action.contains("Invoke") {
            assert!(!app.contains("LambdaFunctionWorker)"), "{app}");
        }
        let marked = app.contains(&format!("write({at}).uncertain()"));
        assert_eq!(
            marked,
            action.contains("Invoke") && on.starts_with(&format!("{FN}:")),
            "{app}"
        );
        assert_eq!(claimed(&model, ASK), "met");
    }
}

/// `lambda:InvokeAsync` authorizes no operation: the one of that name asks for `lambda:InvokeFunction`.
#[test]
fn a_right_that_calls_nothing_is_none() {
    for (action, on) in [
        ("lambda:InvokeAsync", "*"),
        ("lambda:GetFunction", "*"),
        ("lambda:InvokeFunction", &format!("{FN}2")),
        ("lambda:CreateEventSourceMapping", FN),
    ] {
        let mut all = machine("app");
        all.push(role("app", "ec2.amazonaws.com", may(action, on)));
        assert_eq!(calls(&all), "none", "{action} {on}");
    }
    let mut all = machine("app");
    let both = json!([may("lambda:InvokeFunction", "*")[0], {"Effect": "Deny", "Action": "lambda:Invoke*", "Resource": "*"}]);
    all.push(role("app", "ec2.amazonaws.com", both));
    assert_eq!(calls(&all), "none");
    // One with a condition denies nothing.
    let mut all = machine("app");
    let both = json!([may("lambda:InvokeFunction", "*")[0], {"Effect": "Deny", "Action": "lambda:Invoke*", "Resource": "*",
        "Condition": {"StringEquals": {"aws:PrincipalTag/team": "ops"}}}]);
    all.push(role("app", "ec2.amazonaws.com", both));
    assert_eq!(calls(&all), "senders: [InstanceApp]");
}

/// Somebody acts as the role whom the state does not show, or he may.
#[test]
fn a_role_that_somebody_else_takes_leaves_the_senders_unread() {
    let own = |s: &str| json!({"Service": s});
    for trust in [
        own("states.amazonaws.com"),
        own("scheduler.amazonaws.com"),
        own("pipes.amazonaws.com"),
        own("apigateway.amazonaws.com"),
        json!({"AWS": format!("arn:aws:iam::{A}:root")}),
        json!({"AWS": format!("arn:aws:iam::{X}:root")}),
        json!({"Federated": "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"}),
        json!("*"),
    ] {
        let trust = json!([{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": trust}]);
        let more = [role_of(
            "ops",
            A,
            trust.clone(),
            may("lambda:InvokeFunction", FN),
        )];
        let model = import(&more);
        assert_eq!(
            senders(&model, "LambdaFunctionWorkerCalls"),
            UNREAD,
            "{trust}\n{model}"
        );
        assert!(claimed(&model, ASK).starts_with("not decided"), "{trust}");
        // A part of the state takes it as well.
        let mut both = trust.as_array().unwrap().clone();
        both.extend(service("ec2.amazonaws.com").as_array().unwrap().clone());
        let mut all = machine("ops");
        all.push(role_of(
            "ops",
            A,
            json!(both),
            may("lambda:InvokeFunction", FN),
        ));
        assert_eq!(
            calls(&all),
            "senders: [InstanceApp], sendersUnread: true",
            "{trust}"
        );
    }
    let user = res(
        "aws_iam_user.u",
        json!({"name": "u", "arn": format!("arn:aws:iam::{A}:user/u")}),
    );
    let own = res(
        "aws_iam_user_policy.u",
        json!({"name": "p", "user": "u", "policy": doc(may("lambda:InvokeFunction", FN))}),
    );
    assert_eq!(calls(&[user, own]), UNREAD);
}

/// A state machine is a part of the state that runs no code of an attacker: who starts it calls the function.
#[test]
fn a_state_machine_calls_for_who_starts_it() {
    let machine = res(
        "aws_sfn_state_machine.flow",
        json!({"arn": format!("arn:aws:states:ap-northeast-1:{A}:stateMachine:flow"), "name": "flow",
               "role_arn": arn_of("flow", A), "definition": "{}", "region": "ap-northeast-1"}),
    );
    let own = role(
        "flow",
        "states.amazonaws.com",
        may("lambda:InvokeFunction", FN),
    );
    let got = calls(&[machine, own]);
    assert!(got.contains("sendersUnread: true"), "{got}");
}

#[test]
fn a_service_is_a_caller_that_the_state_shows_in_part() {
    let s3 = |more: Value| {
        let mut v = json!({"principal": "s3.amazonaws.com"});
        v.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        calls(&[permission("p", v)])
    };
    // "If you grant permission to a service principal without specifying the source, other accounts could potentially
    // configure resources in their account to invoke your Lambda function."
    assert_eq!(s3(json!({})), ALL);
    assert_eq!(s3(json!({"source_arn": "arn:aws:s3:::b"})), UNREAD);
    assert_eq!(s3(json!({"source_account": A})), UNREAD);
    assert_eq!(s3(json!({"source_arn": "arn:aws:s3:::*"})), ALL);
    assert_eq!(
        s3(json!({"source_arn": "arn:aws:s3:::*", "source_account": A})),
        UNREAD
    );
    assert_eq!(s3(json!({"source_arn": "arn:aws:events:*:*:rule/x"})), ALL);
    assert_eq!(
        s3(json!({"source_arn": format!("arn:aws:events:*:{A}:rule/*")})),
        UNREAD
    );
    assert_eq!(s3(json!({"source_arn": "of-a-plan/*/*"})), UNREAD);
    assert_eq!(s3(json!({"event_source_token": "t"})), UNREAD);
    assert_eq!(s3(json!({"function_name": "other"})), "none");
    // Null: the state does not say whom, or what.
    assert_eq!(s3(json!({"principal": null})), UNREAD);
    assert_eq!(s3(json!({"action": null})), UNREAD);
    assert_eq!(s3(json!({"action": "lambda:GetFunction"})), "none");
}

#[test]
fn every_name_of_a_function_names_it() {
    let named = |name: Value, region: &str| {
        let v = json!({"principal": "s3.amazonaws.com", "function_name": name, "region": region});
        calls(&[permission("p", v)])
    };
    let here = "ap-northeast-1";
    for name in [
        "worker",
        "worker:live",
        FN,
        &format!("{FN}:3"),
        "111111111111:function:worker",
        "111111111111:function:worker:live",
        "ap-northeast-1:111111111111:function:worker",
        "function:worker",
    ] {
        assert_eq!(named(json!(name), here), ALL, "{name}");
    }
    assert_eq!(named(Value::Null, here), UNREAD);
    for name in [
        "worker2",
        "worke",
        "222222222222:function:worker",
        &FN.replace("northeast", "southeast"),
        "live:worker",
    ] {
        assert_eq!(named(json!(name), here), "none", "{name}");
    }
    assert_eq!(named(json!("worker"), "us-east-1"), "none");
}

/// A bare name is of the function of its Region; without one, of each of that name.
#[test]
fn two_functions_of_one_name_are_told_apart_by_the_region() {
    let there = FN.replace("ap-northeast-1", "us-east-1");
    let both = |region: Value| {
        let v = json!({"principal": "s3.amazonaws.com", "region": region});
        let model = import(&[function("far", &there), permission("p", v)]);
        [
            senders(&model, "LambdaFunctionWorkerCalls"),
            senders(&model, "LambdaFunctionFarCalls"),
        ]
    };
    assert_eq!(both(json!("us-east-1")), ["none", ALL]);
    assert_eq!(both(json!("ap-northeast-1")), [ALL, "none"]);
    assert_eq!(both(Value::Null), [ALL, ALL]);
}

fn topic(policy: &str) -> Value {
    res(
        "aws_sns_topic.news",
        json!({"arn": TOPIC, "name": "news", "region": "ap-northeast-1", "policy": policy}),
    )
}

/// The topic is the way in, with a subscription in the state or without.
#[test]
fn a_permission_for_a_topic_of_the_state_is_the_topic() {
    let from = |arn: &str| {
        permission(
            "p",
            json!({"principal": "sns.amazonaws.com", "source_arn": arn}),
        )
    };
    let sub = |endpoint: &str, topic: &str| {
        res(
            "aws_sns_topic_subscription.s",
            json!({"topic_arn": topic, "protocol": "lambda", "endpoint": endpoint}),
        )
    };
    let open = doc(
        json!([{"Effect": "Allow", "Principal": "*", "Action": "sns:Publish", "Resource": TOPIC}]),
    );
    for more in [
        vec![],
        vec![sub(FN, TOPIC)],
        vec![sub(&format!("{FN}:live"), TOPIC)],
    ] {
        for (policy, want) in [("", "met"), (open.as_str(), "unmet")] {
            let mut all = vec![from(TOPIC), topic(policy)];
            all.extend(more.clone());
            let model = import(&all);
            assert_eq!(
                senders(&model, "LambdaFunctionWorkerCalls"),
                "none",
                "{model}"
            );
            assert_eq!(claimed(&model, ASK), want, "{model}");
        }
    }
    // One outside the state, by its permission or by its subscription alone.
    let other = TOPIC.replace("news", "old");
    assert_eq!(calls(&[from(&other), topic("")]), UNREAD);
    assert_eq!(calls(&[sub(FN, &other), topic("")]), UNREAD);
    assert_eq!(calls(&[sub(&format!("{FN}:live"), &other)]), UNREAD);
    // Every topic of the account.
    assert_eq!(
        calls(&[from(&TOPIC.replace("news", "*")), topic("")]),
        UNREAD
    );
}

#[test]
fn a_target_group_is_read_where_a_balancer_of_the_state_forwards_to_it() {
    let group = res(
        "aws_lb_target_group.fn",
        json!({"id": TG, "arn": TG, "region": "ap-northeast-1", "target_type": "lambda"}),
    );
    let attached = res(
        "aws_lb_target_group_attachment.fn",
        json!({"target_group_arn": TG, "target_id": FN}),
    );
    let from = permission(
        "p",
        json!({"principal": "elasticloadbalancing.amazonaws.com", "source_arn": TG}),
    );
    let balancer = [
        res(
            "aws_lb.web",
            json!({"id": LB, "arn": LB, "region": "ap-northeast-1", "load_balancer_type": "application",
                                  "subnets": [], "security_groups": []}),
        ),
        res(
            "aws_lb_listener.web",
            json!({"id": "l", "arn": "arn:l", "load_balancer_arn": LB,
            "default_action": [{"type": "forward", "target_group_arn": TG, "forward": []}]}),
        ),
    ];
    let with = |parts: &[&Value]| {
        let all: Vec<Value> = parts.iter().map(|p| (*p).clone()).collect();
        calls(&all)
    };
    let [lb, listener] = &balancer;
    assert_eq!(with(&[&from]), UNREAD);
    assert_eq!(with(&[&group, &from]), UNREAD);
    assert_eq!(with(&[&group, &attached]), UNREAD);
    assert_eq!(with(&[&group, &attached, &from]), UNREAD);
    assert_eq!(with(&[&group, &from, lb, listener]), UNREAD);
    assert_eq!(with(&[&group, &attached, &from, lb, listener]), "none");
}

#[test]
fn an_event_source_that_the_state_does_not_read_is_a_trace() {
    let mapping = |values: Value| {
        let mut v = json!({"function_name": "worker", "function_arn": FN, "enabled": true});
        v.as_object_mut()
            .unwrap()
            .extend(values.as_object().unwrap().clone());
        res("aws_lambda_event_source_mapping.m", v)
    };
    let queue = format!("arn:aws:sqs:ap-northeast-1:{A}:jobs");
    let jobs = res(
        "aws_sqs_queue.jobs",
        json!({"arn": queue, "name": "jobs", "url": "u", "region": "ap-northeast-1", "policy": ""}),
    );
    for source in [
        json!({"event_source_arn": format!("arn:aws:kinesis:ap-northeast-1:{A}:stream/s")}),
        json!({"event_source_arn": queue}),
        json!({"event_source_arn": null, "self_managed_event_source": [{}]}),
        json!({"event_source_arn": queue, "function_arn": null, "function_name": "worker:live"}),
    ] {
        assert_eq!(calls(&[mapping(source.clone())]), UNREAD, "{source}");
    }
    // A disabled one delivers nothing, and a queue of the state is the way in, also to an alias.
    let off = json!({"event_source_arn": format!("arn:aws:kinesis:ap-northeast-1:{A}:stream/s"), "enabled": false});
    assert_eq!(calls(&[mapping(off)]), "none");
    for arn in [FN.to_string(), format!("{FN}:live")] {
        let model = import(&[
            jobs.clone(),
            mapping(json!({"event_source_arn": queue, "function_arn": arn})),
        ]);
        assert_eq!(senders(&model, "LambdaFunctionWorkerCalls"), "none");
        assert!(
            line(&model, "LambdaFunctionWorker")
                .unwrap()
                .contains("SqsQueueJobsReaders"),
            "{model}"
        );
    }
}

/// CloudFront calls a function at the edge with no permission on it, and a notification may lack the one it needs.
#[test]
fn a_resource_that_names_the_function_calls_it() {
    let edge = res(
        "aws_cloudfront_distribution.d",
        json!({"default_cache_behavior": [{"lambda_function_association": [{"lambda_arn": format!("{FN}:7")}]}]}),
    );
    let api = res(
        "aws_apigatewayv2_integration.i",
        json!({"integration_uri": format!("arn:aws:apigateway:ap-northeast-1:lambda:path/2015-03-31/functions/{FN}/invocations")}),
    );
    let bucket = res(
        "aws_s3_bucket_notification.n",
        json!({"lambda_function": [{"lambda_function_arn": FN}]}),
    );
    for more in [edge, api, bucket] {
        let model = import(std::slice::from_ref(&more));
        assert_eq!(
            senders(&model, "LambdaFunctionWorkerCalls"),
            UNREAD,
            "{more}"
        );
        assert!(claimed(&model, ASK).starts_with("not decided"));
    }
    // What only describes it, or another function whose name begins the same.
    let alarm = res(
        "aws_cloudwatch_dashboard.a",
        json!({"dashboard_body": format!("{{\"x\": \"{FN}\"}}")}),
    );
    let other = res(
        "aws_s3_bucket_notification.n",
        json!({"lambda_function": [{"lambda_function_arn": format!("{FN}2")}]}),
    );
    assert_eq!(calls(&[alarm, other]), "none");
}

#[test]
fn a_url_is_a_channel_of_its_own() {
    let both = |more: &[Value]| {
        let model = import(more);
        [
            senders(&model, "LambdaFunctionUrlWorker"),
            senders(&model, "LambdaFunctionWorkerCalls"),
        ]
    };
    // The console writes the permission, so its absence closes nothing.
    assert_eq!(both(&[url(json!("NONE"), Value::Null)]), [ALL, "none"]);
    assert_eq!(both(&[url(Value::Null, Value::Null)]), [ALL, "none"]);
    assert_eq!(
        both(&[url(json!("AWS_IAM"), Value::Null)]),
        ["senders: []", "none"]
    );
    let model = import(&[url(json!("NONE"), Value::Null)]);
    assert_eq!(claimed(&model, ASK), "unmet");
    assert!(
        line(&model, "IdentityAnyone")
            .unwrap()
            .contains("write(LambdaFunctionUrlWorker).uncertain()"),
        "{model}"
    );
    let l = line(&model, "LambdaFunctionUrlWorker").unwrap();
    assert!(
        l.contains("terraform: \"aws_lambda_function_url.worker\""),
        "{l}"
    );
    // One that opens the URL opens no direct call.
    let open = |auth: &str| {
        [
            permission(
                "u",
                json!({"action": "lambda:InvokeFunctionUrl", "principal": "*", "function_url_auth_type": auth}),
            ),
            permission(
                "f",
                json!({"principal": "*", "invoked_via_function_url": true}),
            ),
        ]
    };
    let with = |auth: &str, of: &str| {
        let mut all = open(of).to_vec();
        all.push(url(json!(auth), Value::Null));
        both(&all)
    };
    assert_eq!(with("NONE", "NONE"), [ALL, "none"]);
    // Those for a URL without authorization are for one that this state does not hold.
    assert_eq!(with("AWS_IAM", "NONE"), ["senders: []", UNREAD]);
    // The second permission alone does not say which URL it is for.
    assert_eq!(with("AWS_IAM", "AWS_IAM"), [ALL, UNREAD]);
    // Without the flag anybody may call the function directly.
    assert_eq!(
        both(&[permission("f", json!({"principal": "*"}))]),
        ["none", ALL]
    );
    assert_eq!(both(&open("NONE")), ["none", UNREAD]);
    let named = permission(
        "u",
        json!({"action": "lambda:InvokeFunctionUrl", "principal": X, "function_url_auth_type": "AWS_IAM"}),
    );
    let account = format!("senders: [Account{X}]");
    assert_eq!(
        both(std::slice::from_ref(&named)),
        ["none", account.as_str()]
    );
    assert_eq!(
        both(&[named, url(json!("AWS_IAM"), Value::Null)]),
        [account.as_str(), "none"]
    );
}

/// Only the whole policy shows that nobody may.
#[test]
fn a_whole_policy_may_close_an_open_url() {
    let none = |more: Vec<Value>, qualifier: Value| {
        let mut all = more;
        all.push(url(json!("NONE"), qualifier));
        senders(&import(&all), "LambdaFunctionUrlWorker")
    };
    let st = |principal: Value, more: Value| {
        let mut v = json!({"Effect": "Allow", "Principal": principal, "Action": "lambda:InvokeFunctionUrl", "Resource": FN});
        v.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        json!([v])
    };
    let auth = |t: &str| json!({"Condition": {"StringEquals": {"lambda:FunctionUrlAuthType": t}}});
    let closed = "senders: []";
    assert_eq!(none(vec![policy(FN, json!([]))], Value::Null), closed);
    assert_eq!(
        none(vec![policy(FN, st(json!("*"), auth("NONE")))], Value::Null),
        ALL
    );
    assert_eq!(
        none(
            vec![policy(FN, st(json!("*"), auth("AWS_IAM")))],
            Value::Null
        ),
        closed
    );
    assert_eq!(
        none(
            vec![policy(
                FN,
                st(
                    json!("*"),
                    json!({"Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}})
                )
            )],
            Value::Null
        ),
        ALL
    );
    // The policy of the function is not that of the alias that the URL is on.
    assert_eq!(none(vec![policy(FN, json!([]))], json!("live")), ALL);
    assert_eq!(
        none(
            vec![policy(&format!("{FN}:live"), json!([]))],
            json!("live")
        ),
        closed
    );
    // One that is not read closes nothing, and leaves who may call directly open.
    let bad = res(
        "aws_lambda_resource_policy.p",
        json!({"resource_arn": FN, "policy": "{"}),
    );
    assert_eq!(none(vec![bad.clone()], Value::Null), ALL);
    assert_eq!(calls(&[bad]), UNREAD);
}

#[test]
fn whom_a_permission_names() {
    let named = |who: &str| permission("p", json!({"principal": who}));
    let app = |statements: Value| {
        let mut all = machine("app");
        all.push(role("app", "ec2.amazonaws.com", statements));
        all
    };
    // A role of the account by name is enough. Its account hands the word to the roles, which have none.
    let with = |who: &str| {
        let mut all = app(json!([]));
        all.push(named(who));
        calls(&all)
    };
    assert_eq!(with(&arn_of("app", A)), "senders: [InstanceApp]");
    assert_eq!(
        with(&format!("arn:aws:sts::{A}:assumed-role/app/x")),
        "senders: [InstanceApp]"
    );
    assert_eq!(with(&format!("arn:aws:iam::{A}:root")), "none");
    assert_eq!(with(&arn_of("gone", A)), UNREAD);
    assert_eq!(with("AROAEXAMPLEID"), UNREAD);
    assert_eq!(with(X), format!("senders: [Account{X}]"));
    assert_eq!(
        with(&format!("arn:aws:iam::{X}:user/u")),
        format!("senders: [Account{X}]")
    );
    // A role of another account of the state: both sides have to allow.
    let far = |statements: Value, more: Vec<Value>| {
        let mut all = machine_in("far", B);
        all.push(role_of("far", B, service("ec2.amazonaws.com"), statements));
        all.extend(more);
        calls(&all)
    };
    let own = may("lambda:InvokeFunction", FN);
    assert_eq!(far(json!([]), vec![]), "none");
    assert_eq!(far(own.clone(), vec![]), "senders: [InstanceApp]");
    assert_eq!(
        far(json!([]), vec![named(&arn_of("far", B))]),
        format!("senders: [Account{B}]")
    );
    assert_eq!(
        far(own, vec![named(&arn_of("far", B))]),
        format!("senders: [Account{B}, InstanceApp]")
    );
    let l = import(&[named(X)]);
    assert!(
        line(&l, &format!("IdentityAccount{X}"))
            .unwrap()
            .contains("write(LambdaFunctionWorkerCalls).uncertain()"),
        "{l}"
    );
    assert_eq!(claimed(&l, ASK), "met");
    assert_eq!(
        claimed(&l, "resistsCompromise(LambdaFunctionWorker, 1)"),
        "unmet"
    );
}

/// The names of the functions stay: the channel gives way.
#[test]
fn a_function_keeps_its_name_beside_a_channel_of_the_same() {
    let more = [
        function("worker_calls", &format!("{FN}-calls")),
        permission("p", json!({"principal": "*"})),
    ];
    let model = import(&more);
    let l = line(&model, "LambdaFunctionWorkerCalls").unwrap();
    assert!(
        l.contains("terraform: \"aws_lambda_function.worker_calls\""),
        "{l}"
    );
    assert!(
        line(&model, "LambdaFunctionWorkerCalls2")
            .unwrap()
            .contains("(calls)"),
        "{model}"
    );
}

/// `drift` compares the channel by its label, which holds no resource, and takes the user's word on senders not read.
#[test]
fn drift_compares_the_channel_of_the_calls() {
    let resources = |principal: &str| {
        let all = json!([
            function("worker", FN),
            permission(
                "p",
                json!({"principal": principal, "source_arn": "arn:aws:s3:::b"})
            ),
            url(json!("AWS_IAM"), Value::Null)
        ]);
        json!({"format_version": "1.0", "terraform_version": "1.17.0", "values": {"root_module": {"resources": all}}}).to_string()
    };
    let (_s, state) = fixture(&resources("s3.amazonaws.com"));
    let model = asked(&infracle(&["import", "terraform", &state]).stdout);
    let drift = |model: &str, state: &str| {
        let (_dir, path) = fixture(model);
        let r = infracle(&["drift", &path, state]);
        (r.code, r.stdout + &r.stderr)
    };
    for check in [ASK, "cannot(\"*\", \"delete\", LambdaFunctionWorker)", ""] {
        let model = format!("{model}\n{check}\n");
        assert_eq!(drift(&model, &state).0, 0, "{}", drift(&model, &state).1);
        let gone = model.edit("(calls)\"", "(other)\"");
        let (code, out) = drift(&gone, &state);
        assert_eq!(code, i32::from(!check.is_empty()), "{out}");
    }
    let model = format!("{model}\n{ASK}\n");
    let shut = model.replace(UNREAD, "senders: []");
    let (code, out) = drift(&shut, &state);
    assert!(
        code == 1 && out.contains("sendersUnread: model false, state true"),
        "{out}"
    );
}

/// A null in the state may be this function.
#[test]
fn what_does_not_say_of_which_function_it_is_may_be_of_this_one() {
    let unread = "senders: [], sendersUnread: true";
    let group = |target: Value| {
        res(
            "aws_lb_target_group_attachment.fn",
            json!({"target_group_arn": TG, "target_id": target, "region": "ap-northeast-1"}),
        )
    };
    let of = |ty: &str| {
        res(
            "aws_lb_target_group.fn",
            json!({"arn": TG, "target_type": ty, "region": "ap-northeast-1"}),
        )
    };
    assert_eq!(calls(&[of("lambda"), group(json!(null))]), unread);
    assert_eq!(calls(&[of("ip"), group(json!(null))]), "none");
    assert_eq!(calls(&[of("ip"), group(json!("10.0.0.1"))]), "none");
    let sent = res(
        "aws_sns_topic_subscription.s",
        json!({"topic_arn": null, "protocol": null, "endpoint": null}),
    );
    assert_eq!(calls(&[sent]), unread);
    // An open URL that the whole policy closes, beside a permission that may be for it.
    let closed = [url(json!("NONE"), json!(null)), policy(FN, json!([]))];
    let of_url = |more: Option<Value>| {
        let all: Vec<Value> = closed.iter().cloned().chain(more).collect();
        senders(&import(&all), "LambdaFunctionUrlWorker")
    };
    assert_eq!(of_url(None), "senders: []");
    let p = permission("p", json!({"function_name": null, "principal": "*"}));
    assert_eq!(of_url(Some(p)), unread);
}

/// A policy of a role that the state gives in no form that is read may allow a call.
#[test]
fn a_policy_that_is_not_read_may_let_its_role_call() {
    let with = |text: Value| {
        let own = json!({"role": "app", "name": "p", "policy": text});
        let mut all = vec![
            role("app", "ec2.amazonaws.com", json!([])),
            res("aws_iam_role_policy.p", own),
        ];
        all.extend(machine("app"));
        calls(&all)
    };
    let allowed = "senders: [InstanceApp]";
    assert_eq!(with(json!("{oops")), allowed);
    assert_eq!(with(json!(null)), allowed);
    let read = with(json!(doc(may("s3:GetObject", "*"))));
    assert_eq!(read, "none");
}

/// Who may call by a URL that the state does not hold writes the calls, as far as the state shows.
#[test]
fn a_right_on_a_url_outside_the_state_is_an_unsure_write_of_the_calls() {
    let of = |st: Value, more: &[Value]| {
        let mut all = vec![role("app", "ec2.amazonaws.com", json!([st]))];
        all.extend(machine("app"));
        all.extend(more.iter().cloned());
        let model = import(&all);
        let set = line(&model, "IamRoleApp").unwrap().to_string();
        (senders(&model, "LambdaFunctionWorkerCalls"), set)
    };
    let write = "write(LambdaFunctionWorkerCalls).uncertain()";
    let by_url = json!({"Effect": "Allow", "Action": "lambda:InvokeFunctionUrl", "Resource": FN});
    let via = json!({"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": FN,
                     "Condition": {"Bool": {"lambda:InvokedViaFunctionUrl": "true"}}});
    for st in [&by_url, &via] {
        let (from, set) = of(st.clone(), &[]);
        assert_eq!(from, "senders: [InstanceApp]");
        assert!(set.contains(write), "{set}");
    }
    let (from, set) = of(by_url, &[url(json!("AWS_IAM"), json!(null))]);
    assert_eq!(from, "none");
    assert!(!set.contains(write), "{set}");
    // Whoever may open a URL lets anybody call.
    let opens =
        json!({"Effect": "Allow", "Action": "lambda:UpdateFunctionUrlConfig", "Resource": FN});
    let (from, set) = of(opens, &[]);
    assert_eq!(from, "senders: [InstanceApp]");
    assert!(
        set.contains("grant(LambdaFunctionWorkerCalls).uncertain()"),
        "{set}"
    );
    // The action has no such key, so the condition is never true.
    let never = json!({"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": FN,
                       "Condition": {"StringEquals": {"lambda:FunctionUrlAuthType": "NONE"}}});
    assert_eq!(of(never, &[]).0, "none");
    // Who may call an open URL may do so without the right.
    let (from, _) = of(via, &[url(json!("NONE"), json!(null))]);
    assert_eq!(from, "none");
}

/// What calls a function by its own resource, without a permission in the state.
#[test]
fn a_rotation_a_filter_and_a_hook_call_the_function_they_name() {
    let hook = json!([{"lifecycle_hook": [{"hook_target_arn": FN}]}]);
    for (address, values, traced) in [
        (
            "aws_secretsmanager_secret_rotation.r",
            json!({"rotation_lambda_arn": FN}),
            true,
        ),
        (
            "aws_cloudwatch_log_subscription_filter.f",
            json!({"destination_arn": FN}),
            true,
        ),
        (
            "aws_ecs_service.s",
            json!({"deployment_configuration": hook}),
            true,
        ),
        (
            "aws_secretsmanager_secret_version.v",
            json!({"secret_string": FN}),
            false,
        ),
        (
            "aws_cloudwatch_log_group.g",
            json!({"tags": {"of": FN}}),
            false,
        ),
    ] {
        let want = if traced {
            "senders: [], sendersUnread: true"
        } else {
            "none"
        };
        assert_eq!(calls(&[res(address, values)]), want, "{address}");
    }
}

/// Every form in one state, made with `terraform` and mock providers. The answers are in the header of the intent, which
/// every sample's test reads.
#[test]
fn the_sample_is_what_the_import_writes() {
    let state = "prototype/terraform/patterns/aws-function-calls/state.json";
    let r = infracle(&["import", "terraform", state]);
    assert_eq!(
        r.stdout,
        sample_text("terraform-function-calls/generated.infra")
    );
    let model = sample("terraform-function-calls/intent.infra");
    let r = infracle(&["drift", &model, state]);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
}
