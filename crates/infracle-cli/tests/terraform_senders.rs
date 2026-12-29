//! Who may send to a queue or a topic of a state, read as who may call a function (docs/callers.md, Senders of queues and
//! topics): a row of the memo each, and that no trace of a sender is lost on the way to a function.

mod common;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";
const B: &str = "222222222222";
const FN: &str = "arn:aws:lambda:ap-northeast-1:111111111111:function:worker";
const JOBS: &str = "arn:aws:sqs:ap-northeast-1:111111111111:jobs";
const URL: &str = "https://sqs.ap-northeast-1.amazonaws.com/111111111111/jobs";
const DEAD: &str = "arn:aws:sqs:ap-northeast-1:111111111111:dead";
const NEWS: &str = "arn:aws:sns:ap-northeast-1:111111111111:news";
const GONE: &str = "arn:aws:sns:ap-northeast-1:111111111111:gone";
const NOBODY: &str = "senders: []";
const SOMEBODY: &str = "senders: [], sendersUnread: true";
const ANYONE: &str = "sendersAll: true";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    let v = values.as_object_mut().unwrap();
    v.entry("id").or_insert(json!(name));
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name, "schema_version": 0, "values": values})
}

fn doc(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn may(action: &str, on: &str) -> Value {
    json!([{"Effect": "Allow", "Action": action, "Resource": on}])
}

fn queue(name: &str, policy: Value) -> Value {
    res(
        &format!("aws_sqs_queue.{name}"),
        json!({"name": name, "arn": JOBS.replace("jobs", name), "url": URL.replace("jobs", name), "policy": policy,
               "redrive_policy": ""}),
    )
}

fn topic(policy: Value) -> Value {
    res(
        "aws_sns_topic.news",
        json!({"name": "news", "arn": NEWS, "policy": policy}),
    )
}

fn subscription(topic: &str, protocol: &str, endpoint: Value, redrive: &str) -> Value {
    res(
        "aws_sns_topic_subscription.s",
        json!({"arn": format!("{topic}:0"), "topic_arn": topic, "protocol": protocol, "endpoint": endpoint,
               "redrive_policy": redrive}),
    )
}

fn redrive(to: &str) -> String {
    json!({"deadLetterTargetArn": to, "maxReceiveCount": 3}).to_string()
}

fn role_of(name: &str, account: &str, trust: Value, statements: Value) -> Value {
    res(
        &format!("aws_iam_role.{name}"),
        json!({"name": name, "arn": format!("arn:aws:iam::{account}:role/{name}"),
               "assume_role_policy": doc(json!([{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": trust}])),
               "permissions_boundary": "", "managed_policy_arns": [],
               "inline_policy": [{"name": "p", "policy": doc(statements)}]}),
    )
}

fn function(name: &str, role: &str, more: Value) -> Value {
    let mut values = json!({"function_name": name, "arn": FN.replace("worker", name), "region": "ap-northeast-1",
        "role": format!("arn:aws:iam::{A}:role/{role}"), "environment": [], "vpc_config": [], "kms_key_arn": ""});
    let more = more.as_object().unwrap().clone();
    values.as_object_mut().unwrap().extend(more);
    res(&format!("aws_lambda_function.{name}"), values)
}

fn mapping() -> Value {
    res(
        "aws_lambda_event_source_mapping.m",
        json!({"event_source_arn": JOBS, "function_arn": FN, "function_name": FN, "enabled": true}),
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

/// The import of the queue `jobs` with the policy, which a function reads, and `more`.
fn with(policy: Value, more: &[Value]) -> String {
    let mut all = vec![
        queue("jobs", policy),
        function("worker", "none", json!({})),
        mapping(),
    ];
    all.extend(more.iter().cloned());
    imported(&all)
}

fn line<'m>(model: &'m str, name: &str) -> &'m str {
    let start = format!("const {name}: ");
    let mut lines = model.lines();
    lines
        .find(|l| l.starts_with(&start))
        .unwrap_or_else(|| panic!("no {name} in\n{model}"))
}

/// Who may send to the channel `name`, as the import writes it.
fn senders<'m>(model: &'m str, name: &str) -> &'m str {
    let l = line(model, name);
    &l[l.find("senders").unwrap()..l.find(", deliversTo").unwrap()]
}

/// What `resistsCompromise(LambdaFunctionWorker, 0)` says once the user knows of every other caller.
fn verdict(model: &str) -> String {
    let account = format!("const AwsAccount{A}: Account = {{ ");
    assert!(model.contains(&account), "{model}");
    let mut model = model.replace(&account, &format!("{account}noUnseenCallers: true, "));
    if !model.contains("const Internet: ") {
        model.push_str("\nconst Internet: Network = { label: \"internet\" }\n");
    }
    model.push_str(
        "const Edge: Component = { label: \"edge\", type: \"vm\", attaches: [Internet], compromisable: false }\n\
         resistsCompromise(LambdaFunctionWorker, 0)\n",
    );
    let (_dir, path) = fixture(&model);
    let run = infracle(&["compromise", &path]);
    let head = "resistsCompromise(LambdaFunctionWorker, 0) from Internet: ";
    let mut lines = run.stdout.lines();
    let found = lines.find_map(|l| l.strip_prefix(head));
    found
        .unwrap_or_else(|| panic!("{}{}", run.stdout, run.stderr))
        .to_string()
}

const UNREAD: &str = "not decided (the senders of SqsQueueJobs are not all read)";

#[test]
fn a_queue_with_no_policy_and_no_right_on_it_has_no_sender() {
    let model = with(json!(""), &[]);
    assert_eq!(senders(&model, "SqsQueueJobs"), NOBODY);
    assert_eq!(verdict(&model), "met");
}

#[test]
fn who_may_send_by_a_right_and_is_not_named_is_a_trace() {
    let service = |s: &str| json!({"Service": s});
    let send = || may("sqs:SendMessage", JOBS);
    let user = res(
        "aws_iam_user.ann",
        json!({"name": "ann", "arn": format!("arn:aws:iam::{A}:user/ann")}),
    );
    let of_user = res(
        "aws_iam_user_policy.p",
        json!({"user": "ann", "name": "p", "policy": doc(send())}),
    );
    let of_group = res(
        "aws_iam_group_policy.p",
        json!({"group": "ops", "name": "p", "policy": doc(send())}),
    );
    let elsewhere = res(
        "aws_iam_role_policy.p",
        json!({"role": "elsewhere", "name": "p", "policy": doc(send())}),
    );
    let lambda = || service("lambda.amazonaws.com");
    let run_as = |r: &str| function("other", r, json!({}));
    let cases: [(&str, Vec<Value>, &str); 13] = [
        (
            "a role that no part takes",
            vec![role_of("ci", A, service("ec2.amazonaws.com"), send())],
            SOMEBODY,
        ),
        (
            "a role that a part takes",
            vec![role_of("r", A, lambda(), send()), run_as("r")],
            "senders: [LambdaFunctionOther]",
        ),
        (
            "a role that others take too",
            vec![
                role_of(
                    "r",
                    A,
                    json!({"Service": "lambda.amazonaws.com", "AWS": format!("arn:aws:iam::{B}:root")}),
                    send(),
                ),
                run_as("r"),
            ],
            "senders: [LambdaFunctionOther], sendersUnread: true",
        ),
        (
            "the right to write the policy of the queue",
            vec![
                role_of("r", A, lambda(), may("sqs:SetQueueAttributes", JOBS)),
                run_as("r"),
            ],
            "senders: [LambdaFunctionOther]",
        ),
        (
            "the right to add a statement to it",
            vec![
                role_of("r", A, lambda(), may("sqs:AddPermission", "*")),
                run_as("r"),
            ],
            "senders: [LambdaFunctionOther]",
        ),
        (
            "a right that sends nothing",
            vec![role_of("ci", A, lambda(), may("sqs:ReceiveMessage", JOBS))],
            NOBODY,
        ),
        (
            "a role that is denied",
            vec![role_of(
                "ci",
                A,
                lambda(),
                json!([{"Effect": "Allow", "Action": "sqs:*", "Resource": "*"},
                       {"Effect": "Deny", "Action": "sqs:*", "Resource": JOBS}]),
            )],
            NOBODY,
        ),
        (
            "a role of another account, which the queue does not let in",
            vec![role_of("ci", B, lambda(), send())],
            NOBODY,
        ),
        ("a user", vec![user, of_user], SOMEBODY),
        ("a group", vec![of_group], SOMEBODY),
        ("a role of another state", vec![elsewhere], SOMEBODY),
        (
            "a group that is denied",
            vec![res(
                "aws_iam_group_policy.p",
                json!({"group": "ops", "name": "p", "policy": doc(json!([
                    {"Effect": "Allow", "Action": "sqs:*", "Resource": "*"},
                    {"Effect": "Deny", "Action": "sqs:*", "Resource": JOBS}]))}),
            )],
            NOBODY,
        ),
        (
            "a right on another queue",
            vec![role_of("ci", A, lambda(), may("sqs:SendMessage", DEAD))],
            NOBODY,
        ),
    ];
    for (what, more, want) in cases {
        let model = with(json!(""), &more);
        assert_eq!(senders(&model, "SqsQueueJobs"), want, "{what}");
        if want == SOMEBODY {
            assert_eq!(verdict(&model), UNREAD, "{what}");
        }
    }
    // A policy that is not read may allow it.
    for text in [json!(null), json!("{not json")] {
        let mut role = role_of("ci", A, lambda(), json!([]));
        role["values"]["inline_policy"][0]["policy"] = text;
        assert_eq!(senders(&with(json!(""), &[role]), "SqsQueueJobs"), SOMEBODY);
    }
}

#[test]
fn whom_the_policy_of_a_queue_lets_in_is_read_as_that_of_a_function() {
    let from = |who: Value, condition: Value| {
        let mut st = json!({"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": JOBS, "Principal": who});
        if !condition.is_null() {
            st["Condition"] = condition;
        }
        json!(doc(json!([st])))
    };
    let sns = json!({"Service": "sns.amazonaws.com"});
    let s3 = json!({"Service": "s3.amazonaws.com"});
    let source = |arn: &str| json!({"ArnEquals": {"aws:SourceArn": arn}});
    let own = json!({"StringEquals": {"aws:SourceAccount": A}});
    let cases = [
        ("no policy that the state gives", json!(null), SOMEBODY),
        ("one that is not read", json!("{not json"), SOMEBODY),
        ("anyone", from(json!("*"), json!(null)), ANYONE),
        (
            "a service without a source",
            from(s3.clone(), json!(null)),
            ANYONE,
        ),
        (
            "a source of any account",
            from(s3.clone(), source("arn:aws:s3:::*")),
            ANYONE,
        ),
        (
            "a bucket",
            from(s3.clone(), source("arn:aws:s3:::uploads")),
            SOMEBODY,
        ),
        ("a service for this account", from(s3, own), SOMEBODY),
        (
            "anyone for a topic elsewhere",
            from(json!("*"), source(GONE)),
            SOMEBODY,
        ),
        (
            "a topic elsewhere",
            from(sns.clone(), source(GONE)),
            SOMEBODY,
        ),
        ("a topic of the state", from(sns, source(NEWS)), NOBODY),
        (
            "a role that the state does not hold",
            from(
                json!({"AWS": format!("arn:aws:iam::{A}:role/x")}),
                json!(null),
            ),
            SOMEBODY,
        ),
        (
            "the account itself",
            from(
                json!({"AWS": format!("arn:aws:iam::{A}:root")}),
                json!(null),
            ),
            NOBODY,
        ),
        (
            "another account",
            from(
                json!({"AWS": format!("arn:aws:iam::{B}:root")}),
                json!(null),
            ),
            "senders: [Account222222222222]",
        ),
        (
            "a unique id",
            from(json!({"AWS": "AROAEXAMPLEEXAMPLE"}), json!(null)),
            SOMEBODY,
        ),
        (
            "an identity provider",
            from(json!({"Federated": "accounts.google.com"}), json!(null)),
            SOMEBODY,
        ),
    ];
    for (what, policy, want) in cases {
        let model = with(policy, &[topic(json!(""))]);
        assert_eq!(senders(&model, "SqsQueueJobs"), want, "{what}");
        let says = match want {
            SOMEBODY => UNREAD,
            ANYONE => "unmet",
            _ => "met",
        };
        assert_eq!(verdict(&model), says, "{what}");
        let delivers = line(&model, "SqsQueueJobs").contains("fulfils: [SnsTopicNewsReaders]");
        assert_eq!(delivers, what == "a topic of the state", "{what}");
    }
}

/// The policy that AWS gives a topic says that somebody may publish for its account, and not who.
#[test]
fn a_trace_on_a_topic_goes_through_a_queue_to_the_function() {
    let default = json!([{"Effect": "Allow", "Action": ["SNS:Publish", "SNS:Subscribe"], "Resource": NEWS,
        "Principal": {"AWS": "*"}, "Condition": {"StringEquals": {"AWS:SourceOwner": A}}}]);
    let sub = subscription(NEWS, "sqs", json!(JOBS), "");
    let model = with(json!(""), &[topic(json!(doc(default))), sub.clone()]);
    assert_eq!(senders(&model, "SnsTopicNews"), SOMEBODY);
    assert_eq!(senders(&model, "SqsQueueJobs"), NOBODY);
    assert_eq!(
        verdict(&model),
        "not decided (the senders of SnsTopicNews are not all read)"
    );
    let model = with(json!(""), &[topic(json!("")), sub]);
    assert_eq!(verdict(&model), "met");
}

#[test]
fn a_subscription_whose_topic_or_queue_the_state_does_not_show_is_a_trace() {
    for (sub, want) in [
        (subscription(GONE, "sqs", json!(JOBS), ""), SOMEBODY),
        (subscription(NEWS, "sqs", json!(null), ""), SOMEBODY),
        (subscription(NEWS, "https", json!(null), ""), NOBODY),
    ] {
        let model = with(json!(""), &[topic(json!("")), sub.clone()]);
        assert_eq!(senders(&model, "SqsQueueJobs"), want, "{sub}");
    }
}

#[test]
fn what_names_a_queue_or_a_topic_may_send_to_it() {
    let config = |ty: &str, block: &str, more: Value| {
        let mut values = json!({ block: [{"on_failure": [{"destination_arn": JOBS}]}] });
        let more = more.as_object().unwrap().clone();
        values.as_object_mut().unwrap().extend(more);
        res(&format!("{ty}.c"), values)
    };
    let cases = [
        (
            res(
                "aws_s3_bucket_notification.n",
                json!({"bucket": "b", "queue": [{"queue_arn": JOBS, "events": ["s3:ObjectCreated:*"]}]}),
            ),
            SOMEBODY,
        ),
        (
            res(
                "aws_cloudwatch_event_target.t",
                json!({"rule": "r", "arn": JOBS}),
            ),
            SOMEBODY,
        ),
        (
            config(
                "aws_lambda_function_event_invoke_config",
                "destination_config",
                json!({"function_name": "other"}),
            ),
            SOMEBODY,
        ),
        (
            function(
                "other",
                "none",
                json!({"dead_letter_config": [{"target_arn": JOBS}]}),
            ),
            SOMEBODY,
        ),
        // The policy of the queue as the other provider writes it, by the URL.
        (
            res("awscc_sqs_queue_policy.p", json!({"queues": [URL]})),
            SOMEBODY,
        ),
        // Another queue, whose name begins with that of this one.
        (
            res(
                "aws_cloudwatch_event_target.t",
                json!({"rule": "r", "arn": format!("{JOBS}.fifo")}),
            ),
            NOBODY,
        ),
        // It only tells the function of the queue.
        (
            function(
                "other",
                "none",
                json!({"environment": [{"variables": {"QUEUE": JOBS}}]}),
            ),
            NOBODY,
        ),
    ];
    for (r, want) in cases {
        let model = with(json!(""), std::slice::from_ref(&r));
        assert_eq!(senders(&model, "SqsQueueJobs"), want, "{r}");
    }
    let alarm = res(
        "aws_cloudwatch_metric_alarm.a",
        json!({"alarm_name": "a", "alarm_actions": [NEWS]}),
    );
    let model = with(json!(""), &[topic(json!("")), alarm]);
    assert_eq!(senders(&model, "SnsTopicNews"), SOMEBODY);
}

/// Whoever puts a message into a queue has it in the queue of its dead letters.
#[test]
fn dead_letters_are_delivered() {
    let to_jobs = |r: &mut Value| r["values"]["redrive_policy"] = json!(redrive(JOBS));
    let open = json!(doc(
        json!([{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": DEAD, "Principal": "*"}])
    ));
    // The names are turned: `dead` is where the messages come from.
    let mut from = queue("dead", open.clone());
    to_jobs(&mut from);
    let own = with(json!(""), &[from]);
    let by_resource = with(
        json!(""),
        &[
            queue("dead", open.clone()),
            res(
                "aws_sqs_queue_redrive_policy.r",
                json!({"queue_url": URL.replace("jobs", "dead"), "redrive_policy": redrive(JOBS)}),
            ),
        ],
    );
    for model in [own, by_resource] {
        assert_eq!(senders(&model, "SqsQueueJobs"), NOBODY);
        assert!(line(&model, "SqsQueueJobs").contains("fulfils: [SqsQueueDeadReaders]"));
        assert_eq!(verdict(&model), "unmet");
        assert!(!model.contains("not modeled: aws_sqs_queue_redrive_policy"));
    }
    let closed = with(json!(""), &[queue("dead", open)]);
    assert_eq!(verdict(&closed), "met");
    // Those of a subscription, and of a queue that is not in the state.
    let sub = |t: &str| subscription(t, "https", json!("https://x.example"), &redrive(JOBS));
    let model = with(json!(""), &[topic(json!("")), sub(NEWS)]);
    assert!(line(&model, "SqsQueueJobs").contains("fulfils: [SnsTopicNewsReaders]"));
    let model = with(json!(""), &[sub(GONE)]);
    assert_eq!(senders(&model, "SqsQueueJobs"), SOMEBODY);
    let elsewhere = res(
        "aws_sqs_queue_redrive_policy.r",
        json!({"queue_url": URL.replace("jobs", "gone"), "redrive_policy": redrive(JOBS)}),
    );
    let model = with(json!(""), &[elsewhere]);
    assert_eq!(senders(&model, "SqsQueueJobs"), SOMEBODY);
}

/// One queue more of the account that may send says nothing of who is in that account.
#[test]
fn another_account_stays_a_sender_where_the_state_has_a_queue_of_it() {
    let lets = json!(doc(
        json!([{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": JOBS,
            "Principal": {"AWS": format!("arn:aws:iam::{B}:root")}}])
    ));
    let mut theirs = queue("theirs", json!(""));
    theirs["values"]["arn"] = json!(format!("arn:aws:sqs:ap-northeast-1:{B}:theirs"));
    for more in [vec![], vec![theirs]] {
        let model = with(lets.clone(), &more);
        assert_eq!(
            senders(&model, "SqsQueueJobs"),
            "senders: [Account222222222222]"
        );
    }
}

/// What does not say of which queue it is may be of each.
#[test]
fn a_policy_or_a_redrive_that_names_no_queue_is_a_trace_on_each() {
    let nameless = |ty: &str, values: Value| res(&format!("{ty}.x"), values);
    let open =
        doc(json!([{"Effect": "Allow", "Action": "sqs:*", "Resource": "*", "Principal": "*"}]));
    for r in [
        nameless(
            "aws_sqs_queue_policy",
            json!({"queue_url": null, "policy": open}),
        ),
        nameless(
            "aws_sqs_queue_redrive_policy",
            json!({"queue_url": URL, "redrive_policy": null}),
        ),
        nameless(
            "aws_sqs_queue_redrive_policy",
            json!({"queue_url": URL, "redrive_policy": "{oops"}),
        ),
    ] {
        let model = with(json!(""), std::slice::from_ref(&r));
        assert_eq!(senders(&model, "SqsQueueJobs"), SOMEBODY, "{r}");
    }
    // A policy resource sets the whole policy, so what the queue itself has is from before.
    let whole = nameless(
        "aws_sqs_queue_policy",
        json!({"queue_url": URL, "policy": ""}),
    );
    assert_eq!(
        senders(&with(json!(null), &[whole]), "SqsQueueJobs"),
        NOBODY
    );
}
