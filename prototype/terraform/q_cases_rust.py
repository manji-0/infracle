"""Writes the REWRITES table of crates/infracle-cli/tests/terraform_qsecure.rs from the output of
q_cases.py: the same edits in Rust, and the lines each changes.

usage: python3 q_cases_rust.py DIFFS_JSON > rows.rs
"""
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
exec(open(os.path.join(here, 'q_cases.py')).read().split("if __name__")[0])
diffs = json.load(open(sys.argv[1]))

# The same edits as cases.py, in Rust. `JOBS`, `RESULTS` and `ORDERS` are the ARNs of the queues
# and the topic; `doc` wraps statements; `allow` and `deny` build one.
RUST = {
'deny': '|s| set_policy(s, "app", "send-jobs", doc(json!([allow("sqs:SendMessage", JOBS), deny("sqs:Send*", "arn:aws:sqs:*:*:jo*")])))',
'deny that names another queue': '|s| set_policy(s, "app", "send-jobs", doc(json!([allow("sqs:SendMessage", JOBS), deny("sqs:SendMessage", RESULTS)])))',
'action prefix': '|s| set_policy(s, "app", "send-jobs", doc(json!([allow("sqs:Send*", JOBS)])))',
'action prefix that does not reach the send': '|s| set_policy(s, "worker", "send-results", doc(json!([allow("sqs:Receive*", "arn:aws:sqs:ap-northeast-1:111122223333:result*")])))',
'resource prefix that does not match': '|s| set_policy(s, "worker", "send-results", doc(json!([allow("sqs:Send*", "arn:aws:sqs:ap-northeast-1:111122223333:resul")])))',
'action in capitals': '|s| set_customer_policy(s, doc(json!([allow(json!(["SNS:PUBLISH"]), json!([ORDERS]))])))',
'resource in another case': '|s| set_customer_policy(s, doc(json!([allow(json!(["sns:Publish"]), json!(["arn:aws:sns:ap-northeast-1:111122223333:Orders"]))])))',
'not action and not resource': '|s| set_policy(s, "app", "send-jobs", doc(json!([{"Effect": "Allow", "NotAction": ["sqs:Receive*", "sqs:Delete*"], "NotResource": RESULTS}])))',
'statement an object, action a string': '|s| set_policy(s, "app", "send-jobs", doc(allow("sqs:SendMessage", JOBS)))',
'condition on an allow': '|s| set_policy(s, "app", "send-jobs", doc(json!([with(allow("sqs:SendMessage", JOBS), "Condition", json!({"StringEquals": {"aws:PrincipalTag/team": "app"}}))])))',
'condition on a deny': '|s| set_policy(s, "app", "send-jobs", doc(json!([allow("sqs:SendMessage", JOBS), with(deny("sqs:SendMessage", JOBS), "Condition", json!({"Bool": {"aws:SecureTransport": "false"}}))])))',
'star with another condition key': '|s| audit_policy(s, with(with(allow("sqs:SendMessage", AUDIT), "Principal", json!("*")), "Condition", json!({"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}})))',
'star with a source key and another': '|s| audit_policy(s, with(with(allow("sqs:SendMessage", AUDIT), "Principal", json!("*")), "Condition", json!({"ArnEquals": {"aws:SourceArn": ORDERS}, "IpAddress": {"aws:SourceIp": "203.0.113.0/24"}})))',
'star with source keys only': '|s| audit_policy(s, with(with(allow("sqs:SendMessage", AUDIT), "Principal", json!({"AWS": "*"})), "Condition", json!({"StringEquals": {"AWS:SourceOwner": ACCOUNT, "aws:SourceAccount": ACCOUNT}})))',
'star with no condition': '|s| audit_policy(s, with(allow("sqs:SendMessage", AUDIT), "Principal", json!("*")))',
'star with an empty condition': '|s| audit_policy(s, with(with(allow("sqs:SendMessage", AUDIT), "Principal", json!("*")), "Condition", json!({})))',
'star denied': '|s| audit_policy(s, with(deny("sqs:SendMessage", AUDIT), "Principal", json!("*")))',
'star for another action': '|s| audit_policy(s, with(allow("sqs:ReceiveMessage", AUDIT), "Principal", json!("*")))',
'a service': '|s| audit_policy(s, with(allow("sqs:SendMessage", AUDIT), "Principal", json!({"Service": "sns.amazonaws.com"})))',
'another account by role': '|s| partner_policy(s, json!({"AWS": "arn:aws:iam::999988887777:role/ci"}))',
'two other accounts, one by id': '|s| partner_policy(s, json!({"AWS": ["999988887777", "arn:aws:iam::444455556666:root"]}))',
'the same account root': '|s| partner_policy(s, json!({"AWS": "arn:aws:iam::111122223333:root"}))',
'the same account role that a part takes': '|s| set(s, "aws_sqs_queue.jobs", "policy", json!(doc(with(allow("sqs:SendMessage", JOBS), "Principal", json!({"AWS": ["arn:aws:iam::111122223333:role/batch"]}))).to_string()))',
'the same account role that no part takes': '|s| set(s, "aws_sqs_queue.jobs", "policy", json!(doc(with(allow("sqs:SendMessage", JOBS), "Principal", json!({"AWS": "arn:aws:iam::111122223333:role/ci"}))).to_string()))',
'a resource policy of the topic': '''|s| {
            let policy = doc(with(allow("sns:Publish", ORDERS), "Principal", json!({"AWS": "arn:aws:iam::111122223333:role/app"})));
            add_resource(s, "aws_sns_topic_policy.orders", json!({"arn": ORDERS, "id": ORDERS, "owner": ACCOUNT, "policy": policy.to_string(), "region": "ap-northeast-1"}));
        }''',
'an unknown managed policy': '''|s| {
            let arn = "arn:aws:iam::aws:policy/AWSLambdaSQSQueueExecutionRole2";
            values(s, "aws_iam_role.worker")["managed_policy_arns"].as_array_mut().unwrap().push(json!(arn));
            add_resource(s, "aws_iam_role_policy_attachment.worker_extra", json!({"id": format!("worker/{arn}"), "policy_arn": arn, "role": "worker"}));
        }''',
'a known managed policy that sends': '|s| values(s, "aws_iam_role.worker")["managed_policy_arns"].as_array_mut().unwrap().push(json!("arn:aws:iam::aws:policy/AmazonSNSFullAccess"))',
'the managed policies blanked in the role': '''|s| {
            for role in ["worker", "reporter"] {
                set(s, &format!("aws_iam_role.{role}"), "managed_policy_arns", json!([]));
            }
        }''',
'the attachments removed': '''|s| {
            for a in ["worker_sqs", "reporter_sqs", "reporter_insights"] {
                remove_resource(s, &format!("aws_iam_role_policy_attachment.{a}"));
            }
        }''',
'the inline policies blanked in the roles': '''|s| {
            for role in ["app", "ci", "notifier", "reports", "worker"] {
                set(s, &format!("aws_iam_role.{role}"), "inline_policy", json!([]));
            }
        }''',
'the role policies removed': '''|s| {
            for p in ["app_send", "ci_publish", "notifier_results", "reports_sqs", "worker_results"] {
                remove_resource(s, &format!("aws_iam_role_policy.{p}"));
            }
        }''',
'the policy of the queue blanked in the queue': '''|s| {
            set(s, "aws_sqs_queue.open", "policy", json!(""));
            set(s, "aws_sqs_queue.partner_in", "policy", json!(""));
        }''',
'the policy of the queue blanked in the policy resource': '''|s| {
            remove_resource(s, "aws_sqs_queue_policy.open");
            remove_resource(s, "aws_sqs_queue_policy.partner_in");
        }''',
'a mapping disabled': '|s| set(s, "aws_lambda_event_source_mapping.worker_jobs", "enabled", json!(false))',
'every mapping of a queue disabled and removed': '|s| remove_resource(s, "aws_lambda_event_source_mapping.reporter_results")',
'a subnet that is not in the state': '|s| values(s, "aws_lambda_function.worker")["vpc_config"][0]["subnet_ids"] = json!(["subnet-private-a", "subnet-gone"])',
'a group that is not in the state': '|s| values(s, "aws_lambda_function.worker")["vpc_config"][0]["security_group_ids"] = json!(["sg-worker", "sg-gone"])',
'a function with no vpc_config': '|s| set(s, "aws_lambda_function.worker", "vpc_config", json!([]))',
'a subscription to a queue that is not in the state': '|s| set(s, "aws_sns_topic_subscription.orders_audit", "endpoint", json!("arn:aws:sqs:ap-northeast-1:111122223333:gone"))',
'a topic subscribed by a queue': '''|s| {
            let sub = values(s, "aws_sns_topic_subscription.orders_partner");
            sub["protocol"] = json!("sqs");
            sub["endpoint"] = json!(JOBS);
        }''',
}
assert set(RUST) == {n for n, _ in CASES}, set(RUST) ^ {n for n, _ in CASES}

def lit(l):
    assert '"##' not in l
    return 'r##"' + l + '"##'

rows = []
for name, _ in CASES:
    removed, added = diffs[name]
    removed = [l for l in removed if l != '']
    added = [l for l in added if l != '']
    def arr(ls):
        return '&[' + ''.join('\n            ' + lit(l) + ',' for l in ls) + ('\n        ' if ls else '') + ']'
    rows.append(f'''    Rewrite {{
        name: {json.dumps(name)},
        edit: {RUST[name]},
        removed: {arr(removed)},
        added: {arr(added)},
    }},''')
sys.stdout.write('\n'.join(rows) + '\n')
