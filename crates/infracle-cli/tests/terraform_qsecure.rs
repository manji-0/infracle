//! Queues, topics and functions in `infracle import terraform` and `infracle drift`
//! (docs/compromise.md, S3b), on `prototype/terraform/qsecure.tfstate.json` and on edits of it:
//! the expected files and the verdicts of the example, how the IAM policies are read, what the
//! mappings and subscriptions deliver, and every row of the drift table.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

const SAMPLE: &str = "terraform-queue-secure";
const ACCOUNT: &str = "111122223333";
const JOBS: &str = "arn:aws:sqs:ap-northeast-1:111122223333:jobs";
const RESULTS: &str = "arn:aws:sqs:ap-northeast-1:111122223333:results";
const AUDIT: &str = "arn:aws:sqs:ap-northeast-1:111122223333:audit";
const PARTNER_IN: &str = "arn:aws:sqs:ap-northeast-1:111122223333:partner-in";
const ORDERS: &str = "arn:aws:sns:ap-northeast-1:111122223333:orders";

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn state_named(file: &str) -> Value {
    serde_json::from_str(&read(repo_root().join("prototype/terraform").join(file))).unwrap()
}

fn qsecure_state() -> Value {
    state_named("qsecure.tfstate.json")
}

/// The state in a temporary file named `file`, so that the first line of `import` is the
/// expected file's.
fn state_file(state: &Value, file: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(file);
    std::fs::write(&path, serde_json::to_string_pretty(state).unwrap()).unwrap();
    let path = path.display().to_string();
    (dir, path)
}

/// The import as the command prints it, with its marks.
fn printed(state: &Value, file: &str) -> String {
    let (_dir, path) = state_file(state, file);
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    run.stdout
}

fn import_named(state: &Value, file: &str) -> String {
    let (_dir, path) = state_file(state, file);
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    unmarked(&path, &run.stdout)
}

fn import_of(state: &Value) -> String {
    import_named(state, "qsecure.tfstate.json")
}

fn decl_line<'a>(out: &'a str, name: &str) -> &'a str {
    out.lines()
        .find(|l| l.starts_with(&format!("const {name}:")))
        .unwrap_or_else(|| panic!("no declaration {name} in\n{out}"))
}

fn has_decl(out: &str, name: &str) -> bool {
    out.lines()
        .any(|l| l.starts_with(&format!("const {name}:")))
}

fn resources(state: &mut Value) -> &mut Vec<Value> {
    state["values"]["root_module"]["resources"]
        .as_array_mut()
        .expect("the state has root resources")
}

/// The values of the resource at `address`. A test that edits a resource the state does not
/// have has edited nothing, so it fails here.
fn values<'a>(state: &'a mut Value, address: &str) -> &'a mut Value {
    &mut resources(state)
        .iter_mut()
        .find(|r| r["address"] == address)
        .unwrap_or_else(|| panic!("the state has no {address}"))["values"]
}

/// Sets `key` of the resource at `address` to `value`, which must change it.
fn set(state: &mut Value, address: &str, key: &str, value: Value) {
    let values = values(state, address);
    assert_ne!(values[key], value, "{address}.{key} is already {value}");
    values[key] = value;
}

fn remove_resource(state: &mut Value, address: &str) {
    let all = resources(state);
    let before = all.len();
    all.retain(|r| r["address"] != address);
    assert_eq!(all.len(), before - 1, "the state has no {address}");
}

fn add_resource(state: &mut Value, address: &str, values: Value) {
    let (tf_type, name) = address.split_once('.').unwrap();
    resources(state).push(json!({
        "address": address, "mode": "managed", "type": tf_type, "name": name,
        "provider_name": "registry.terraform.io/hashicorp/aws", "schema_version": 0,
        "values": values
    }));
}

// ---- policies, as a test writes them ------------------------------------------------------------

fn doc(statements: Value) -> Value {
    json!({"Version": "2012-10-17", "Statement": statements})
}

fn statement(effect: &str, action: impl Into<Value>, resource: impl Into<Value>) -> Value {
    json!({"Effect": effect, "Action": action.into(), "Resource": resource.into()})
}

fn allow(action: impl Into<Value>, resource: impl Into<Value>) -> Value {
    statement("Allow", action, resource)
}

fn deny(action: impl Into<Value>, resource: impl Into<Value>) -> Value {
    statement("Deny", action, resource)
}

/// `statement` with `key` set to `value`.
fn with(mut statement: Value, key: &str, value: Value) -> Value {
    statement[key] = value;
    statement
}

/// The policy `name` of the role `role`, in the role's `inline_policy` and in its
/// `aws_iam_role_policy`: a refresh writes the one into the other.
fn set_policy(state: &mut Value, role: &str, name: &str, doc: Value) {
    let text = doc.to_string();
    let blocks = values(state, &format!("aws_iam_role.{role}"))["inline_policy"]
        .as_array_mut()
        .unwrap();
    let block = blocks.iter_mut().find(|b| b["name"] == name).unwrap();
    block["policy"] = json!(text);
    let separate = resources(state)
        .iter_mut()
        .find(|r| {
            r["type"] == "aws_iam_role_policy"
                && r["values"]["role"] == role
                && r["values"]["name"] == name
        })
        .unwrap();
    separate["values"]["policy"] = json!(text);
}

fn set_customer_policy(state: &mut Value, doc: Value) {
    set(
        state,
        "aws_iam_policy.publish_orders",
        "policy",
        json!(doc.to_string()),
    );
}

/// The policy of a queue, in the queue and in its `aws_sqs_queue_policy`.
fn queue_policy(state: &mut Value, queue: &str, doc: Value) {
    let text = json!(doc.to_string());
    values(state, &format!("aws_sqs_queue.{queue}"))["policy"] = text.clone();
    values(state, &format!("aws_sqs_queue_policy.{queue}"))["policy"] = text;
}

fn audit_policy(state: &mut Value, statement: Value) {
    queue_policy(state, "audit", doc(json!([statement])));
}

fn partner_policy(state: &mut Value, principal: Value) {
    let statement = with(allow("sqs:SendMessage", PARTNER_IN), "Principal", principal);
    queue_policy(state, "partner_in", doc(json!([statement])));
}

// ---- what a rewrite changes -----------------------------------------------------------------------

/// The lines of `new` that `base` does not have, and the lines of `base` that `new` does not
/// have, each as a sorted list: the blank lines left out.
fn changes(base: &str, new: &str) -> (Vec<String>, Vec<String>) {
    fn count(text: &str) -> BTreeMap<&str, i64> {
        let mut lines = BTreeMap::new();
        for l in text.lines().filter(|l| !l.is_empty()) {
            *lines.entry(l).or_insert(0) += 1;
        }
        lines
    }
    let (b, n) = (count(base), count(new));
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for line in b
        .keys()
        .chain(n.keys())
        .collect::<std::collections::BTreeSet<_>>()
    {
        let delta = n.get(line).unwrap_or(&0) - b.get(line).unwrap_or(&0);
        let to = if delta < 0 { &mut removed } else { &mut added };
        to.extend(std::iter::repeat_n(
            line.to_string(),
            delta.unsigned_abs() as usize,
        ));
    }
    (removed, added)
}

fn generated() -> String {
    read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("generated.infra"),
    )
}

/// The files of the sample in a temporary directory, its intent with or without the
/// `resistsCompromise` checks.
fn model_with(checks: bool) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    std::fs::write(dir.path().join("generated.infra"), generated()).unwrap();
    let intent: String = read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("intent.infra"),
    )
    .lines()
    .filter(|l| checks || !l.starts_with("resistsCompromise"))
    .map(|l| format!("{l}\n"))
    .collect();
    std::fs::write(dir.path().join("intent.infra"), intent).unwrap();
    let path = dir.path().display().to_string();
    (dir, path)
}

fn drift_with(model: &str, state: &Value) -> Run {
    let (_dir, path) = state_file(state, "qsecure.tfstate.json");
    infracle(&["drift", model, &path])
}

/// The findings of a run as (code, the line after the code). Without its checks, the sample's
/// `InstanceMetrics` is an `OrphanComponent`, which is not a finding of `drift`.
fn coded(run: &Run) -> Vec<(String, String)> {
    run.stdout
        .lines()
        .filter(|l| l.contains(": error[") || l.contains(": warning["))
        .filter(|l| !l.contains("warning[OrphanComponent]"))
        .map(|l| {
            let at = l.find("error[").or_else(|| l.find("warning[")).unwrap();
            let rest = &l[at..];
            let close = rest.find("]: ").unwrap();
            (
                rest[rest.find('[').unwrap() + 1..close].to_string(),
                rest[close + 3..].to_string(),
            )
        })
        .collect()
}

// ---- the example of docs/compromise.md ----------------------------------------------------------

#[test]
fn import_of_the_qsecure_state_is_the_expected_file_and_the_generated_half_of_the_sample() {
    let out = printed(&qsecure_state(), "qsecure.tfstate.json");
    assert_eq!(
        out,
        read(repo_root().join("prototype/terraform/qsecure.expected.infra"))
    );
    assert_eq!(out, generated());
    // The sample's intent is the prototype's, under its `// expect:` line.
    let intent = read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("intent.infra"),
    );
    let (head, rest) = intent.split_once('\n').unwrap();
    assert!(head.starts_with("// expect: "));
    assert_eq!(
        rest,
        read(repo_root().join("prototype/terraform/qsecure.intent.infra"))
    );
}

/// `qsecure.tfstate.json` without the resources `secure.tfstate.json` has: the queues, topics,
/// functions and IAM alone.
fn channels_only() -> Value {
    let secure = state_named("secure.tfstate.json");
    let known: Vec<Value> = secure["values"]["root_module"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["address"].clone())
        .collect();
    let mut state = qsecure_state();
    resources(&mut state).retain(|r| !known.contains(&r["address"]));
    state
}

#[test]
fn a_state_of_channels_and_functions_alone_is_the_expected_file() {
    let out = printed(&channels_only(), "alone.json");
    let expected = read(repo_root().join("prototype/terraform/qalone.expected.infra"));
    // The first line names the state file; the expected file's is `alone.json` too.
    assert_eq!(out, expected);
    assert!(out.starts_with(
        "// generated by infracle import terraform from alone.json, read with the AWS managed \
         policies fetched 2026-12-21\n"
    ));
    assert!(
        has_decl(&out, "ApNortheast1") && has_decl(&out, "Internet"),
        "{out}"
    );
}

#[test]
fn the_channels_part_is_the_block_of_the_document() {
    let doc = read(repo_root().join("docs/compromise.md"));
    let block = doc
        .split("```text\n")
        .find(|b| b.starts_with("const SnsTopicOrders: Component"))
        .and_then(|b| b.split("```").next())
        .expect("docs/compromise.md has the block of S3b の例");
    let out = generated();
    let lines: Vec<&str> = block.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 9);
    for line in lines {
        assert!(out.lines().any(|l| l == line), "{line}");
    }
}

/// The verdicts of the S3b column of the table of S3b example. P48 (docs/managed-templates.md,
/// Decision 2): reporter's managed policies are in the generated table, so it sends to no channel,
/// and the cut sets that reached a function through one of its sends are gone; no verdict changes. P54a
/// (docs/callers.md): who else calls a function is not in the state, and that anybody may send to `open` finds no
/// route from the premises. Senders of queues and topics: `reports` may write the policy of `jobs`.
const VERDICTS: [&str; 10] = [
    "resistsCompromise(DbInstanceOrders, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppC}, {External198_51_100_0_24, InstanceBatch, InstanceReports}",
    "resistsCompromise(DbInstanceOrders, 1) from Cidr192_168_0_0_16: not decided (the origin reaches no component)  sets: (none)",
    "resistsCompromise(InstanceBatch, 1) from Internet: unmet  sets: {External198_51_100_0_24}",
    "resistsCompromise(LambdaFunctionWorker, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppC}, {External198_51_100_0_24, InstanceBatch, InstanceReports}",
    "resistsCompromise(LambdaFunctionReporter, 1) from Internet: not decided (LambdaFunctionReporter may have callers that the model does not name)  sets: {InstanceAppA, InstanceReports}, {InstanceAppA, LambdaFunctionWorker}, {InstanceAppC, InstanceReports}, {InstanceAppC, LambdaFunctionWorker}, {External198_51_100_0_24, InstanceBatch, InstanceReports}, {External198_51_100_0_24, InstanceBatch, LambdaFunctionNotifier}",
    "resistsCompromise(LambdaFunctionAuditor, 1) from Internet: not decided (LambdaFunctionAuditor may have callers that the model does not name)  sets: {External198_51_100_0_24, InstanceBatch}, {InstanceAppA, InstanceReports}, {InstanceAppC, InstanceReports}",
    "resistsCompromise(LambdaFunctionNotifier, 1) from Internet: not decided (LambdaFunctionNotifier may have callers that the model does not name)  sets: {External198_51_100_0_24, InstanceBatch}",
    "resistsCompromise(LambdaFunctionIntake, 0) from Internet: unmet  sets: {}",
    "resistsCompromise(LambdaFunctionPartnerSync, 0) from Internet: not decided (LambdaFunctionPartnerSync may have callers that the model does not name)  sets: {Account444455556666}, {InstanceAppA, InstanceReports}, {InstanceAppC, InstanceReports}, {External198_51_100_0_24, InstanceBatch, InstanceReports}",
    "resistsCompromise(SqsQueueOrphan, 1) from Internet: not decided (the target attaches to no network)  sets: (none)",
];

/// The `resistsCompromise` blocks of `compromise` output as one line each, the sets joined.
fn verdict_lines(stdout: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for block in stdout.split("\nresistsCompromise(").skip(1) {
        let mut lines = block.lines();
        let head = format!("resistsCompromise({}", lines.next().unwrap());
        let sets: Vec<&str> = lines
            .filter_map(|l| l.strip_prefix("    "))
            .filter(|l| l.starts_with('{'))
            .collect();
        let sets = if sets.is_empty() {
            "(none)".to_string()
        } else {
            sets.join(", ")
        };
        out.push(format!("{head}  sets: {sets}"));
    }
    out
}

#[test]
fn compromise_gives_the_verdicts_of_the_example() {
    let run = infracle(&["compromise", &sample(SAMPLE)]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    assert_eq!(verdict_lines(&run.stdout), VERDICTS);
    // Each check is told that it reads no permissions, which the compute of the example has.
    let unread = run.stdout.matches("warning[PermissionsNotRead]").count();
    assert_eq!(unread, VERDICTS.len());
    // The other warnings of the example (docs/compromise.md, S3b example).
    let warnings: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| l.contains(": warning[") && !l.contains("[PermissionsNotRead]"))
        .map(|l| l.split_once(": warning[").unwrap().1)
        .collect();
    assert_eq!(
        warnings,
        [
            "OrphanComponent]: component `InstanceMetrics` fulfils no role",
            "Unguarded]: `InstanceMetrics` has no `guardedBy`: anyone the routes carry can connect to it",
            "Unguarded]: `External198_51_100_0_24` has no `guardedBy`: anyone the routes carry can connect to it",
            "Unguarded]: `Account444455556666` has no `guardedBy`: anyone the routes carry can connect to it",
        ]
    );
}

#[test]
fn a_function_a_channel_delivers_to_is_decided_though_it_attaches_to_no_network() {
    // `notifier` is outside the VPC and is reached by the topic only: its check has an answer
    // (docs/compromise.md, Additions to S3a), once somebody says that nobody else calls it or sends to the topic. Where that is not said it is what
    // the check rests on, with the topic's delivery or without.
    let out = import_of(&qsecure_state());
    assert!(!decl_line(&out, "LambdaFunctionNotifier").contains("attaches"));
    let notifier = |text: &str| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("MODEL"), "").unwrap();
        std::fs::write(dir.path().join("generated.infra"), text).unwrap();
        std::fs::write(
            dir.path().join("intent.infra"),
            "resistsCompromise(LambdaFunctionNotifier, 1)\n",
        )
        .unwrap();
        let run = infracle(&["compromise", &dir.path().display().to_string()]);
        verdict_lines(&run.stdout).remove(0)
    };
    let text_claimed = |text: &str| {
        let account = "const AwsAccount111122223333: Account = { ";
        assert_eq!(text.matches(account).count(), 1);
        text.replace(account, &format!("{account}noUnseenCallers: true, "))
    };
    let claimed = |text: &str| text_claimed(text).replace("sendersUnread: true, ", "");
    let callers =
        "not decided (LambdaFunctionNotifier may have callers that the model does not name)";
    assert!(notifier(&out).contains(callers), "{}", notifier(&out));
    // The state shows that somebody takes role `ci`, which may publish: no word on callers settles that.
    let of_topic = text_claimed(&out);
    assert!(
        notifier(&of_topic)
            .contains("not decided (the senders of SnsTopicOrders are not all read)"),
        "{}",
        notifier(&of_topic)
    );
    let settled = notifier(&claimed(&out));
    assert!(settled.contains(": met  sets: {"), "{settled}");
    let cut = out.replace(
        "fulfils: [SnsTopicOrdersReaders], runsAs: [IamRoleNotifier], account:",
        "runsAs: [IamRoleNotifier], account:",
    );
    assert_ne!(cut, out);
    assert!(notifier(&cut).contains(callers), "{}", notifier(&cut));
    let settled = notifier(&claimed(&cut));
    assert!(settled.contains(": met  sets: (none)"), "{settled}");
}

#[test]
fn the_state_the_model_was_generated_from_has_no_drift() {
    let run = infracle(&[
        "drift",
        &sample(SAMPLE),
        &repo_root()
            .join("prototype/terraform/qsecure.tfstate.json")
            .display()
            .to_string(),
    ]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(coded(&run).is_empty(), "{}", run.stdout);
    assert!(run.stdout.ends_with("\nok\n"), "{}", run.stdout);
}

// ---- the generation ---------------------------------------------------------------------------

#[test]
fn a_channel_writes_its_senders_by_name_and_the_readers_of_its_mappings_and_subscriptions() {
    let out = import_of(&qsecure_state());
    // Senders by name, an account among them.
    assert!(decl_line(&out, "SqsQueuePartnerIn").contains(
        "senders: [Account444455556666, InstanceReports], sendersUnread: true, deliversTo: [SqsQueuePartnerInReaders], account: AwsAccount111122223333, shareable: true, terraform:"
    ));
    // `sendersAll` instead of the senders.
    assert!(decl_line(&out, "SqsQueueOpen")
        .contains("in: ApNortheast1, sendersAll: true, deliversTo: [SqsQueueOpenReaders]"));
    // A queue the topic delivers to fulfils the topic's readers.
    assert!(decl_line(&out, "SqsQueueAudit").contains(
        "deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform:"
    ));
    // A queue no mapping reads delivers to nothing, and says so.
    assert!(decl_line(&out, "SqsQueueOrphan")
        .contains("deliversTo: [], account: AwsAccount111122223333, shareable: true, terraform:"));
    assert!(!has_decl(&out, "SqsQueueOrphanReaders"));
    // The roles of the readers carry no address.
    assert_eq!(
        decl_line(&out, "SqsQueueJobsReaders"),
        r#"const SqsQueueJobsReaders: Role = { label: "aws_sqs_queue.jobs (readers)", needs: 1 }"#
    );
    // A function in the VPC attaches to its subnets and is guarded by its groups.
    assert!(decl_line(&out, "LambdaFunctionWorker").contains(
        "attaches: [SubnetPrivateA, SubnetPrivateC], guardedBy: [SecurityGroupWorker], fulfils: [SqsQueueJobsReaders], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, terraform:"
    ));
    // The declarations of S3b come after the firewalls and the external sources, the accounts
    // last.
    let order: Vec<usize> = [
        "External198_51_100_0_24",
        "SnsTopicOrders",
        "SqsQueueResults",
        "SnsTopicOrdersReaders",
        "LambdaFunctionAuditor",
        "LambdaFunctionWorker",
        "Account444455556666",
    ]
    .iter()
    .map(|n| {
        out.lines()
            .position(|l| l.starts_with(&format!("const {n}:")))
            .unwrap()
    })
    .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?}");
    // The notes of S3b follow those of S2a, the ones for other accounts last of them, and the
    // notes of the permission sets (P45) follow; the types read are no longer `not modeled`
    // (`aws_lambda_permission` since P50, docs/data-policies.md, Decision 8).
    let notes: Vec<&str> = out.lines().filter(|l| l.starts_with("// note:")).collect();
    let at = |text: &str| notes.iter().position(|n| n.contains(text)).unwrap();
    assert!(at("aws_instance.metrics") < at("aws_iam_role.ci"));
    // The user data of six instances is null (docs/compute-roles.md, P51e).
    let null = notes
        .iter()
        .filter(|n| n.contains("the state gives null for"));
    assert_eq!(null.count(), 6);
    assert_eq!(at("Account444455556666"), notes.len() - 8);
    // reporter's set note: its managed policy's log groups are no part of the state (P48).
    assert_eq!(at("names nothing the import declares"), notes.len() - 1);
    assert!(!out.contains("// not modeled:"), "{out}");
}

/// What a rewrite of the state changes in the generated file: the lines that are no longer
/// there and the lines that are new, blank lines left out. They are `q_import.py`'s, run on the
/// output of the generator before S3b for the rewritten state and set against its output for
/// `qsecure.tfstate.json`. `prototype/terraform/q_cases.py` makes them and
/// `q_cases_rust.py` writes this table. A rewrite that the generator reads as the same state
/// changes nothing.
///
/// The P47 part of each entry was taken from the binary, not from the prototype, and reviewed by
/// kind of change (docs/grant-scope.md, Implemented): `account` on every component and set and
/// the `Account` declarations, `runsAs` and `account` on external senders, `anyone`, created
/// sets, the identities of other accounts (O8) and deny-holding documents as `Policy`
/// declarations.
struct Rewrite {
    name: &'static str,
    edit: fn(&mut Value),
    removed: &'static [&'static str],
    added: &'static [&'static str],
}

const REWRITES: &[Rewrite] = &[
    Rewrite {
        name: "deny",
        edit: |s| {
            set_policy(
                s,
                "app",
                "send-jobs",
                doc(json!([
                    allow("sqs:SendMessage", JOBS),
                    deny("sqs:Send*", "arn:aws:sqs:*:*:jo*")
                ])),
            )
        },
        removed: &[
            r##"const IamRoleApp: PermissionSet = { label: "aws_iam_role.app", allow: [write(SqsQueueJobs)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.app" }"##,
            r##"const SqsQueueJobs: Component = { label: "aws_sqs_queue.jobs", type: "queue", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceReports], sendersUnread: true, deliversTo: [SqsQueueJobsReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.jobs" }"##,
        ],
        added: &[
            r##"const SqsQueueJobs: Component = { label: "aws_sqs_queue.jobs", type: "queue", in: ApNortheast1, senders: [InstanceReports], sendersUnread: true, deliversTo: [SqsQueueJobsReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.jobs" }"##,
            r##"const IamRoleApp: PermissionSet = { label: "aws_iam_role.app", allow: [], policies: [IamRolePolicyAppSend], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.app" }"##,
            r##"const IamRolePolicyAppSend: Policy = { label: "aws_iam_role_policy.app_send", allow: [write(SqsQueueJobs)], deny: [write(SqsQueueJobs)], account: AwsAccount111122223333, terraform: "aws_iam_role_policy.app_send" }"##,
        ],
    },
    Rewrite {
        name: "deny that names another queue",
        edit: |s| {
            set_policy(
                s,
                "app",
                "send-jobs",
                doc(json!([
                    allow("sqs:SendMessage", JOBS),
                    deny("sqs:SendMessage", RESULTS)
                ])),
            )
        },
        removed: &[
            r##"const IamRoleApp: PermissionSet = { label: "aws_iam_role.app", allow: [write(SqsQueueJobs)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.app" }"##,
        ],
        added: &[
            r##"const IamRoleApp: PermissionSet = { label: "aws_iam_role.app", allow: [], policies: [IamRolePolicyAppSend], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.app" }"##,
            r##"const IamRolePolicyAppSend: Policy = { label: "aws_iam_role_policy.app_send", allow: [write(SqsQueueJobs)], deny: [write(SqsQueueResults)], account: AwsAccount111122223333, terraform: "aws_iam_role_policy.app_send" }"##,
        ],
    },
    Rewrite {
        name: "action prefix",
        edit: |s| {
            set_policy(
                s,
                "app",
                "send-jobs",
                doc(json!([allow("sqs:Send*", JOBS)])),
            )
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "action prefix that does not reach the send",
        edit: |s| {
            set_policy(
                s,
                "worker",
                "send-results",
                doc(json!([allow(
                    "sqs:Receive*",
                    "arn:aws:sqs:ap-northeast-1:111122223333:result*"
                )])),
            )
        },
        removed: &[
            r##"const IamRoleWorker: PermissionSet = { label: "aws_iam_role.worker", allow: [read(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), write(SqsQueueResults), delete(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.worker" }"##,
            r##"const SqsQueueResults: Component = { label: "aws_sqs_queue.results", type: "queue", in: ApNortheast1, senders: [InstanceReports, LambdaFunctionNotifier, LambdaFunctionWorker], sendersUnread: true, deliversTo: [SqsQueueResultsReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.results" }"##,
        ],
        added: &[
            r##"const IamRoleWorker: PermissionSet = { label: "aws_iam_role.worker", allow: [read(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), delete(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.worker" }"##,
            r##"const SqsQueueResults: Component = { label: "aws_sqs_queue.results", type: "queue", in: ApNortheast1, senders: [InstanceReports, LambdaFunctionNotifier], sendersUnread: true, deliversTo: [SqsQueueResultsReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.results" }"##,
        ],
    },
    Rewrite {
        name: "resource prefix that does not match",
        edit: |s| {
            set_policy(
                s,
                "worker",
                "send-results",
                doc(json!([allow(
                    "sqs:Send*",
                    "arn:aws:sqs:ap-northeast-1:111122223333:resul"
                )])),
            )
        },
        removed: &[
            r##"const IamRoleWorker: PermissionSet = { label: "aws_iam_role.worker", allow: [read(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), write(SqsQueueResults), delete(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.worker" }"##,
            r##"const SqsQueueResults: Component = { label: "aws_sqs_queue.results", type: "queue", in: ApNortheast1, senders: [InstanceReports, LambdaFunctionNotifier, LambdaFunctionWorker], sendersUnread: true, deliversTo: [SqsQueueResultsReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.results" }"##,
        ],
        added: &[
            r##"// note: aws_iam_role.worker: sqs:Send* on arn:aws:sqs:ap-northeast-1:111122223333:resul names nothing the import declares"##,
            r##"const IamRoleWorker: PermissionSet = { label: "aws_iam_role.worker", allow: [read(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), delete(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.worker" }"##,
            r##"const SqsQueueResults: Component = { label: "aws_sqs_queue.results", type: "queue", in: ApNortheast1, senders: [InstanceReports, LambdaFunctionNotifier], sendersUnread: true, deliversTo: [SqsQueueResultsReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.results" }"##,
        ],
    },
    Rewrite {
        name: "action in capitals",
        edit: |s| {
            set_customer_policy(
                s,
                doc(json!([allow(json!(["SNS:PUBLISH"]), json!([ORDERS]))])),
            )
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "resource in another case",
        edit: |s| {
            set_customer_policy(
                s,
                doc(json!([allow(
                    json!(["sns:Publish"]),
                    json!(["arn:aws:sns:ap-northeast-1:111122223333:Orders"])
                )])),
            )
        },
        removed: &[
            r##"const IamRoleBatch: PermissionSet = { label: "aws_iam_role.batch", allow: [write(SnsTopicOrders)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.batch" }"##,
            r##"const SnsTopicOrders: Component = { label: "aws_sns_topic.orders", type: "topic", in: ApNortheast1, senders: [InstanceBatch], sendersUnread: true, deliversTo: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sns_topic.orders" }"##,
        ],
        added: &[
            r##"// note: aws_iam_role.batch: sns:Publish on arn:aws:sns:ap-northeast-1:111122223333:Orders names nothing the import declares"##,
            r##"const IamRoleBatch: PermissionSet = { label: "aws_iam_role.batch", allow: [], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.batch" }"##,
            r##"const SnsTopicOrders: Component = { label: "aws_sns_topic.orders", type: "topic", in: ApNortheast1, senders: [], sendersUnread: true, deliversTo: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sns_topic.orders" }"##,
        ],
    },
    Rewrite {
        name: "not action and not resource",
        // P48 (docs/managed-templates.md, Decisions 2, 4 and 5): reporter's managed policies are
        // in the generated table, so it creates and sends nothing; a table document is dated.
        edit: |s| {
            set_policy(
                s,
                "app",
                "send-jobs",
                doc(
                    json!([{"Effect": "Allow", "NotAction": ["sqs:Receive*", "sqs:Delete*"], "NotResource": RESULTS}]),
                ),
            )
        },
        removed: &[
            r##"const IamRoleApp: PermissionSet = { label: "aws_iam_role.app", allow: [write(SqsQueueJobs)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.app" }"##,
            r##"const SnsTopicOrders: Component = { label: "aws_sns_topic.orders", type: "topic", in: ApNortheast1, senders: [InstanceBatch], sendersUnread: true, deliversTo: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sns_topic.orders" }"##,
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, senders: [InstanceReports], sendersUnread: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
            r##"const SqsQueueOrphan: Component = { label: "aws_sqs_queue.orphan", type: "queue", in: ApNortheast1, senders: [InstanceReports], sendersUnread: true, deliversTo: [], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.orphan" }"##,
            r##"const SqsQueuePartnerIn: Component = { label: "aws_sqs_queue.partner_in", type: "queue", in: ApNortheast1, senders: [Account444455556666, InstanceReports], sendersUnread: true, deliversTo: [SqsQueuePartnerInReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.partner_in" }"##,
            r##"const LambdaFunctionAuditor: Lambda = { label: "aws_lambda_function.auditor", in: ApNortheast1, fulfils: [SqsQueueAuditReaders], runsAs: [IamRoleConsumer], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.auditor" }"##,
            r##"const LambdaFunctionIntake: Lambda = { label: "aws_lambda_function.intake", in: ApNortheast1, fulfils: [SqsQueueOpenReaders], runsAs: [IamRoleConsumer], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.intake" }"##,
            r##"const LambdaFunctionNotifier: Lambda = { label: "aws_lambda_function.notifier", in: ApNortheast1, fulfils: [SnsTopicOrdersReaders], runsAs: [IamRoleNotifier], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.notifier" }"##,
            r##"const LambdaFunctionPartnerSync: Lambda = { label: "aws_lambda_function.partner_sync", in: ApNortheast1, fulfils: [SqsQueuePartnerInReaders], runsAs: [IamRoleConsumer], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.partner_sync" }"##,
            r##"const LambdaFunctionReporter: Lambda = { label: "aws_lambda_function.reporter", in: ApNortheast1, fulfils: [SqsQueueResultsReaders], runsAs: [IamRoleReporter], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.reporter" }"##,
            r##"const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, attaches: [SubnetPrivateA, SubnetPrivateC], guardedBy: [SecurityGroupWorker], fulfils: [SqsQueueJobsReaders], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.worker" }"##,
        ],
        added: &[
            r##"// note: aws_iam_role.app (send-jobs): NotResource is read over the generated declarations; a hand-written one is not covered"##,
            r##"// note: aws_iam_role.app (send-jobs): iam:PassRole on aws_iam_role.ci, whose trust names no service; read as passing nothing"##,
            r##"// note: aws_iam_role.app (send-jobs): iam:UpdateAssumeRolePolicy on aws_iam_role.app is read as pass"##,
            r##"// note: aws_iam_role.app (send-jobs): iam:UpdateAssumeRolePolicy on aws_iam_role.batch is read as pass"##,
            r##"// note: aws_iam_role.app (send-jobs): iam:UpdateAssumeRolePolicy on aws_iam_role.ci is read as pass"##,
            r##"// note: aws_iam_role.app (send-jobs): iam:UpdateAssumeRolePolicy on aws_iam_role.consumer is read as pass"##,
            r##"// note: aws_iam_role.app (send-jobs): iam:UpdateAssumeRolePolicy on aws_iam_role.notifier is read as pass"##,
            r##"// note: aws_iam_role.app (send-jobs): iam:UpdateAssumeRolePolicy on aws_iam_role.reporter is read as pass"##,
            r##"// note: aws_iam_role.app (send-jobs): iam:UpdateAssumeRolePolicy on aws_iam_role.reports is read as pass"##,
            r##"// note: aws_iam_role.app (send-jobs): iam:UpdateAssumeRolePolicy on aws_iam_role.worker is read as pass"##,
            r##"const IamRoleCreated111122223333: PermissionSet = { label: "a role created in 111122223333", allow: [], trusts: [IamRoleApp], account: AwsAccount111122223333, createdBy: [IamRoleApp] }"##,
            r##"const IamUserCreated111122223333: PermissionSet = { label: "a user created in 111122223333", allow: [], trusts: [], account: AwsAccount111122223333, createdBy: [IamRoleApp] }"##,
            r##"const SnsTopicOrders: Component = { label: "aws_sns_topic.orders", type: "topic", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceBatch], sendersUnread: true, deliversTo: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sns_topic.orders" }"##,
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceReports], sendersUnread: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
            r##"const SqsQueueOrphan: Component = { label: "aws_sqs_queue.orphan", type: "queue", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceReports], sendersUnread: true, deliversTo: [], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.orphan" }"##,
            r##"const SqsQueuePartnerIn: Component = { label: "aws_sqs_queue.partner_in", type: "queue", in: ApNortheast1, senders: [Account444455556666, InstanceAppA, InstanceAppC, InstanceReports], sendersUnread: true, deliversTo: [SqsQueuePartnerInReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.partner_in" }"##,
            r##"// note: aws_iam_role.app: a NotAction also holds 36 actions that are not read, on an EC2 instance (aws_instance.app["a"], aws_instance.app["c"], aws_instance.bastion and 3 more) and a Lambda function (aws_lambda_function.auditor, aws_lambda_function.intake, aws_lambda_function.notifier and 3 more)"##,
            r##"const IamRoleApp: PermissionSet = { label: "aws_iam_role.app", allow: [read(DbInstanceOrders, InstanceAppA, InstanceAppC, InstanceBastion, InstanceBatch, InstanceMetrics, InstanceReports, LambdaFunctionAuditor, LambdaFunctionIntake, LambdaFunctionNotifier, LambdaFunctionPartnerSync, LambdaFunctionReporter, LambdaFunctionWorker, SnsTopicOrders), write(DbInstanceOrders, InstanceAppA, InstanceAppC, InstanceBastion, InstanceBatch, InstanceMetrics, InstanceReports, LambdaFunctionAuditor, LambdaFunctionAuditorCalls, LambdaFunctionIntake, LambdaFunctionIntakeCalls, LambdaFunctionNotifier, LambdaFunctionNotifierCalls, LambdaFunctionPartnerSync, LambdaFunctionPartnerSyncCalls, LambdaFunctionReporter, LambdaFunctionReporterCalls, LambdaFunctionWorker, LambdaFunctionWorkerCalls, SnsTopicOrders, SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn), delete(DbInstanceOrders, InstanceAppA, InstanceAppC, InstanceBastion, InstanceBatch, InstanceMetrics, InstanceReports, LambdaFunctionAuditor, LambdaFunctionIntake, LambdaFunctionNotifier, LambdaFunctionPartnerSync, LambdaFunctionReporter, LambdaFunctionWorker, SnsTopicOrders, SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn), assume(IamRoleApp, IamRoleBatch, IamRoleCi, IamRoleConsumer, IamRoleCreated111122223333, IamRoleNotifier, IamRoleReporter, IamRoleReports, IamRoleWorker), pass(IamRoleApp, IamRoleBatch, IamRoleCi, IamRoleConsumer, IamRoleCreated111122223333, IamRoleNotifier, IamRoleReporter, IamRoleReports, IamRoleWorker, IamUserCreated111122223333), grant(IamRoleApp, IamRoleBatch, IamRoleCi, IamRoleConsumer, IamRoleCreated111122223333, IamRoleNotifier, IamRoleReporter, IamRoleReports, IamRoleWorker, IamUserCreated111122223333, LambdaFunctionAuditor, LambdaFunctionAuditorCalls, LambdaFunctionIntake, LambdaFunctionIntakeCalls, LambdaFunctionNotifier, LambdaFunctionNotifierCalls, LambdaFunctionPartnerSync, LambdaFunctionPartnerSyncCalls, LambdaFunctionReporter, LambdaFunctionReporterCalls, LambdaFunctionWorker, LambdaFunctionWorkerCalls, SnsTopicOrders, SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn), revoke(IamRolePolicyReportsSqs)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.app" }"##,
            r##"const LambdaFunctionAuditor: Lambda = { label: "aws_lambda_function.auditor", in: ApNortheast1, fulfils: [SqsQueueAuditReaders, LambdaFunctionAuditorCallsReaders], runsAs: [IamRoleConsumer], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.auditor" }"##,
            r##"const LambdaFunctionAuditorCalls: Component = { label: "aws_lambda_function.auditor (calls)", type: "call", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC], deliversTo: [LambdaFunctionAuditorCallsReaders], account: AwsAccount111122223333, shareable: true }"##,
            r##"const LambdaFunctionAuditorCallsReaders: Role = { label: "aws_lambda_function.auditor (calls) (readers)", needs: 1 }"##,
            r##"const LambdaFunctionIntake: Lambda = { label: "aws_lambda_function.intake", in: ApNortheast1, fulfils: [SqsQueueOpenReaders, LambdaFunctionIntakeCallsReaders], runsAs: [IamRoleConsumer], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.intake" }"##,
            r##"const LambdaFunctionIntakeCalls: Component = { label: "aws_lambda_function.intake (calls)", type: "call", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC], deliversTo: [LambdaFunctionIntakeCallsReaders], account: AwsAccount111122223333, shareable: true }"##,
            r##"const LambdaFunctionIntakeCallsReaders: Role = { label: "aws_lambda_function.intake (calls) (readers)", needs: 1 }"##,
            r##"const LambdaFunctionNotifier: Lambda = { label: "aws_lambda_function.notifier", in: ApNortheast1, fulfils: [SnsTopicOrdersReaders, LambdaFunctionNotifierCallsReaders], runsAs: [IamRoleNotifier], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.notifier" }"##,
            r##"const LambdaFunctionNotifierCalls: Component = { label: "aws_lambda_function.notifier (calls)", type: "call", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC], deliversTo: [LambdaFunctionNotifierCallsReaders], account: AwsAccount111122223333, shareable: true }"##,
            r##"const LambdaFunctionNotifierCallsReaders: Role = { label: "aws_lambda_function.notifier (calls) (readers)", needs: 1 }"##,
            r##"const LambdaFunctionPartnerSync: Lambda = { label: "aws_lambda_function.partner_sync", in: ApNortheast1, fulfils: [SqsQueuePartnerInReaders, LambdaFunctionPartnerSyncCallsReaders], runsAs: [IamRoleConsumer], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.partner_sync" }"##,
            r##"const LambdaFunctionPartnerSyncCalls: Component = { label: "aws_lambda_function.partner_sync (calls)", type: "call", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC], deliversTo: [LambdaFunctionPartnerSyncCallsReaders], account: AwsAccount111122223333, shareable: true }"##,
            r##"const LambdaFunctionPartnerSyncCallsReaders: Role = { label: "aws_lambda_function.partner_sync (calls) (readers)", needs: 1 }"##,
            r##"const LambdaFunctionReporter: Lambda = { label: "aws_lambda_function.reporter", in: ApNortheast1, fulfils: [SqsQueueResultsReaders, LambdaFunctionReporterCallsReaders], runsAs: [IamRoleReporter], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.reporter" }"##,
            r##"const LambdaFunctionReporterCalls: Component = { label: "aws_lambda_function.reporter (calls)", type: "call", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC], deliversTo: [LambdaFunctionReporterCallsReaders], account: AwsAccount111122223333, shareable: true }"##,
            r##"const LambdaFunctionReporterCallsReaders: Role = { label: "aws_lambda_function.reporter (calls) (readers)", needs: 1 }"##,
            r##"const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, attaches: [SubnetPrivateA, SubnetPrivateC], guardedBy: [SecurityGroupWorker], fulfils: [SqsQueueJobsReaders, LambdaFunctionWorkerCallsReaders], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.worker" }"##,
            r##"const LambdaFunctionWorkerCalls: Component = { label: "aws_lambda_function.worker (calls)", type: "call", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC], deliversTo: [LambdaFunctionWorkerCallsReaders], account: AwsAccount111122223333, shareable: true }"##,
            r##"const LambdaFunctionWorkerCallsReaders: Role = { label: "aws_lambda_function.worker (calls) (readers)", needs: 1 }"##,
        ],
    },
    Rewrite {
        name: "statement an object, action a string",
        edit: |s| set_policy(s, "app", "send-jobs", doc(allow("sqs:SendMessage", JOBS))),
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "condition on an allow",
        edit: |s| {
            set_policy(
                s,
                "app",
                "send-jobs",
                doc(json!([with(
                    allow("sqs:SendMessage", JOBS),
                    "Condition",
                    json!({"StringEquals": {"aws:PrincipalTag/team": "app"}})
                )])),
            )
        },
        removed: &[],
        added: &[
            r##"// note: aws_iam_role.app (send-jobs): a condition is not read; read as allowing sqs:SendMessage to arn:aws:sqs:ap-northeast-1:111122223333:jobs"##,
            r##"// note: aws_iam_role.app (send-jobs): the condition on aws:principaltag/team is not read; the Allow is read without it"##,
        ],
    },
    Rewrite {
        name: "condition on a deny",
        edit: |s| {
            set_policy(
                s,
                "app",
                "send-jobs",
                doc(json!([
                    allow("sqs:SendMessage", JOBS),
                    with(
                        deny("sqs:SendMessage", JOBS),
                        "Condition",
                        json!({"Bool": {"aws:SecureTransport": "false"}})
                    )
                ])),
            )
        },
        removed: &[],
        added: &[
            r##"// note: aws_iam_role.app (send-jobs): a condition is not read; read as allowing sqs:SendMessage to arn:aws:sqs:ap-northeast-1:111122223333:jobs"##,
            r##"// note: aws_iam_role.app (send-jobs): a Deny whose condition on aws:securetransport is not read is dropped"##,
        ],
    },
    Rewrite {
        name: "star with another condition key",
        edit: |s| {
            audit_policy(
                s,
                with(
                    with(allow("sqs:SendMessage", AUDIT), "Principal", json!("*")),
                    "Condition",
                    json!({"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}),
                ),
            )
        },
        removed: &[
            r##"// note: aws_sqs_queue.audit: the state does not show everyone who sends to it, so it has sendersUnread: aws_iam_role.ci may send to it, and no part of the state is all who take it"##,
            r##"const IdentityAnyone: PermissionSet = { label: "*", allow: [write(SqsQueueOpen)], trusts: [], anyone: true }"##,
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, senders: [InstanceReports], sendersUnread: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
        ],
        added: &[
            r##"// note: aws_sqs_queue.audit: the condition on aws:sourceip is not read; read as letting anyone send to aws_sqs_queue.audit"##,
            r##"const IdentityAnyone: PermissionSet = { label: "*", allow: [write(SqsQueueAudit, SqsQueueOpen)], trusts: [], anyone: true }"##,
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, sendersAll: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
        ],
    },
    Rewrite {
        name: "star with a source key and another",
        edit: |s| {
            audit_policy(
                s,
                with(
                    with(allow("sqs:SendMessage", AUDIT), "Principal", json!("*")),
                    "Condition",
                    json!({"ArnEquals": {"aws:SourceArn": ORDERS}, "IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}),
                ),
            )
        },
        removed: &[
            r##"// note: aws_sqs_queue.audit: the state does not show everyone who sends to it, so it has sendersUnread: aws_iam_role.ci may send to it, and no part of the state is all who take it"##,
            r##"const IdentityAnyone: PermissionSet = { label: "*", allow: [write(SqsQueueOpen)], trusts: [], anyone: true }"##,
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, senders: [InstanceReports], sendersUnread: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
        ],
        added: &[
            r##"// note: aws_sqs_queue.audit: the condition on aws:sourcearn, aws:sourceip is not read; read as letting anyone send to aws_sqs_queue.audit"##,
            r##"const IdentityAnyone: PermissionSet = { label: "*", allow: [write(SqsQueueAudit, SqsQueueOpen)], trusts: [], anyone: true }"##,
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, sendersAll: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
        ],
    },
    Rewrite {
        name: "star with source keys only",
        edit: |s| {
            audit_policy(
                s,
                with(
                    with(
                        allow("sqs:SendMessage", AUDIT),
                        "Principal",
                        json!({"AWS": "*"}),
                    ),
                    "Condition",
                    json!({"StringEquals": {"AWS:SourceOwner": ACCOUNT, "aws:SourceAccount": ACCOUNT}}),
                ),
            )
        },
        removed: &[
            r##"// note: aws_sqs_queue.audit: the state does not show everyone who sends to it, so it has sendersUnread: aws_iam_role.ci may send to it, and no part of the state is all who take it"##,
        ],
        added: &[
            r##"// note: aws_sqs_queue.audit: the state does not show everyone who sends to it, so it has sendersUnread: aws_iam_role.ci may send to it, and no part of the state is all who take it; aws_sqs_queue.audit lets an AWS service send to it"##,
        ],
    },
    Rewrite {
        name: "star with no condition",
        edit: |s| {
            audit_policy(
                s,
                with(allow("sqs:SendMessage", AUDIT), "Principal", json!("*")),
            )
        },
        removed: &[
            r##"// note: aws_sqs_queue.audit: the state does not show everyone who sends to it, so it has sendersUnread: aws_iam_role.ci may send to it, and no part of the state is all who take it"##,
            r##"const IdentityAnyone: PermissionSet = { label: "*", allow: [write(SqsQueueOpen)], trusts: [], anyone: true }"##,
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, senders: [InstanceReports], sendersUnread: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
        ],
        added: &[
            r##"const IdentityAnyone: PermissionSet = { label: "*", allow: [write(SqsQueueAudit, SqsQueueOpen)], trusts: [], anyone: true }"##,
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, sendersAll: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
        ],
    },
    Rewrite {
        name: "star with an empty condition",
        edit: |s| {
            audit_policy(
                s,
                with(
                    with(allow("sqs:SendMessage", AUDIT), "Principal", json!("*")),
                    "Condition",
                    json!({}),
                ),
            )
        },
        removed: &[
            r##"// note: aws_sqs_queue.audit: the state does not show everyone who sends to it, so it has sendersUnread: aws_iam_role.ci may send to it, and no part of the state is all who take it"##,
            r##"const IdentityAnyone: PermissionSet = { label: "*", allow: [write(SqsQueueOpen)], trusts: [], anyone: true }"##,
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, senders: [InstanceReports], sendersUnread: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
        ],
        added: &[
            r##"const IdentityAnyone: PermissionSet = { label: "*", allow: [write(SqsQueueAudit, SqsQueueOpen)], trusts: [], anyone: true }"##,
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, sendersAll: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
        ],
    },
    Rewrite {
        name: "star denied",
        edit: |s| {
            audit_policy(
                s,
                with(deny("sqs:SendMessage", AUDIT), "Principal", json!("*")),
            )
        },
        // The Deny is a guardrail over every set, which who may rewrite the queue's policy lifts
        // (docs/data-policies.md, Decision 4).
        removed: &[
            r##"const IamRoleCi: PermissionSet = { label: "aws_iam_role.ci", allow: [read(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), write(SnsTopicOrders, SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), delete(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), grant(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults)], trusts: [AwsAccount111122223333], account: AwsAccount111122223333, terraform: "aws_iam_role.ci" }"##,
            r##"const IamRolePolicyReportsSqs: Policy = { label: "aws_iam_role_policy.reports_sqs", allow: [read(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), write(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), delete(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), grant(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults)], deny: [write(SqsQueueJobs)], account: AwsAccount111122223333, terraform: "aws_iam_role_policy.reports_sqs" }"##,
        ],
        added: &[
            r##"const IamRoleCi: PermissionSet = { label: "aws_iam_role.ci", allow: [read(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), write(SnsTopicOrders, SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), delete(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), grant(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), revoke(SqsQueueAuditDeny)], trusts: [AwsAccount111122223333], account: AwsAccount111122223333, terraform: "aws_iam_role.ci" }"##,
            r##"const IamRolePolicyReportsSqs: Policy = { label: "aws_iam_role_policy.reports_sqs", allow: [read(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), write(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), delete(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), grant(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), revoke(SqsQueueAuditDeny)], deny: [write(SqsQueueJobs)], account: AwsAccount111122223333, terraform: "aws_iam_role_policy.reports_sqs" }"##,
            r##"const SqsQueueAuditDeny: Guardrail = { label: "the Deny of the policy of aws_sqs_queue.audit on everyone", deny: [write(SqsQueueAudit)], bounds: ["*"], account: AwsAccount111122223333, terraform: "aws_sqs_queue.audit" }"##,
        ],
    },
    Rewrite {
        name: "star for another action",
        edit: |s| {
            audit_policy(
                s,
                with(allow("sqs:ReceiveMessage", AUDIT), "Principal", json!("*")),
            )
        },
        removed: &[
            r##"const IdentityAnyone: PermissionSet = { label: "*", allow: [write(SqsQueueOpen)], trusts: [], anyone: true }"##,
        ],
        added: &[
            r##"const IdentityAnyone: PermissionSet = { label: "*", allow: [read(SqsQueueAudit), write(SqsQueueOpen)], trusts: [], anyone: true }"##,
        ],
    },
    Rewrite {
        name: "a service",
        edit: |s| {
            audit_policy(
                s,
                with(
                    allow("sqs:SendMessage", AUDIT),
                    "Principal",
                    json!({"Service": "sns.amazonaws.com"}),
                ),
            )
        },
        removed: &[
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, senders: [InstanceReports], sendersUnread: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
            r##"// note: aws_sqs_queue.audit: the state does not show everyone who sends to it, so it has sendersUnread: aws_iam_role.ci may send to it, and no part of the state is all who take it"##,
        ],
        added: &[
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, sendersAll: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
            r##"// note: aws_sqs_queue.audit: it lets sns.amazonaws.com send to aws_sqs_queue.audit for a resource of any account; read as letting anyone send to it"##,
        ],
    },
    Rewrite {
        name: "another account by role",
        edit: |s| partner_policy(s, json!({"AWS": "arn:aws:iam::999988887777:role/ci"})),
        removed: &[
            r##"// note: Account444455556666: another account may send to aws_sqs_queue.partner_in; read as a part an attacker may take over"##,
            r##"const Account444455556666: Component = { label: "arn:aws:iam::444455556666:root", type: "external", scope: "external", attaches: [Internet], compromisable: true, runsAs: [IdentityAccount444455556666], account: AwsAccount444455556666 }"##,
            r##"const AwsAccount444455556666: Account = { label: "444455556666" }"##,
            r##"const IdentityAccount444455556666: PermissionSet = { label: "arn:aws:iam::444455556666:root", allow: [write(SqsQueuePartnerIn)], trusts: [], account: AwsAccount444455556666 }"##,
            r##"const SqsQueuePartnerIn: Component = { label: "aws_sqs_queue.partner_in", type: "queue", in: ApNortheast1, senders: [Account444455556666, InstanceReports], sendersUnread: true, deliversTo: [SqsQueuePartnerInReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.partner_in" }"##,
        ],
        added: &[
            r##"// note: Account999988887777: another account may send to aws_sqs_queue.partner_in; read as a part an attacker may take over"##,
            r##"const Account999988887777: Component = { label: "arn:aws:iam::999988887777:root", type: "external", scope: "external", attaches: [Internet], compromisable: true, runsAs: [IdentityAccount999988887777], account: AwsAccount999988887777 }"##,
            r##"const AwsAccount999988887777: Account = { label: "999988887777" }"##,
            r##"const IdentityAccount999988887777: PermissionSet = { label: "arn:aws:iam::999988887777:root", allow: [write(SqsQueuePartnerIn)], trusts: [], account: AwsAccount999988887777 }"##,
            r##"const SqsQueuePartnerIn: Component = { label: "aws_sqs_queue.partner_in", type: "queue", in: ApNortheast1, senders: [Account999988887777, InstanceReports], sendersUnread: true, deliversTo: [SqsQueuePartnerInReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.partner_in" }"##,
        ],
    },
    Rewrite {
        name: "two other accounts, one by id",
        edit: |s| {
            partner_policy(
                s,
                json!({"AWS": ["999988887777", "arn:aws:iam::444455556666:root"]}),
            )
        },
        removed: &[
            r##"const SqsQueuePartnerIn: Component = { label: "aws_sqs_queue.partner_in", type: "queue", in: ApNortheast1, senders: [Account444455556666, InstanceReports], sendersUnread: true, deliversTo: [SqsQueuePartnerInReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.partner_in" }"##,
        ],
        added: &[
            r##"// note: Account999988887777: another account may send to aws_sqs_queue.partner_in; read as a part an attacker may take over"##,
            r##"const Account999988887777: Component = { label: "arn:aws:iam::999988887777:root", type: "external", scope: "external", attaches: [Internet], compromisable: true, runsAs: [IdentityAccount999988887777], account: AwsAccount999988887777 }"##,
            r##"const AwsAccount999988887777: Account = { label: "999988887777" }"##,
            r##"const IdentityAccount999988887777: PermissionSet = { label: "arn:aws:iam::999988887777:root", allow: [write(SqsQueuePartnerIn)], trusts: [], account: AwsAccount999988887777 }"##,
            r##"const SqsQueuePartnerIn: Component = { label: "aws_sqs_queue.partner_in", type: "queue", in: ApNortheast1, senders: [Account444455556666, Account999988887777, InstanceReports], sendersUnread: true, deliversTo: [SqsQueuePartnerInReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.partner_in" }"##,
        ],
    },
    Rewrite {
        name: "the same account root",
        edit: |s| partner_policy(s, json!({"AWS": "arn:aws:iam::111122223333:root"})),
        removed: &[
            r##"// note: Account444455556666: another account may send to aws_sqs_queue.partner_in; read as a part an attacker may take over"##,
            r##"const Account444455556666: Component = { label: "arn:aws:iam::444455556666:root", type: "external", scope: "external", attaches: [Internet], compromisable: true, runsAs: [IdentityAccount444455556666], account: AwsAccount444455556666 }"##,
            r##"const AwsAccount444455556666: Account = { label: "444455556666" }"##,
            r##"const IdentityAccount444455556666: PermissionSet = { label: "arn:aws:iam::444455556666:root", allow: [write(SqsQueuePartnerIn)], trusts: [], account: AwsAccount444455556666 }"##,
            r##"const SqsQueuePartnerIn: Component = { label: "aws_sqs_queue.partner_in", type: "queue", in: ApNortheast1, senders: [Account444455556666, InstanceReports], sendersUnread: true, deliversTo: [SqsQueuePartnerInReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.partner_in" }"##,
        ],
        added: &[
            r##"const SqsQueuePartnerIn: Component = { label: "aws_sqs_queue.partner_in", type: "queue", in: ApNortheast1, senders: [InstanceReports], sendersUnread: true, deliversTo: [SqsQueuePartnerInReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.partner_in" }"##,
        ],
    },
    Rewrite {
        name: "the same account role that a part takes",
        edit: |s| {
            set(
                s,
                "aws_sqs_queue.jobs",
                "policy",
                json!(doc(with(
                    allow("sqs:SendMessage", JOBS),
                    "Principal",
                    json!({"AWS": ["arn:aws:iam::111122223333:role/batch"]})
                ))
                .to_string()),
            )
        },
        removed: &[
            r##"const IamRoleBatch: PermissionSet = { label: "aws_iam_role.batch", allow: [write(SnsTopicOrders)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.batch" }"##,
            r##"const SqsQueueJobs: Component = { label: "aws_sqs_queue.jobs", type: "queue", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceReports], sendersUnread: true, deliversTo: [SqsQueueJobsReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.jobs" }"##,
        ],
        added: &[
            r##"const SqsQueueJobs: Component = { label: "aws_sqs_queue.jobs", type: "queue", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceBatch, InstanceReports], sendersUnread: true, deliversTo: [SqsQueueJobsReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.jobs" }"##,
            r##"const IamRoleBatch: PermissionSet = { label: "aws_iam_role.batch", allow: [write(SnsTopicOrders, SqsQueueJobs)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.batch" }"##,
        ],
    },
    Rewrite {
        name: "the same account role that no part takes",
        edit: |s| {
            set(
                s,
                "aws_sqs_queue.jobs",
                "policy",
                json!(doc(with(
                    allow("sqs:SendMessage", JOBS),
                    "Principal",
                    json!({"AWS": "arn:aws:iam::111122223333:role/ci"})
                ))
                .to_string()),
            )
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "a resource policy of the topic",
        edit: |s| {
            let policy = doc(with(
                allow("sns:Publish", ORDERS),
                "Principal",
                json!({"AWS": "arn:aws:iam::111122223333:role/app"}),
            ));
            add_resource(
                s,
                "aws_sns_topic_policy.orders",
                json!({"arn": ORDERS, "id": ORDERS, "owner": ACCOUNT, "policy": policy.to_string(), "region": "ap-northeast-1"}),
            );
        },
        removed: &[
            r##"const IamRoleApp: PermissionSet = { label: "aws_iam_role.app", allow: [write(SqsQueueJobs)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.app" }"##,
            r##"const SnsTopicOrders: Component = { label: "aws_sns_topic.orders", type: "topic", in: ApNortheast1, senders: [InstanceBatch], sendersUnread: true, deliversTo: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sns_topic.orders" }"##,
        ],
        added: &[
            r##"const IamRoleApp: PermissionSet = { label: "aws_iam_role.app", allow: [write(SnsTopicOrders, SqsQueueJobs)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.app" }"##,
            r##"const SnsTopicOrders: Component = { label: "aws_sns_topic.orders", type: "topic", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceBatch], sendersUnread: true, deliversTo: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sns_topic.orders" }"##,
        ],
    },
    Rewrite {
        name: "an unknown managed policy",
        // P48 (docs/managed-templates.md, Decisions 2, 4 and 5): reporter's managed policies are
        // in the generated table, so it creates and sends nothing; a table document is dated.
        edit: |s| {
            let arn = "arn:aws:iam::aws:policy/AWSLambdaSQSQueueExecutionRole2";
            values(s, "aws_iam_role.worker")["managed_policy_arns"]
                .as_array_mut()
                .unwrap()
                .push(json!(arn));
            add_resource(
                s,
                "aws_iam_role_policy_attachment.worker_extra",
                json!({"id": format!("worker/{arn}"), "policy_arn": arn, "role": "worker"}),
            );
        },
        removed: &[
            r##"const IamRoleWorker: PermissionSet = { label: "aws_iam_role.worker", allow: [read(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), write(SqsQueueResults), delete(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.worker" }"##,
            r##"const SnsTopicOrders: Component = { label: "aws_sns_topic.orders", type: "topic", in: ApNortheast1, senders: [InstanceBatch], sendersUnread: true, deliversTo: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sns_topic.orders" }"##,
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, senders: [InstanceReports], sendersUnread: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
            r##"const SqsQueueJobs: Component = { label: "aws_sqs_queue.jobs", type: "queue", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceReports], sendersUnread: true, deliversTo: [SqsQueueJobsReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.jobs" }"##,
            r##"const SqsQueueOrphan: Component = { label: "aws_sqs_queue.orphan", type: "queue", in: ApNortheast1, senders: [InstanceReports], sendersUnread: true, deliversTo: [], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.orphan" }"##,
            r##"const SqsQueuePartnerIn: Component = { label: "aws_sqs_queue.partner_in", type: "queue", in: ApNortheast1, senders: [Account444455556666, InstanceReports], sendersUnread: true, deliversTo: [SqsQueuePartnerInReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.partner_in" }"##,
            r##"const LambdaFunctionAuditor: Lambda = { label: "aws_lambda_function.auditor", in: ApNortheast1, fulfils: [SqsQueueAuditReaders], runsAs: [IamRoleConsumer], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.auditor" }"##,
            r##"const LambdaFunctionIntake: Lambda = { label: "aws_lambda_function.intake", in: ApNortheast1, fulfils: [SqsQueueOpenReaders], runsAs: [IamRoleConsumer], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.intake" }"##,
            r##"const LambdaFunctionNotifier: Lambda = { label: "aws_lambda_function.notifier", in: ApNortheast1, fulfils: [SnsTopicOrdersReaders], runsAs: [IamRoleNotifier], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.notifier" }"##,
            r##"const LambdaFunctionPartnerSync: Lambda = { label: "aws_lambda_function.partner_sync", in: ApNortheast1, fulfils: [SqsQueuePartnerInReaders], runsAs: [IamRoleConsumer], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.partner_sync" }"##,
            r##"const LambdaFunctionReporter: Lambda = { label: "aws_lambda_function.reporter", in: ApNortheast1, fulfils: [SqsQueueResultsReaders], runsAs: [IamRoleReporter], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.reporter" }"##,
            r##"const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, attaches: [SubnetPrivateA, SubnetPrivateC], guardedBy: [SecurityGroupWorker], fulfils: [SqsQueueJobsReaders], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.worker" }"##,
        ],
        added: &[
            r##"const SqsQueueJobs: Component = { label: "aws_sqs_queue.jobs", type: "queue", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceReports, LambdaFunctionWorker], sendersUnread: true, deliversTo: [SqsQueueJobsReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.jobs" }"##,
            r##"// note: aws_iam_role.worker: the content of arn:aws:iam::aws:policy/AWSLambdaSQSQueueExecutionRole2 is not in the state or in the table of managed policies (fetched 2026-12-21: a deprecated policy, one newer than the table, or a wrong name); read as any("*")"##,
            r##"// note: aws_iam_role.worker: the content of arn:aws:iam::aws:policy/AWSLambdaSQSQueueExecutionRole2 is not in the state; read as allowing every send"##,
            r##"const IamRoleCreated111122223333: PermissionSet = { label: "a role created in 111122223333", allow: [], trusts: [IamRoleWorker], account: AwsAccount111122223333, createdBy: [IamRoleWorker] }"##,
            r##"const IamRoleWorker: PermissionSet = { label: "aws_iam_role.worker", allow: [assume(IamRoleCreated111122223333), pass(IamRoleCreated111122223333, IamUserCreated111122223333), grant(IamRoleCreated111122223333, IamUserCreated111122223333), any("*")], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.worker" }"##,
            r##"const IamUserCreated111122223333: PermissionSet = { label: "a user created in 111122223333", allow: [], trusts: [], account: AwsAccount111122223333, createdBy: [IamRoleWorker] }"##,
            r##"const SnsTopicOrders: Component = { label: "aws_sns_topic.orders", type: "topic", in: ApNortheast1, senders: [InstanceBatch, LambdaFunctionWorker], sendersUnread: true, deliversTo: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sns_topic.orders" }"##,
            r##"const SqsQueueAudit: Component = { label: "aws_sqs_queue.audit", type: "queue", in: ApNortheast1, senders: [InstanceReports, LambdaFunctionWorker], sendersUnread: true, deliversTo: [SqsQueueAuditReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.audit" }"##,
            r##"const SqsQueueOrphan: Component = { label: "aws_sqs_queue.orphan", type: "queue", in: ApNortheast1, senders: [InstanceReports, LambdaFunctionWorker], sendersUnread: true, deliversTo: [], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.orphan" }"##,
            r##"const SqsQueuePartnerIn: Component = { label: "aws_sqs_queue.partner_in", type: "queue", in: ApNortheast1, senders: [Account444455556666, InstanceReports, LambdaFunctionWorker], sendersUnread: true, deliversTo: [SqsQueuePartnerInReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.partner_in" }"##,
            r##"// note: aws_iam_role.worker: the action * also holds 36 actions that are not read, on an EC2 instance (aws_instance.app["a"], aws_instance.app["c"], aws_instance.bastion and 3 more) and a Lambda function (aws_lambda_function.auditor, aws_lambda_function.intake, aws_lambda_function.notifier and 3 more)"##,
            r##"const LambdaFunctionAuditor: Lambda = { label: "aws_lambda_function.auditor", in: ApNortheast1, fulfils: [SqsQueueAuditReaders, LambdaFunctionAuditorCallsReaders], runsAs: [IamRoleConsumer], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.auditor" }"##,
            r##"const LambdaFunctionAuditorCalls: Component = { label: "aws_lambda_function.auditor (calls)", type: "call", in: ApNortheast1, senders: [LambdaFunctionWorker], deliversTo: [LambdaFunctionAuditorCallsReaders], account: AwsAccount111122223333, shareable: true }"##,
            r##"const LambdaFunctionAuditorCallsReaders: Role = { label: "aws_lambda_function.auditor (calls) (readers)", needs: 1 }"##,
            r##"const LambdaFunctionIntake: Lambda = { label: "aws_lambda_function.intake", in: ApNortheast1, fulfils: [SqsQueueOpenReaders, LambdaFunctionIntakeCallsReaders], runsAs: [IamRoleConsumer], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.intake" }"##,
            r##"const LambdaFunctionIntakeCalls: Component = { label: "aws_lambda_function.intake (calls)", type: "call", in: ApNortheast1, senders: [LambdaFunctionWorker], deliversTo: [LambdaFunctionIntakeCallsReaders], account: AwsAccount111122223333, shareable: true }"##,
            r##"const LambdaFunctionIntakeCallsReaders: Role = { label: "aws_lambda_function.intake (calls) (readers)", needs: 1 }"##,
            r##"const LambdaFunctionNotifier: Lambda = { label: "aws_lambda_function.notifier", in: ApNortheast1, fulfils: [SnsTopicOrdersReaders, LambdaFunctionNotifierCallsReaders], runsAs: [IamRoleNotifier], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.notifier" }"##,
            r##"const LambdaFunctionNotifierCalls: Component = { label: "aws_lambda_function.notifier (calls)", type: "call", in: ApNortheast1, senders: [LambdaFunctionWorker], deliversTo: [LambdaFunctionNotifierCallsReaders], account: AwsAccount111122223333, shareable: true }"##,
            r##"const LambdaFunctionNotifierCallsReaders: Role = { label: "aws_lambda_function.notifier (calls) (readers)", needs: 1 }"##,
            r##"const LambdaFunctionPartnerSync: Lambda = { label: "aws_lambda_function.partner_sync", in: ApNortheast1, fulfils: [SqsQueuePartnerInReaders, LambdaFunctionPartnerSyncCallsReaders], runsAs: [IamRoleConsumer], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.partner_sync" }"##,
            r##"const LambdaFunctionPartnerSyncCalls: Component = { label: "aws_lambda_function.partner_sync (calls)", type: "call", in: ApNortheast1, senders: [LambdaFunctionWorker], deliversTo: [LambdaFunctionPartnerSyncCallsReaders], account: AwsAccount111122223333, shareable: true }"##,
            r##"const LambdaFunctionPartnerSyncCallsReaders: Role = { label: "aws_lambda_function.partner_sync (calls) (readers)", needs: 1 }"##,
            r##"const LambdaFunctionReporter: Lambda = { label: "aws_lambda_function.reporter", in: ApNortheast1, fulfils: [SqsQueueResultsReaders, LambdaFunctionReporterCallsReaders], runsAs: [IamRoleReporter], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.reporter" }"##,
            r##"const LambdaFunctionReporterCalls: Component = { label: "aws_lambda_function.reporter (calls)", type: "call", in: ApNortheast1, senders: [LambdaFunctionWorker], deliversTo: [LambdaFunctionReporterCallsReaders], account: AwsAccount111122223333, shareable: true }"##,
            r##"const LambdaFunctionReporterCallsReaders: Role = { label: "aws_lambda_function.reporter (calls) (readers)", needs: 1 }"##,
            r##"const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, attaches: [SubnetPrivateA, SubnetPrivateC], guardedBy: [SecurityGroupWorker], fulfils: [SqsQueueJobsReaders, LambdaFunctionWorkerCallsReaders], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.worker" }"##,
            r##"const LambdaFunctionWorkerCalls: Component = { label: "aws_lambda_function.worker (calls)", type: "call", in: ApNortheast1, senders: [LambdaFunctionWorker], deliversTo: [LambdaFunctionWorkerCallsReaders], account: AwsAccount111122223333, shareable: true }"##,
            r##"const LambdaFunctionWorkerCallsReaders: Role = { label: "aws_lambda_function.worker (calls) (readers)", needs: 1 }"##,
        ],
    },
    Rewrite {
        name: "a known managed policy that sends",
        // P48 (docs/managed-templates.md, Decisions 2, 4 and 5): reporter's managed policies are
        // in the generated table, so it creates and sends nothing; a table document is dated.
        edit: |s| {
            values(s, "aws_iam_role.worker")["managed_policy_arns"]
                .as_array_mut()
                .unwrap()
                .push(json!("arn:aws:iam::aws:policy/AmazonSNSFullAccess"))
        },
        removed: &[
            r##"const IamRoleWorker: PermissionSet = { label: "aws_iam_role.worker", allow: [read(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), write(SqsQueueResults), delete(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.worker" }"##,
            r##"const SnsTopicOrders: Component = { label: "aws_sns_topic.orders", type: "topic", in: ApNortheast1, senders: [InstanceBatch], sendersUnread: true, deliversTo: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sns_topic.orders" }"##,
        ],
        added: &[
            r##"// note: aws_iam_role.worker: arn:aws:iam::aws:policy/AmazonSNSFullAccess is read as v2 (edited September 24, 2024, 22:32 UTC) of the table of managed policies fetched 2026-12-21"##,
            r##"// note: aws_iam_role.worker: the actions of sms-voice have no row in the action table; read as giving nothing"##,
            r##"const IamRoleWorker: PermissionSet = { label: "aws_iam_role.worker", allow: [read(SnsTopicOrders, SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), write(SnsTopicOrders, SqsQueueResults), delete(SnsTopicOrders, SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), grant(SnsTopicOrders)], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.worker" }"##,
            r##"const SnsTopicOrders: Component = { label: "aws_sns_topic.orders", type: "topic", in: ApNortheast1, senders: [InstanceBatch, LambdaFunctionWorker], sendersUnread: true, deliversTo: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sns_topic.orders" }"##,
        ],
    },
    Rewrite {
        name: "the managed policies blanked in the role",
        edit: |s| {
            for role in ["worker", "reporter"] {
                set(
                    s,
                    &format!("aws_iam_role.{role}"),
                    "managed_policy_arns",
                    json!([]),
                );
            }
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "the attachments removed",
        edit: |s| {
            for a in ["worker_sqs", "reporter_sqs", "reporter_insights"] {
                remove_resource(s, &format!("aws_iam_role_policy_attachment.{a}"));
            }
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "the inline policies blanked in the roles",
        edit: |s| {
            for role in ["app", "ci", "notifier", "reports", "worker"] {
                set(
                    s,
                    &format!("aws_iam_role.{role}"),
                    "inline_policy",
                    json!([]),
                );
            }
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "the role policies removed",
        edit: |s| {
            for p in [
                "app_send",
                "ci_publish",
                "notifier_results",
                "reports_sqs",
                "worker_results",
            ] {
                remove_resource(s, &format!("aws_iam_role_policy.{p}"));
            }
        },
        removed: &[
            r##"const IamRolePolicyReportsSqs: Policy = { label: "aws_iam_role_policy.reports_sqs", allow: [read(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), write(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), delete(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), grant(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults)], deny: [write(SqsQueueJobs)], account: AwsAccount111122223333, terraform: "aws_iam_role_policy.reports_sqs" }"##,
            r##"const IamRoleReports: PermissionSet = { label: "aws_iam_role.reports", allow: [], policies: [IamRolePolicyReportsSqs], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.reports" }"##,
        ],
        added: &[
            r##"const IamRoleReports: PermissionSet = { label: "aws_iam_role.reports", allow: [], policies: [IamRoleReportsPolicySqs], trusts: [], account: AwsAccount111122223333, terraform: "aws_iam_role.reports" }"##,
            r##"const IamRoleReportsPolicySqs: Policy = { label: "aws_iam_role.reports (sqs) on aws_iam_role.reports", allow: [read(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), write(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), delete(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults), grant(SqsQueueAudit, SqsQueueJobs, SqsQueueOpen, SqsQueueOrphan, SqsQueuePartnerIn, SqsQueueResults)], deny: [write(SqsQueueJobs)], account: AwsAccount111122223333 }"##,
        ],
    },
    Rewrite {
        name: "the policy of the queue blanked in the queue",
        edit: |s| {
            set(s, "aws_sqs_queue.open", "policy", json!(""));
            set(s, "aws_sqs_queue.partner_in", "policy", json!(""));
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "the policy of the queue blanked in the policy resource",
        edit: |s| {
            remove_resource(s, "aws_sqs_queue_policy.open");
            remove_resource(s, "aws_sqs_queue_policy.partner_in");
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "a mapping disabled",
        edit: |s| {
            set(
                s,
                "aws_lambda_event_source_mapping.worker_jobs",
                "enabled",
                json!(false),
            )
        },
        removed: &[
            r##"const SqsQueueJobsReaders: Role = { label: "aws_sqs_queue.jobs (readers)", needs: 1 }"##,
            r##"const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, attaches: [SubnetPrivateA, SubnetPrivateC], guardedBy: [SecurityGroupWorker], fulfils: [SqsQueueJobsReaders], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.worker" }"##,
            r##"const SqsQueueJobs: Component = { label: "aws_sqs_queue.jobs", type: "queue", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceReports], sendersUnread: true, deliversTo: [SqsQueueJobsReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.jobs" }"##,
        ],
        added: &[
            r##"// note: aws_lambda_event_source_mapping.worker_jobs: the mapping is disabled; aws_lambda_function.worker is not read as a reader of aws_sqs_queue.jobs"##,
            r##"// note: aws_sqs_queue.jobs: no event source mapping reads the queue; a reader that polls it is not in the state"##,
            r##"const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, attaches: [SubnetPrivateA, SubnetPrivateC], guardedBy: [SecurityGroupWorker], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.worker" }"##,
            r##"const SqsQueueJobs: Component = { label: "aws_sqs_queue.jobs", type: "queue", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceReports], sendersUnread: true, deliversTo: [], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.jobs" }"##,
        ],
    },
    Rewrite {
        name: "every mapping of a queue disabled and removed",
        edit: |s| remove_resource(s, "aws_lambda_event_source_mapping.reporter_results"),
        removed: &[
            r##"const SqsQueueResultsReaders: Role = { label: "aws_sqs_queue.results (readers)", needs: 1 }"##,
            r##"const LambdaFunctionReporter: Lambda = { label: "aws_lambda_function.reporter", in: ApNortheast1, fulfils: [SqsQueueResultsReaders], runsAs: [IamRoleReporter], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.reporter" }"##,
            r##"const SqsQueueResults: Component = { label: "aws_sqs_queue.results", type: "queue", in: ApNortheast1, senders: [InstanceReports, LambdaFunctionNotifier, LambdaFunctionWorker], sendersUnread: true, deliversTo: [SqsQueueResultsReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.results" }"##,
        ],
        added: &[
            r##"// note: aws_sqs_queue.results: no event source mapping reads the queue; a reader that polls it is not in the state"##,
            r##"const LambdaFunctionReporter: Lambda = { label: "aws_lambda_function.reporter", in: ApNortheast1, runsAs: [IamRoleReporter], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.reporter" }"##,
            r##"const SqsQueueResults: Component = { label: "aws_sqs_queue.results", type: "queue", in: ApNortheast1, senders: [InstanceReports, LambdaFunctionNotifier, LambdaFunctionWorker], sendersUnread: true, deliversTo: [], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.results" }"##,
        ],
    },
    Rewrite {
        name: "a subnet that is not in the state",
        edit: |s| {
            values(s, "aws_lambda_function.worker")["vpc_config"][0]["subnet_ids"] =
                json!(["subnet-private-a", "subnet-gone"])
        },
        removed: &[
            r##"const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, attaches: [SubnetPrivateA, SubnetPrivateC], guardedBy: [SecurityGroupWorker], fulfils: [SqsQueueJobsReaders], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.worker" }"##,
        ],
        added: &[
            r##"// note: aws_lambda_function.worker: vpc_config.subnet_ids subnet-gone is not in the state"##,
            r##"const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, attaches: [SubnetPrivateA], guardedBy: [SecurityGroupWorker], fulfils: [SqsQueueJobsReaders], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.worker" }"##,
        ],
    },
    Rewrite {
        name: "a group that is not in the state",
        edit: |s| {
            values(s, "aws_lambda_function.worker")["vpc_config"][0]["security_group_ids"] =
                json!(["sg-worker", "sg-gone"])
        },
        removed: &[
            r##"const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, attaches: [SubnetPrivateA, SubnetPrivateC], guardedBy: [SecurityGroupWorker], fulfils: [SqsQueueJobsReaders], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.worker" }"##,
        ],
        added: &[
            r##"// note: aws_lambda_function.worker: security group sg-gone is no security group of the state, so its rules are unknown; no guardedBy is written and anyone the routes carry can connect"##,
            r##"const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, attaches: [SubnetPrivateA, SubnetPrivateC], fulfils: [SqsQueueJobsReaders], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.worker" }"##,
        ],
    },
    Rewrite {
        name: "a function with no vpc_config",
        edit: |s| set(s, "aws_lambda_function.worker", "vpc_config", json!([])),
        removed: &[
            r##"const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, attaches: [SubnetPrivateA, SubnetPrivateC], guardedBy: [SecurityGroupWorker], fulfils: [SqsQueueJobsReaders], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.worker" }"##,
        ],
        added: &[
            r##"const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, fulfils: [SqsQueueJobsReaders], runsAs: [IamRoleWorker], account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.worker" }"##,
        ],
    },
    Rewrite {
        name: "a subscription to a queue that is not in the state",
        edit: |s| {
            set(
                s,
                "aws_sns_topic_subscription.orders_audit",
                "endpoint",
                json!("arn:aws:sqs:ap-northeast-1:111122223333:gone"),
            )
        },
        removed: &[],
        added: &[
            r##"// note: aws_sns_topic_subscription.orders_audit: delivers to sqs arn:aws:sqs:ap-northeast-1:111122223333:gone, outside the state"##,
        ],
    },
    Rewrite {
        name: "a topic subscribed by a queue",
        edit: |s| {
            let sub = values(s, "aws_sns_topic_subscription.orders_partner");
            sub["protocol"] = json!("sqs");
            sub["endpoint"] = json!(JOBS);
        },
        removed: &[
            r##"// note: aws_sns_topic_subscription.orders_partner: delivers to https https://hooks.partner.example/orders, outside the state"##,
            r##"const SqsQueueJobs: Component = { label: "aws_sqs_queue.jobs", type: "queue", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceReports], sendersUnread: true, deliversTo: [SqsQueueJobsReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.jobs" }"##,
        ],
        added: &[
            r##"const SqsQueueJobs: Component = { label: "aws_sqs_queue.jobs", type: "queue", in: ApNortheast1, senders: [InstanceAppA, InstanceAppC, InstanceReports], sendersUnread: true, deliversTo: [SqsQueueJobsReaders], fulfils: [SnsTopicOrdersReaders], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.jobs" }"##,
        ],
    },
];

#[test]
fn every_rewrite_changes_the_output_as_the_prototype_does() {
    let base = import_of(&qsecure_state());
    let mut changed = 0;
    for r in REWRITES {
        let mut state = qsecure_state();
        (r.edit)(&mut state);
        assert_ne!(
            state,
            qsecure_state(),
            "{}: the rewrite changes nothing",
            r.name
        );
        let (removed, added) = changes(&base, &import_of(&state));
        let sorted = |lines: &[&str]| {
            let mut v: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
            v.sort();
            v
        };
        assert_eq!(removed, sorted(r.removed), "{}: removed", r.name);
        assert_eq!(added, sorted(r.added), "{}: added", r.name);
        changed += usize::from(!r.removed.is_empty() || !r.added.is_empty());
    }
    // Some rewrites are meant to leave the output as it is.
    assert!(changed >= 20 && changed < REWRITES.len(), "{changed}");
}

#[test]
fn both_sources_of_a_policy_give_the_same_output_when_one_is_blanked() {
    // The roles' policies, the roles' attachments and the queues' policies are each read from two
    // resources, and the output does not change when either is gone.
    for name in [
        "the managed policies blanked in the role",
        "the attachments removed",
        "the inline policies blanked in the roles",
        "the policy of the queue blanked in the queue",
        "the policy of the queue blanked in the policy resource",
    ] {
        let r = REWRITES.iter().find(|r| r.name == name).unwrap();
        assert!(r.removed.is_empty() && r.added.is_empty(), "{name}");
    }
    // Without its `aws_iam_role_policy`, the deny-holding inline policy of `reports` is the role's
    // block of the same name: the same statements, a Policy named from the role and with no
    // address (P47).
    let r = REWRITES
        .iter()
        .find(|r| r.name == "the role policies removed")
        .unwrap();
    let named =
        |l: &&str| l.contains("IamRolePolicyReportsSqs") || l.contains("IamRoleReportsPolicySqs");
    assert!(r.removed.iter().all(named) && r.added.iter().all(named));
    let body = |lines: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = lines
            .iter()
            .filter(|l| l.contains(": Policy = {"))
            .map(|l| {
                l.split(", allow: ")
                    .nth(1)
                    .unwrap()
                    .replace(", terraform: \"aws_iam_role_policy.reports_sqs\"", "")
            })
            .collect();
        v.sort();
        v
    };
    assert_eq!(body(r.removed), body(r.added));
}

#[test]
fn a_role_the_state_does_not_have_gives_no_sender_and_no_failure() {
    // An instance profile names a role the state lacks: its instances take no role.
    let mut state = qsecure_state();
    set(
        &mut state,
        "aws_iam_instance_profile.app",
        "role",
        json!("nobody"),
    );
    let out = import_of(&state);
    // reporter no longer sends: its managed policies are in the generated table (P48). `reports` may write the
    // policy of the queue.
    assert!(decl_line(&out, "SqsQueueJobs").contains("senders: [InstanceReports], "));
}

#[test]
fn a_queue_anyone_may_send_to_writes_no_external_part_for_another_account_it_names() {
    // `sendersAll` already lets anyone send: the partner's account is no part of its own, as
    // S2c's `allowsAll` writes no external source for a range of Cloudflare.
    let mut state = qsecure_state();
    let anyone = with(
        allow("sqs:SendMessage", PARTNER_IN),
        "Principal",
        json!("*"),
    );
    let partner = with(
        allow("sqs:SendMessage", PARTNER_IN),
        "Principal",
        json!({"AWS": "arn:aws:iam::444455556666:root"}),
    );
    queue_policy(&mut state, "partner_in", doc(json!([anyone, partner])));
    let out = import_of(&state);
    assert!(
        decl_line(&out, "SqsQueuePartnerIn").contains("sendersAll: true, "),
        "{out}"
    );
    // No external part for it; the permission side still reads what that account may do (P47,
    // O8), beside what anyone may.
    assert!(
        !out.contains("const Account444455556666: Component"),
        "{out}"
    );
    assert!(
        decl_line(&out, "IdentityAccount444455556666")
            .contains("allow: [write(SqsQueuePartnerIn)]"),
        "{out}"
    );
}

#[test]
fn a_policy_that_is_not_json_is_noted_and_not_read() {
    let mut state = qsecure_state();
    set_policy(&mut state, "app", "send-jobs", json!(null));
    values(&mut state, "aws_iam_role_policy.app_send")["policy"] = json!("{not json");
    values(&mut state, "aws_iam_role.app")["inline_policy"][0]["policy"] = json!("{not json");
    let out = import_of(&state);
    // What it allows is not known, so whoever has it may send.
    assert!(decl_line(&out, "SqsQueueJobs")
        .contains("senders: [InstanceAppA, InstanceAppC, InstanceReports], "));
    assert!(
        out.lines().any(|l| l
            == "// note: aws_iam_role.app (send-jobs): the policy is not JSON; it is not read"),
        "{out}"
    );
}

#[test]
fn a_channel_or_function_without_a_usable_arn_fails_the_import() {
    for (address, key, value, message) in [
        (
            "aws_sqs_queue.jobs",
            "arn",
            json!(""),
            "aws_sqs_queue.jobs: the state has no `arn`",
        ),
        (
            "aws_lambda_function.worker",
            "arn",
            json!("worker"),
            "aws_lambda_function.worker: the ARN `worker` does not name a region and an account",
        ),
    ] {
        let mut state = qsecure_state();
        set(&mut state, address, key, value);
        let (_dir, path) = state_file(&state, "qsecure.tfstate.json");
        let run = infracle(&["import", "terraform", &path]);
        assert_ne!(run.code, 0, "{address}");
        assert!(run.stderr.contains(message), "{}", run.stderr);
    }
}

#[test]
fn a_state_with_one_kind_of_resource_still_declares_what_the_channels_name() {
    let only = |addresses: &[&str]| {
        let mut state = qsecure_state();
        resources(&mut state).retain(|r| addresses.contains(&r["address"].as_str().unwrap()));
        assert_eq!(resources(&mut state).len(), addresses.len());
        import_of(&state)
    };
    // A queue: its region, no import line.
    assert_eq!(
        only(&["aws_sqs_queue.jobs"]),
        r##"// generated by infracle import terraform from qsecure.tfstate.json

const ApNortheast1: Region = { label: "ap-northeast-1" }
const SqsQueueJobs: Component = { label: "aws_sqs_queue.jobs", type: "queue", in: ApNortheast1, senders: [], deliversTo: [], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.jobs" }
const AwsAccount111122223333: Account = { label: "111122223333" }

// note: aws_sqs_queue.jobs: no event source mapping reads the queue; a reader that polls it is not in the state
"##
    );
    // Another account: the Internet it attaches to, though nothing else does, and the set the
    // queue's policy gives it, though the state has no IAM (docs/data-policies.md, Decision 4).
    assert_eq!(
        only(&[
            "aws_sqs_queue.partner_in",
            "aws_sqs_queue_policy.partner_in"
        ]),
        r##"// generated by infracle import terraform from qsecure.tfstate.json

const ApNortheast1: Region = { label: "ap-northeast-1" }
const Internet: Network = { label: "インターネット" }
const SqsQueuePartnerIn: Component = { label: "aws_sqs_queue.partner_in", type: "queue", in: ApNortheast1, senders: [Account444455556666], deliversTo: [], account: AwsAccount111122223333, shareable: true, terraform: "aws_sqs_queue.partner_in" }
const Account444455556666: Component = { label: "arn:aws:iam::444455556666:root", type: "external", scope: "external", attaches: [Internet], compromisable: true, runsAs: [IdentityAccount444455556666], account: AwsAccount444455556666 }
const AwsAccount111122223333: Account = { label: "111122223333" }
const AwsAccount444455556666: Account = { label: "444455556666" }
const IdentityAccount444455556666: PermissionSet = { label: "arn:aws:iam::444455556666:root", allow: [write(SqsQueuePartnerIn)], trusts: [], account: AwsAccount444455556666 }

// note: aws_sqs_queue.partner_in: no event source mapping reads the queue; a reader that polls it is not in the state
// note: Account444455556666: another account may send to aws_sqs_queue.partner_in; read as a part an attacker may take over
"##
    );
    // A function: the import of `Lambda`, and a note for the subnet and the group the state lacks.
    assert_eq!(
        only(&["aws_lambda_function.worker"]),
        r##"// generated by infracle import terraform from qsecure.tfstate.json
import { Lambda } from "aws"

const ApNortheast1: Region = { label: "ap-northeast-1" }
const LambdaFunctionWorker: Lambda = { label: "aws_lambda_function.worker", in: ApNortheast1, account: AwsAccount111122223333, shareable: true, terraform: "aws_lambda_function.worker" }
const AwsAccount111122223333: Account = { label: "111122223333" }

// note: aws_lambda_function.worker: vpc_config.subnet_ids subnet-private-a is not in the state
// note: aws_lambda_function.worker: vpc_config.subnet_ids subnet-private-c is not in the state
// note: aws_lambda_function.worker: security group sg-worker is no security group of the state, so its rules are unknown; no guardedBy is written and anyone the routes carry can connect
"##
    );
    // A role no part takes that may send: somebody does, whom the state does not show.
    let out = only(&[
        "aws_sns_topic.orders",
        "aws_iam_role.ci",
        "aws_iam_role_policy.ci_publish",
    ]);
    assert!(
        out.contains("sendersUnread: aws_iam_role.ci may send to it, and no part of the state is all who take it; "),
        "{out}"
    );
}

// ---- the drift table of docs/compromise.md --------------------------------------------------------

type Edit = fn(&mut Value);

/// The rows of S3b drift check: the edit, and the finding's code and declaration.
const ROWS: [(&str, Edit, &str, &str); 6] = [
    (
        "app_send removed",
        |s| {
            remove_resource(s, "aws_iam_role_policy.app_send");
            set(s, "aws_iam_role.app", "inline_policy", json!([]));
        },
        "DriftMismatch",
        "SqsQueueJobs",
    ),
    (
        "app a without its profile",
        |s| {
            set(
                s,
                "aws_instance.app[\"a\"]",
                "iam_instance_profile",
                json!(""),
            )
        },
        "DriftMismatch",
        "SqsQueueJobs",
    ),
    (
        "open policy removed",
        |s| {
            remove_resource(s, "aws_sqs_queue_policy.open");
            set(s, "aws_sqs_queue.open", "policy", json!(""));
        },
        "DriftMismatch",
        "SqsQueueOpen",
    ),
    (
        "worker_jobs removed",
        |s| remove_resource(s, "aws_lambda_event_source_mapping.worker_jobs"),
        "DriftMismatch",
        "SqsQueueJobs",
    ),
    (
        "orders to jobs subscribed",
        |s| {
            add_resource(
                s,
                "aws_sns_topic_subscription.orders_jobs",
                json!({
                    "arn": format!("{ORDERS}:orders-jobs-0000"), "endpoint": JOBS, "protocol": "sqs",
                    "region": "ap-northeast-1", "topic_arn": ORDERS
                }),
            )
        },
        "DriftMismatch",
        "SnsTopicOrders",
    ),
    (
        "worker removed",
        |s| remove_resource(s, "aws_lambda_function.worker"),
        "DriftMissing",
        "LambdaFunctionWorker",
    ),
];

/// Rows of our own: a function is compared like an instance, and a sender that is gone is not
/// compared.
const MORE_ROWS: [(&str, Edit, &str, &str); 4] = [
    (
        "worker in no group",
        |s| {
            values(s, "aws_lambda_function.worker")["vpc_config"][0]["security_group_ids"] =
                json!([])
        },
        "DriftMismatch",
        "LambdaFunctionWorker",
    ),
    (
        "worker in a group the state lacks",
        |s| {
            values(s, "aws_lambda_function.worker")["vpc_config"][0]["security_group_ids"] =
                json!(["sg-gone"])
        },
        "DriftMismatch",
        "LambdaFunctionWorker",
    ),
    (
        "reports removed",
        |s| remove_resource(s, "aws_instance.reports"),
        "DriftMissing",
        "InstanceReports",
    ),
    (
        "partner_in without its account",
        |s| partner_policy(s, json!({"AWS": "arn:aws:iam::111122223333:root"})),
        "DriftMismatch",
        "SqsQueuePartnerIn",
    ),
];

#[test]
fn every_row_of_the_drift_table_gives_one_finding() {
    let (_dir, path) = model_with(true);
    for (row, edit, code, name) in ROWS.iter().chain(&MORE_ROWS) {
        let mut state = qsecure_state();
        edit(&mut state);
        let run = drift_with(&path, &state);
        let found = coded(&run);
        assert_eq!(found.len(), 1, "{row}\n{}", run.stdout);
        assert_eq!(found[0].0, *code, "{row}: {}", found[0].1);
        assert!(
            found[0].1.starts_with(&format!("`{name}`")),
            "{row}: {}",
            found[0].1
        );
    }
}

#[test]
fn the_messages_name_what_differs() {
    let (_dir, path) = model_with(true);
    let found = |row: usize| {
        let mut state = qsecure_state();
        (ROWS[row].1)(&mut state);
        coded(&drift_with(&path, &state)).remove(0).1
    };
    assert!(
        found(0).ends_with(
            "senders: model [`aws_instance.app[\"a\"]`, `aws_instance.app[\"c\"]`, `aws_instance.reports`], state [`aws_instance.reports`]"
        ),
        "{}",
        found(0)
    );
    assert!(
        found(2).ends_with(
            "sendersAll: model true, state false; sendersUnread: model false, state true"
        ),
        "{}",
        found(2)
    );
    assert!(
        found(3).ends_with("deliversTo: model [`aws_lambda_function.worker`], state []"),
        "{}",
        found(3)
    );
    assert!(
        found(4).ends_with("deliversTo: model [`aws_lambda_function.notifier`, `aws_sqs_queue.audit`], state [`aws_lambda_function.notifier`, `aws_sqs_queue.audit`, `aws_sqs_queue.jobs`]"),
        "{}",
        found(4)
    );
    // An account is compared by its label.
    let mut state = qsecure_state();
    (MORE_ROWS[3].1)(&mut state);
    let message = coded(&drift_with(&path, &state)).remove(0).1;
    assert!(
        message.contains("senders: model [`arn:aws:iam::444455556666:root`, `aws_instance.reports`], state [`aws_instance.reports`]"),
        "{message}"
    );
}

#[test]
fn what_a_model_leaves_unwritten_or_names_by_role_is_read_as_the_state_reads_it() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    std::fs::copy(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("intent.infra"),
        dir.path().join("intent.infra"),
    )
    .unwrap();
    let model = dir.path().display().to_string();
    let state = qsecure_state();
    let write = |text: &str| std::fs::write(dir.path().join("generated.infra"), text).unwrap();
    // The app instances as a role the channel names: the same senders.
    let by_role = generated()
        .replace(
            "senders: [InstanceAppA, InstanceAppC, InstanceReports]",
            "senders: [AppSenders, InstanceReports]",
        )
        .replace(
            "fulfils: [LbTargetGroupApp], runsAs",
            "fulfils: [LbTargetGroupApp, AppSenders], runsAs",
        )
        + "const AppSenders: Role = { label: \"app senders\", needs: 1 }\n";
    write(&by_role);
    let run = drift_with(&model, &state);
    assert!(coded(&run).is_empty(), "{}", run.stdout);
    // A channel that writes no `senders` is one anyone may send to, which the state says it is
    // not.
    write(&generated().replace(
        "senders: [InstanceAppA, InstanceAppC, InstanceReports], sendersUnread: true, ",
        "",
    ));
    let found = coded(&drift_with(&model, &state));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].1.ends_with(
            "sendersAll: model true, state false; sendersUnread: model false, state true"
        ),
        "{found:?}"
    );
}

#[test]
fn a_function_is_compared_on_its_subnets_with_or_without_the_checks() {
    let mut state = qsecure_state();
    values(&mut state, "aws_lambda_function.worker")["vpc_config"][0]["subnet_ids"] =
        json!(["subnet-private-a"]);
    for checks in [true, false] {
        let (_dir, path) = model_with(checks);
        let found = coded(&drift_with(&path, &state));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].1.starts_with("`LambdaFunctionWorker` differs from the state's `aws_lambda_function.worker`: attaches: model"),
            "{found:?}"
        );
    }
}

#[test]
fn without_resists_compromise_only_a_removed_resource_is_found() {
    let (_dir, path) = model_with(false);
    for (row, edit, code, _) in ROWS.iter().chain(&MORE_ROWS) {
        let mut state = qsecure_state();
        edit(&mut state);
        let found = coded(&drift_with(&path, &state));
        if *code == "DriftMissing" {
            assert_eq!(found.len(), 1, "{row}: {found:?}");
            assert_eq!(found[0].0, *code, "{row}");
        } else {
            assert!(found.is_empty(), "{row}: {found:?}");
        }
    }
}

// ---- P46: a policy attached by aws_iam_policy_attachment ----------------------------------------

/// `aws_iam_policy_attachment` attaches its policy to each of its roles, as an
/// `aws_iam_role_policy_attachment` would: the senders read it too (docs/iam-import.md, P46).
#[test]
fn a_policy_attached_by_aws_iam_policy_attachment_makes_a_sender() {
    let base = import_of(&qsecure_state());
    let senders = |out: &str| decl_line(out, "SnsTopicOrders").to_string();
    assert!(senders(&base).contains("InstanceBatch"), "{base}");

    // A refresh writes the attachment into the role's `managed_policy_arns` too; both go.
    let mut state = qsecure_state();
    remove_resource(&mut state, "aws_iam_role_policy_attachment.batch_publish");
    set(
        &mut state,
        "aws_iam_role.batch",
        "managed_policy_arns",
        json!([]),
    );
    let unattached = import_of(&state);
    assert!(
        !senders(&unattached).contains("InstanceBatch"),
        "{unattached}"
    );

    add_resource(
        &mut state,
        "aws_iam_policy_attachment.publish",
        json!({
            "name": "publish-orders",
            "policy_arn": "arn:aws:iam::111122223333:policy/publish-orders",
            "roles": ["batch"], "users": [], "groups": []
        }),
    );
    assert_eq!(import_of(&state), base);
}
