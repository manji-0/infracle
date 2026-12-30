//! IAM in `infracle import terraform` and `infracle drift` (docs/iam-import.md, P45 and P47): the
//! permission sets and `runsAs` the import writes from AWS IAM and GCP grants, on the two P45
//! patterns and on edits of them. Sets are compared as `compare.py` of the P45 checks compares
//! them: statements as sets, one per target, whatever their order.

mod common;
use common::unmarked::{unmarked, unmarked_with};
use common::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

const AWS: &str = "prototype/terraform/patterns/aws-iam-escalation/state.json";
const GCP: &str = "prototype/terraform/patterns/gcp-iam-escalation/state.json";
const ACCOUNT: &str = "111111111111";
const JOBS: &str = "arn:aws:sqs:ap-northeast-1:111111111111:jobs";
const WORKER_FN: &str = "arn:aws:lambda:ap-northeast-1:111111111111:function:worker";
const INSTANCE: &str = "arn:aws:ec2:ap-northeast-1:111111111111:instance/i-00000000000000001";
const VPC_ID: &str = "vpc-00000000000000004";

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn state_at(path: &str) -> Value {
    serde_json::from_str(&read(repo_root().join(path))).unwrap()
}

fn state_file(state: &Value) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    std::fs::write(&path, serde_json::to_string_pretty(state).unwrap()).unwrap();
    let path = path.display().to_string();
    (dir, path)
}

fn import_of(state: &Value) -> String {
    let (_dir, path) = state_file(state);
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    unmarked(&path, &run.stdout)
}

fn resources(state: &mut Value) -> &mut Vec<Value> {
    state["values"]["root_module"]["resources"]
        .as_array_mut()
        .expect("the state has root resources")
}

fn values<'a>(state: &'a mut Value, address: &str) -> &'a mut Value {
    &mut resources(state)
        .iter_mut()
        .find(|r| r["address"] == address)
        .unwrap_or_else(|| panic!("the state has no {address}"))["values"]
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
        "schema_version": 0, "values": values
    }));
}

fn doc(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn allow(action: impl Into<Value>, resource: impl Into<Value>) -> Value {
    json!({"Effect": "Allow", "Action": action.into(), "Resource": resource.into()})
}

fn deny(action: impl Into<Value>, resource: impl Into<Value>) -> Value {
    json!({"Effect": "Deny", "Action": action.into(), "Resource": resource.into()})
}

fn with(mut statement: Value, key: &str, value: Value) -> Value {
    statement[key] = value;
    statement
}

/// The inline policy of `aws_iam_role_policy.<name>` set to `statements`.
fn role_policy(state: &mut Value, name: &str, statements: Value) {
    values(state, &format!("aws_iam_role_policy.{name}"))["policy"] = json!(doc(statements));
}

fn trust(state: &mut Value, role: &str, statements: Value) {
    values(state, &format!("aws_iam_role.{role}"))["assume_role_policy"] = json!(doc(statements));
}

// ---- reading the sets, as compare.py does ---------------------------------------------------

/// Splits at `,` outside brackets and quotes.
fn split_top(text: &str) -> Vec<String> {
    let (mut out, mut cur, mut depth, mut quoted) = (Vec::new(), String::new(), 0i32, false);
    for c in text.chars() {
        match c {
            '"' => quoted = !quoted,
            '(' | '[' | '{' if !quoted => depth += 1,
            ')' | ']' | '}' if !quoted => depth -= 1,
            _ => {}
        }
        if c == ',' && depth == 0 && !quoted {
            out.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn body(line: &str) -> &str {
    let start = line.find('{').unwrap();
    let mut depth = 0;
    for (i, c) in line[start..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &line[start + 1..start + i];
                }
            }
            _ => {}
        }
    }
    panic!("{line}")
}

fn fields(line: &str) -> BTreeMap<String, String> {
    split_top(body(line))
        .into_iter()
        .map(|part| {
            let (k, v) = part.split_once(':').unwrap();
            (k.trim().to_string(), v.trim().to_string())
        })
        .collect()
}

/// `[read(A, B).from(N), ...]` as `{"read(A).from(N)", "read(B).from(N)", ...}`.
fn statements(list: &str) -> BTreeSet<String> {
    let inner = &list.trim()[1..list.trim().len() - 1];
    let mut out = BTreeSet::new();
    for st in split_top(inner) {
        let st = st.replace(' ', "");
        let open = st.find('(').unwrap();
        let close = st.find(')').unwrap();
        let (action, targets, conds) = (&st[..open], &st[open + 1..close], &st[close + 1..]);
        for t in split_top(targets) {
            out.insert(format!("{action}({t}){conds}"));
        }
    }
    out
}

fn names(list: &str) -> BTreeSet<String> {
    let inner = &list.trim()[1..list.trim().len() - 1];
    inner
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// A permission set or a `Policy` of a generated file, as compared.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Set {
    label: String,
    terraform: Option<String>,
    allow: BTreeSet<String>,
    deny: BTreeSet<String>,
    /// `None`: left out (and always for a `Policy`).
    trusts: Option<BTreeSet<String>>,
    account: Option<String>,
    policies: BTreeSet<String>,
    created_by: BTreeSet<String>,
}

/// The `PermissionSet` and `Policy` declarations of a generated file, by name.
fn sets(out: &str) -> BTreeMap<String, Set> {
    let mut found = BTreeMap::new();
    for line in out.lines() {
        let Some(rest) = line.strip_prefix("const ") else {
            continue;
        };
        let Some((name, _)) = rest
            .split_once(": PermissionSet = ")
            .or_else(|| rest.split_once(": Policy = "))
        else {
            continue;
        };
        let f = fields(line);
        let unquote = |s: &String| s.trim_matches('"').to_string();
        found.insert(
            name.to_string(),
            Set {
                label: unquote(&f["label"]),
                terraform: f.get("terraform").map(unquote),
                allow: statements(f.get("allow").map_or("[]", String::as_str)),
                deny: statements(f.get("deny").map_or("[]", String::as_str)),
                trusts: f.get("trusts").map(|t| names(t)),
                account: f.get("account").cloned(),
                policies: f.get("policies").map(|t| names(t)).unwrap_or_default(),
                created_by: f.get("createdBy").map(|t| names(t)).unwrap_or_default(),
            },
        );
    }
    found
}

/// A permission set with the statements of its `Policy` declarations folded into its own
/// `allow` and `deny` (docs/grant-scope.md, Decision 2: the import moves the statements of a
/// document that holds a deny into a `Policy`).
fn set_of(out: &str, name: &str) -> Set {
    let all = sets(out);
    let mut set = all
        .get(name)
        .cloned()
        .unwrap_or_else(|| panic!("no permission set {name} in\n{out}"));
    for p in set.policies.clone() {
        let doc = &all[&p];
        set.allow.extend(doc.allow.iter().cloned());
        set.deny.extend(doc.deny.iter().cloned());
    }
    set
}

/// What AdministratorAccess (Action `"*"` on Resource `"*"`) gives in account 111111111111
/// beyond `any("*")`: the role and the user it may create, by name (Decision 8).
const CREATES: [&str; 5] = [
    "assume(IamRoleCreated111111111111)",
    "pass(IamRoleCreated111111111111)",
    "pass(IamUserCreated111111111111)",
    "grant(IamRoleCreated111111111111)",
    "grant(IamUserCreated111111111111)",
];

/// `list` and [`CREATES`].
fn with_creates(list: &[&str]) -> BTreeSet<String> {
    list.iter()
        .chain(CREATES.iter())
        .map(|s| s.to_string())
        .collect()
}

fn runs_as(out: &str, name: &str) -> BTreeSet<String> {
    let line = out
        .lines()
        .find(|l| l.starts_with(&format!("const {name}:")))
        .unwrap_or_else(|| panic!("no declaration {name} in\n{out}"));
    fields(line)
        .get("runsAs")
        .map(|r| names(r))
        .unwrap_or_default()
}

fn set_text(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|s| s.to_string()).collect()
}

/// The `PermissionSet` lines of an expected file of the P45 checks, as sets.
fn expected_sets(file: &str) -> BTreeMap<String, Set> {
    let text = read(
        repo_root()
            .join("prototype/terraform/patterns/p45-checks")
            .join(file),
    );
    let lines: String = text
        .lines()
        .filter(|l| !l.starts_with("//"))
        .map(|l| match l.find(" } //") {
            Some(at) => format!("{} }}\n", &l[..at]),
            None => format!("{l}\n"),
        })
        .collect();
    sets(&lines)
}

fn notes(out: &str) -> Vec<&str> {
    out.lines().filter(|l| l.starts_with("// note: ")).collect()
}

fn has_note(out: &str, part: &str) -> bool {
    notes(out).iter().any(|n| n.contains(part))
}

// ---- the two patterns -----------------------------------------------------------------------

#[test]
fn the_aws_pattern_writes_the_expected_sets_and_runs_as() {
    let out = import_of(&state_at(AWS));
    assert_eq!(sets(&out), expected_sets("aws.expected.infra"));
    assert_eq!(runs_as(&out, "InstanceApp"), set_text(&["IamRoleApp"]));
    assert_eq!(
        runs_as(&out, "LambdaFunctionWorker"),
        set_text(&["IamRoleWorker"])
    );
    // Sets come after every other declaration: roles and users in state order, then identities.
    let order: Vec<&str> = out
        .lines()
        .filter_map(|l| l.strip_prefix("const "))
        .filter_map(|l| l.split_once(": PermissionSet").map(|(n, _)| n))
        .collect();
    assert_eq!(
        order,
        [
            "IamRoleAdmin",
            "IamRoleApp",
            "IamRoleBatch",
            "IamRoleDeployer",
            "IamRoleInsights",
            "IamRolePartner",
            "IamRoleReports",
            "IamRoleWorker",
            "IamUserCi",
            "IamRoleCreated111111111111",
            "IamUserCreated111111111111",
            "IdentityAccount444455556666",
        ]
    );
    let last = out.lines().rfind(|l| l.starts_with("const ")).unwrap();
    assert!(
        last.starts_with("const IdentityAccount444455556666:"),
        "{last}"
    );
}

#[test]
fn the_gcp_pattern_writes_the_expected_sets_and_runs_as() {
    let out = import_of(&state_at(GCP));
    assert_eq!(sets(&out), expected_sets("gcp.expected.infra"));
    assert_eq!(
        runs_as(&out, "InstanceApp"),
        set_text(&["ServiceAccountApp"])
    );
    assert_eq!(
        runs_as(&out, "CloudRunV2ServiceWorker"),
        set_text(&["ServiceAccountWorker"])
    );
    assert!(
        has_note(
            &out,
            "google_project_iam_member.ops_tokens: the condition office hours"
        ),
        "{out}"
    );
    // The grants are read, so they are no longer listed as not modeled.
    assert!(
        !out.contains("// not modeled: google_service_account_iam_member"),
        "{out}"
    );
}

#[test]
fn a_generated_file_loads_and_import_check_and_drift_are_clean() {
    for (path, name) in [(AWS, "aws"), (GCP, "gcp")] {
        let dir = tempfile::tempdir().unwrap();
        let generated = dir.path().join(format!("{name}.generated.infra"));
        let run = infracle(&[
            "import",
            "terraform",
            path,
            "-o",
            &generated.display().to_string(),
        ]);
        assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
        let check = infracle(&[
            "import",
            "terraform",
            path,
            "-o",
            &generated.display().to_string(),
            "--check",
        ]);
        assert_eq!(check.code, 0, "{}{}", check.stdout, check.stderr);
        let probe = read(
            repo_root()
                .join("prototype/terraform/patterns/p45-checks")
                .join(format!("{name}.probe.infra")),
        );
        let model = dir.path().join("probe.infra");
        std::fs::write(&model, probe).unwrap();
        let run = infracle(&["check", &model.display().to_string()]);
        assert!(!run.stdout.contains("error["), "{}", run.stdout);
        let drift = infracle(&["drift", &model.display().to_string(), path]);
        assert_eq!(drift.code, 0, "{}{}", drift.stdout, drift.stderr);
        assert!(!drift.stdout.contains("[Drift"), "{}", drift.stdout);
    }
}

#[test]
fn a_second_import_onto_the_file_keeps_every_name() {
    // An identity shares its label with S3b's and S3c's external component; neither loses its
    // name on a regeneration.
    let mut state = state_at(AWS);
    values(&mut state, "aws_sqs_queue.jobs")["policy"] = json!(doc(json!([with(
        allow("sqs:SendMessage", JOBS),
        "Principal",
        json!({"AWS": "arn:aws:iam::444455556666:root"})
    )])));
    let (_dir, path) = state_file(&state);
    let out_dir = tempfile::tempdir().unwrap();
    let generated = out_dir.path().join("generated.infra").display().to_string();
    let first = infracle(&["import", "terraform", &path, "-o", &generated]);
    assert_eq!(first.code, 0, "{}", first.stderr);
    let text = read(PathBuf::from(&generated));
    assert!(
        text.contains("const Account444455556666: Component"),
        "{text}"
    );
    assert!(
        text.contains("const IdentityAccount444455556666: PermissionSet"),
        "{text}"
    );
    let again = infracle(&["import", "terraform", &path, "-o", &generated, "--check"]);
    assert_eq!(again.code, 0, "{}{}", again.stdout, again.stderr);
}

// ---- the action table -----------------------------------------------------------------------

#[test]
fn each_row_maps_an_action_on_a_declared_arn_to_its_deed() {
    let rows: [(&str, &str, &[&str]); 13] = [
        ("ssm:SendCommand", INSTANCE, &["write(InstanceApp)"]),
        ("ec2:TerminateInstances", INSTANCE, &["delete(InstanceApp)"]),
        (
            "lambda:DeleteFunction",
            WORKER_FN,
            &["delete(LambdaFunctionWorker)"],
        ),
        // It calls the function, which changes nothing of it (docs/callers.md, Decision 5).
        (
            "lambda:InvokeFunction",
            WORKER_FN,
            &["write(LambdaFunctionWorkerCalls)"],
        ),
        (
            "lambda:AddPermission",
            WORKER_FN,
            &[
                "grant(LambdaFunctionWorker)",
                "grant(LambdaFunctionWorkerCalls)",
            ],
        ),
        ("sqs:PurgeQueue", JOBS, &["delete(SqsQueueJobs)"]),
        ("sqs:SetQueueAttributes", JOBS, &["grant(SqsQueueJobs)"]),
        (
            "sqs:*",
            "*",
            &[
                "read(SqsQueueJobs)",
                "write(SqsQueueJobs)",
                "delete(SqsQueueJobs)",
                "grant(SqsQueueJobs)",
            ],
        ),
        (
            "rds:DeleteDBInstance",
            "arn:aws:rds:ap-northeast-1:111111111111:db:orders",
            &["delete(DbInstanceOrders)"],
        ),
        (
            "iam:PutUserPolicy",
            "arn:aws:iam::111111111111:user/ci",
            &["grant(IamUserCi)"],
        ),
        (
            "iam:PutGroupPolicy",
            "arn:aws:iam::111111111111:group/ops",
            &["grant(IamUserCi)"],
        ),
        (
            "iam:CreatePolicyVersion",
            "arn:aws:iam::111111111111:policy/worker-jobs",
            &["grant(IamRoleWorker)"],
        ),
        (
            "iam:AttachRolePolicy",
            "arn:aws:iam::111111111111:role/*",
            &[
                "grant(IamRoleAdmin)",
                "grant(IamRoleApp)",
                "grant(IamRoleBatch)",
                "grant(IamRoleDeployer)",
                "grant(IamRoleInsights)",
                "grant(IamRolePartner)",
                "grant(IamRoleReports)",
                "grant(IamRoleWorker)",
            ],
        ),
    ];
    for (action, resource, deeds) in rows {
        let mut state = state_at(AWS);
        role_policy(&mut state, "batch", json!([allow(action, resource)]));
        let out = import_of(&state);
        assert_eq!(
            set_of(&out, "IamRoleBatch").allow,
            set_text(deeds),
            "{action} on {resource}"
        );
    }
}

#[test]
fn who_may_add_a_permission_to_a_function_takes_it_over() {
    // The function's policy may allow UpdateFunctionCode, so whoever writes the policy lets a
    // principal of its own replace the code and then holds the function's role.
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([
            allow("lambda:AddPermission", WORKER_FN),
            deny("lambda:UpdateFunctionCode", WORKER_FN)
        ]),
    );
    let out = import_of(&state);
    let set = set_of(&out, "IamRoleBatch");
    assert_eq!(
        set.allow,
        set_text(&[
            "grant(LambdaFunctionWorker)",
            "grant(LambdaFunctionWorkerCalls)"
        ]),
        "{out}"
    );
    // A Deny of the caller does not bind the principal the caller names.
    assert_eq!(
        verdict(
            &out,
            r#"cannot(IamRoleBatch, "write", LambdaFunctionWorker)"#
        ),
        "unmet",
        "{out}"
    );

    // On a function PutResourcePolicy also needs AddPermission and RemovePermission (the Service
    // Authorization Reference), so alone it gives nothing, and says so.
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([allow("lambda:PutResourcePolicy", WORKER_FN)]),
    );
    let out = import_of(&state);
    assert_eq!(set_of(&out, "IamRoleBatch").allow, BTreeSet::new());
    assert!(has_note(&out, "lambda:PutResourcePolicy"), "{out}");
}

#[test]
fn an_unknown_action_gives_nothing_with_a_note_and_a_known_nothing_gives_no_note() {
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([allow(
            ["sqs:FrobnicateQueue", "sqs:GetQueueAttributes"],
            JOBS
        )]),
    );
    let out = import_of(&state);
    assert_eq!(set_of(&out, "IamRoleBatch").allow, BTreeSet::new());
    assert!(has_note(&out, "sqs:FrobnicateQueue"), "{out}");
    assert!(!has_note(&out, "sqs:GetQueueAttributes"), "{out}");
}

#[test]
fn a_service_agnostic_action_on_every_resource_is_a_pattern_and_a_service_action_is_names() {
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([allow("sqs:SendMessage", "*"), allow("sts:AssumeRole", "*")]),
    );
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleBatch").allow,
        set_text(&["write(SqsQueueJobs)", "assume(\"*\")"])
    );
}

#[test]
fn a_resource_the_import_does_not_declare_leaves_a_note() {
    let out = import_of(&state_at(AWS));
    assert!(
        has_note(
            &out,
            "aws_iam_role.app: s3:GetObject on arn:aws:s3:::orders-exports/* names nothing the import declares"
        ),
        "{out}"
    );
}

#[test]
fn a_deny_writes_names_and_never_a_pattern() {
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([allow("*", "*"), deny("sqs:*", "*")]),
    );
    let out = import_of(&state);
    let batch = set_of(&out, "IamRoleBatch");
    assert_eq!(batch.allow, with_creates(&["any(\"*\")"]));
    assert_eq!(
        batch.deny,
        set_text(&[
            "read(SqsQueueJobs)",
            "write(SqsQueueJobs)",
            "delete(SqsQueueJobs)",
            "grant(SqsQueueJobs)"
        ])
    );
}

#[test]
fn a_deny_of_every_action_on_every_resource_still_writes_names() {
    // The Action and the Resource of the deny cover every row: an allow would write `any("*")`;
    // a deny writes each declaration it reaches, by name (docs/iam-import.md, step 3).
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([allow("*", "*"), deny("*", "*")]),
    );
    let out = import_of(&state);
    let batch = set_of(&out, "IamRoleBatch");
    assert!(
        !batch.deny.iter().any(|s| s.contains('"')),
        "{:?}",
        batch.deny
    );
    assert!(
        batch.deny.contains("write(SqsQueueJobs)"),
        "{:?}",
        batch.deny
    );
    assert!(
        batch.deny.contains("assume(IamRoleAdmin)"),
        "{:?}",
        batch.deny
    );
}

// ---- a deny covers a deed only through every action that gives it (P53, Decision 16) ---------

const BATCH: &str = "arn:aws:iam::111111111111:role/batch";
/// Every action of the table that gives write on a queue, and every one that deletes it: what a
/// Deny must cover to deny the deed (Decision 16).
const SQS_WRITE: [&str; 1] = ["sqs:SendMessage"];
const SQS_DELETE: [&str; 3] = ["sqs:DeleteMessage", "sqs:PurgeQueue", "sqs:DeleteQueue"];
const WORKER: &str = "arn:aws:iam::111111111111:role/worker";

#[test]
fn a_deny_writes_a_deed_only_when_it_covers_every_action_that_gives_it() {
    // sqs:SetQueueAttributes and sqs:AddPermission both rewrite the queue's policy, which is
    // `grant` (docs/data-policies.md, Decision 5): a Deny of one leaves the other, so it denies no
    // grant (docs/guardrail-import.md, Decision 16).
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([allow("*", "*"), deny("sqs:SetQueueAttributes", JOBS)]),
    );
    let out = import_of(&state);
    assert_eq!(set_of(&out, "IamRoleBatch").deny, BTreeSet::new());
    assert!(
        has_note(&out, "sqs:AddPermission") && has_note(&out, "grant on aws_sqs_queue.jobs"),
        "{out}"
    );

    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([
            allow("*", "*"),
            deny(
                json!([
                    "sqs:SendMessage",
                    "sqs:SetQueueAttributes",
                    "sqs:AddPermission"
                ]),
                JOBS
            )
        ]),
    );
    let out = import_of(&state);
    // Read and delete have rows the deny leaves (sqs:ReceiveMessage, sqs:DeleteMessage, ...).
    assert_eq!(
        set_of(&out, "IamRoleBatch").deny,
        set_text(&["grant(SqsQueueJobs)", "write(SqsQueueJobs)"])
    );
}

#[test]
fn the_denies_of_one_document_are_read_together_and_of_two_apart() {
    // One document: the statements are removed together, so together they cover the rows. A
    // statement with a condition joins the unconditioned ones under that condition.
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([
            allow("*", "*"),
            deny("sqs:SetQueueAttributes", JOBS),
            with(
                deny("sqs:AddPermission", JOBS),
                "Condition",
                json!({"StringNotEquals": {"aws:SourceVpc": VPC_ID}})
            ),
        ]),
    );
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleBatch").deny,
        set_text(&["grant(SqsQueueJobs).notFrom(VpcMain)"])
    );
    // Two documents: removing one lifts its part, so neither denies the deed.
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([allow("*", "*"), deny("sqs:SetQueueAttributes", JOBS)]),
    );
    add_resource(
        &mut state,
        "aws_iam_role_policy.batch_more",
        json!({"id": "batch:more", "name": "more", "role": "batch",
               "policy": doc(json!([deny("sqs:AddPermission", JOBS)]))}),
    );
    let out = import_of(&state);
    assert_eq!(set_of(&out, "IamRoleBatch").deny, BTreeSet::new(), "{out}");
}

#[test]
fn a_deny_of_pass_role_alone_leaves_the_trust_rewrite_and_denies_no_pass() {
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([allow("*", "*"), deny("iam:PassRole", WORKER)]),
    );
    let out = import_of(&state);
    assert_eq!(set_of(&out, "IamRoleBatch").deny, BTreeSet::new());

    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([
            allow("*", "*"),
            deny(
                json!(["iam:PassRole", "iam:UpdateAssumeRolePolicy"]),
                WORKER
            )
        ]),
    );
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleBatch").deny,
        set_text(&["pass(IamRoleWorker)"])
    );
}

#[test]
fn a_deny_of_deleting_an_inline_policy_alone_denies_no_revoke_of_it() {
    // iam:PutRolePolicy replaces the inline document too ("Adds or updates"), so only a Deny of
    // both removals denies its revoke.
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([allow("*", "*"), deny("iam:DeleteRolePolicy", BATCH)]),
    );
    let out = import_of(&state);
    assert_eq!(set_of(&out, "IamRoleBatch").deny, BTreeSet::new());

    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([
            allow("*", "*"),
            deny(json!(["iam:DeleteRolePolicy", "iam:PutRolePolicy"]), BATCH)
        ]),
    );
    let out = import_of(&state);
    // iam:AttachRolePolicy still gives grant on batch.
    assert_eq!(
        set_of(&out, "IamRoleBatch").deny,
        set_text(&["revoke(IamRolePolicyBatch)"])
    );
}

#[test]
fn a_deny_of_deleting_a_db_instance_covers_every_row_that_acts_on_an_instance() {
    // rds:DeleteDBCluster takes a cluster identifier, so it does not act on an aws_db_instance
    // (Decision 16, taken 2026-12-21): rds:DeleteDBInstance alone denies the delete.
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([allow("*", "*"), deny("rds:DeleteDBInstance", "*")]),
    );
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleBatch").deny,
        set_text(&["delete(DbInstanceOrders)"])
    );
}

#[test]
fn a_deny_on_a_created_set_covers_every_action_and_every_arn_it_may_have() {
    let created = "grant(IamRoleCreated111111111111)";
    let tmp = "arn:aws:iam::111111111111:role/tmp-*";
    let with_deny = |actions: Value, resource: &str| {
        let mut state = state_at(AWS);
        role_policy(
            &mut state,
            "batch",
            json!([
                allow(
                    json!([
                        "iam:CreateRole",
                        "iam:PutRolePolicy",
                        "iam:AttachRolePolicy"
                    ]),
                    tmp
                ),
                deny(actions, resource)
            ]),
        );
        set_of(&import_of(&state), "IamRoleBatch").deny
    };
    // iam:AttachRolePolicy also gives grant on the created role.
    assert!(!with_deny(json!("iam:PutRolePolicy"), tmp).contains(created));
    assert!(with_deny(json!(["iam:PutRolePolicy", "iam:AttachRolePolicy"]), tmp).contains(created));
    // The created role may be named tmp-b...: a Deny on tmp-a* does not bind it.
    assert!(!with_deny(
        json!(["iam:PutRolePolicy", "iam:AttachRolePolicy"]),
        "arn:aws:iam::111111111111:role/tmp-a*"
    )
    .contains(created));
}

// ---- managed policies -----------------------------------------------------------------------

#[test]
fn a_managed_policy_of_the_table_is_read_whole_and_one_outside_it_is_any() {
    let mut state = state_at(AWS);
    values(&mut state, "aws_iam_role_policy_attachment.insights")["policy_arn"] =
        json!("arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole");
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleInsights").allow,
        set_text(&["read(SqsQueueJobs)", "delete(SqsQueueJobs)"])
    );
    // P48 (docs/managed-templates.md, Decision 2): CloudWatchLambdaInsightsExecutionRolePolicy
    // is in the generated table; it allows only logs:*, which gives nothing.
    let base = import_of(&state_at(AWS));
    assert_eq!(set_of(&base, "IamRoleInsights").allow, BTreeSet::new());
    assert!(
        has_note(
            &base,
            "CloudWatchLambdaInsightsExecutionRolePolicy is read as v1"
        ),
        "{base}"
    );
    // A managed policy the guide does not list is still any (Decision 5).
    let mut state = state_at(AWS);
    values(&mut state, "aws_iam_role_policy_attachment.insights")["policy_arn"] =
        json!("arn:aws:iam::aws:policy/NotAManagedPolicyOfTheGuide");
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleInsights").allow,
        with_creates(&["any(\"*\")"])
    );
    assert!(
        has_note(
            &out,
            "NotAManagedPolicyOfTheGuide is not in the state or in the table"
        ),
        "{out}"
    );
    // AdministratorAccess is known now: S3b no longer notes its content as unknown.
    assert!(
        !base.contains(
            "the content of arn:aws:iam::aws:policy/AdministratorAccess is not in the state"
        ),
        "{base}"
    );
}

#[test]
fn read_only_access_reads_and_sends_nothing() {
    let mut state = state_at(AWS);
    values(&mut state, "aws_iam_role_policy_attachment.insights")["policy_arn"] =
        json!("arn:aws:iam::aws:policy/ReadOnlyAccess");
    let out = import_of(&state);
    let insights = set_of(&out, "IamRoleInsights");
    assert!(
        insights.allow.contains("read(SqsQueueJobs)"),
        "{insights:?}"
    );
    assert!(
        !insights.allow.iter().any(|s| s.starts_with("write")),
        "{insights:?}"
    );
    assert!(
        !has_note(&out, "aws_iam_role.insights: may send to"),
        "S3b reads ReadOnlyAccess as sending nothing: {out}"
    );
}

#[test]
fn not_action_leaves_rows_out_and_not_resource_names_the_rest() {
    let out = import_of(&state_at(AWS));
    assert_eq!(
        set_of(&out, "IamRoleReports").allow,
        set_text(&[
            "read(\"*\")",
            "write(\"*\")",
            "delete(\"*\")",
            "assume(\"*\")",
            "grant(LambdaFunctionWorker)",
            "grant(LambdaFunctionWorkerCalls)",
            "grant(SqsQueueJobs)"
        ])
    );
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([
            {"Effect": "Allow", "Action": "lambda:*", "NotResource": WORKER_FN},
            {"Effect": "Allow", "Action": "sqs:SendMessage", "NotResource": "arn:aws:sqs:*:*:other"},
            {"Effect": "Deny", "Action": "sqs:ReceiveMessage", "NotResource": "arn:aws:sqs:*:*:other"},
        ]),
    );
    let out = import_of(&state);
    let batch = set_of(&out, "IamRoleBatch");
    // `lambda:ListFunctions` has no resource type: it is on "*", which is not the function's ARN.
    // The ARN left out is that of the function, and not those of its versions and aliases, by which it is called.
    assert_eq!(
        batch.allow,
        set_text(&[
            "read(LambdaFunctionWorker)",
            "write(SqsQueueJobs)",
            "write(LambdaFunctionWorkerCalls)",
            "grant(LambdaFunctionWorkerCalls)",
        ])
    );
    assert_eq!(batch.deny, BTreeSet::new());
    assert!(has_note(&out, "NotResource"), "{out}");
}

#[test]
fn a_permissions_boundary_whose_document_is_not_read_leaves_a_note() {
    // The document is neither in the state nor in the table of managed policies: no guardrail,
    // and a note (docs/guardrail-import.md, Decision 8; Pinned outputs).
    let mut state = state_at(AWS);
    values(&mut state, "aws_iam_role.batch")["permissions_boundary"] =
        json!("arn:aws:iam::111111111111:policy/boundary");
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleBatch").allow,
        set_text(&["grant(IamRoleBatch)", "revoke(IamRolePolicyBatch)"])
    );
    assert!(guardrails(&out).is_empty(), "{out}");
    assert!(
        has_note(
            &out,
            "aws_iam_role.batch: the permissions boundary arn:aws:iam::111111111111:policy/boundary \
             is not in the state or in the table of managed policies; no ceiling is written for it"
        ),
        "{out}"
    );
}

/// The `Guardrail` declarations of a generated file, by name: each field's text.
fn guardrails(out: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    out.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("const ")?;
            let (name, _) = rest.split_once(": Guardrail = ")?;
            Some((name.to_string(), fields(line)))
        })
        .collect()
}

// ---- the guardrails of an AWS organization (docs/guardrail-import.md, Decisions 1 to 7) ------

const MGMT: &str = "999999999999";
const MEMBER: &str = "222222222222";
const ORG: &str = "o-exampleorg";
const ROOT: &str = "r-ex12";
const OU_PROD: &str = "ou-ex12-prod0001";
const OU_DEV: &str = "ou-ex12-dev00001";

fn org_arn(kind: &str, id: &str) -> String {
    format!("arn:aws:organizations::{MGMT}:{kind}/{ORG}/{id}")
}

/// The AWS pattern inside an organization: the management account 999999999999, OU `prod`
/// holding 111111111111 and OU `dev` holding 222222222222, both under the root. With
/// `delegated`, the delegation policy lets those accounts administer policies.
fn in_organization(delegated: Option<&[&str]>) -> Value {
    let mut state = state_at(AWS);
    let account = |id: &str, name: &str| json!({"id": id, "name": name, "arn": org_arn("account", id), "status": "ACTIVE"});
    let accounts = json!([
        account(MGMT, "mgmt"),
        account(ACCOUNT, "prod"),
        account(MEMBER, "dev")
    ]);
    add_resource(
        &mut state,
        "aws_organizations_organization.org",
        json!({"id": ORG, "arn": format!("arn:aws:organizations::{MGMT}:organization/{ORG}"),
               "master_account_id": MGMT, "accounts": accounts,
               "roots": [{"id": ROOT, "arn": org_arn("root", ROOT), "name": "Root"}]}),
    );
    for (name, id, child) in [("prod", OU_PROD, ACCOUNT), ("dev", OU_DEV, MEMBER)] {
        add_resource(
            &mut state,
            &format!("aws_organizations_organizational_unit.{name}"),
            json!({"id": id, "name": name, "parent_id": ROOT, "arn": org_arn("ou", id),
                   "accounts": [account(child, name)]}),
        );
        add_resource(
            &mut state,
            &format!("aws_organizations_account.{name}"),
            json!({"id": child, "name": name, "parent_id": id, "arn": org_arn("account", child)}),
        );
    }
    if let Some(accounts) = delegated {
        let principals: Vec<String> = accounts
            .iter()
            .map(|a| format!("arn:aws:iam::{a}:root"))
            .collect();
        let st = json!({"Effect": "Allow", "Principal": {"AWS": principals},
                        "Action": ["organizations:AttachPolicy", "organizations:DetachPolicy",
                                   "organizations:UpdatePolicy"], "Resource": "*"});
        add_resource(
            &mut state,
            "aws_organizations_resource_policy.delegation",
            json!({"id": "rp-1", "content": doc(json!([st]))}),
        );
    }
    state
}

/// `aws_organizations_policy.<name>` of `type_` with `statements`, attached at `target` by
/// `aws_organizations_policy_attachment.<name>`.
fn org_policy(state: &mut Value, name: &str, type_: &str, statements: Value, target: &str) {
    let id = format!("p-{name}");
    let kind = if type_ == "SERVICE_CONTROL_POLICY" {
        "service_control_policy"
    } else {
        "resource_control_policy"
    };
    add_resource(
        state,
        &format!("aws_organizations_policy.{name}"),
        json!({"id": id, "name": name, "type": type_, "content": doc(statements),
               "arn": org_arn(kind, &format!("p-{name}"))}),
    );
    add_resource(
        state,
        &format!("aws_organizations_policy_attachment.{name}"),
        json!({"id": format!("{target}:{id}"), "policy_id": id, "target_id": target}),
    );
}

fn scp(state: &mut Value, name: &str, statements: Value, target: &str) {
    org_policy(state, name, "SERVICE_CONTROL_POLICY", statements, target);
}

fn accounts_of(out: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    out.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("const ")?;
            let (name, _) = rest.split_once(": Account = ")?;
            Some((name.to_string(), fields(line)))
        })
        .collect()
}

/// `reports` holds PowerUserAccess: it deletes the database, and may assume `admin`, whose
/// AdministratorAccess lifts the account's guardrails from an account that administers them.
const DELETE_DB: &str = r#"cannot(IamRoleReports, "delete", DbInstanceOrders)"#;

#[test]
fn an_scp_binds_each_member_account_below_its_target_and_never_the_management_account() {
    let mut state = in_organization(Some(&[MEMBER]));
    scp(
        &mut state,
        "guard",
        json!([deny("rds:DeleteDBInstance", "*")]),
        ROOT,
    );
    let out = import_of(&state);
    let accounts = accounts_of(&out);
    assert_eq!(accounts["AwsRootRex12"]["label"], r#""r-ex12""#);
    assert_eq!(accounts["AwsOuProd"]["partOf"], "AwsRootRex12");
    assert_eq!(accounts["AwsAccount111111111111"]["partOf"], "AwsOuProd");
    assert_eq!(
        accounts["AwsAccount999999999999"]["label"],
        r#""999999999999 (management)""#
    );
    let guards = guardrails(&out);
    assert_eq!(
        guards.keys().cloned().collect::<Vec<_>>(),
        ["ScpGuard111111111111", "ScpGuard222222222222"],
        "{out}"
    );
    let g = &guards["ScpGuard111111111111"];
    assert_eq!(
        g["label"],
        r#""aws_organizations_policy.guard on 111111111111""#
    );
    assert_eq!(
        statements(&g["deny"]),
        set_text(&["delete(DbInstanceOrders)"])
    );
    assert_eq!(g["bounds"], "[AwsAccount111111111111]");
    assert_eq!(
        g["managedFrom"],
        "[AwsAccount999999999999, AwsAccount222222222222]"
    );
    assert_eq!(
        g["terraform"],
        r#""aws_organizations_policy_attachment.guard""#
    );
    assert!(!g.contains_key("account"), "{out}");
    assert_eq!(verdict(&out, DELETE_DB), "met");
    // With no delegation policy, 111111111111 may administer policies: admin lifts the SCP.
    let mut state = in_organization(None);
    scp(
        &mut state,
        "guard",
        json!([deny("rds:DeleteDBInstance", "*")]),
        ROOT,
    );
    let out = import_of(&state);
    assert_eq!(
        guardrails(&out)["ScpGuard111111111111"]["managedFrom"],
        "[AwsAccount999999999999, AwsAccount111111111111, AwsAccount222222222222]"
    );
    assert!(has_note(&out, "the delegation policy"), "{out}");
    assert_eq!(verdict(&out, DELETE_DB), "unmet");
    // Attached at the other OU, it binds nothing of 111111111111.
    let mut state = in_organization(None);
    scp(
        &mut state,
        "guard",
        json!([deny("rds:DeleteDBInstance", "*")]),
        OU_DEV,
    );
    let out = import_of(&state);
    assert_eq!(
        guardrails(&out).keys().cloned().collect::<Vec<_>>(),
        ["ScpGuard222222222222"]
    );
    assert_eq!(verdict(&out, DELETE_DB), "unmet");
    // With no organization in the state, no account is bound on a guess.
    let mut state = state_at(AWS);
    scp(
        &mut state,
        "guard",
        json!([deny("rds:DeleteDBInstance", "*")]),
        OU_PROD,
    );
    let out = import_of(&state);
    assert!(guardrails(&out).is_empty(), "{out}");
    assert!(
        has_note(&out, "management account is not in the state"),
        "{out}"
    );
}

#[test]
fn a_workload_state_that_reads_the_organization_binds_the_account_an_scp_names() {
    // A member account's state reads the organization as a data source: the management
    // account, and no list of accounts.
    let mut state = state_at(AWS);
    resources(&mut state).push(json!({
        "address": "data.aws_organizations_organization.org", "mode": "data",
        "type": "aws_organizations_organization", "name": "org",
        "values": {"id": ORG, "master_account_id": MGMT, "accounts": [], "roots": []}
    }));
    scp(
        &mut state,
        "guard",
        json!([deny("rds:DeleteDBInstance", "*")]),
        ACCOUNT,
    );
    scp(
        &mut state,
        "other",
        json!([deny("rds:DeleteDBInstance", "*")]),
        OU_PROD,
    );
    let out = import_of(&state);
    assert_eq!(
        guardrails(&out).keys().cloned().collect::<Vec<_>>(),
        ["ScpGuard111111111111"],
        "{out}"
    );
    assert!(has_note(&out, "does not place ou-ex12-prod0001"), "{out}");
    // The organization lists no account, so any account the state names may be delegated.
    assert_eq!(
        guardrails(&out)["ScpGuard111111111111"]["managedFrom"],
        "[AwsAccount999999999999, AwsAccount111111111111]"
    );
    // The state does not give the root's ARN: an Allow of disabling the policy type on some
    // root may name it.
    role_policy(
        &mut state,
        "batch",
        json!([allow(
            "organizations:DisablePolicyType",
            org_arn("root", "r-other")
        )]),
    );
    let out = import_of(&state);
    assert!(
        set_of(&out, "IamRoleBatch")
            .allow
            .contains("revoke(ScpGuard111111111111)"),
        "{out}"
    );
}

#[test]
fn a_delegation_limited_by_another_operator_than_equality_delegates_every_type() {
    let mut state = in_organization(Some(&[MEMBER]));
    let at = resources(&mut state)
        .iter()
        .position(|r| r["address"] == "aws_organizations_resource_policy.delegation")
        .unwrap();
    let st = json!({"Effect": "Allow", "Principal": {"AWS": format!("arn:aws:iam::{ACCOUNT}:root")},
                    "Action": "organizations:DetachPolicy", "Resource": "*",
                    "Condition": {"StringNotEquals":
                                  {"organizations:PolicyType": "RESOURCE_CONTROL_POLICY"}}});
    resources(&mut state)[at]["values"]["content"] = json!(doc(json!([st])));
    scp(
        &mut state,
        "guard",
        json!([deny("rds:DeleteDBInstance", "*")]),
        ACCOUNT,
    );
    let out = import_of(&state);
    assert_eq!(
        guardrails(&out)["ScpGuard111111111111"]["managedFrom"],
        "[AwsAccount999999999999, AwsAccount111111111111]",
        "{out}"
    );
}

#[test]
fn an_scp_is_lifted_from_its_managing_accounts_and_by_leaving_the_organization() {
    let lift = json!([allow(
        ["organizations:DetachPolicy", "organizations:UpdatePolicy"],
        "*"
    )]);
    let mut state = in_organization(None);
    scp(
        &mut state,
        "guard",
        json!([deny("rds:DeleteDBInstance", "*")]),
        ACCOUNT,
    );
    role_policy(&mut state, "batch", lift.clone());
    let out = import_of(&state);
    assert!(
        set_of(&out, "IamRoleBatch")
            .allow
            .contains("revoke(ScpGuard111111111111)"),
        "{out}"
    );
    assert!(!has_note(&out, "the actions of organizations"), "{out}");
    // The delegation policy names only 222222222222: 111111111111 administers no policy.
    let mut state = in_organization(Some(&[MEMBER]));
    scp(
        &mut state,
        "guard",
        json!([deny("rds:DeleteDBInstance", "*")]),
        ACCOUNT,
    );
    role_policy(&mut state, "batch", lift);
    let out = import_of(&state);
    assert!(
        !set_of(&out, "IamRoleBatch")
            .allow
            .contains("revoke(ScpGuard111111111111)"),
        "{out}"
    );
    assert_eq!(
        guardrails(&out)["ScpGuard111111111111"]["managedFrom"],
        "[AwsAccount999999999999, AwsAccount222222222222]"
    );
    // Leaving lifts every SCP of the account, with a note on its preconditions.
    let leave = json!([allow("organizations:LeaveOrganization", "*")]);
    let denies = json!([
        deny("rds:DeleteDBInstance", "*"),
        deny("organizations:LeaveOrganization", "*")
    ]);
    let mut state = in_organization(Some(&[MEMBER]));
    scp(
        &mut state,
        "guard",
        json!([deny("rds:DeleteDBInstance", "*")]),
        ACCOUNT,
    );
    role_policy(&mut state, "batch", leave.clone());
    let out = import_of(&state);
    assert!(
        set_of(&out, "IamRoleBatch")
            .allow
            .contains("revoke(ScpGuard111111111111)"),
        "{out}"
    );
    assert!(
        has_note(&out, "LeaveOrganization is read as possible"),
        "{out}"
    );
    // An SCP that denies leaving denies its revoke only when leaving is the one way left
    // (Decisions 5, 16): with no delegation policy, 111111111111 may also detach it.
    let mut state = in_organization(None);
    scp(&mut state, "guard", denies.clone(), ACCOUNT);
    role_policy(&mut state, "batch", leave.clone());
    let out = import_of(&state);
    assert!(
        !statements(&guardrails(&out)["ScpGuard111111111111"]["deny"])
            .contains("revoke(ScpGuard111111111111)"),
        "{out}"
    );
    assert!(has_note(&out, "organizations:DetachPolicy"), "{out}");
    let mut state = in_organization(Some(&[MEMBER]));
    scp(&mut state, "guard", denies, ACCOUNT);
    role_policy(&mut state, "batch", leave);
    let out = import_of(&state);
    assert!(
        statements(&guardrails(&out)["ScpGuard111111111111"]["deny"])
            .contains("revoke(ScpGuard111111111111)"),
        "{out}"
    );
}

#[test]
fn a_principal_condition_on_an_scp_selects_the_sets_it_binds_and_another_drops_it() {
    let batch = "arn:aws:iam::111111111111:role/batch";
    let mut state = in_organization(Some(&[MEMBER]));
    scp(
        &mut state,
        "guard",
        json!([with(
            deny("rds:DeleteDBInstance", "*"),
            "Condition",
            json!({"ArnNotLike": {"aws:PrincipalArn": batch}})
        )]),
        ACCOUNT,
    );
    let out = import_of(&state);
    let bounds = names(&guardrails(&out)["ScpGuard111111111111"]["bounds"]);
    assert!(bounds.contains("IamRoleApp"), "{out}");
    assert!(!bounds.contains("IamRoleBatch"), "{out}");
    // A created role's ARN could be batch's: it is left out, toward reachable.
    assert!(!bounds.contains("IamRoleCreated111111111111"), "{out}");
    // reports reaches batch (through app, deployer and admin), which the Deny excepts.
    assert_eq!(verdict(&out, DELETE_DB), "unmet");
    // A region condition is not read: the Deny is dropped.
    let mut state = in_organization(None);
    scp(
        &mut state,
        "guard",
        json!([with(
            deny("rds:DeleteDBInstance", "*"),
            "Condition",
            json!({"StringNotEquals": {"aws:RequestedRegion": "us-east-1"}})
        )]),
        ACCOUNT,
    );
    let out = import_of(&state);
    assert!(
        !guardrails(&out)["ScpGuard111111111111"].contains_key("deny"),
        "{out}"
    );
}

#[test]
fn an_scp_ceiling_is_written_only_for_a_level_whose_scps_the_state_lists_whole() {
    let listed = |state: &mut Value, name: &str, target: &str, ids: Value| {
        resources(state).push(json!({
            "address": format!("data.aws_organizations_policies_for_target.{name}"),
            "mode": "data", "type": "aws_organizations_policies_for_target", "name": name,
            "values": {"id": target, "target_id": target, "filter": "SERVICE_CONTROL_POLICY",
                       "ids": ids}
        }));
    };
    let mut state = in_organization(Some(&[MEMBER]));
    scp(&mut state, "ec2only", json!([allow("ec2:*", "*")]), ACCOUNT);
    let out = import_of(&state);
    assert!(guardrails(&out).is_empty(), "{out}");
    assert!(has_note(&out, "does not list every SCP attached"), "{out}");
    listed(&mut state, "root", ROOT, json!(["p-FullAWSAccess"]));
    listed(&mut state, "prod", OU_PROD, json!(["p-FullAWSAccess"]));
    listed(&mut state, "acct", ACCOUNT, json!(["p-ec2only"]));
    let out = import_of(&state);
    let g = &guardrails(&out)["ScpCeiling111111111111"];
    assert_eq!(
        g["label"],
        r#""the SCPs of 111111111111 attached at 111111111111""#
    );
    assert!(
        statements(&g["allow"]).contains("delete(InstanceApp)"),
        "{out}"
    );
    assert!(
        !statements(&g["allow"]).contains("delete(DbInstanceOrders)"),
        "{out}"
    );
    assert_eq!(
        g["terraform"],
        r#""data.aws_organizations_policies_for_target.acct""#
    );
    assert_eq!(verdict(&out, DELETE_DB), "met");
    // Two SCPs of one level join.
    scp(&mut state, "rdsonly", json!([allow("rds:*", "*")]), ACCOUNT);
    let at = resources(&mut state)
        .iter()
        .position(|r| r["address"] == "data.aws_organizations_policies_for_target.acct")
        .unwrap();
    resources(&mut state)[at]["values"]["ids"] = json!(["p-ec2only", "p-rdsonly"]);
    let out = import_of(&state);
    assert!(
        statements(&guardrails(&out)["ScpCeiling111111111111"]["allow"])
            .contains("delete(DbInstanceOrders)"),
        "{out}"
    );
    assert_eq!(verdict(&out, DELETE_DB), "unmet");
}

#[test]
fn an_rcp_binds_the_anonymous_caller_and_gives_its_grant_to_the_sets_it_leaves_out() {
    let mut state = in_organization(None);
    values(&mut state, "aws_sqs_queue.jobs")["policy"] =
        json!(doc(json!([queue_allows(json!("*"), "sqs:SendMessage")])));
    org_policy(
        &mut state,
        "perimeter",
        "RESOURCE_CONTROL_POLICY",
        json!([{"Effect": "Deny", "Principal": "*", "Action": ["sqs:*", "rds:*"],
                "Resource": "*",
                "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": ORG}}}]),
        ACCOUNT,
    );
    let out = import_of(&state);
    let g = &guardrails(&out)["RcpPerimeter111111111111"];
    // The anonymous caller, and the partner account outside the organization.
    assert_eq!(g["bounds"], "[IdentityAccount444455556666, IdentityAnyone]");
    assert_eq!(g["over"], "[AwsAccount111111111111]");
    assert!(
        statements(&g["deny"]).contains("write(SqsQueueJobs)"),
        "{out}"
    );
    // RCPs do not apply to RDS.
    assert!(
        !statements(&g["deny"]).contains("delete(DbInstanceOrders)"),
        "{out}"
    );
    assert!(has_note(&out, "RCPs do not apply to rds:*"), "{out}");
    // batch, in the organization, sends through the queue's "*" grant as itself (Decision 7).
    assert!(
        set_of(&out, "IamRoleBatch")
            .allow
            .contains("write(SqsQueueJobs)"),
        "{out}"
    );
    assert_eq!(
        verdict(&out, r#"cannot(IdentityAnyone, "write", SqsQueueJobs)"#),
        "met"
    );
    assert_eq!(
        verdict(&out, r#"cannot(IamRoleBatch, "write", SqsQueueJobs)"#),
        "unmet"
    );
}

// ---- drift of guardrails (docs/guardrail-import.md, Decision 15) ----------------------------

/// The drift findings of a model generated from `base` (its lines passed through `keep`) with
/// one `cannot` when `checks`, against `base` edited by `edit`.
fn guard_drift(
    base: &Value,
    keep: impl Fn(&str) -> bool,
    checks: bool,
    edit: impl Fn(&mut Value),
) -> Vec<(String, String)> {
    let dir = tempfile::tempdir().unwrap();
    let generated: String = import_of(base)
        .lines()
        .filter(|l| keep(l))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(dir.path().join("generated.infra"), generated).unwrap();
    let check = if checks { DELETE_DB } else { "" };
    let model = dir.path().join("model.infra");
    std::fs::write(&model, format!("extends \"./generated.infra\"\n{check}\n")).unwrap();
    let mut state = base.clone();
    edit(&mut state);
    let (_s, path) = state_file(&state);
    let run = infracle(&["drift", &model.display().to_string(), &path]);
    run.stdout
        .lines()
        .chain(run.stderr.lines())
        .filter_map(|l| {
            let at = l.find("[Drift")?;
            let rest = &l[at + 1..];
            let close = rest.find("]: ")?;
            Some((rest[..close].to_string(), rest[close + 3..].to_string()))
        })
        .collect()
}

fn scp_at_root() -> Value {
    let mut state = in_organization(Some(&[MEMBER]));
    scp(
        &mut state,
        "guard",
        json!([deny("rds:DeleteDBInstance", "*")]),
        ROOT,
    );
    state
}

fn edit_policy(state: &mut Value, statements: Value) {
    values(state, "aws_organizations_policy.guard")["content"] = json!(doc(statements));
}

#[test]
fn an_edited_scp_is_a_mismatch_of_its_guardrails_named_by_the_attachment() {
    let all = |_: &str| true;
    assert_eq!(guard_drift(&scp_at_root(), all, true, |_| {}), []);
    let found = guard_drift(&scp_at_root(), all, true, |s| {
        edit_policy(s, json!([deny("rds:DeleteDBCluster", "*")]))
    });
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found.iter().all(|(code, m)| code == "DriftMismatch"
        && m.contains("aws_organizations_policy_attachment.guard")
        && m.contains("deny: model")));
    // A model with no `cannot` does not compare the permissions.
    let found = guard_drift(&scp_at_root(), all, false, |s| {
        edit_policy(s, json!([deny("rds:DeleteDBCluster", "*")]))
    });
    assert_eq!(found, []);
}

#[test]
fn a_guardrail_the_state_no_longer_makes_is_missing_and_one_no_declaration_names_is_unmodeled() {
    // 222222222222 leaves the organization: its guardrail is gone, the attachment stays.
    let found = guard_drift(
        &scp_at_root(),
        |_| true,
        true,
        |s| {
            let org = values(s, "aws_organizations_organization.org");
            let accounts = org["accounts"].as_array_mut().unwrap();
            accounts.retain(|a| a["id"] != MEMBER);
            remove_resource(s, "aws_organizations_account.dev");
            values(s, "aws_organizations_organizational_unit.dev")["accounts"] = json!([]);
        },
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "DriftMissing");
    assert!(
        found[0].1.starts_with("`ScpGuard222222222222` writes"),
        "{found:?}"
    );
    // Without a `cannot` too, as for sets (iam-import.md, D-existing).
    let gone = |s: &mut Value| {
        let org = values(s, "aws_organizations_organization.org");
        let accounts = org["accounts"].as_array_mut().unwrap();
        accounts.retain(|a| a["id"] != MEMBER);
        remove_resource(s, "aws_organizations_account.dev");
        values(s, "aws_organizations_organizational_unit.dev")["accounts"] = json!([]);
    };
    let found = guard_drift(&scp_at_root(), |_| true, false, gone);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "DriftMissing");
    // A model written before the guardrail import names neither guardrail.
    let found = guard_drift(
        &scp_at_root(),
        |l| !l.contains(": Guardrail = "),
        true,
        |_| {},
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "DriftUnmodeled");
    assert!(
        found[0]
            .1
            .contains("aws_organizations_policy_attachment.guard"),
        "{found:?}"
    );
    // A boundary shares its role's address: the role's declaration does not name it.
    let mut state = state_at(AWS);
    with_boundary(
        &mut state,
        "aws_iam_role.batch",
        json!([allow("sqs:*", "*")]),
    );
    let found = guard_drift(&state, |l| !l.contains(": Guardrail = "), true, |_| {});
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "DriftUnmodeled");
    assert!(
        found[0]
            .1
            .contains("the permissions boundary of aws_iam_role.batch"),
        "{found:?}"
    );
    // Without a `cannot`, the boundary's guardrail unnamed or removed is reported the same way.
    let unbound = |s: &mut Value| {
        values(s, "aws_iam_role.batch")
            .as_object_mut()
            .unwrap()
            .remove("permissions_boundary");
    };
    let found = guard_drift(&state, |l| !l.contains(": Guardrail = "), false, |_| {});
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "DriftUnmodeled");
    let found = guard_drift(&state, |_| true, false, unbound);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "DriftMissing");
    // The boundary removed from the role.
    let found = guard_drift(
        &state,
        |_| true,
        true,
        |s| {
            values(s, "aws_iam_role.batch")
                .as_object_mut()
                .unwrap()
                .remove("permissions_boundary");
        },
    );
    assert!(
        found
            .iter()
            .any(|(c, m)| c == "DriftMissing" && m.starts_with("`BoundaryBatch` writes")),
        "{found:?}"
    );
}

#[test]
fn guardrails_held_in_another_state_are_read_with_the_workloads() {
    // The organization's state holds its structure and the SCP; the workload's, the rest.
    let whole = scp_at_root();
    let workload = state_at(AWS);
    let mut org = whole.clone();
    resources(&mut org).retain(|r| {
        r["type"]
            .as_str()
            .is_some_and(|t| t.starts_with("aws_organizations_"))
    });
    // A resource neither a guardrail nor IAM in the organization's state is not read.
    add_resource(
        &mut org,
        "aws_sqs_queue.org_audit",
        json!({"arn": "arn:aws:sqs:ap-northeast-1:999999999999:org-audit", "name": "org-audit",
               "url": "https://sqs.ap-northeast-1.amazonaws.com/999999999999/org-audit"}),
    );
    add_resource(
        &mut org,
        "aws_iam_role.org_admin",
        json!({"arn": "arn:aws:iam::999999999999:role/org-admin", "name": "org-admin",
               "assume_role_policy": doc(json!([]))}),
    );
    let (_w, workload_path) = state_file(&workload);
    let (_o, org_path) = state_file(&org);
    let run = infracle(&[
        "import",
        "terraform",
        &workload_path,
        "--guardrails",
        &org_path,
    ]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let out = unmarked_with(&workload_path, &[&org_path], &run.stdout);
    assert_eq!(
        guardrails(&out),
        guardrails(&import_of(&whole)),
        "{}",
        run.stdout
    );
    // The organization's IAM is read with it.
    assert!(
        run.stdout.contains("aws_iam_role.org_admin"),
        "{}",
        run.stdout
    );
    assert!(!run.stdout.contains("org_audit"), "{}", run.stdout);
    // drift reads them the same way.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("generated.infra"), &run.stdout).unwrap();
    let model = dir.path().join("model.infra");
    std::fs::write(
        &model,
        format!("extends \"./generated.infra\"\n{DELETE_DB}\n"),
    )
    .unwrap();
    let model = model.display().to_string();
    let with = infracle(&["drift", &model, &workload_path, "--guardrails", &org_path]);
    assert_eq!(with.code, 0, "{}{}", with.stdout, with.stderr);
    let without = infracle(&["drift", &model, &workload_path]);
    assert!(
        without.stdout.contains("DriftMissing"),
        "{}",
        without.stdout
    );
}

// ---- GCP deny policies (docs/guardrail-import.md, Decisions 11, 12, 13, 16) -----------------

const SQL_ADMIN: &str = "sql-admin@patterns-synthetic.iam.gserviceaccount.com";
const SQL_DELETE: &str = "cloudsql.googleapis.com/instances.delete";
const ADMIN_DELETES: &str = r#"cannot(ServiceAccountAdmin, "delete", SqlDatabaseInstanceOrders)"#;

fn sa_v2(email: &str) -> String {
    format!("principal://iam.googleapis.com/projects/-/serviceAccounts/{email}")
}

/// The GCP pattern with `google_iam_deny_policy.guard` on its project, holding one rule per
/// entry: `(denied principals, denied permissions, exception principals, a denial condition)`.
fn with_deny_rules(state: &mut Value, rules: &[(Value, Value, Value, bool)]) {
    let rules: Vec<Value> = rules
        .iter()
        .map(|(denied, permissions, exceptions, condition)| {
            let condition = if *condition {
                json!([{"title": "not test",
                        "expression": "!resource.matchTag('12345678/env', 'test')"}])
            } else {
                json!([])
            };
            json!({"description": "", "deny_rule": [{
                "denied_principals": denied, "exception_principals": exceptions,
                "denied_permissions": permissions, "exception_permissions": [],
                "denial_condition": condition}]})
        })
        .collect();
    let parent = "cloudresourcemanager.googleapis.com%2Fprojects%2Fpatterns-synthetic";
    add_resource(
        state,
        "google_iam_deny_policy.guard",
        json!({"id": format!("{parent}/guard"), "name": "guard", "parent": parent,
               "display_name": "guard", "rules": rules}),
    );
}

#[test]
fn a_deny_rule_binds_its_principals_less_the_modeled_exceptions() {
    let mut state = state_at(GCP);
    with_deny_rules(
        &mut state,
        &[(
            json!([sa_v2(SQL_ADMIN)]),
            json!([SQL_DELETE]),
            json!([]),
            false,
        )],
    );
    let out = import_of(&state);
    let g = &guardrails(&out)["DenyGuard"];
    assert_eq!(g["label"], r#""google_iam_deny_policy.guard rule 1""#);
    assert_eq!(
        statements(&g["deny"]),
        set_text(&["delete(SqlDatabaseInstanceOrders)"])
    );
    assert_eq!(g["bounds"], "[ServiceAccountAdmin]");
    assert_eq!(g["over"], "[GcpProjectPatternsSynthetic]");
    assert_eq!(g["terraform"], r#""google_iam_deny_policy.guard""#);
    assert!(!g.contains_key("managedFrom"), "{out}");
    assert!(has_note(&out, "the organization above the parent"), "{out}");
    assert_eq!(verdict(&out, ADMIN_DELETES), "met");
    // Everyone but sql-admin: every other set is bound, and sql-admin keeps its delete.
    let mut state = state_at(GCP);
    with_deny_rules(
        &mut state,
        &[(
            json!(["principalSet://goog/public:all"]),
            json!([SQL_DELETE]),
            json!([sa_v2(SQL_ADMIN)]),
            false,
        )],
    );
    let out = import_of(&state);
    let bounds = names(&guardrails(&out)["DenyGuard"]["bounds"]);
    assert!(bounds.contains("ServiceAccountDeployer"), "{out}");
    assert!(bounds.contains("IdentityOpsExample"), "{out}");
    assert!(!bounds.contains("ServiceAccountAdmin"), "{out}");
    assert_eq!(verdict(&out, ADMIN_DELETES), "unmet");
    // An exception group may hold any set, and a denial condition cannot be evaluated: neither
    // rule is read.
    let mut state = state_at(GCP);
    with_deny_rules(
        &mut state,
        &[
            (
                json!(["principalSet://goog/public:all"]),
                json!([SQL_DELETE]),
                json!(["principalSet://goog/group/dba@example.com"]),
                false,
            ),
            (
                json!(["principalSet://goog/public:all"]),
                json!([SQL_DELETE]),
                json!([]),
                true,
            ),
        ],
    );
    let out = import_of(&state);
    assert!(guardrails(&out).is_empty(), "{out}");
    assert!(
        has_note(&out, "whose members the state does not give"),
        "{out}"
    );
    assert!(has_note(&out, "denial condition"), "{out}");
}

#[test]
fn a_deny_rule_denies_a_deed_only_when_it_denies_every_permission_that_gives_it() {
    let mut state = state_at(GCP);
    with_deny_rules(
        &mut state,
        &[(
            json!([sa_v2(SQL_ADMIN)]),
            json!([
                "cloudsql.googleapis.com/instances.import",
                "compute.googleapis.com/nothing.at"
            ]),
            json!([]),
            false,
        )],
    );
    let out = import_of(&state);
    assert!(guardrails(&out).is_empty(), "{out}");
    assert!(
        has_note(
            &out,
            "cloudsql.users.create, cloudsql.users.update also give it"
        ),
        "{out}"
    );
    assert!(
        has_note(&out, "compute.googleapis.com/nothing.at not in the table"),
        "{out}"
    );
    let mut state = state_at(GCP);
    with_deny_rules(
        &mut state,
        &[(
            json!([sa_v2(SQL_ADMIN)]),
            json!([
                "cloudsql.googleapis.com/instances.import",
                "cloudsql.googleapis.com/users.*"
            ]),
            json!([]),
            false,
        )],
    );
    let out = import_of(&state);
    // P48 (docs/managed-templates.md, Decision 14): cloudsql.instances.login also gives write,
    // and no deny policy can name it, so no rule denies write on a Cloud SQL instance.
    assert!(
        !guardrails(&out)
            .values()
            .any(|g| statements(&g["deny"]).contains("write(SqlDatabaseInstanceOrders)")),
        "{out}"
    );
    assert!(
        has_note(&out, "cloudsql.instances.login also give it"),
        "{out}"
    );
}

#[test]
fn a_deny_administrator_granted_in_the_organizations_state_lifts_the_deny_policy() {
    // The organization's state: the deny policy, the project above it, and a grant of
    // roles/iam.denyAdmin at the organization to the workload's sql-admin service account.
    let mut org = state_at(GCP);
    resources(&mut org).clear();
    with_deny_rules(
        &mut org,
        &[(
            json!(["principalSet://goog/public:all"]),
            json!([SQL_DELETE]),
            json!([]),
            false,
        )],
    );
    add_resource(
        &mut org,
        "google_project.p",
        json!({"project_id": "patterns-synthetic", "name": "patterns-synthetic",
               "number": "123456789012", "org_id": "999"}),
    );
    add_resource(
        &mut org,
        "google_organization_iam_member.deny",
        json!({"org_id": "999", "role": "roles/iam.denyAdmin",
               "member": format!("serviceAccount:{SQL_ADMIN}")}),
    );
    // A bucket's IAM is not read: its bucket is not.
    add_resource(
        &mut org,
        "google_storage_bucket_iam_member.logs",
        json!({"bucket": "logs", "role": "roles/storage.admin", "member": "user:x@example.com"}),
    );
    let (_w, workload) = state_file(&state_at(GCP));
    let (_o, org_path) = state_file(&org);
    let run = infracle(&["import", "terraform", &workload, "--guardrails", &org_path]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(
        guardrails(&run.stdout)["DenyGuard"]["managedFrom"],
        "[GcpOrganization999]",
        "{}",
        run.stdout
    );
    assert!(
        set_of(&run.stdout, "ServiceAccountAdmin")
            .allow
            .contains("revoke(DenyGuard)"),
        "{}",
        run.stdout
    );
    // sql-admin lifts the deny and deletes: the check no longer holds.
    assert_eq!(verdict(&run.stdout, ADMIN_DELETES), "unmet");
    // What is still not read is named.
    assert!(
        run.stderr.contains("google_storage_bucket_iam_member.logs")
            && !run.stderr.contains("google_organization_iam_member.deny"),
        "{}",
        run.stderr
    );
}

#[test]
fn an_aws_principal_creates_roles_and_users_only_in_its_own_account() {
    // A role of another account in the same state: the break-glass admin of 111111111111 may
    // create roles and users there only.
    let mut state = state_at(AWS);
    add_resource(
        &mut state,
        "aws_iam_role.other",
        json!({"arn": "arn:aws:iam::222222222222:role/other", "name": "other",
               "assume_role_policy": doc(json!([]))}),
    );
    let out = import_of(&state);
    let admin = set_of(&out, "IamRoleAdmin");
    let names = |part: &str| admin.allow.iter().any(|st| st.contains(part));
    assert!(names("IamRoleCreated111111111111"), "{out}");
    assert!(!names("Created222222222222"), "{out}");
    assert!(
        !out.lines().any(
            |l| l.contains("created in 222222222222") && l.contains("createdBy: [IamRoleAdmin")
        ),
        "{out}"
    );
}

#[test]
fn a_state_given_as_its_own_guardrails_is_read_twice_apart_and_keeps_the_verdict() {
    let state = scp_at_root();
    let (_s, path) = state_file(&state);
    let run = infracle(&["import", "terraform", &path, "--guardrails", &path]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(
        run.stderr.contains(
            "it is read as module.guardrails_1.aws_organizations_policy_attachment.guard"
        ),
        "{}",
        run.stderr
    );
    assert_eq!(verdict(&import_of(&state), DELETE_DB), "met");
    assert_eq!(verdict(&run.stdout, DELETE_DB), "met");
}

#[test]
fn a_management_role_held_in_the_organizations_state_lifts_the_scp_for_who_assumes_it() {
    let mgmt_role = format!("arn:aws:iam::{MGMT}:role/org-admin");
    let reports = "arn:aws:iam::111111111111:role/reports";
    let mut org = scp_at_root();
    resources(&mut org).retain(|r| {
        r["type"]
            .as_str()
            .is_some_and(|t| t.starts_with("aws_organizations_"))
    });
    // A role of the management account, which reports may assume, that may detach the SCP.
    add_resource(
        &mut org,
        "aws_iam_role.admin",
        json!({"arn": mgmt_role, "name": "admin-breakglass",
               "assume_role_policy": doc(json!([{"Effect": "Allow",
                   "Principal": {"AWS": reports}, "Action": "sts:AssumeRole"}]))}),
    );
    // Its policy names its role by the name the workload's break-glass role has too.
    add_resource(
        &mut org,
        "aws_iam_role_policy.admin",
        json!({"name": "org", "role": "admin-breakglass",
               "policy": doc(json!([allow("organizations:*", "*")]))}),
    );
    let mut workload = state_at(AWS);
    add_resource(
        &mut workload,
        "aws_iam_role_policy.reports_up",
        json!({"name": "up", "role": "reports",
               "policy": doc(json!([allow("sts:AssumeRole", mgmt_role.as_str())]))}),
    );
    let (_w, workload_path) = state_file(&workload);
    let (_o, org_path) = state_file(&org);
    let run = infracle(&[
        "import",
        "terraform",
        &workload_path,
        "--guardrails",
        &org_path,
    ]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let out = &run.stdout;
    // The address and the role name are both the workload's too: the organization's are told apart.
    let ours = set_of(out, "IamRoleAdmin");
    assert!(
        !ours.allow.contains("revoke(ScpGuard111111111111)"),
        "{out}"
    );
    let theirs = sets(out)
        .into_iter()
        .find(|(_, s)| s.allow.contains("revoke(ScpGuard111111111111)"))
        .unwrap_or_else(|| panic!("no set revokes the SCP\n{out}"));
    assert!(theirs.0.contains("Guardrails"), "{out}");
    assert!(
        run.stderr.contains("aws_iam_role.admin")
            && run.stderr.contains("has the name of a principal")
            && run.stderr.contains("admin-breakglass.guardrails_1"),
        "{}",
        run.stderr
    );
    assert_eq!(verdict(out, DELETE_DB), "unmet");
    // The workload's break-glass admin creates roles only in its own account, so it holds no
    // set of the management account (its verdict stays unmet, by passing reports' or another
    // role it may pass, which may assume the management role).
    assert!(!out.contains("IamRoleCreated999999999999"), "{out}");
    assert!(!out.contains("IamUserCreated999999999999"), "{out}");
    // Without the organization's IAM, the SCP holds.
    let mut alone = workload.clone();
    for r in resources(&mut org.clone()) {
        if r["type"]
            .as_str()
            .is_some_and(|t| t.starts_with("aws_organizations_"))
        {
            resources(&mut alone).push(r.clone());
        }
    }
    assert_eq!(verdict(&import_of(&alone), DELETE_DB), "met");
}

#[test]
fn a_deny_policy_is_lifted_from_the_organization_above_it() {
    let mut state = state_at(GCP);
    with_deny_rules(
        &mut state,
        &[(
            json!(["principalSet://goog/public:all"]),
            json!([SQL_DELETE]),
            json!([]),
            false,
        )],
    );
    add_resource(
        &mut state,
        "google_project.p",
        json!({"project_id": "patterns-synthetic", "name": "patterns-synthetic",
               "number": "123456789012", "org_id": "999"}),
    );
    add_resource(
        &mut state,
        "google_organization_iam_member.deny",
        json!({"org_id": "999", "role": "roles/iam.denyAdmin", "member": "user:sec@example.com"}),
    );
    let out = import_of(&state);
    assert_eq!(
        guardrails(&out)["DenyGuard"]["managedFrom"],
        "[GcpOrganization999]"
    );
    assert!(
        set_of(&out, "IdentitySecExample")
            .allow
            .contains("revoke(DenyGuard)"),
        "{out}"
    );
}

const BOUNDARY: &str = "arn:aws:iam::111111111111:policy/boundary";

/// The state with `aws_iam_policy.boundary` holding `statements`, the boundary of `set`.
fn with_boundary(state: &mut Value, set: &str, statements: Value) {
    add_resource(
        state,
        "aws_iam_policy.boundary",
        json!({"arn": BOUNDARY, "id": BOUNDARY, "name": "boundary", "policy": doc(statements)}),
    );
    values(state, set)["permissions_boundary"] = json!(BOUNDARY);
}

#[test]
fn a_permissions_boundary_is_a_guardrail_with_its_ceiling_and_its_denies() {
    let mut state = state_at(AWS);
    with_boundary(
        &mut state,
        "aws_iam_role.batch",
        json!([allow("sqs:*", "*"), deny("rds:DeleteDBInstance", "*")]),
    );
    let out = import_of(&state);
    let g = &guardrails(&out)["BoundaryBatch"];
    assert_eq!(
        g["label"],
        r#""the permissions boundary of aws_iam_role.batch""#
    );
    assert_eq!(
        statements(&g["allow"]),
        set_text(&[
            "read(SqsQueueJobs)",
            "write(SqsQueueJobs)",
            "delete(SqsQueueJobs)",
            "grant(SqsQueueJobs)"
        ])
    );
    assert_eq!(
        statements(&g["deny"]),
        set_text(&["delete(DbInstanceOrders)"])
    );
    assert_eq!(g["bounds"], "[IamRoleBatch]");
    assert_eq!(g["account"], "AwsAccount111111111111");
    assert_eq!(g["terraform"], r#""aws_iam_role.batch""#);
    assert!(!has_note(&out, "permissions boundary"), "{out}");
    // An Allow of everything is no ceiling.
    let mut state = state_at(AWS);
    with_boundary(&mut state, "aws_iam_role.batch", json!([allow("*", "*")]));
    let out = import_of(&state);
    assert!(
        !guardrails(&out)["BoundaryBatch"].contains_key("allow"),
        "{out}"
    );
}

#[test]
fn removing_a_boundary_revokes_its_guardrail_and_a_deny_must_cover_both_ways() {
    let mut state = state_at(AWS);
    with_boundary(
        &mut state,
        "aws_iam_role.batch",
        json!([allow("sqs:*", "*")]),
    );
    role_policy(
        &mut state,
        "batch",
        json!([allow("iam:DeleteRolePermissionsBoundary", BATCH)]),
    );
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleBatch").allow,
        set_text(&["revoke(BoundaryBatch)"])
    );
    // Replacing it (PutRolePermissionsBoundary) lifts it too: a Deny of deleting it alone does not
    // deny the revoke (Decision 16).
    role_policy(
        &mut state,
        "batch",
        json!([
            allow("*", "*"),
            deny("iam:DeleteRolePermissionsBoundary", BATCH)
        ]),
    );
    let out = import_of(&state);
    assert!(!set_of(&out, "IamRoleBatch")
        .deny
        .contains("revoke(BoundaryBatch)"));
    role_policy(
        &mut state,
        "batch",
        json!([
            allow("*", "*"),
            deny(
                json!([
                    "iam:DeleteRolePermissionsBoundary",
                    "iam:PutRolePermissionsBoundary"
                ]),
                BATCH
            )
        ]),
    );
    let out = import_of(&state);
    // A new version of the boundary document lifts it as well.
    assert!(!set_of(&out, "IamRoleBatch")
        .deny
        .contains("revoke(BoundaryBatch)"));
    assert!(has_note(&out, "iam:CreatePolicyVersion"), "{out}");
    role_policy(
        &mut state,
        "batch",
        json!([
            allow("*", "*"),
            deny(
                json!([
                    "iam:DeleteRolePermissionsBoundary",
                    "iam:PutRolePermissionsBoundary"
                ]),
                BATCH
            ),
            deny(
                json!(["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"]),
                BOUNDARY
            )
        ]),
    );
    let out = import_of(&state);
    assert!(set_of(&out, "IamRoleBatch")
        .deny
        .contains("revoke(BoundaryBatch)"));
}

#[test]
fn a_users_ceiling_holds_what_a_same_account_resource_or_trust_policy_gives_its_arn() {
    // ci's boundary allows only Lambda; the queue's policy names ci's ARN, and deployer's trust
    // names it too: both pass the boundary (Decision 9).
    let mut state = state_at(AWS);
    with_boundary(
        &mut state,
        "aws_iam_user.ci",
        json!([allow("lambda:*", "*")]),
    );
    add_resource(
        &mut state,
        "aws_sqs_queue_policy.jobs",
        json!({"id": "jobs", "queue_url": "https://sqs.ap-northeast-1.amazonaws.com/111111111111/jobs",
               "policy": doc(json!([{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:user/ci"},
                                     "Action": "sqs:SendMessage", "Resource": JOBS}]))}),
    );
    let out = import_of(&state);
    let g = &guardrails(&out)["BoundaryCi"];
    let ceiling = statements(&g["allow"]);
    assert!(ceiling.contains("write(SqsQueueJobs)"), "{ceiling:?}");
    assert!(ceiling.contains("assume(IamRoleDeployer)"), "{ceiling:?}");
    assert!(
        ceiling.contains("write(LambdaFunctionWorker)"),
        "{ceiling:?}"
    );
    // A role's resource-policy grant does not pass its boundary.
    let mut state = state_at(AWS);
    with_boundary(
        &mut state,
        "aws_iam_role.batch",
        json!([allow("lambda:*", "*")]),
    );
    add_resource(
        &mut state,
        "aws_sqs_queue_policy.jobs",
        json!({"id": "jobs", "queue_url": "https://sqs.ap-northeast-1.amazonaws.com/111111111111/jobs",
               "policy": doc(json!([{"Effect": "Allow", "Principal": {"AWS": BATCH},
                                     "Action": "sqs:SendMessage", "Resource": JOBS}]))}),
    );
    let out = import_of(&state);
    let ceiling = statements(&guardrails(&out)["BoundaryBatch"]["allow"]);
    assert!(!ceiling.contains("write(SqsQueueJobs)"), "{ceiling:?}");
}

#[test]
fn a_boundary_forced_at_creation_makes_a_created_set_of_its_own() {
    let tmp = "arn:aws:iam::111111111111:role/tmp-*";
    let create = |operator: &str| {
        let mut state = state_at(AWS);
        add_resource(
            &mut state,
            "aws_iam_policy.boundary",
            json!({"arn": BOUNDARY, "id": BOUNDARY, "name": "boundary",
                   "policy": doc(json!([allow("sqs:*", "*")]))}),
        );
        role_policy(
            &mut state,
            "batch",
            json!([with(
                allow(json!(["iam:CreateRole", "iam:AttachRolePolicy"]), tmp),
                "Condition",
                json!({operator: {"iam:PermissionsBoundary": BOUNDARY}})
            )]),
        );
        import_of(&state)
    };
    let out = create("StringEquals");
    let created = "IamRoleCreated111111111111Boundary";
    assert!(
        set_of(&out, "IamRoleBatch")
            .allow
            .contains(&format!("grant({created})")),
        "{out}"
    );
    assert_eq!(
        set_of(&out, created).label,
        "a role created in 111111111111 with the boundary boundary"
    );
    let g = &guardrails(&out)["BoundaryCreated111111111111Boundary"];
    assert_eq!(g["bounds"], format!("[{created}]"));
    assert_eq!(g["terraform"], r#""aws_iam_policy.boundary""#);
    // StringLike is not read: the created role is the unbounded one, with the note.
    let out = create("StringLike");
    assert!(guardrails(&out).is_empty(), "{out}");
    assert!(set_of(&out, "IamRoleBatch")
        .allow
        .contains("grant(IamRoleCreated111111111111)"));
    assert!(
        has_note(
            &out,
            "the condition on iam:PermissionsBoundary of iam:CreateRole is not read"
        ),
        "{out}"
    );
}

// ---- conditions -----------------------------------------------------------------------------

#[test]
fn source_vpc_is_from_and_its_negation_not_from() {
    // app's Deny of sqs:SendMessage outside the VPC, widened to every action that writes the
    // queue so that it denies the deed (Decision 16).
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "app",
        json!([
            allow("sqs:SendMessage", JOBS),
            with(
                deny(json!(SQS_WRITE), JOBS),
                "Condition",
                json!({"StringNotEquals": {"aws:SourceVpc": VPC_ID}})
            ),
        ]),
    );
    let out = import_of(&state);
    let app = set_of(&out, "IamRoleApp");
    assert!(
        app.deny.contains("write(SqsQueueJobs).notFrom(VpcMain)"),
        "{app:?}"
    );
    assert!(set_of(&out, "IamRoleDeployer")
        .allow
        .contains("pass(IamRoleAdmin).from(VpcMain)"));
}

#[test]
fn a_condition_that_is_not_read_drops_from_an_allow_and_drops_a_deny() {
    let mut state = state_at(AWS);
    let cond = json!({"Bool": {"aws:MultiFactorAuthPresent": "true"}});
    role_policy(
        &mut state,
        "batch",
        json!([
            with(allow("sqs:SendMessage", JOBS), "Condition", cond.clone()),
            with(deny("sqs:ReceiveMessage", JOBS), "Condition", cond),
            with(
                allow("sqs:ReceiveMessage", JOBS),
                "Condition",
                json!({"StringEquals": {"aws:SourceVpc": "vpc-elsewhere"}})
            ),
        ]),
    );
    let out = import_of(&state);
    let batch = set_of(&out, "IamRoleBatch");
    assert_eq!(
        batch.allow,
        set_text(&["write(SqsQueueJobs)", "read(SqsQueueJobs)"])
    );
    assert_eq!(batch.deny, BTreeSet::new());
    assert!(has_note(&out, "aws:multifactorauthpresent"), "{out}");
    assert!(has_note(&out, "aws:sourcevpc"), "{out}");
}

/// The public addresses of a condition are no network of the model, also where a security group admits the same ones: that
/// makes a component of them.
#[test]
fn source_ip_is_not_read_beside_a_security_group_that_admits_the_same_addresses() {
    let mut state = state_at(AWS);
    let mut group = state_at("prototype/terraform/qsecure.tfstate.json");
    let is_batch = |r: &Value| r["address"] == "aws_security_group.batch";
    let group = resources(&mut group)
        .iter()
        .find(|r| is_batch(r))
        .unwrap()
        .clone();
    resources(&mut state).push(group);
    role_policy(
        &mut state,
        "batch",
        json!([
            with(
                allow("sqs:SendMessage", JOBS),
                "Condition",
                json!({"IpAddress": {"aws:SourceIp": "198.51.100.0/24"}})
            ),
            with(
                deny("sqs:DeleteQueue", JOBS),
                "Condition",
                json!({"NotIpAddress": {"aws:SourceIp": "198.51.100.0/24"}})
            )
        ]),
    );
    let out = import_of(&state);
    assert!(
        out.contains("const External198_51_100_0_24: Component"),
        "{out}"
    );
    assert!(!out.contains("rom(External"), "{out}");
    let batch = set_of(&out, "IamRoleBatch");
    assert!(
        batch
            .allow
            .iter()
            .any(|a| a.starts_with("write(SqsQueueJobs)")),
        "{out}"
    );
    assert!(has_note(&out, "aws:sourceip"), "{out}");
}

#[test]
fn source_ip_and_passed_to_service_are_no_network() {
    let out = import_of(&state_at(AWS));
    assert_eq!(
        set_of(&out, "IamRolePartner").allow,
        set_text(&["write(SqsQueueJobs)"])
    );
    assert!(has_note(&out, "aws:sourceip"), "{out}");
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([with(
            allow(
                "iam:PassRole",
                "arn:aws:iam::111111111111:role/admin-breakglass"
            ),
            "Condition",
            json!({"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}})
        )]),
    );
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleBatch").allow,
        set_text(&["pass(IamRoleAdmin)"])
    );
    assert!(!has_note(&out, "iam:passedtoservice"), "{out}");
}

#[test]
fn source_vpce_is_from_the_endpoints_vpc() {
    let mut state = state_at(AWS);
    add_resource(
        &mut state,
        "aws_vpc_endpoint.sqs",
        json!({"id": "vpce-1", "vpc_id": VPC_ID, "service_name": "com.amazonaws.ap-northeast-1.sqs"}),
    );
    role_policy(
        &mut state,
        "batch",
        json!([with(
            allow("sqs:SendMessage", JOBS),
            "Condition",
            json!({"StringEquals": {"aws:SourceVpce": "vpce-1"}})
        )]),
    );
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleBatch").allow,
        set_text(&["write(SqsQueueJobs).from(VpcMain)"])
    );
}

// ---- trusts and identities ------------------------------------------------------------------

#[test]
fn a_same_account_trust_writes_trusts_and_no_assume_on_the_trusted() {
    let out = import_of(&state_at(AWS));
    assert_eq!(
        set_of(&out, "IamRoleDeployer").trusts,
        Some(set_text(&["IamRoleApp", "IamRoleWorker", "IamUserCi"]))
    );
    // The trust is enough on its own (docs/grant-scope.md, Decision 6): P45's D-trust assume is
    // gone.
    assert!(!set_of(&out, "IamRoleWorker")
        .allow
        .contains("assume(IamRoleDeployer)"));
    // A service in the trust adds nothing to `trusts`.
    assert_eq!(set_of(&out, "IamRoleApp").trusts, Some(BTreeSet::new()));
    assert!(has_note(&out, "sts:externalid"), "{out}");
}

#[test]
fn the_account_root_is_the_account_in_trusts_and_anyone_leaves_trusts_out() {
    let mut state = state_at(AWS);
    trust(
        &mut state,
        "batch",
        json!([{"Effect": "Allow", "Principal": {"AWS": [format!("arn:aws:iam::{ACCOUNT}:root"), "arn:aws:iam::111111111111:role/app"]}, "Action": "sts:AssumeRole"}]),
    );
    trust(
        &mut state,
        "reports",
        json!([{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}]),
    );
    let out = import_of(&state);
    // The account's own root names the account: any set of it whose own allow permits the
    // assume (docs/grant-scope.md, Decision 4); the role it names is enough on its own
    // (Decision 6), so no assume is written on it.
    let batch = set_of(&out, "IamRoleBatch");
    assert_eq!(
        batch.trusts,
        Some(set_text(&["AwsAccount111111111111", "IamRoleApp"]))
    );
    assert!(!set_of(&out, "IamRoleApp")
        .allow
        .contains("assume(IamRoleBatch)"));
    assert_eq!(set_of(&out, "IamRoleReports").trusts, None);
    let anyone = set_of(&out, "IdentityAnyone");
    assert_eq!(anyone.label, "*");
    assert_eq!(anyone.allow, set_text(&["assume(IamRoleReports)"]));
    assert_eq!(anyone.trusts, Some(BTreeSet::new()));
    assert_eq!(anyone.terraform, None);
    assert!(
        out.lines()
            .any(|l| l.starts_with("const IdentityAnyone:") && l.contains("anyone: true")),
        "{out}"
    );
}

#[test]
fn a_federated_provider_and_another_account_are_identities() {
    let mut state = state_at(AWS);
    trust(
        &mut state,
        "batch",
        json!([{
            "Effect": "Allow",
            "Principal": {"Federated": format!("arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com")},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:o/r:*"}}
        }]),
    );
    let out = import_of(&state);
    let oidc = set_of(&out, "IdentityOidcTokenActionsGithubusercontent");
    assert_eq!(oidc.allow, set_text(&["assume(IamRoleBatch)"]));
    assert_eq!(
        set_of(&out, "IamRoleBatch").trusts,
        Some(set_text(&["IdentityOidcTokenActionsGithubusercontent"]))
    );
    let partner = set_of(&out, "IdentityAccount444455556666");
    assert_eq!(partner.label, "arn:aws:iam::444455556666:root");
    assert_eq!(partner.allow, set_text(&["assume(IamRolePartner)"]));
}

#[test]
fn a_same_account_principal_outside_the_state_leaves_a_note() {
    let mut state = state_at(AWS);
    trust(
        &mut state,
        "batch",
        json!([{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111111111111:role/gone"}, "Action": "sts:AssumeRole"}]),
    );
    let out = import_of(&state);
    assert_eq!(set_of(&out, "IamRoleBatch").trusts, Some(BTreeSet::new()));
    assert!(
        has_note(&out, "arn:aws:iam::111111111111:role/gone"),
        "{out}"
    );
}

#[test]
fn a_users_groups_are_folded_into_it_and_no_group_is_a_set() {
    let out = import_of(&state_at(AWS));
    let ci = set_of(&out, "IamUserCi");
    assert_eq!(
        ci.allow,
        set_text(&["assume(IamRoleDeployer)", "read(SqsQueueJobs)"])
    );
    assert_eq!(ci.trusts, Some(BTreeSet::new()));
    assert!(!out.contains("const IamGroupOps"), "{out}");
    assert!(!out.contains("// not modeled: aws_iam_user."), "{out}");
}

// ---- pass and indirect escalations ----------------------------------------------------------

#[test]
fn pass_role_on_a_role_no_service_trusts_writes_nothing() {
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([allow(
            "iam:PassRole",
            "arn:aws:iam::111111111111:role/deployer"
        )]),
    );
    let out = import_of(&state);
    assert_eq!(set_of(&out, "IamRoleBatch").allow, BTreeSet::new());
    assert!(has_note(&out, "aws_iam_role.deployer"), "{out}");
}

#[test]
fn actions_the_seven_do_not_name_are_written_as_the_deed_with_their_effect() {
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([
            allow(
                "iam:UpdateAssumeRolePolicy",
                "arn:aws:iam::111111111111:role/deployer"
            ),
            allow("iam:CreateAccessKey", "arn:aws:iam::111111111111:user/ci"),
            allow("iam:AddUserToGroup", "arn:aws:iam::111111111111:group/ops"),
        ]),
    );
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleBatch").allow,
        set_text(&[
            "pass(IamRoleDeployer)",
            "pass(IamUserCi)",
            "grant(IamUserCi)"
        ])
    );
    for action in [
        "iam:UpdateAssumeRolePolicy",
        "iam:CreateAccessKey",
        "iam:AddUserToGroup",
    ] {
        assert!(has_note(&out, action), "{action}: {out}");
    }
}

#[test]
fn gcp_set_iam_policy_on_an_account_is_assume_with_a_note() {
    let mut state = state_at(GCP);
    values(
        &mut state,
        "google_service_account_iam_member.admin_deployer",
    )["role"] = json!("roles/iam.serviceAccountAdmin");
    let out = import_of(&state);
    assert!(
        set_of(&out, "ServiceAccountDeployer")
            .allow
            .contains("assume(ServiceAccountAdmin)"),
        "{out}"
    );
    assert!(has_note(&out, "iam.serviceAccounts.setIamPolicy"), "{out}");
}

#[test]
fn a_custom_role_reads_its_permissions_and_one_outside_the_state_reads_all() {
    let mut state = state_at(GCP);
    add_resource(
        &mut state,
        "google_project_iam_custom_role.deleter",
        json!({"id": "projects/patterns-synthetic/roles/deleter", "role_id": "deleter",
               "project": "patterns-synthetic", "permissions": ["pubsub.topics.delete"]}),
    );
    values(&mut state, "google_project_iam_member.reports_logs")["role"] =
        json!("projects/patterns-synthetic/roles/deleter");
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "ServiceAccountReports").allow,
        set_text(&["delete(PubsubTopicJobs)"])
    );
    let mut state = state_at(GCP);
    values(&mut state, "google_project_iam_member.reports_logs")["role"] =
        json!("organizations/1/roles/unknown");
    let out = import_of(&state);
    assert!(
        set_of(&out, "ServiceAccountReports")
            .allow
            .contains("delete(SqlDatabaseInstanceOrders)"),
        "{out}"
    );
    assert!(has_note(&out, "organizations/1/roles/unknown"), "{out}");
}

#[test]
fn a_gcp_account_with_no_resource_that_a_component_runs_as_is_an_identity() {
    let mut state = state_at(GCP);
    values(&mut state, "google_compute_instance.app")["service_account"][0]["email"] =
        json!("123456789012-compute@developer.gserviceaccount.com");
    let out = import_of(&state);
    let name = "Identity123456789012ComputeDeveloper";
    let id = set_of(&out, name);
    assert_eq!(
        id.label,
        "serviceAccount:123456789012-compute@developer.gserviceaccount.com"
    );
    // As for an account of the state, the allow of the others says who may act as it.
    assert_eq!(id.trusts, None);
    assert_eq!(runs_as(&out, "InstanceApp"), set_text(&[name]));
}

// ---- runsAs ---------------------------------------------------------------------------------

#[test]
fn runs_as_follows_the_instance_profile_and_the_function_role() {
    let mut state = state_at(AWS);
    values(&mut state, "aws_instance.app")["iam_instance_profile"] = json!("");
    values(&mut state, "aws_lambda_function.worker")["role"] =
        json!("arn:aws:iam::111111111111:role/batch");
    let out = import_of(&state);
    assert_eq!(runs_as(&out, "InstanceApp"), BTreeSet::new());
    assert_eq!(
        runs_as(&out, "LambdaFunctionWorker"),
        set_text(&["IamRoleBatch"])
    );
}

#[test]
fn a_role_only_an_unmodeled_service_takes_leaves_a_note() {
    let mut state = state_at(AWS);
    trust(
        &mut state,
        "batch",
        json!([{"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}]),
    );
    let out = import_of(&state);
    assert!(set_of(&out, "IamRoleBatch").trusts == Some(BTreeSet::new()));
    assert!(has_note(&out, "ecs-tasks.amazonaws.com"), "{out}");
}

// ---- drift ----------------------------------------------------------------------------------

/// The generated file of the AWS pattern with the probe's `cannot` checks (or without them), in a
/// temporary directory, and `drift` of it against an edited state.
fn drift_of(edit: impl Fn(&mut Value), checks: bool) -> Vec<(String, String)> {
    let dir = tempfile::tempdir().unwrap();
    let generated = dir.path().join("aws.generated.infra");
    let run = infracle(&[
        "import",
        "terraform",
        AWS,
        "-o",
        &generated.display().to_string(),
    ]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let probe: String =
        read(repo_root().join("prototype/terraform/patterns/p45-checks/aws.probe.infra"))
            .lines()
            .filter(|l| checks || !l.starts_with("cannot("))
            .map(|l| format!("{l}\n"))
            .collect();
    let model = dir.path().join("probe.infra");
    std::fs::write(&model, probe).unwrap();
    let mut state = state_at(AWS);
    edit(&mut state);
    let (_s, path) = state_file(&state);
    let run = infracle(&["drift", &model.display().to_string(), &path]);
    run.stdout
        .lines()
        .filter_map(|l| {
            let at = l.find("[Drift")?;
            let rest = &l[at + 1..];
            let close = rest.find("]: ")?;
            Some((rest[..close].to_string(), rest[close + 3..].to_string()))
        })
        .collect()
}

#[test]
fn deleting_a_policy_is_one_mismatch_of_allow() {
    let found = drift_of(|s| remove_resource(s, "aws_iam_role_policy.deployer"), true);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "DriftMismatch");
    assert!(
        found[0].1.starts_with("`IamRoleDeployer` differs"),
        "{found:?}"
    );
    assert!(found[0].1.contains("allow: model"), "{found:?}");
}

/// One mismatch since P47: the trust alone lets worker assume deployer (Decision 6), so the
/// import writes no `assume` on worker that the edit would also remove.
#[test]
fn removing_a_role_from_a_trust_is_one_mismatch() {
    let found = drift_of(
        |s| {
            trust(
                s,
                "deployer",
                json!([{"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::111111111111:role/app", "arn:aws:iam::111111111111:user/ci"]}, "Action": "sts:AssumeRole"}]),
            )
        },
        true,
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found.iter().all(|(c, _)| c == "DriftMismatch"));
    assert!(found.iter().any(|(_, m)| m.starts_with("`IamRoleDeployer` differs") && m.contains("trusts: model")), "{found:?}");
}

#[test]
fn emptying_an_instance_profile_is_one_mismatch_of_runs_as() {
    let found = drift_of(
        |s| values(s, "aws_instance.app")["iam_instance_profile"] = json!(""),
        true,
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].1.starts_with("`InstanceApp` differs"), "{found:?}");
    assert!(found[0].1.contains("runsAs: model"), "{found:?}");
}

#[test]
fn deleting_a_role_is_one_missing() {
    let found = drift_of(
        |s| {
            remove_resource(s, "aws_iam_role.insights");
            remove_resource(s, "aws_iam_role_policy_attachment.insights");
        },
        true,
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "DriftMissing");
    assert!(found[0].1.contains("`IamRoleInsights`"), "{found:?}");
}

#[test]
fn without_cannot_only_missing_and_unmodeled_remain() {
    let found = drift_of(
        |s| {
            remove_resource(s, "aws_iam_role_policy.deployer");
            values(s, "aws_instance.app")["iam_instance_profile"] = json!("");
            remove_resource(s, "aws_iam_role.insights");
            remove_resource(s, "aws_iam_role_policy_attachment.insights");
            add_resource(
                s,
                "aws_iam_role.extra",
                json!({"arn": "arn:aws:iam::111111111111:role/extra", "name": "extra", "id": "extra",
                       "assume_role_policy": doc(json!([]))}),
            );
        },
        false,
    );
    let codes: BTreeSet<&str> = found.iter().map(|(c, _)| c.as_str()).collect();
    assert_eq!(
        codes,
        ["DriftMissing", "DriftUnmodeled"].into_iter().collect(),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|(_, m)| m.contains("`aws_iam_role.extra` (aws_iam_role)")),
        "{found:?}"
    );
}

// ---- P46: what the import read silently (docs/audit-permissions-2026-12.md) -----------------

const DB_ARN: &str = "arn:aws:rds:ap-northeast-1:111111111111:db:orders";
const DBI: &str = "db-ABCDEFGHIJKL01234";

fn dbuser(rest: &str) -> String {
    format!("arn:aws:rds-db:ap-northeast-1:111111111111:dbuser:{rest}")
}

/// O5: `rds-db:connect` names `arn:aws:rds-db:<region>:<account>:dbuser:<DbiResourceId>/<user>`
/// (AWS, "Creating and using an IAM policy for IAM database access"). The model knows no
/// database user, so an Allow covers the instance when some user matches.
#[test]
fn rds_db_connect_matches_the_documented_dbuser_arn() {
    let both = set_text(&["read(DbInstanceOrders)", "write(DbInstanceOrders)"]);
    let cases: [(String, bool); 6] = [
        (dbuser(&format!("{DBI}/app")), true),
        (dbuser("*/app"), true),
        (dbuser("*"), true),
        ("*".to_string(), true),
        (dbuser("db-OTHER0000000000000/app"), false),
        (dbuser(&format!("{DBI}/")), false),
    ];
    for (resource, reaches) in cases {
        let mut state = state_at(AWS);
        values(&mut state, "aws_db_instance.orders")["resource_id"] = json!(DBI);
        role_policy(
            &mut state,
            "batch",
            json!([allow("rds-db:connect", resource.clone())]),
        );
        let out = import_of(&state);
        let want = if reaches {
            both.clone()
        } else {
            BTreeSet::new()
        };
        assert_eq!(set_of(&out, "IamRoleBatch").allow, want, "{resource}");
        assert!(
            !reaches || !has_note(&out, "rds-db:connect on arn:"),
            "{resource}: {out}"
        );
    }
}

#[test]
fn rds_db_connect_on_the_instance_arn_gives_nothing_with_a_note() {
    let mut state = state_at(AWS);
    values(&mut state, "aws_db_instance.orders")["resource_id"] = json!(DBI);
    role_policy(
        &mut state,
        "batch",
        json!([allow("rds-db:connect", DB_ARN)]),
    );
    let out = import_of(&state);
    assert_eq!(set_of(&out, "IamRoleBatch").allow, BTreeSet::new());
    assert!(
        has_note(&out, "rds-db:connect on aws_db_instance.orders"),
        "{out}"
    );
}

#[test]
fn rds_db_connect_with_no_resource_id_matches_any_id_with_a_note() {
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([allow("rds-db:connect", dbuser("db-OTHER0000000000000/app"))]),
    );
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleBatch").allow,
        set_text(&["read(DbInstanceOrders)", "write(DbInstanceOrders)"])
    );
    assert!(
        has_note(
            &out,
            "the resource id of aws_db_instance.orders is not in the state"
        ),
        "{out}"
    );
}

/// A deny must not widen: it binds the instance only when it covers every user of it.
#[test]
fn an_rds_db_connect_deny_binds_only_when_it_covers_every_user() {
    let mut state = state_at(AWS);
    values(&mut state, "aws_db_instance.orders")["resource_id"] = json!(DBI);
    role_policy(
        &mut state,
        "batch",
        json!([
            allow("rds-db:connect", "*"),
            deny("rds-db:connect", dbuser(&format!("{DBI}/app")))
        ]),
    );
    let out = import_of(&state);
    assert_eq!(set_of(&out, "IamRoleBatch").deny, BTreeSet::new(), "{out}");
    assert!(
        has_note(
            &out,
            "a Deny of rds-db:connect that covers some database users"
        ),
        "{out}"
    );
    let mut state = state_at(AWS);
    values(&mut state, "aws_db_instance.orders")["resource_id"] = json!(DBI);
    role_policy(
        &mut state,
        "batch",
        json!([
            allow("rds-db:connect", "*"),
            deny("rds-db:connect", dbuser(&format!("{DBI}/*"))),
            // The other rows that read or write an instance, in a second statement of the same
            // document: the document's denies are read together (Decision 16).
            deny(
                json!([
                    "rds:ModifyDBInstance",
                    "rds:CreateDBSnapshot",
                    "rds:StartExportTask"
                ]),
                "*"
            )
        ]),
    );
    let out = import_of(&state);
    // P48 (docs/managed-templates.md, Decision 14): the restore, snapshot-sharing and copy rows
    // also read an instance, and the document does not deny them.
    assert_eq!(
        set_of(&out, "IamRoleBatch").deny,
        set_text(&["write(DbInstanceOrders)"])
    );
    let mut state = state_at(AWS);
    values(&mut state, "aws_db_instance.orders")["resource_id"] = json!(DBI);
    role_policy(
        &mut state,
        "batch",
        json!([
            allow("rds-db:connect", "*"),
            deny("rds-db:connect", dbuser(&format!("{DBI}/*"))),
            deny(
                json!([
                    "rds:ModifyDBInstance",
                    "rds:CreateDBSnapshot",
                    "rds:StartExportTask",
                    "rds:RestoreDBInstanceFromDBSnapshot",
                    "rds:RestoreDBInstanceToPointInTime",
                    "rds:RestoreDBClusterFromSnapshot",
                    "rds:ModifyDBSnapshotAttribute",
                    "rds:CopyDBSnapshot"
                ]),
                "*"
            )
        ]),
    );
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleBatch").deny,
        set_text(&["read(DbInstanceOrders)", "write(DbInstanceOrders)"])
    );
}

/// Aurora: the cluster's `DbClusterResourceId` (`cluster_resource_id` in the state).
#[test]
fn rds_db_connect_on_aurora_uses_the_cluster_resource_id() {
    let mut state = state_at("prototype/terraform/patterns/aws-ecs-aurora-redis/state.json");
    values(&mut state, "aws_rds_cluster.main")["cluster_resource_id"] =
        json!("cluster-ABCDEFGHIJKL01234");
    add_resource(
        &mut state,
        "aws_iam_role.app",
        json!({"arn": "arn:aws:iam::111111111111:role/app", "name": "app", "id": "app",
               "assume_role_policy": doc(json!([]))}),
    );
    for (rest, reaches) in [
        ("cluster-ABCDEFGHIJKL01234/app", true),
        ("cluster-OTHER/app", false),
    ] {
        let mut state = state.clone();
        add_resource(
            &mut state,
            "aws_iam_role_policy.app",
            json!({"name": "app", "role": "app", "id": "app:app",
                   "policy": doc(json!([allow("rds-db:connect", dbuser(rest))]))}),
        );
        let out = import_of(&state);
        let want = if reaches {
            set_text(&["read(RdsClusterMain)", "write(RdsClusterMain)"])
        } else {
            BTreeSet::new()
        };
        assert_eq!(set_of(&out, "IamRoleApp").allow, want, "{rest}: {out}");
    }
}

/// O7: `aws_iam_policy_attachment` attaches one policy to lists of roles, users and groups.
#[test]
fn aws_iam_policy_attachment_attaches_to_its_roles_users_and_groups() {
    for (key, list, set) in [
        ("roles", "batch", "IamRoleBatch"),
        ("users", "ci", "IamUserCi"),
        ("groups", "ops", "IamUserCi"),
    ] {
        let mut state = state_at(AWS);
        let mut v = json!({"id": "x", "name": "x",
            "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
            "roles": [], "users": [], "groups": []});
        v[key] = json!([list]);
        add_resource(&mut state, "aws_iam_policy_attachment.x", v);
        let out = import_of(&state);
        assert!(
            set_of(&out, set).allow.contains("any(\"*\")"),
            "{key}: {out}"
        );
        // A note says that whoever it is attached to may call the function.
        let mut left = out.lines().filter(|l| l.starts_with("// not modeled"));
        assert!(
            !left.any(|l| l.contains("aws_iam_policy_attachment.x")),
            "{key}: {out}"
        );
    }
}

#[test]
fn a_customer_policy_attached_by_aws_iam_policy_attachment_has_holders() {
    let mut state = state_at(AWS);
    add_resource(
        &mut state,
        "aws_iam_policy.extra",
        json!({"arn": "arn:aws:iam::111111111111:policy/extra",
               "id": "arn:aws:iam::111111111111:policy/extra",
               "name": "extra", "policy": doc(json!([allow("sqs:ListQueues", "*")]))}),
    );
    add_resource(
        &mut state,
        "aws_iam_policy_attachment.extra",
        json!({"id": "extra", "name": "extra",
               "policy_arn": "arn:aws:iam::111111111111:policy/extra",
               "roles": ["app"], "users": [], "groups": []}),
    );
    role_policy(
        &mut state,
        "batch",
        json!([allow(
            "iam:CreatePolicyVersion",
            "arn:aws:iam::111111111111:policy/extra"
        )]),
    );
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleBatch").allow,
        set_text(&["grant(IamRoleApp)"])
    );
}

/// O3: the actions of a service with no row give nothing, and say so once per set.
#[test]
fn a_service_with_no_row_leaves_one_note_per_set() {
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([
            allow(["glue:*", "kinesis:GetRecords"], "*"),
            allow(["athena:GetQueryResults", "glue:GetTable"], "*"),
            allow(["logs:CreateLogGroup", "ec2:DescribeInstances"], "*")
        ]),
    );
    let out = import_of(&state);
    assert_eq!(set_of(&out, "IamRoleBatch").allow, BTreeSet::new());
    let found: Vec<&str> = notes(&out)
        .into_iter()
        .filter(|n| n.starts_with("// note: aws_iam_role.batch: the actions of"))
        .collect();
    assert_eq!(found.len(), 1, "{out}");
    assert!(
        found[0].contains(
            "the actions of athena, glue, kinesis have no row in the action table; read as giving nothing"
        ),
        "{out}"
    );
}

#[test]
fn a_managed_policy_whose_actions_map_to_nothing_says_so() {
    let mut state = state_at(AWS);
    add_resource(
        &mut state,
        "aws_iam_role_policy_attachment.batch_s3",
        json!({"id": "batch-s3", "role": "batch",
               "policy_arn": "arn:aws:iam::aws:policy/AmazonS3FullAccess"}),
    );
    role_policy(&mut state, "batch", json!([]));
    let out = import_of(&state);
    assert_eq!(set_of(&out, "IamRoleBatch").allow, BTreeSet::new());
    assert!(
        has_note(
            &out,
            "aws_iam_role.batch: arn:aws:iam::aws:policy/AmazonS3FullAccess gives no deed of the action table; read as giving nothing"
        ),
        "{out}"
    );
    assert!(
        has_note(&out, "aws_iam_role.batch: the actions of s3"),
        "{out}"
    );
}

/// The GCP twin of O3: a role that holds no permission of the table, named once per set.
#[test]
fn a_gcp_role_with_no_permission_of_the_table_leaves_a_note() {
    let mut state = state_at(GCP);
    add_resource(
        &mut state,
        "google_project_iam_member.reports_bigquery",
        json!({"id": "rs", "project": "patterns-synthetic", "role": "roles/bigquery.admin",
               "member": "serviceAccount:reports@patterns-synthetic.iam.gserviceaccount.com",
               "condition": []}),
    );
    let out = import_of(&state);
    assert_eq!(set_of(&out, "ServiceAccountReports").allow, BTreeSet::new());
    let found: Vec<&str> = notes(&out)
        .into_iter()
        .filter(|n| n.contains("no permission of the action table"))
        .collect();
    assert_eq!(found.len(), 1, "{out}");
    assert!(
        found[0].contains(
            "google_service_account.reports: roles/bigquery.admin, roles/logging.logWriter hold no permission of the action table; read as giving nothing"
        ),
        "{out}"
    );
}

/// O9: workload identity federation members are identities, one per member as written.
#[test]
fn a_workload_identity_federation_member_is_an_identity() {
    let set_member = "principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/attribute.repository/acme/app";
    let one_member = "principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/github/subject/repo:acme/app:ref:refs/heads/main";
    let mut state = state_at(GCP);
    for (name, member) in [("wif_set", set_member), ("wif_one", one_member)] {
        add_resource(
            &mut state,
            &format!("google_service_account_iam_member.{name}"),
            json!({"id": name, "role": "roles/iam.workloadIdentityUser", "member": member,
                   "condition": [],
                   "service_account_id": "projects/patterns-synthetic/serviceAccounts/sql-admin@patterns-synthetic.iam.gserviceaccount.com"}),
        );
    }
    let out = import_of(&state);
    let found: Vec<(String, Set)> = sets(&out)
        .into_iter()
        .filter(|(_, s)| s.label.starts_with("principal"))
        .collect();
    assert_eq!(found.len(), 2, "{out}");
    for (name, s) in &found {
        assert!(name.starts_with("IdentityWorkloadGithub"), "{name}");
        assert_eq!(
            s.allow,
            set_text(&["assume(ServiceAccountAdmin)"]),
            "{name}"
        );
        assert_eq!(s.trusts, Some(BTreeSet::new()), "{name}");
        assert_eq!(s.terraform, None, "{name}");
    }
    let labels: BTreeSet<&str> = found.iter().map(|(_, s)| s.label.as_str()).collect();
    assert_eq!(labels, [set_member, one_member].into_iter().collect());
    assert!(!has_note(&out, "the member principal"), "{out}");
}

/// O11: a project named by its number is the `google_project` with that `number`; with none,
/// every project of the state whose number is not known, with a note.
#[test]
fn a_project_named_by_its_number_is_read_through_google_project() {
    let grant = |state: &mut Value| {
        add_resource(
            state,
            "google_project_iam_member.by_number",
            json!({"id": "n", "project": "123456789012",
                   "role": "roles/iam.serviceAccountTokenCreator",
                   "member": "serviceAccount:reports@patterns-synthetic.iam.gserviceaccount.com",
                   "condition": []}),
        );
    };
    let project = |state: &mut Value, number: &str| {
        add_resource(
            state,
            "google_project.main",
            json!({"id": "projects/patterns-synthetic", "project_id": "patterns-synthetic",
                   "number": number, "name": "main"}),
        );
    };
    let reaches = |out: &str| {
        set_of(out, "ServiceAccountReports")
            .allow
            .contains("assume(ServiceAccountAdmin)")
    };
    let mut state = state_at(GCP);
    grant(&mut state);
    project(&mut state, "123456789012");
    let out = import_of(&state);
    assert!(reaches(&out), "{out}");
    assert!(!has_note(&out, "is named by its number"), "{out}");
    // The number also gives the email of the Compute Engine default service account of the project.
    assert!(
        set_of(&out, "ServiceAccountReports")
            .allow
            .contains("assume(Identity123456789012ComputeDeveloper)"),
        "{out}"
    );

    let mut state = state_at(GCP);
    grant(&mut state);
    project(&mut state, "999999999999");
    let out = import_of(&state);
    assert!(!reaches(&out), "{out}");
    assert!(has_note(&out, "123456789012"), "{out}");

    let mut state = state_at(GCP);
    grant(&mut state);
    let out = import_of(&state);
    assert!(reaches(&out), "{out}");
    assert!(
        has_note(
            &out,
            "google_project_iam_member.by_number: the project 123456789012 is named by its number"
        ),
        "{out}"
    );
}

/// O11: the `_iam_policy` types of Cloud Run v2 and instances (and functions, read alike).
#[test]
fn the_iam_policy_of_a_service_and_an_instance_is_read() {
    let binding = |role: &str| {
        json!({"bindings": [{"role": role,
            "members": ["serviceAccount:reports@patterns-synthetic.iam.gserviceaccount.com"]}]})
        .to_string()
    };
    let mut state = state_at(GCP);
    add_resource(
        &mut state,
        "google_cloud_run_v2_service_iam_policy.worker",
        json!({"id": "w", "project": "patterns-synthetic", "location": "asia-northeast1",
               "name": "worker", "policy_data": binding("roles/run.developer")}),
    );
    add_resource(
        &mut state,
        "google_compute_instance_iam_policy.app",
        json!({"id": "a", "project": "patterns-synthetic", "zone": "asia-northeast1-a",
               "instance_name": "app", "policy_data": binding("roles/compute.instanceAdmin")}),
    );
    let out = import_of(&state);
    // The writes take the service and the instance over, which needs actAs on the accounts they
    // run as; reports holds none, so only the reads and the deletes stay (docs/grant-scope.md, Decision 9),
    // and the call of the service.
    assert_eq!(
        set_of(&out, "ServiceAccountReports").allow,
        set_text(&[
            "read(CloudRunV2ServiceWorker)",
            "read(InstanceApp)",
            "write(CloudRunV2ServiceWorkerCalls)",
            "delete(CloudRunV2ServiceWorker)",
            "delete(InstanceApp)"
        ]),
        "{out}"
    );
    assert!(
        has_note(
            &out,
            "google_cloud_run_v2_service.worker: serviceAccount:reports@patterns-synthetic.iam.gserviceaccount.com holds run.services.update but not iam.serviceAccounts.actAs on google_service_account.worker"
        ),
        "{out}"
    );
    assert!(!out.contains("_iam_policy"), "{out}");
}

// ---- P47: revoke, Policy, created sets, outsiders, accounts (docs/grant-scope.md) -------------

/// The line of a declaration, by name.
fn decl<'a>(out: &'a str, name: &str) -> &'a str {
    out.lines()
        .find(|l| l.starts_with(&format!("const {name}:")))
        .unwrap_or_else(|| panic!("no declaration {name} in\n{out}"))
}

#[test]
fn deleting_an_inline_policy_is_a_revoke_of_its_policy_and_reading_it_is_not() {
    // batch's inline policy holds a deny, so it is the Policy `IamRolePolicyBatch`; a deny-free
    // document is no Policy and nothing revokes it (the import writes no set's own deny).
    let delete = |action: &str, role: &str| {
        let mut state = state_at(AWS);
        role_policy(
            &mut state,
            "deployer",
            json!([allow(
                action,
                format!("arn:aws:iam::111111111111:role/{role}")
            )]),
        );
        set_of(&import_of(&state), "IamRoleDeployer").allow
    };
    assert_eq!(
        delete("iam:DeleteRolePolicy", "batch"),
        set_text(&["revoke(IamRolePolicyBatch)"])
    );
    // A put both adds a document and replaces the one of that name.
    assert_eq!(
        delete("iam:PutRolePolicy", "batch"),
        set_text(&["grant(IamRoleBatch)", "revoke(IamRolePolicyBatch)"])
    );
    assert_eq!(delete("iam:GetRolePolicy", "batch"), BTreeSet::new());
    // The managed attachments of batch hold no deny: detaching revokes nothing.
    assert_eq!(delete("iam:DetachRolePolicy", "batch"), BTreeSet::new());
    assert_eq!(
        delete("iam:DeleteRolePolicy", "app"),
        set_text(&["revoke(IamRolePolicyApp)"])
    );
    assert_eq!(delete("iam:DeleteRolePolicy", "worker"), BTreeSet::new());
}

#[test]
fn a_managed_policy_with_a_deny_is_a_policy_for_each_attachment() {
    let jobs_doc = |s: &mut Value, statements: Value| {
        values(s, "aws_iam_policy.worker_jobs")["policy"] = json!(doc(statements));
    };
    let mut state = state_at(AWS);
    jobs_doc(
        &mut state,
        json!([
            allow("sqs:SendMessage", JOBS),
            deny(json!(SQS_DELETE), JOBS)
        ]),
    );
    add_resource(
        &mut state,
        "aws_iam_role_policy_attachment.batch_jobs",
        json!({"id": "batch-jobs", "role": "batch", "policy_arn": "arn:aws:iam::111111111111:policy/worker-jobs"}),
    );
    let out = import_of(&state);
    let all = sets(&out);
    let of = |set: &str| -> Vec<&Set> { all[set].policies.iter().map(|p| &all[p]).collect() };
    for (set, attachment) in [
        (
            "IamRoleWorker",
            "aws_iam_role_policy_attachment.worker_jobs",
        ),
        ("IamRoleBatch", "aws_iam_role_policy_attachment.batch_jobs"),
    ] {
        let docs: Vec<&Set> = of(set)
            .into_iter()
            .filter(|d| d.terraform.as_deref() == Some(attachment))
            .collect();
        assert_eq!(docs.len(), 1, "{set}\n{out}");
        assert_eq!(docs[0].terraform.as_deref(), Some(attachment), "{out}");
        assert_eq!(docs[0].deny, set_text(&["delete(SqsQueueJobs)"]));
        assert!(docs[0].allow.contains("write(SqsQueueJobs)"), "{out}");
    }
    assert_ne!(all["IamRoleWorker"].policies, all["IamRoleBatch"].policies);
    // With no deny the document's statements are the set's own, and no Policy is written.
    jobs_doc(&mut state, json!([allow("sqs:SendMessage", JOBS)]));
    let out = import_of(&state);
    assert!(
        !out.contains("aws_iam_role_policy_attachment.batch_jobs\" }"),
        "{out}"
    );
    assert!(
        sets(&out)["IamRoleBatch"]
            .allow
            .contains("write(SqsQueueJobs)"),
        "{out}"
    );
}

#[test]
fn create_role_in_the_own_account_writes_the_created_role_and_user() {
    let created = |resource: &str| {
        let mut state = state_at(AWS);
        role_policy(
            &mut state,
            "batch",
            json!([allow(["iam:CreateRole", "iam:CreateUser"], resource)]),
        );
        let out = import_of(&state);
        let all = sets(&out);
        let by = |name: &str| all.get(name).map(|s| s.created_by.contains("IamRoleBatch"));
        (
            by("IamRoleCreated111111111111"),
            by("IamUserCreated111111111111"),
            out,
        )
    };
    let (role, user, out) = created("*");
    assert_eq!((role, user), (Some(true), Some(true)), "{out}");
    let role = &sets(&out)["IamRoleCreated111111111111"];
    assert_eq!(role.label, "a role created in 111111111111");
    assert!(
        role.trusts.as_ref().unwrap().contains("IamRoleBatch"),
        "{out}"
    );
    assert_eq!(role.account.as_deref(), Some("AwsAccount111111111111"));
    let (role, user, _) = created("arn:aws:iam::222222222222:role/x");
    assert_ne!(role, Some(true));
    assert_ne!(user, Some(true));
}

#[test]
fn pass_role_for_a_service_the_role_does_not_trust_gives_nothing_with_a_note() {
    let mut state = state_at(AWS);
    role_policy(
        &mut state,
        "batch",
        json!([with(
            allow(
                "iam:PassRole",
                "arn:aws:iam::111111111111:role/admin-breakglass"
            ),
            "Condition",
            json!({"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}})
        )]),
    );
    let out = import_of(&state);
    assert_eq!(set_of(&out, "IamRoleBatch").allow, BTreeSet::new());
    assert!(
        has_note(&out, "iam:PassedToService allows only lambda.amazonaws.com"),
        "{out}"
    );
}

#[test]
fn a_queue_open_to_anyone_and_to_another_account_writes_their_sets() {
    let queue = |principal: Value| {
        let mut state = state_at(AWS);
        values(&mut state, "aws_sqs_queue.jobs")["policy"] = json!(doc(json!([{
            "Effect": "Allow", "Principal": principal, "Action": "sqs:SendMessage", "Resource": JOBS
        }])));
        import_of(&state)
    };
    let out = queue(json!("*"));
    assert!(
        decl(&out, "IdentityAnyone").contains("anyone: true"),
        "{out}"
    );
    assert_eq!(
        set_of(&out, "IdentityAnyone").allow,
        set_text(&["write(SqsQueueJobs)"])
    );
    let out = queue(json!({"AWS": "arn:aws:iam::222222222222:root"}));
    assert!(!out.contains("IdentityAnyone"), "{out}");
    let other = set_of(&out, "IdentityAccount222222222222");
    assert_eq!(other.allow, set_text(&["write(SqsQueueJobs)"]));
    assert_eq!(other.account.as_deref(), Some("AwsAccount222222222222"));
}

#[test]
fn a_queue_open_to_anyone_still_writes_the_other_account_it_names() {
    // Kept by decision (docs/grant-scope.md, Implemented): the policy names the account, so its
    // set says what that account may do, beside what anyone may. In one statement or in two.
    let one = doc(json!([{
        "Effect": "Allow", "Principal": {"AWS": ["*", "arn:aws:iam::222222222222:root"]},
        "Action": "sqs:SendMessage", "Resource": JOBS
    }]));
    let two = doc(json!([
        {"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": JOBS},
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::222222222222:root"},
         "Action": "sqs:SendMessage", "Resource": JOBS}
    ]));
    for policy in [one, two] {
        let mut state = state_at(AWS);
        values(&mut state, "aws_sqs_queue.jobs")["policy"] = json!(policy);
        let out = import_of(&state);
        assert!(
            decl(&out, "IdentityAnyone").contains("anyone: true"),
            "{out}"
        );
        assert_eq!(
            set_of(&out, "IdentityAnyone").allow,
            set_text(&["write(SqsQueueJobs)"])
        );
        let other = set_of(&out, "IdentityAccount222222222222");
        assert_eq!(other.allow, set_text(&["write(SqsQueueJobs)"]), "{out}");
        assert_eq!(other.account.as_deref(), Some("AwsAccount222222222222"));
        // S3b writes no external part for it: `sendersAll` already admits everyone.
        assert!(
            decl(&out, "SqsQueueJobs").contains("sendersAll: true"),
            "{out}"
        );
        assert!(!out.contains("const Account222222222222:"), "{out}");
    }
}

/// The GCP pattern with a folder `123` under organization `999`, the project in `folder`, and
/// deployer given `role` on the folder.
fn gcp_in_folder(folder: &str, role: &str) -> String {
    let mut state = state_at(GCP);
    add_resource(
        &mut state,
        "google_folder.team",
        json!({"id": "folders/123", "folder_id": "123", "name": "folders/123", "display_name": "team", "parent": "organizations/999"}),
    );
    add_resource(
        &mut state,
        "google_project.main",
        json!({"id": "projects/patterns-synthetic", "project_id": "patterns-synthetic", "name": "patterns-synthetic", "number": "123456789012", "folder_id": folder}),
    );
    add_resource(
        &mut state,
        "google_folder_iam_member.deployer",
        json!({"id": "f", "folder": "folders/123", "role": role, "member": "serviceAccount:deployer@patterns-synthetic.iam.gserviceaccount.com", "condition": []}),
    );
    import_of(&state)
}

#[test]
fn a_folder_grant_reaches_the_projects_under_the_folder() {
    let out = gcp_in_folder("123", "roles/owner");
    let folder = out
        .lines()
        .find(|l| l.contains(": Account = { label: \"folders/123\""))
        .unwrap_or_else(|| panic!("no folder account in\n{out}"));
    let folder = folder["const ".len()..folder.find(':').unwrap()].to_string();
    assert!(
        decl(&out, "GcpProjectPatternsSynthetic").contains(&format!("partOf: {folder}")),
        "{out}"
    );
    assert!(
        set_of(&out, "ServiceAccountDeployer")
            .allow
            .contains(&format!("grant({folder})")),
        "{out}"
    );
    // A project in another folder is not under it.
    let out = gcp_in_folder("456", "roles/owner");
    assert!(
        !decl(&out, "GcpProjectPatternsSynthetic").contains(&format!("partOf: {folder}")),
        "{out}"
    );
    // A role with no setIamPolicy grants nothing on the folder.
    let out = gcp_in_folder("123", "roles/viewer");
    assert!(
        !set_of(&out, "ServiceAccountDeployer")
            .allow
            .contains(&format!("grant({folder})")),
        "{out}"
    );
}

/// Whoever sets the policy of a folder or an organization sets it for each project that may lie there. The table of where
/// the project of a bucket lies, the right, on what, and whether the right reaches the bucket.
#[test]
fn a_right_on_the_policy_of_a_folder_or_an_organization_reaches_what_may_lie_there() {
    let folder = |id: &str, parent: &str| {
        json!({"address": format!("google_folder.f{id}"), "mode": "managed", "type": "google_folder", "name": format!("f{id}"),
               "schema_version": 0, "values": {"id": format!("folders/{id}"), "name": format!("folders/{id}"),
               "folder_id": id, "parent": parent}})
    };
    let project = |folder: Value, org: Value| {
        json!({"address": "google_project.shop", "mode": "managed", "type": "google_project", "name": "shop",
               "schema_version": 0, "values": {"id": "projects/shop", "project_id": "shop", "number": "1",
               "folder_id": folder, "org_id": org}})
    };
    let of = |what: &str| format!("resourcemanager.{what}.setIamPolicy");
    let (on_folder, on_org) = (("folder", "30"), ("organization", "9"));
    let cases = [
        ("a folder", vec![], of("folders"), on_folder, true),
        ("an organization", vec![], of("organizations"), on_org, true),
        (
            "the folders of an organization",
            vec![],
            of("folders"),
            on_org,
            true,
        ),
        (
            "a folder, with the project in one whose parent is not given",
            vec![project(json!("31"), json!(null))],
            of("folders"),
            on_folder,
            true,
        ),
        (
            "the folders of an organization, with the project in one whose parent is not given",
            vec![project(json!("31"), json!(null))],
            of("folders"),
            on_org,
            true,
        ),
        (
            "a folder, with the project in one of an organization",
            vec![
                project(json!("31"), json!(null)),
                folder("31", "organizations/9"),
            ],
            of("folders"),
            on_folder,
            false,
        ),
        (
            "the folders of an organization, with the project in one",
            vec![
                project(json!("31"), json!(null)),
                folder("31", "organizations/9"),
            ],
            of("folders"),
            on_org,
            true,
        ),
        // It is in no folder.
        (
            "the folders of an organization, with the project right below it",
            vec![project(json!(null), json!("9"))],
            of("folders"),
            on_org,
            false,
        ),
        (
            "an organization, by a grant on a folder",
            vec![],
            of("organizations"),
            on_folder,
            false,
        ),
    ];
    let mut bad = Vec::new();
    for (what, places, permission, (on, id), reaches) in cases {
        let email = "x@shop.iam.gserviceaccount.com";
        let res = |ty: &str, values: Value| {
            json!({"address": format!("{ty}.x"), "mode": "managed", "type": ty, "name": "x", "schema_version": 0,
                   "values": values})
        };
        let grant = match on {
            "folder" => json!({"folder": format!("folders/{id}")}),
            _ => json!({"org_id": id}),
        };
        let mut grant = grant;
        grant["role"] = json!("organizations/9/roles/setter");
        grant["member"] = json!(format!("serviceAccount:{email}"));
        let mut all = vec![
            res(
                "google_service_account",
                json!({"account_id": "x", "email": email, "project": "shop",
                       "name": format!("projects/shop/serviceAccounts/{email}")}),
            ),
            res(
                "google_storage_bucket",
                json!({"name": "shop-data", "project": "shop", "location": "ASIA-NORTHEAST1",
                       "uniform_bucket_level_access": true}),
            ),
            res(
                "google_organization_iam_custom_role",
                json!({"id": "organizations/9/roles/setter", "name": "organizations/9/roles/setter",
                       "permissions": [permission], "stage": "GA", "deleted": false}),
            ),
            res(&format!("google_{on}_iam_member"), grant),
        ];
        all.extend(places);
        let state = json!({"format_version": "1.0", "terraform_version": "1.17.0",
                           "values": {"root_module": {"resources": all}}});
        let model = import_of(&state);
        let ask = "cannot(ServiceAccountX, \"read\", StorageBucketX)";
        let (_dir, path) = fixture(&format!("{model}\n{ask}\n"));
        let run = infracle(&["verify", &path]);
        let says = |v: &str| run.stdout.contains(&format!("{ask}: {v}"));
        if !says(if reaches { "unmet" } else { "met" }) {
            let line = run.stdout.lines().find(|l| l.starts_with(ask));
            bad.push(format!("{what}: {line:?} {}", run.stderr));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn a_folder_grant_with_no_google_project_reaches_the_project_with_a_note() {
    let mut state = state_at(GCP);
    add_resource(
        &mut state,
        "google_folder_iam_member.deployer",
        json!({"id": "f", "folder": "folders/123", "role": "roles/owner", "member": "serviceAccount:deployer@patterns-synthetic.iam.gserviceaccount.com", "condition": []}),
    );
    let out = import_of(&state);
    let allow = set_of(&out, "ServiceAccountDeployer").allow;
    let project = "grant(GcpProjectPatternsSynthetic)";
    assert!(allow.contains(project), "{out}");
    // It may lie elsewhere, so a deny of the folder must not close it.
    assert!(
        !decl(&out, "GcpProjectPatternsSynthetic").contains("partOf: "),
        "{out}"
    );
    assert!(has_note(&out, "folders/123"), "{out}");
}

#[test]
fn an_open_id_token_gives_nothing_and_an_access_token_assumes() {
    let token = |role: &str| {
        let mut state = state_at(GCP);
        values(&mut state, "google_service_account_iam_member.deployer_app")["role"] = json!(role);
        set_of(&import_of(&state), "ServiceAccountApp").allow
    };
    assert!(
        token("roles/iam.serviceAccountTokenCreator").contains("assume(ServiceAccountDeployer)")
    );
    assert!(!token("roles/iam.serviceAccountOpenIdTokenCreator")
        .contains("assume(ServiceAccountDeployer)"));
}

#[test]
fn creating_service_accounts_in_a_project_writes_the_created_account() {
    // Accounts with roles/editor of the project that its token creator reaches.
    let editors = [
        "IdentityCloudservicesPatternsSynthetic",
        "IdentityComputePatternsSynthetic",
    ];
    let create = |role: &str| {
        let mut state = state_at(GCP);
        values(&mut state, "google_project_iam_member.reports_logs")["role"] = json!(role);
        let out = import_of(&state);
        sets(&out)
            .get("ServiceAccountCreatedPatternsSynthetic")
            .map(|s| s.created_by.clone())
    };
    assert_eq!(
        create("roles/iam.serviceAccountAdmin"),
        Some(set_text(&["ServiceAccountReports", editors[0], editors[1]]))
    );
    assert_eq!(create("roles/logging.logWriter"), Some(set_text(&editors)));
}

#[test]
fn adding_a_check_finds_nothing_and_editing_a_deny_is_one_mismatch() {
    assert!(drift_of(|_| {}, true).is_empty());
    let found = drift_of(
        |s| {
            role_policy(
                s,
                "batch",
                json!([
                    allow("iam:PutRolePolicy", "arn:aws:iam::111111111111:role/batch"),
                    deny("sqs:DeleteQueue", JOBS)
                ]),
            )
        },
        true,
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "DriftMismatch", "{found:?}");
    assert!(
        found[0].1.starts_with("`IamRolePolicyBatch` differs"),
        "{found:?}"
    );
    assert!(found[0].1.contains("deny: model"), "{found:?}");
}

#[test]
fn updating_a_service_is_a_write_only_with_act_as_on_its_runtime_account() {
    // deployer may update the Cloud Run service (roles/run.developer) but holds actAs only on
    // the admin account, not on worker-runtime, which the service runs as (Decision 9).
    let out = import_of(&state_at(GCP));
    let deployer = set_of(&out, "ServiceAccountDeployer").allow;
    assert!(
        !deployer.contains("write(CloudRunV2ServiceWorker)"),
        "{out}"
    );
    assert!(
        deployer.contains("delete(CloudRunV2ServiceWorker)"),
        "{out}"
    );
    let mut state = state_at(GCP);
    add_resource(
        &mut state,
        "google_service_account_iam_member.worker_deployer",
        json!({"id": "w", "service_account_id": "projects/patterns-synthetic/serviceAccounts/worker-runtime@patterns-synthetic.iam.gserviceaccount.com", "role": "roles/iam.serviceAccountUser", "member": "serviceAccount:deployer@patterns-synthetic.iam.gserviceaccount.com", "condition": []}),
    );
    let out = import_of(&state);
    let deployer = set_of(&out, "ServiceAccountDeployer").allow;
    assert!(deployer.contains("write(CloudRunV2ServiceWorker)"), "{out}");
    assert!(deployer.contains("pass(ServiceAccountWorker)"), "{out}");
}

#[test]
fn an_organization_grant_reaches_its_folders_and_projects() {
    let org = |role: &str| {
        let mut state = state_at(GCP);
        add_resource(
            &mut state,
            "google_folder.team",
            json!({"id": "folders/123", "folder_id": "123", "name": "folders/123", "display_name": "team", "parent": "organizations/999"}),
        );
        add_resource(
            &mut state,
            "google_project.main",
            json!({"id": "projects/patterns-synthetic", "project_id": "patterns-synthetic", "name": "patterns-synthetic", "number": "123456789012", "folder_id": "123"}),
        );
        add_resource(
            &mut state,
            "google_organization_iam_member.deployer",
            json!({"id": "o", "org_id": "999", "role": role, "member": "serviceAccount:deployer@patterns-synthetic.iam.gserviceaccount.com", "condition": []}),
        );
        import_of(&state)
    };
    let name_of = |out: &str, label: &str| -> String {
        let line = out
            .lines()
            .find(|l| l.contains(&format!(": Account = {{ label: \"{label}\"")))
            .unwrap_or_else(|| panic!("no account {label} in\n{out}"));
        line["const ".len()..line.find(':').unwrap()].to_string()
    };
    // roles/iam.securityAdmin sets the IAM policy of the organization and of its folders.
    let out = org("roles/iam.securityAdmin");
    let (o, f) = (
        name_of(&out, "organizations/999"),
        name_of(&out, "folders/123"),
    );
    assert!(decl(&out, &f).contains(&format!("partOf: {o}")), "{out}");
    let allow = set_of(&out, "ServiceAccountDeployer").allow;
    assert!(allow.contains(&format!("grant({o})")), "{out}");
    assert!(allow.contains(&format!("grant({f})")), "{out}");
    let out = org("roles/viewer");
    let allow = set_of(&out, "ServiceAccountDeployer").allow;
    assert!(!allow.iter().any(|a| a.starts_with("grant(")), "{out}");
}

#[test]
fn pass_role_on_every_role_for_one_service_names_the_roles_that_trust_it() {
    let pass = |action: &str, condition: Option<Value>| {
        let mut state = state_at(AWS);
        let mut statement = allow(action, "*");
        if let Some(c) = condition {
            statement = with(statement, "Condition", c);
        }
        role_policy(&mut state, "batch", json!([statement]));
        set_of(&import_of(&state), "IamRoleBatch").allow
    };
    let ec2 = || Some(json!({"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}));
    // worker is trusted by Lambda only.
    assert!(pass("iam:PassRole", None).contains("pass(IamRoleWorker)"));
    let only = pass("iam:PassRole", ec2());
    assert!(only.contains("pass(IamRoleAdmin)"), "{only:?}");
    assert!(!only.contains("pass(IamRoleWorker)"), "{only:?}");
    // Every action on every resource is `any("*")`, but under the condition the pass is by name.
    assert!(pass("*", None).contains("any(\"*\")"));
    let all = pass("*", ec2());
    assert!(
        !all.iter()
            .any(|a| a.starts_with("any(") || a.starts_with("pass(\"")),
        "{all:?}"
    );
    assert!(
        all.contains("pass(IamRoleAdmin)") && !all.contains("pass(IamRoleWorker)"),
        "{all:?}"
    );
}

#[test]
fn a_role_of_another_account_named_by_a_queue_writes_it_only_with_its_own_allow() {
    // The queue's policy admits the role, but the role's account must also allow the send: a
    // cross-account request needs both sides.
    let other = |own: Value| {
        let mut state = state_at(AWS);
        add_resource(
            &mut state,
            "aws_iam_role.other",
            json!({"arn": "arn:aws:iam::222222222222:role/other", "id": "other", "name": "other",
                   "assume_role_policy": doc(json!([])), "inline_policy": [{"name": "own", "policy": doc(own)}]}),
        );
        values(&mut state, "aws_sqs_queue.jobs")["policy"] = json!(doc(json!([{
            "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::222222222222:role/other"},
            "Action": "sqs:SendMessage", "Resource": JOBS
        }])));
        set_of(&import_of(&state), "IamRoleOther").allow
    };
    assert!(other(json!([allow("sqs:SendMessage", "*")])).contains("write(SqsQueueJobs)"));
    assert!(!other(json!([allow("s3:GetObject", "*")])).contains("write(SqsQueueJobs)"));
}

/// The AWS pattern with a role `other` of account 222222222222 whose inline policies are `docs`
/// (`(name, statements)`), named by the queue's policy as a sender; its import.
fn other_account_role(docs: &[(&str, Value)]) -> String {
    other_account_role_in(docs, false)
}

/// [`other_account_role`], with a queue of account 222222222222 in the state when `there`: then
/// S3b reads that account as one of the state's, and no `IdentityAccount222222222222` stands for
/// it.
fn other_account_role_in(docs: &[(&str, Value)], there: bool) -> String {
    let mut state = state_at(AWS);
    if there {
        add_resource(
            &mut state,
            "aws_sqs_queue.there",
            json!({"arn": "arn:aws:sqs:ap-northeast-1:222222222222:there", "name": "there",
                   "id": "https://sqs.ap-northeast-1.amazonaws.com/222222222222/there",
                   "url": "https://sqs.ap-northeast-1.amazonaws.com/222222222222/there",
                   "region": "ap-northeast-1", "policy": null}),
        );
    }
    let inline: Vec<Value> = docs
        .iter()
        .map(|(name, st)| json!({"name": name, "policy": doc(st.clone())}))
        .collect();
    add_resource(
        &mut state,
        "aws_iam_role.other",
        json!({"arn": "arn:aws:iam::222222222222:role/other", "id": "other", "name": "other",
               "assume_role_policy": doc(json!([])), "inline_policy": inline}),
    );
    values(&mut state, "aws_sqs_queue.jobs")["policy"] = json!(doc(json!([{
        "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::222222222222:role/other"},
        "Action": "sqs:SendMessage", "Resource": JOBS
    }])));
    import_of(&state)
}

/// The verdict of `check` on a generated file.
fn verdict(out: &str, check: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("model.infra");
    std::fs::write(&path, format!("{out}\n{check}\n")).unwrap();
    let run = infracle(&["verify", &path.display().to_string()]);
    run.stdout
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{check}: ")))
        .unwrap_or_else(|| panic!("no verdict of {check} in\n{}{}", run.stdout, run.stderr))
        .to_string()
}

const OTHER_SENDS: &str = r#"cannot(IamRoleOther, "write", SqsQueueJobs)"#;

#[test]
fn a_role_of_another_account_is_bound_by_its_own_denies() {
    let send = || allow("sqs:SendMessage", "*");
    let delete_own = || {
        allow(
            "iam:DeleteRolePolicy",
            "arn:aws:iam::222222222222:role/other",
        )
    };
    let stop = || deny(json!(SQS_WRITE), JOBS);
    // Its allow alone: it sends.
    let out = other_account_role(&[("own", json!([send()]))]);
    assert_eq!(verdict(&out, OTHER_SENDS), "unmet");
    // A deny in the same document: it does not.
    let out = other_account_role(&[("own", json!([send(), stop()]))]);
    assert_eq!(verdict(&out, OTHER_SENDS), "met");
    // The same, with leave to delete that document: deleting it removes the identity allow too,
    // and a cross-account send needs both sides, so it still does not send. The queue's
    // statement belongs to the document that allows it, not to the set.
    let out = other_account_role(&[("own", json!([send(), stop(), delete_own()]))]);
    assert_eq!(verdict(&out, OTHER_SENDS), "met", "{out}");
    let all = sets(&out);
    assert!(
        !all["IamRoleOther"].allow.contains("write(SqsQueueJobs)"),
        "{out}"
    );
    let policy = &all["IamRoleOther"].policies;
    assert_eq!(policy.len(), 1, "{out}");
    assert!(all[policy.iter().next().unwrap()]
        .allow
        .contains("write(SqsQueueJobs)"));
}

#[test]
fn a_role_of_another_account_that_may_lift_its_deny_still_sends() {
    // The deny in its own document, the allow in another: deleting the deny's document keeps the
    // allow, so AWS lets it send (docs/grant-scope.md, Adds and removes).
    let out = other_account_role(&[
        (
            "own",
            json!([
                allow("sqs:SendMessage", "*"),
                allow(
                    "iam:DeleteRolePolicy",
                    "arn:aws:iam::222222222222:role/other"
                )
            ]),
        ),
        ("guard", json!([deny("sqs:SendMessage", JOBS)])),
    ]);
    assert_eq!(verdict(&out, OTHER_SENDS), "unmet", "{out}");
    assert!(sets(&out)["IamRoleOther"]
        .allow
        .contains("write(SqsQueueJobs)"));
    // Every action on every resource, and the deny apart: the same.
    let out = other_account_role(&[
        ("all", json!([allow("*", "*")])),
        ("guard", json!([deny("sqs:SendMessage", JOBS)])),
    ]);
    assert_eq!(verdict(&out, OTHER_SENDS), "unmet", "{out}");
}

#[test]
fn a_deny_of_another_account_s_role_the_import_cannot_read_binds_nothing() {
    // A Deny whose condition is not read is dropped with a note, as for a role of the queue's
    // own account: toward reachable.
    let out = other_account_role(&[(
        "own",
        json!([
            allow("sqs:SendMessage", "*"),
            with(
                deny("sqs:SendMessage", JOBS),
                "Condition",
                json!({"StringEquals": {"aws:PrincipalTag/team": "ops"}})
            )
        ]),
    )]);
    assert_eq!(verdict(&out, OTHER_SENDS), "unmet", "{out}");
    assert!(
        has_note(
            &out,
            "a Deny whose condition on aws:principaltag/team is not read is dropped"
        ),
        "{out}"
    );
}

// ---- the account of a component, IAM or not (P47 follow-up) ---------------------------------

/// The IAM resources of a state: what makes it a state with permission sets.
fn is_iam(tf_type: &str) -> bool {
    tf_type.starts_with("aws_iam_")
        || tf_type == "google_service_account"
        || [
            "_iam_member",
            "_iam_binding",
            "_iam_policy",
            "_iam_custom_role",
        ]
        .iter()
        .any(|s| tf_type.ends_with(s))
}

/// The state at `path` without its IAM resources.
fn without_iam(path: &str) -> Value {
    let mut state = state_at(path);
    let before = resources(&mut state).len();
    resources(&mut state).retain(|r| !is_iam(r["type"].as_str().unwrap()));
    assert!(resources(&mut state).len() < before, "{path} has IAM");
    state
}

/// The `account` of every declaration that is not a set, a `Policy` or an `Account`, by name.
fn component_accounts(out: &str) -> BTreeMap<String, Option<String>> {
    out.lines()
        .filter_map(|l| l.strip_prefix("const "))
        .filter(|l| {
            ![": PermissionSet = ", ": Policy = ", ": Account = "]
                .iter()
                .any(|t| l.contains(t))
        })
        .filter(|l| l.contains(" = {"))
        .map(|l| {
            let name = l[..l.find(':').unwrap()].to_string();
            (name, fields(l).get("account").cloned())
        })
        .collect()
}

/// The names of the `Account` declarations of a generated file.
fn account_decls(out: &str) -> BTreeSet<String> {
    out.lines()
        .filter_map(|l| l.strip_prefix("const "))
        .filter_map(|l| l.split_once(": Account = ").map(|(n, _)| n.to_string()))
        .collect()
}

#[test]
fn a_component_has_the_same_account_with_or_without_iam() {
    // The account is read from the component's own ARN or project, so whether the state holds
    // a permission set does not change it.
    for path in [AWS, GCP, "prototype/terraform/qsecure.tfstate.json"] {
        let with_iam = import_of(&state_at(path));
        let without = import_of(&without_iam(path));
        assert!(!without.contains("terraform: \"aws_iam_"), "{without}");
        let (a, b) = (component_accounts(&with_iam), component_accounts(&without));
        let mut placed = 0;
        for (name, account) in &b {
            let Some(expected) = a.get(name) else {
                continue;
            };
            assert_eq!(account, expected, "{path}: {name}\n{without}");
            if let Some(account) = account {
                placed += 1;
                assert!(account_decls(&without).contains(account), "{without}");
            }
        }
        assert!(placed > 0, "{path}: no component placed\n{without}");
    }
}

#[test]
fn an_external_account_of_a_state_without_iam_lives_in_its_account() {
    // S3b's external component for the partner account is that account: its `Account` is known
    // from the queue policy alone, and it runs as the set that policy gives it
    // (docs/data-policies.md, Decision 4).
    let out = import_of(&without_iam("prototype/terraform/qsecure.tfstate.json"));
    let line = decl(&out, "Account444455556666");
    assert!(line.contains("account: AwsAccount444455556666"), "{out}");
    assert!(
        line.contains("runsAs: [IdentityAccount444455556666]"),
        "{out}"
    );
    assert!(
        decl(&out, "AwsAccount444455556666").contains(": Account = { label: \"444455556666\""),
        "{out}"
    );
}

#[test]
fn a_component_whose_own_resource_names_no_account_has_none() {
    // The account comes from the component's own ARN or project, never from a sibling: with the
    // instance's ARN, or its project and self link, gone, the instance has no account though the
    // function or the topic beside it has one. No note, as with IAM.
    let mut aws = without_iam(AWS);
    values(&mut aws, "aws_instance.app")
        .as_object_mut()
        .unwrap()
        .remove("arn");
    let out = import_of(&aws);
    assert!(!decl(&out, "InstanceApp").contains("account:"), "{out}");
    assert!(
        decl(&out, "LambdaFunctionWorker").contains("account: AwsAccount111111111111"),
        "{out}"
    );
    let mut gcp = without_iam(GCP);
    let instance = values(&mut gcp, "google_compute_instance.app")
        .as_object_mut()
        .unwrap();
    // Its self link names the project too.
    instance.remove("project");
    instance.remove("self_link");
    let out = import_of(&gcp);
    assert!(!decl(&out, "InstanceApp").contains("account:"), "{out}");
    assert!(
        out.lines()
            .any(|l| l.contains("account: GcpProjectPatternsSynthetic")),
        "{out}"
    );
    assert_eq!(notes(&out), notes(&import_of(&without_iam(GCP))));
}

#[test]
fn a_role_of_another_account_that_may_be_granted_a_policy_still_sends() {
    // It may put a policy on itself: AWS lets it write one that allows the send without the
    // deny, so the deny's document does not bind the queue's statement. The granted `any("*")`
    // stays in its own account, so the statement must stay in the set's own allow. With a queue
    // of its account in the state, no `IdentityAccount222222222222` stands in for it.
    let put = || allow("iam:PutRolePolicy", "arn:aws:iam::222222222222:role/other");
    for there in [false, true] {
        let out = other_account_role_in(
            &[(
                "own",
                json!([
                    allow("sqs:SendMessage", "*"),
                    deny(json!(SQS_WRITE), JOBS),
                    put()
                ]),
            )],
            there,
        );
        assert_eq!(verdict(&out, OTHER_SENDS), "unmet", "there: {there}\n{out}");
        // With no allow of the send yet, the put still gives it one.
        let out = other_account_role_in(&[("own", json!([put()]))], there);
        assert_eq!(verdict(&out, OTHER_SENDS), "unmet", "there: {there}\n{out}");
    }
    // The control: nothing may grant it, and the deny holds.
    let out = other_account_role_in(
        &[(
            "own",
            json!([allow("sqs:SendMessage", "*"), deny(json!(SQS_WRITE), JOBS)]),
        )],
        true,
    );
    assert_eq!(verdict(&out, OTHER_SENDS), "met", "{out}");
}

// ---- the account of every component (account scope, Q1) ------------------------------------

const AURORA_REDIS: &str = "prototype/terraform/patterns/aws-ecs-aurora-redis/state.json";
const EDGE: &str = "prototype/terraform/edge.tfstate.json";

fn account_of_decl(out: &str, name: &str) -> Option<String> {
    fields(decl(out, name)).get("account").cloned()
}

#[test]
fn every_component_whose_own_resource_names_its_account_carries_it() {
    // An internet gateway, a load balancer and an Aurora instance by their ARN; the nodes of a
    // replication group, which no resource of their own backs, by the group's ARN.
    let out = import_of(&state_at(AURORA_REDIS));
    let here = Some("AwsAccount111111111111".to_string());
    for name in [
        "InternetGatewayIgw",
        "LbApp",
        "RdsClusterInstanceMainReader",
        "RdsClusterInstanceMainWriter",
        "ElasticacheReplicationGroupMainNode1",
        "ElasticacheReplicationGroupMainNode2",
    ] {
        assert_eq!(account_of_decl(&out, name), here, "{name}\n{out}");
    }
    // A NAT gateway's resource names no account (no ARN, no owner): none is invented.
    assert_eq!(account_of_decl(&out, "NatGatewayNatA"), None, "{out}");
    // GCP: a Cloud NAT and the forwarding rules by their `project`, and the primary and the
    // standby of a Cloud SQL instance by the instance's.
    let out = import_of(&state_at(EDGE));
    let shop = Some("GcpProjectShopSynthetic".to_string());
    for name in [
        "RouterNatNat",
        "GlobalForwardingRuleApp",
        "ForwardingRuleBatch",
        "SqlDatabaseInstanceOrdersPrimary",
        "SqlDatabaseInstanceOrdersStandby",
    ] {
        assert_eq!(account_of_decl(&out, name), shop, "{name}\n{out}");
    }
    // A Cloudflare zone lives in a Cloudflare account, which is no AWS account or GCP project.
    assert_eq!(account_of_decl(&out, "CfZoneShop"), None, "{out}");
}

#[test]
fn no_account_is_declared_that_nothing_lives_in() {
    // Before, the Aurora cluster and the replication group (roles, which carry no account) made
    // `AwsAccount111111111111` while no component of the state carried it.
    for path in [AURORA_REDIS, EDGE] {
        let out = import_of(&state_at(path));
        for account in account_decls(&out) {
            let used = out
                .lines()
                .filter(|l| !l.starts_with(&format!("const {account}:")))
                .any(|l| {
                    l.contains(&format!("account: {account}"))
                        || l.contains(&format!("partOf: {account}"))
                });
            assert!(used, "{path}: nothing lives in {account}\n{out}");
        }
    }
}

#[test]
fn an_aws_component_with_no_arn_lives_in_its_owner_and_a_disagreement_gives_none() {
    let gateway = |arn: Option<&str>, owner: Option<&str>| {
        let mut state = state_at(AURORA_REDIS);
        let v = values(&mut state, "aws_internet_gateway.igw");
        v["arn"] = json!(arn);
        v["owner_id"] = json!(owner);
        account_of_decl(&import_of(&state), "InternetGatewayIgw")
    };
    // `owner_id`: "The ID of the AWS account that owns the internet gateway".
    assert_eq!(
        gateway(None, Some("222222222222")),
        Some("AwsAccount222222222222".to_string())
    );
    // Both, and they agree: that account.
    assert_eq!(
        gateway(
            Some("arn:aws:ec2:ap-northeast-1:222222222222:internet-gateway/igw-1"),
            Some("222222222222")
        ),
        Some("AwsAccount222222222222".to_string())
    );
    // They disagree: the import cannot tell, and no account leaves it in every scope.
    assert_eq!(
        gateway(
            Some("arn:aws:ec2:ap-northeast-1:111111111111:internet-gateway/igw-1"),
            Some("222222222222")
        ),
        None
    );
    assert_eq!(gateway(None, None), None);
}

#[test]
fn a_gcp_component_with_no_project_lives_in_the_project_of_its_self_link() {
    let mut state = state_at(EDGE);
    values(&mut state, "google_compute_forwarding_rule.batch")
        .as_object_mut()
        .unwrap()
        .remove("project");
    let out = import_of(&state);
    assert_eq!(
        account_of_decl(&out, "ForwardingRuleBatch"),
        Some("GcpProjectShopSynthetic".to_string()),
        "{out}"
    );
    // A `project` and a self link that disagree give none.
    let mut state = state_at(EDGE);
    values(&mut state, "google_compute_forwarding_rule.batch")["project"] = json!("elsewhere");
    let out = import_of(&state);
    assert_eq!(account_of_decl(&out, "ForwardingRuleBatch"), None, "{out}");
}

// ---- a cross-account name needs both sides (account scope, Q2) -----------------------------

/// The AWS pattern with a role `other` of account 222222222222 whose inline policy is `own`, and
/// the queue's policy set to `queue`: no policy for `[]` (`""`, as an applied state writes it),
/// not in the state for `null`; its import.
fn other_role_with_queue_policy(own: Value, queue: Value) -> String {
    let mut state = state_at(AWS);
    add_resource(
        &mut state,
        "aws_iam_role.other",
        json!({"arn": "arn:aws:iam::222222222222:role/other", "id": "other", "name": "other",
               "assume_role_policy": doc(json!([])),
               "inline_policy": [{"name": "own", "policy": doc(own)}]}),
    );
    values(&mut state, "aws_sqs_queue.jobs")["policy"] = match &queue {
        Value::Null => Value::Null,
        Value::Array(a) if a.is_empty() => json!(""),
        _ => json!(doc(queue)),
    };
    import_of(&state)
}

fn queue_allows(principal: Value, action: &str) -> Value {
    json!({"Effect": "Allow", "Principal": principal, "Action": action, "Resource": JOBS})
}

#[test]
fn a_role_of_another_account_sends_only_where_the_queue_admits_it() {
    // AWS: "The request is allowed only if both evaluations return a decision of Allow." The
    // role's own allow is one side; the queue's policy is the other.
    let send = || json!([allow("sqs:SendMessage", JOBS)]);
    let out = other_role_with_queue_policy(send(), json!([]));
    assert!(
        !set_of(&out, "IamRoleOther")
            .allow
            .contains("write(SqsQueueJobs)"),
        "{out}"
    );
    assert_eq!(verdict(&out, OTHER_SENDS), "met", "{out}");
    // The queue names another role of that account: still not.
    let out = other_role_with_queue_policy(
        send(),
        json!([queue_allows(
            json!({"AWS": "arn:aws:iam::222222222222:role/elsewhere"}),
            "sqs:SendMessage"
        )]),
    );
    assert_eq!(verdict(&out, OTHER_SENDS), "met", "{out}");
    // The queue names the role's account, by its root or by its id: the account's
    // administrators delegate to the role, whose own allow is the other side.
    for principal in [
        json!({"AWS": "arn:aws:iam::222222222222:root"}),
        json!({"AWS": "222222222222"}),
    ] {
        let out = other_role_with_queue_policy(
            send(),
            json!([queue_allows(principal.clone(), "sqs:SendMessage")]),
        );
        assert!(
            set_of(&out, "IamRoleOther")
                .allow
                .contains("write(SqsQueueJobs)"),
            "{principal}\n{out}"
        );
        assert_eq!(verdict(&out, OTHER_SENDS), "unmet", "{principal}\n{out}");
    }
    // The queue names the role itself: as before.
    let out = other_role_with_queue_policy(
        send(),
        json!([queue_allows(
            json!({"AWS": "arn:aws:iam::222222222222:role/other"}),
            "sqs:SendMessage"
        )]),
    );
    assert_eq!(verdict(&out, OTHER_SENDS), "unmet", "{out}");
    // Anyone may send: the role may too.
    let out =
        other_role_with_queue_policy(send(), json!([queue_allows(json!("*"), "sqs:SendMessage")]));
    assert!(
        set_of(&out, "IamRoleOther")
            .allow
            .contains("write(SqsQueueJobs)"),
        "{out}"
    );
}

#[test]
fn both_sides_must_allow_the_same_action() {
    // The role may send and the queue lets its account rewrite the queue's attributes: each is
    // a `write`, but no one action is allowed on both sides, so AWS refuses both requests.
    let out = other_role_with_queue_policy(
        json!([allow("sqs:SendMessage", JOBS)]),
        json!([queue_allows(
            json!({"AWS": "arn:aws:iam::222222222222:root"}),
            "sqs:SetQueueAttributes"
        )]),
    );
    assert_eq!(verdict(&out, OTHER_SENDS), "met", "{out}");
}

#[test]
fn the_queue_s_condition_binds_the_role_of_another_account() {
    // The queue admits the account only from the VPC: the role's send carries that condition.
    let out = other_role_with_queue_policy(
        json!([allow("sqs:SendMessage", JOBS)]),
        json!([with(
            queue_allows(
                json!({"AWS": "arn:aws:iam::222222222222:root"}),
                "sqs:SendMessage"
            ),
            "Condition",
            json!({"StringEquals": {"aws:SourceVpc": VPC_ID}})
        )]),
    );
    let allow = set_of(&out, "IamRoleOther").allow;
    assert!(allow.contains("write(SqsQueueJobs).from(VpcMain)"), "{out}");
    assert!(!allow.contains("write(SqsQueueJobs)"), "{out}");
}

#[test]
fn a_service_with_no_resource_policy_gives_another_account_nothing() {
    // EC2, Systems Manager's commands on an instance and RDS have no resource-based policy that
    // could name the role (IAM, AWS services that work with IAM), so the other account's side
    // never allows. A function's resource policy is not in the state: for the actions a
    // function's policy may grant, the import cannot tell, and reads it as allowing, with a
    // note. `UpdateFunctionConfiguration` and `AddPermission` are not among them.
    let out = other_role_with_queue_policy(
        json!([
            allow("ec2:TerminateInstances", INSTANCE),
            allow("ssm:SendCommand", INSTANCE),
            allow(
                "rds:DeleteDBInstance",
                "arn:aws:rds:ap-northeast-1:111111111111:db:orders"
            ),
            allow("lambda:DeleteFunction", WORKER_FN),
            allow("lambda:UpdateFunctionConfiguration", WORKER_FN),
            allow("lambda:AddPermission", WORKER_FN)
        ]),
        json!([]),
    );
    let allow = set_of(&out, "IamRoleOther").allow;
    for gone in [
        "delete(InstanceApp)",
        "write(InstanceApp)",
        "delete(DbInstanceOrders)",
        "write(LambdaFunctionWorker)",
    ] {
        assert!(!allow.contains(gone), "{gone}\n{out}");
    }
    assert!(allow.contains("delete(LambdaFunctionWorker)"), "{out}");
    assert!(
        has_note(
            &out,
            "the resource policy of aws_lambda_function.worker is not in the state"
        ),
        "{out}"
    );
    assert!(
        has_note(
            &out,
            "ec2:TerminateInstances on aws_instance.app of another account"
        ),
        "{out}"
    );
}

/// The instance, its profile and its role: an instance runs as no role of another account.
fn move_app_to_another_account(state: &mut Value) {
    for (address, arn) in [
        ("aws_iam_role.app", "arn:aws:iam::222222222222:role/app"),
        (
            "aws_iam_instance_profile.app",
            "arn:aws:iam::222222222222:instance-profile/app",
        ),
        (
            "aws_instance.app",
            "arn:aws:ec2:ap-northeast-1:222222222222:instance/i-00000000000000001",
        ),
    ] {
        values(state, address)["arn"] = json!(arn);
    }
}

#[test]
fn an_instance_whose_role_lives_in_another_account_sends_only_where_the_queue_admits_it() {
    // S3b reads the same two sides: `app` moved to account 222222222222 may send by its role's own
    // policy, but the queue names neither the role nor its account.
    let mut state = state_at(AWS);
    move_app_to_another_account(&mut state);
    values(&mut state, "aws_sqs_queue.jobs")["policy"] = json!("");
    let out = import_of(&state);
    assert!(
        !fields(decl(&out, "SqsQueueJobs"))
            .get("senders")
            .is_some_and(|s| s.contains("InstanceApp")),
        "{out}"
    );
    // The queue names that account: the instance sends again.
    values(&mut state, "aws_sqs_queue.jobs")["policy"] = json!(doc(json!([queue_allows(
        json!({"AWS": "arn:aws:iam::222222222222:root"}),
        "sqs:SendMessage"
    )])));
    let out = import_of(&state);
    assert!(
        fields(decl(&out, "SqsQueueJobs"))
            .get("senders")
            .is_some_and(|s| s.contains("InstanceApp")),
        "{out}"
    );
}

#[test]
fn a_queue_whose_policy_is_not_in_the_state_is_read_as_admitting_another_account() {
    // A null `policy` and no policy resource: the state does not say what the queue's side
    // allows (a plan writes null for a value known only after apply). Toward reachable, the
    // role's own allow stands, with a note; `""` is a queue with no policy, and gives nothing.
    let send = || json!([allow("sqs:SendMessage", JOBS)]);
    let out = other_role_with_queue_policy(send(), Value::Null);
    assert!(
        set_of(&out, "IamRoleOther")
            .allow
            .contains("write(SqsQueueJobs)"),
        "{out}"
    );
    assert_eq!(verdict(&out, OTHER_SENDS), "unmet", "{out}");
    assert!(
        notes(&out).contains(
            &"// note: aws_iam_role.other (own): the resource policy of aws_sqs_queue.jobs is not \
              in the state; sqs:SendMessage from another account is read as allowed by it"
        ),
        "{out}"
    );
    // A policy that is not JSON is not read either: the same.
    let mut state = state_at(AWS);
    add_resource(
        &mut state,
        "aws_iam_role.other",
        json!({"arn": "arn:aws:iam::222222222222:role/other", "id": "other", "name": "other",
               "assume_role_policy": doc(json!([])),
               "inline_policy": [{"name": "own", "policy": doc(send())}]}),
    );
    values(&mut state, "aws_sqs_queue.jobs")["policy"] = json!("{not json");
    let out = import_of(&state);
    assert_eq!(verdict(&out, OTHER_SENDS), "unmet", "{out}");
    // S3b: the instance of another account sends to such a queue.
    let mut state = state_at(AWS);
    move_app_to_another_account(&mut state);
    values(&mut state, "aws_sqs_queue.jobs")["policy"] = Value::Null;
    let out = import_of(&state);
    assert!(
        fields(decl(&out, "SqsQueueJobs"))
            .get("senders")
            .is_some_and(|s| s.contains("InstanceApp")),
        "{out}"
    );
}

#[test]
fn an_unread_condition_of_the_queue_s_side_gets_a_note_and_the_send_stands() {
    let out = other_role_with_queue_policy(
        json!([allow("sqs:SendMessage", JOBS)]),
        json!([with(
            queue_allows(
                json!({"AWS": "arn:aws:iam::222222222222:root"}),
                "sqs:SendMessage"
            ),
            "Condition",
            json!({"DateGreaterThan": {"aws:CurrentTime": "2026-01-01T00:00:00Z"}})
        )]),
    );
    assert!(
        set_of(&out, "IamRoleOther")
            .allow
            .contains("write(SqsQueueJobs)"),
        "{out}"
    );
    let unread = notes(&out)
        .into_iter()
        .filter(|n| n.contains("aws:currenttime"))
        .count();
    assert_eq!(unread, 1, "{out}");
}

// ---- the rows of P51a on an instance (docs/compute-roles.md, Decision 4) ---------------------

const BATCH_WRITES: &str = r#"cannot(IamRoleBatch, "write", InstanceApp)"#;
const WINDOW: &str = "arn:aws:ssm:ap-northeast-1:111111111111:maintenancewindow/mw-1";
const SESSION: &str = "arn:aws:ssm:*:*:session/*";
/// The actions that gave `write` on an instance before P51a.
const OLD_WRITES: [&str; 7] = [
    "ssm:SendCommand",
    "ssm:StartSession",
    "ssm:CreateAssociation",
    "ssm:UpdateAssociation",
    "ec2-instance-connect:SendSSHPublicKey",
    "ec2-instance-connect:SendSerialConsoleSSHPublicKey",
    "ec2:ModifyInstanceAttribute",
];
const NEW_WRITES: [&str; 5] = [
    "ec2:CreateReplaceRootVolumeTask",
    "ssm:CreateAssociationBatch",
    "ssm:RegisterTaskWithMaintenanceWindow",
    "ssm:UpdateMaintenanceWindowTask",
    "ssm:ResumeSession",
];

fn all_writes() -> Vec<&'static str> {
    OLD_WRITES.into_iter().chain(NEW_WRITES).collect()
}

fn batch_may(statements: Value) -> String {
    let mut state = state_at(AWS);
    role_policy(&mut state, "batch", statements);
    import_of(&state)
}

#[test]
fn a_new_root_volume_and_a_batch_of_associations_write_the_instance_they_name() {
    for action in [
        "ec2:CreateReplaceRootVolumeTask",
        "ssm:CreateAssociationBatch",
    ] {
        let out = batch_may(json!([allow(action, INSTANCE)]));
        assert_eq!(verdict(&out, BATCH_WRITES), "unmet", "{action}\n{out}");
        let other = INSTANCE.replace("0001", "0002");
        let out = batch_may(json!([allow(action, other)]));
        assert_eq!(verdict(&out, BATCH_WRITES), "met", "{action}\n{out}");
    }
}

#[test]
fn a_maintenance_window_or_a_session_may_be_of_any_instance_of_its_account_and_region() {
    // The resource of the three actions is a window, a task of one or a session (the Service
    // Authorization Reference), and none names the instance.
    for (action, resource) in [
        ("ssm:RegisterTaskWithMaintenanceWindow", WINDOW),
        ("ssm:UpdateMaintenanceWindowTask", WINDOW),
        (
            "ssm:UpdateMaintenanceWindowTask",
            "arn:aws:ssm:ap-northeast-1:111111111111:windowtask/*",
        ),
        ("ssm:ResumeSession", SESSION),
    ] {
        let out = batch_may(json!([allow(action, resource)]));
        assert_eq!(verdict(&out, BATCH_WRITES), "unmet", "{action}\n{out}");
        assert!(
            has_note(
                &out,
                &format!("aws_iam_role.batch: {action} acts on a maintenance window or a session")
            ),
            "{out}"
        );
        assert!(!has_note(&out, &format!("batch: {action} on ")), "{out}");
        // An Allow on the instance's ARN allows no window and no session, and neither does one of
        // another Region or account.
        for elsewhere in [
            INSTANCE.to_string(),
            resource
                .replace(":*:*:", ":us-east-1:111111111111:")
                .replace("ap-northeast-1", "us-east-1"),
            resource
                .replace(":*:*:", ":ap-northeast-1:222222222222:")
                .replace("111111111111", "222222222222"),
        ] {
            let out = batch_may(json!([allow(action, elsewhere.clone())]));
            assert_eq!(
                verdict(&out, BATCH_WRITES),
                "met",
                "{action} on {elsewhere}\n{out}"
            );
        }
    }
    // Where the statement writes the instance by its name, the note would say nothing new.
    let out = batch_may(json!([allow("ssm:*", "*")]));
    assert_eq!(verdict(&out, BATCH_WRITES), "unmet", "{out}");
    assert!(!has_note(&out, "acts on a maintenance window"), "{out}");
    assert!(!has_note(&out, "act on a maintenance window"), "{out}");
}

#[test]
fn a_session_the_caller_started_itself_gives_nothing_that_starting_it_did_not() {
    // The page's own policy: the tag `session-id` holds the user ID of who started the session.
    let own = |key: &str, value: &str| {
        batch_may(json!([with(
            allow(["ssm:TerminateSession", "ssm:ResumeSession"], SESSION),
            "Condition",
            json!({"StringEquals": {key: value}})
        )]))
    };
    let tag = "ssm:resourceTag/aws:ssmmessages:session-id";
    let out = own(tag, "${aws:userid}");
    assert_eq!(verdict(&out, BATCH_WRITES), "met", "{out}");
    assert!(
        has_note(&out, "only on the sessions the caller started"),
        "{out}"
    );
    // The sessions of somebody else, and a condition that is not read.
    for (key, value) in [
        (tag, "AIDAJQABLZS4A3QDU576Q"),
        ("ssm:resourceTag/aws:ssmmessages:target-id", "i-1"),
    ] {
        let out = own(key, value);
        assert_eq!(verdict(&out, BATCH_WRITES), "unmet", "{key}\n{out}");
        assert!(has_note(&out, "is not read"), "{out}");
    }
}

#[test]
fn a_deny_covers_the_write_of_an_instance_only_with_every_way_to_it() {
    // An SCP, a permissions boundary and the role's own policy, each with a Deny of the group
    // before P51a, of the whole group, and of the whole group on the instance's ARN, which binds
    // no maintenance window and no session.
    let everything = || allow(["ssm:*", "ec2:*", "ec2-instance-connect:*"], "*");
    let cases = [
        (json!(OLD_WRITES), "*", "unmet"),
        (json!(all_writes()), "*", "met"),
        (
            json!(["ssm:*", "ec2:*", "ec2-instance-connect:*"]),
            "*",
            "met",
        ),
        (json!(all_writes()), INSTANCE, "unmet"),
    ];
    for (actions, resource, want) in cases {
        let denied = || deny(actions.clone(), resource);
        let mut by_scp = in_organization(Some(&[MEMBER]));
        role_policy(&mut by_scp, "batch", json!([everything()]));
        scp(&mut by_scp, "guard", json!([denied()]), ROOT);
        let mut by_boundary = state_at(AWS);
        role_policy(&mut by_boundary, "batch", json!([everything()]));
        add_resource(
            &mut by_boundary,
            "aws_iam_policy.fence",
            json!({"arn": "arn:aws:iam::111111111111:policy/fence", "name": "fence",
                   "policy": doc(json!([allow("*", "*"), denied()]))}),
        );
        values(&mut by_boundary, "aws_iam_role.batch")["permissions_boundary"] =
            json!("arn:aws:iam::111111111111:policy/fence");
        let mut by_policy = state_at(AWS);
        role_policy(&mut by_policy, "batch", json!([everything(), denied()]));
        for (how, state) in [
            ("scp", by_scp),
            ("boundary", by_boundary),
            ("policy", by_policy),
        ] {
            let out = import_of(&state);
            assert_eq!(
                verdict(&out, BATCH_WRITES),
                want,
                "{how}: {actions} on {resource}\n{out}"
            );
            if want == "unmet" {
                assert!(
                    has_note(&out, "a Deny denies no write on aws_instance.app: "),
                    "{how}\n{out}"
                );
            }
        }
    }
}
