//! IAM in `infracle import terraform` and `infracle drift` (docs/iam-import.md, P45): the
//! permission sets and `runsAs` the import writes from AWS IAM and GCP grants, on the two P45
//! patterns and on edits of them. Sets are compared as `compare.py` of the P45 checks compares
//! them: statements as sets, one per target, whatever their order.

mod common;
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
    run.stdout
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

/// A permission set of a generated file, as compared.
#[derive(Debug, PartialEq, Eq)]
struct Set {
    label: String,
    terraform: Option<String>,
    allow: BTreeSet<String>,
    deny: BTreeSet<String>,
    /// `None`: left out.
    trusts: Option<BTreeSet<String>>,
}

fn sets(out: &str) -> BTreeMap<String, Set> {
    let mut found = BTreeMap::new();
    for line in out.lines() {
        let Some(rest) = line.strip_prefix("const ") else {
            continue;
        };
        let Some((name, _)) = rest.split_once(": PermissionSet = ") else {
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
            },
        );
    }
    found
}

fn set_of(out: &str, name: &str) -> Set {
    sets(out)
        .remove(name)
        .unwrap_or_else(|| panic!("no permission set {name} in\n{out}"))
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
    let rows: [(&str, &str, &[&str]); 12] = [
        ("ssm:SendCommand", INSTANCE, &["write(InstanceApp)"]),
        ("ec2:TerminateInstances", INSTANCE, &["delete(InstanceApp)"]),
        (
            "lambda:DeleteFunction",
            WORKER_FN,
            &["delete(LambdaFunctionWorker)"],
        ),
        ("lambda:InvokeFunction", WORKER_FN, &[]),
        ("sqs:PurgeQueue", JOBS, &["delete(SqsQueueJobs)"]),
        (
            "sqs:SetQueueAttributes",
            JOBS,
            &[
                "read(SqsQueueJobs)",
                "write(SqsQueueJobs)",
                "delete(SqsQueueJobs)",
            ],
        ),
        (
            "sqs:*",
            "*",
            &[
                "read(SqsQueueJobs)",
                "write(SqsQueueJobs)",
                "delete(SqsQueueJobs)",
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
    assert_eq!(batch.allow, set_text(&["any(\"*\")"]));
    assert_eq!(
        batch.deny,
        set_text(&[
            "read(SqsQueueJobs)",
            "write(SqsQueueJobs)",
            "delete(SqsQueueJobs)"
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
    let base = import_of(&state_at(AWS));
    assert_eq!(
        set_of(&base, "IamRoleInsights").allow,
        set_text(&["any(\"*\")"])
    );
    assert!(
        has_note(&base, "CloudWatchLambdaInsightsExecutionRolePolicy"),
        "{base}"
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
            "assume(\"*\")"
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
    assert_eq!(batch.allow, set_text(&["write(SqsQueueJobs)"]));
    assert_eq!(batch.deny, BTreeSet::new());
    assert!(has_note(&out, "NotResource"), "{out}");
}

#[test]
fn a_permissions_boundary_is_not_read_and_leaves_a_note() {
    let mut state = state_at(AWS);
    values(&mut state, "aws_iam_role.batch")["permissions_boundary"] =
        json!("arn:aws:iam::111111111111:policy/boundary");
    let out = import_of(&state);
    assert_eq!(
        set_of(&out, "IamRoleBatch").allow,
        set_text(&["grant(IamRoleBatch)"])
    );
    assert!(
        has_note(&out, "aws_iam_role.batch: the permissions boundary"),
        "{out}"
    );
}

// ---- conditions -----------------------------------------------------------------------------

#[test]
fn source_vpc_is_from_and_its_negation_not_from() {
    let out = import_of(&state_at(AWS));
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

#[test]
fn source_ip_is_read_only_for_a_network_of_that_cidr_and_passed_to_service_never() {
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
fn a_same_account_trust_writes_trusts_and_assume_on_the_trusted() {
    let out = import_of(&state_at(AWS));
    assert_eq!(
        set_of(&out, "IamRoleDeployer").trusts,
        Some(set_text(&["IamRoleApp", "IamRoleWorker", "IamUserCi"]))
    );
    assert!(set_of(&out, "IamRoleWorker")
        .allow
        .contains("assume(IamRoleDeployer)"));
    // A service in the trust adds nothing to `trusts`.
    assert_eq!(set_of(&out, "IamRoleApp").trusts, Some(BTreeSet::new()));
    assert!(has_note(&out, "sts:externalid"), "{out}");
}

#[test]
fn the_account_root_and_anyone_leave_trusts_out() {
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
    let batch = set_of(&out, "IamRoleBatch");
    assert_eq!(batch.trusts, None);
    assert!(set_of(&out, "IamRoleApp")
        .allow
        .contains("assume(IamRoleBatch)"));
    assert_eq!(set_of(&out, "IamRoleReports").trusts, None);
    let anyone = set_of(&out, "IdentityAnyone");
    assert_eq!(anyone.label, "*");
    assert_eq!(anyone.allow, set_text(&["assume(IamRoleReports)"]));
    assert_eq!(anyone.trusts, Some(BTreeSet::new()));
    assert_eq!(anyone.terraform, None);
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
    assert_eq!(id.trusts, Some(BTreeSet::new()));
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

#[test]
fn removing_a_role_from_a_trust_is_two_mismatches() {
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
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found.iter().all(|(c, _)| c == "DriftMismatch"));
    assert!(found.iter().any(|(_, m)| m.starts_with("`IamRoleDeployer` differs") && m.contains("trusts: model")), "{found:?}");
    assert!(
        found
            .iter()
            .any(|(_, m)| m.starts_with("`IamRoleWorker` differs") && m.contains("allow: model")),
        "{found:?}"
    );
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
