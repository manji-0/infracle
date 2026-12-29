//! The marks that the import writes on what a state does not prove, and what `drift` says of them
//! (docs/permission-questions.md, Decisions 2 and 11). Each state holds one thing that is not proven, beside one that
//! is: a widening without its mark becomes a false `met` of `can`.

mod common;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";
const R: &str = "ap-northeast-1";
const P: &str = "shop-prod";
const DB: &str = "DbInstanceOrders";
const SQL: &str = "SqlDatabaseInstanceOrders";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    let v = values.as_object_mut().unwrap();
    v.entry("id").or_insert(json!(name));
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name, "schema_version": 0, "values": values})
}

fn with(mut r: Value, more: Value) -> Value {
    for (k, v) in more.as_object().unwrap() {
        r["values"][k] = v.clone();
    }
    r
}

fn arn(service: &str, rest: &str) -> String {
    format!("arn:aws:{service}:{R}:{A}:{rest}")
}

fn doc(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn allow(action: &str, on: &str) -> Value {
    json!({"Effect": "Allow", "Action": action, "Resource": on})
}

fn deny(action: &str, on: &str) -> Value {
    json!({"Effect": "Deny", "Action": action, "Resource": on})
}

fn when(mut statement: Value) -> Value {
    statement["Condition"] = json!({"Bool": {"aws:MultiFactorAuthPresent": "true"}});
    statement
}

/// The role `atk` as a refresh writes it, with one policy.
fn atk(statements: Value) -> Vec<Value> {
    role("atk", statements, json!({"Service": "ec2.amazonaws.com"}))
}

fn role(name: &str, statements: Value, trusts: Value) -> Vec<Value> {
    let trust = json!([{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": trusts}]);
    let policy = doc(statements);
    vec![
        res(
            &format!("aws_iam_role.{name}"),
            json!({"name": name, "arn": format!("arn:aws:iam::{A}:role/{name}"), "assume_role_policy": doc(trust),
                   "permissions_boundary": "", "managed_policy_arns": [],
                   "inline_policy": [{"name": "p", "policy": policy}]}),
        ),
        res(
            &format!("aws_iam_role_policy.{name}"),
            json!({"name": "p", "role": name, "policy": policy}),
        ),
    ]
}

fn db() -> Value {
    res(
        "aws_db_instance.orders",
        json!({"identifier": "orders", "arn": arn("rds", "db:orders"), "engine": "postgres", "region": R,
               "availability_zone": format!("{R}a"), "multi_az": false, "kms_key_id": "", "master_user_secret": []}),
    )
}

fn queue(policy: &str) -> Value {
    let url = format!("https://sqs.{R}.amazonaws.com/{A}/jobs");
    res(
        "aws_sqs_queue.jobs",
        json!({"id": url, "url": url, "name": "jobs", "arn": arn("sqs", "jobs"), "region": R, "policy": policy}),
    )
}

fn secret() -> Value {
    let id = arn("secretsmanager", "secret:login-AbCdEf");
    res(
        "aws_secretsmanager_secret.login",
        json!({"id": id, "arn": id, "name": "login", "region": R, "policy": "", "kms_key_id": "", "replica": []}),
    )
}

fn key(statements: Value) -> Value {
    res(
        "aws_kms_key.main",
        json!({"id": "k-1", "key_id": "k-1", "arn": arn("kms", "key/k-1"), "region": R, "multi_region": false,
               "key_usage": "ENCRYPT_DECRYPT", "is_enabled": true, "policy": doc(statements)}),
    )
}

fn everything_to_the_account() -> Value {
    json!({"Effect": "Allow", "Principal": {"AWS": format!("arn:aws:iam::{A}:root")}, "Action": "kms:*", "Resource": "*"})
}

fn function() -> Value {
    res(
        "aws_lambda_function.worker",
        json!({"function_name": "worker", "arn": arn("lambda", "function:worker"), "region": R, "runtime": "python3.13",
               "role": format!("arn:aws:iam::{A}:role/atk"), "environment": [], "vpc_config": []}),
    )
}

fn sql() -> Value {
    res(
        "google_sql_database_instance.orders",
        json!({"name": "orders", "project": P, "region": "asia-northeast1", "database_version": "POSTGRES_16",
               "replica_names": [], "settings": [{"availability_type": "ZONAL", "ip_configuration": []}]}),
    )
}

fn account(more: Value) -> Value {
    let email = format!("atk@{P}.iam.gserviceaccount.com");
    let id = format!("projects/{P}/serviceAccounts/{email}");
    let one = res(
        "google_service_account.atk",
        json!({"id": id, "name": id, "account_id": "atk", "email": email, "project": P, "disabled": false,
               "member": format!("serviceAccount:{email}")}),
    );
    with(one, more)
}

fn member(role: &str, more: Value) -> Value {
    let one = res(
        "google_project_iam_member.atk",
        json!({"project": P, "role": role, "condition": [], "member": format!("serviceAccount:atk@{P}.iam.gserviceaccount.com")}),
    );
    with(one, more)
}

fn denied(rule: Value) -> Value {
    let parent = format!("cloudresourcemanager.googleapis.com%2Fprojects%2F{P}");
    let base = json!({"denied_principals": ["principalSet://goog/public:all"], "exception_principals": [],
                      "denied_permissions": ["cloudsql.googleapis.com/instances.delete"], "exception_permissions": [],
                      "denial_condition": []});
    let mut all = base;
    for (k, v) in rule.as_object().unwrap() {
        all[k] = v.clone();
    }
    res(
        "google_iam_deny_policy.d",
        json!({"id": format!("{parent}/d"), "name": "d", "parent": parent, "rules": [{"deny_rule": [all]}]}),
    )
}

const ADMIN: &str = "roles/cloudsql.admin";

/// A directory with the state, and the import of it.
struct Import {
    dir: tempfile::TempDir,
    state: String,
    text: String,
}

fn state(resources: &[Value]) -> String {
    json!({"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module": {"resources": resources}}})
        .to_string()
}

fn import_with(resources: &[Value], guardrails: Option<&[Value]>) -> Import {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).display().to_string();
    std::fs::write(path("state.json"), state(resources)).unwrap();
    let mut args = vec![
        "import".to_string(),
        "terraform".to_string(),
        path("state.json"),
    ];
    if let Some(g) = guardrails {
        std::fs::write(path("org.json"), state(g)).unwrap();
        args.extend(["--guardrails".to_string(), path("org.json")]);
    }
    let r = infracle(&args.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(r.code, 0, "{}", r.stderr);
    std::fs::write(path("generated.infra"), &r.stdout).unwrap();
    let checked = infracle(&["check", &path("generated.infra")]);
    assert_eq!(checked.code, 0, "{}\n{}", checked.stdout, r.stdout);
    Import {
        state: path("state.json"),
        dir,
        text: r.stdout,
    }
}

fn import(resources: Vec<Value>) -> Import {
    import_with(&resources, None)
}

impl Import {
    /// The items of a field of a declaration, `None` where it has none.
    fn field(&self, name: &str, field: &str) -> Option<Vec<String>> {
        let start = format!("const {name}: ");
        let line = self.text.lines().find(|l| l.starts_with(&start));
        let line = line.unwrap_or_else(|| panic!("no {name} in\n{}", self.text));
        let (_, rest) = line.split_once(&format!(" {field}: ["))?;
        let (mut depth, mut items, mut one) = (0, Vec::new(), String::new());
        for c in rest.chars() {
            match c {
                ']' if depth == 0 => break,
                ',' if depth == 0 => items.push(std::mem::take(&mut one)),
                _ => {
                    depth += i32::from(c == '(') - i32::from(c == ')');
                    one.push(c);
                }
            }
        }
        items.push(one);
        Some(
            items
                .iter()
                .map(|i| i.trim().to_string())
                .filter(|i| !i.is_empty())
                .collect(),
        )
    }

    fn is(&self, name: &str, field: &str, items: &[&str]) {
        let got = self.field(name, field).unwrap_or_default();
        assert_eq!(got, items, "{name}.{field} of\n{}", self.text);
    }

    fn has(&self, name: &str, field: &str, item: &str) {
        let got = self.field(name, field).unwrap_or_default();
        assert!(
            got.iter().any(|i| i == item),
            "{item} is not in {name}.{field}, {got:?}, of\n{}",
            self.text
        );
    }

    fn declares(&self, name: &str) -> bool {
        self.text
            .lines()
            .any(|l| l.starts_with(&format!("const {name}: ")))
    }

    /// The exit code of `drift` and what it prints, for a model that extends the import, `edited`, by `rest`.
    fn drift(&self, edited: impl Fn(&str) -> String, rest: &str) -> (i32, String) {
        let path = |name: &str| self.dir.path().join(name).display().to_string();
        std::fs::write(path("base.infra"), edited(&self.text)).unwrap();
        let model = format!("extends \"./base.infra\"\n{rest}\n");
        std::fs::write(path("model.infra"), model).unwrap();
        let r = infracle(&["drift", &path("model.infra"), &self.state]);
        (r.code, r.stdout + &r.stderr)
    }
}

// ---- a right -------------------------------------------------------------------------------------

#[test]
fn an_allow_under_a_condition_is_marked() {
    let delete = || allow("rds:DeleteDBInstance", &arn("rds", "db:orders"));
    let sure = import([vec![db()], atk(json!([delete()]))].concat());
    sure.is("IamRoleAtk", "allow", &["delete(DbInstanceOrders)"]);
    let may = import([vec![db()], atk(json!([when(delete())]))].concat());
    may.is(
        "IamRoleAtk",
        "allow",
        &["delete(DbInstanceOrders).uncertain()"],
    );
    // One statement that proves it is enough, whatever the other says.
    for both in [
        json!([when(delete()), delete()]),
        json!([delete(), when(delete())]),
    ] {
        let both = import([vec![db()], atk(both)].concat());
        both.is("IamRoleAtk", "allow", &["delete(DbInstanceOrders)"]);
    }
}

/// The policy of a queue of one account, for a role of another and for anyone.
#[test]
fn an_open_policy_under_a_condition_is_marked() {
    let send = "sqs:SendMessage";
    let sends = |more: Value| {
        let mut st = json!({"Effect": "Allow", "Principal": "*", "Action": send, "Resource": arn("sqs", "jobs")});
        for (k, v) in more.as_object().unwrap() {
            st[k] = v.clone();
        }
        if st["Principal"].is_null() {
            st.as_object_mut().unwrap().remove("Principal");
        }
        let mut role = atk(json!([allow(send, "*")]));
        role[0]["values"]["arn"] = json!("arn:aws:iam::222222222222:role/atk");
        import([vec![queue(&doc(json!([st])))], role].concat())
    };
    let open = sends(json!({}));
    open.has("IamRoleAtk", "allow", "write(SqsQueueJobs)");
    open.has("IdentityAnyone", "allow", "write(SqsQueueJobs)");
    let some = sends(json!({"Condition": {"StringNotEquals": {"aws:PrincipalTag/team": "x"}}}));
    some.has("IamRoleAtk", "allow", "write(SqsQueueJobs).uncertain()");
    some.has("IdentityAnyone", "allow", "write(SqsQueueJobs).uncertain()");
    let spared = sends(
        json!({"Principal": null, "NotPrincipal": {"AWS": format!("arn:aws:iam::{A}:role/x")}}),
    );
    spared.has("IamRoleAtk", "allow", "write(SqsQueueJobs).uncertain()");
}

#[test]
fn a_policy_for_one_session_of_a_role_is_marked() {
    let lets = |who: String| {
        let st = json!({"Effect": "Allow", "Principal": {"AWS": who}, "Action": "sqs:SendMessage",
                        "Resource": arn("sqs", "jobs")});
        import([vec![queue(&doc(json!([st])))], atk(json!([]))].concat())
    };
    let all = lets(format!("arn:aws:iam::{A}:role/atk"));
    all.is("IamRoleAtk", "allow", &["write(SqsQueueJobs)"]);
    let one = lets(format!("arn:aws:sts::{A}:assumed-role/atk/me"));
    one.is("IamRoleAtk", "allow", &["write(SqsQueueJobs).uncertain()"]);
}

/// Who gets into a task has the secrets that are injected into it. A reference to one field gives a part of the
/// secret.
#[test]
fn what_is_injected_is_marked_where_it_is_a_part() {
    let task = |from: &str, more: Vec<Value>| {
        let container = json!([{"name": "c", "secrets": [{"name": "DB", "valueFrom": from}]}]);
        let task = res(
            "aws_ecs_task_definition.x",
            json!({"family": "x", "revision": 1, "region": R, "arn": arn("ecs", "task-definition/x:1"),
                   "container_definitions": container.to_string(), "requires_compatibilities": ["FARGATE"],
                   "task_role_arn": "", "proxy_configuration": [], "volume": []}),
        );
        let k = json!({"kms_key_id": arn("kms", "key/k-1")});
        import(
            [
                vec![
                    task,
                    with(secret(), k),
                    key(json!([everything_to_the_account()])),
                ],
                more,
            ]
            .concat(),
        )
    };
    let own = arn("secretsmanager", "secret:login-AbCdEf");
    let set = "EcsTaskDefinitionXEnvironment";
    let read = "read(SecretsmanagerSecretLogin)";
    task(&own, vec![]).is(set, "allow", &[read]);
    task(&format!("{own}:password::"), vec![]).is(set, "allow", &[&format!("{read}.uncertain()")]);
    // The password that RDS keeps under a key, which its reader needs: no key is in an environment.
    let password = json!([{"secret_arn": own, "kms_key_id": arn("kms", "key/k-1"), "secret_status": "active"}]);
    let kept = task(
        &own,
        vec![with(db(), json!({"master_user_secret": password}))],
    );
    kept.is(
        "SecretsmanagerSecretLogin",
        "encryptedWith",
        &["caller(KmsKeyMain)"],
    );
    kept.has(set, "allow", "read(KmsKeyMain).uncertain()");
}

/// Who makes a grant on a key says what it holds, and somebody has to make it.
#[test]
fn a_grantee_of_a_key_is_marked() {
    let grantee = "KmsKeyMainGrantee";
    let keys = |st: Value| vec![key(json!([everything_to_the_account(), st]))];
    let makes = atk(json!([allow("kms:CreateGrant", "*")]));
    let got = import([keys(everything_to_the_account()), makes].concat());
    got.is(
        "IamRoleAtk",
        "allow",
        &["assume(KmsKeyMainGrantee).uncertain()"],
    );
    got.is(grantee, "allow", &["read(KmsKeyMain).uncertain()"]);
    got.is(grantee, "trusts", &["uncertain(IamRoleAtk)"]);
    // A set of another account that the key lets in, and that may be given the right.
    let far = "222222222222";
    let lets = json!({"Effect": "Allow", "Principal": {"AWS": format!("arn:aws:iam::{far}:root")}, "Action": "kms:*", "Resource": "*"});
    let mut admin = role(
        "admin",
        json!([allow("iam:PutRolePolicy", "*")]),
        json!({"Service": "ec2.amazonaws.com"}),
    );
    admin[0]["values"]["arn"] = json!(format!("arn:aws:iam::{far}:role/admin"));
    let got = import([keys(lets), admin].concat());
    got.is(grantee, "trusts", &["uncertain(IamRoleAdmin)"]);
}

/// Somebody has to restore a copy of the database first, and somebody has to give a set a policy.
#[test]
fn what_somebody_has_to_do_first_is_marked() {
    let copies = import(
        [
            vec![db()],
            atk(json!([allow("rds-db:connect", "*"), allow("rds:*", "*")])),
        ]
        .concat(),
    );
    copies.has(
        "IamRoleAtk",
        "allow",
        "assume(DbInstanceOrdersCopy).uncertain()",
    );
    let far = "arn:aws:iam::222222222222:role/atk";
    let lets = doc(
        json!([{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::222222222222:root"},
                           "Action": "sqs:SendMessage", "Resource": arn("sqs", "jobs")}]),
    );
    let mut admin = role(
        "admin",
        json!([allow("iam:PutRolePolicy", "*")]),
        json!({"Service": "ec2.amazonaws.com"}),
    );
    admin[0]["values"]["arn"] = json!("arn:aws:iam::222222222222:role/admin");
    let mut atk = atk(json!([]));
    atk[0]["values"]["arn"] = json!(far);
    let got = import([vec![queue(&lets)], admin.clone(), atk.clone()].concat());
    got.is("IamRoleAtk", "allow", &["write(SqsQueueJobs).uncertain()"]);
    let k = json!({"kms_key_id": arn("kms", "key/k-1")});
    let got = import(
        [
            vec![with(secret(), k), key(json!([everything_to_the_account()]))],
            admin,
            atk,
        ]
        .concat(),
    );
    got.is("IamRoleAtk", "allow", &["read(KmsKeyMain).uncertain()"]);
}

/// `can` never takes these steps. `drift` compares their marks all the same.
#[test]
fn a_step_that_changes_rights_is_marked_under_a_condition() {
    let every = json!([
        "iam:DeleteRolePolicy",
        "iam:CreateRole",
        "iam:AttachRolePolicy",
        "iam:DeleteRolePermissionsBoundary"
    ]);
    let st = json!({"Effect": "Allow", "Action": every, "Resource": "*"});
    let own = "IamRolePolicyAtk";
    let read = import(atk(json!([st.clone(), deny("rds:*", "*")])));
    let made = "grant(IamRoleAtk, IamRoleCreated111111111111)";
    read.is(own, "allow", &[made, "revoke(IamRolePolicyAtk)"]);
    let may = import(atk(json!([when(st), deny("rds:*", "*")])));
    may.is(
        own,
        "allow",
        &[
            &format!("{made}.uncertain()"),
            "revoke(IamRolePolicyAtk).uncertain()",
        ],
    );
}

/// A reader of the objects needs their key, which a state that says nothing of the encryption does not name.
#[test]
fn a_bucket_whose_encryption_is_not_shown_is_marked() {
    let reads = |more: Value| {
        let bucket = json!({"id": "data", "bucket": "data", "arn": "arn:aws:s3:::data", "region": R, "policy": ""});
        let bucket = with(res("aws_s3_bucket.data", bucket), more);
        import([vec![bucket], atk(json!([allow("s3:GetObject", "*")]))].concat())
    };
    let sse = json!([{"rule": [{"apply_server_side_encryption_by_default":
                                [{"sse_algorithm": "AES256", "kms_master_key_id": ""}]}]}]);
    let shown = reads(json!({"server_side_encryption_configuration": sse}));
    shown.has("IamRoleAtk", "allow", "read(S3BucketData)");
    reads(json!({})).has("IamRoleAtk", "allow", "read(S3BucketData).uncertain()");
}

/// Two accounts have a role `atk`, and the resource names it alone.
#[test]
fn a_policy_of_one_of_two_roles_is_marked() {
    let mut near = atk(json!([allow("rds:DeleteDBInstance", "*")]));
    near[0]["values"]["inline_policy"] = json!([]);
    let mut far = near[0].clone();
    far["address"] = json!("aws_iam_role.far");
    far["name"] = json!("far");
    far["values"]["arn"] = json!("arn:aws:iam::222222222222:role/atk");
    let got = import([vec![db(), far], near].concat());
    got.has("IamRoleAtk", "allow", &format!("delete({DB}).uncertain()"));
}

/// A policy that no state holds is read as every right, and may hold none.
#[test]
fn a_policy_that_is_not_in_the_state_gives_nothing_for_sure() {
    let mut role = atk(json!([]));
    role[0]["values"]["managed_policy_arns"] = json!([format!("arn:aws:iam::{A}:policy/more")]);
    let got = import([vec![db()], role].concat());
    got.has("IamRoleAtk", "allow", "any(\"*\").uncertain()");
    let allow = got.field("IamRoleAtk", "allow").unwrap();
    assert!(
        allow.iter().all(|i| i.ends_with(".uncertain()")),
        "{allow:?}"
    );
    got.is("IamRoleAtk", "deny", &["any(\"*\").uncertain()"]);
}

#[test]
fn an_action_that_does_something_else_is_marked() {
    let on = arn("rds", "db:orders");
    for (action, items) in [
        (
            "rds:CreateDBSnapshot",
            vec!["read(DbInstanceOrders).uncertain()"],
        ),
        ("rds:DeleteDBInstance", vec!["delete(DbInstanceOrders)"]),
    ] {
        let got = import([vec![db()], atk(json!([allow(action, &on)]))].concat());
        for item in items {
            got.has("IamRoleAtk", "allow", item);
        }
    }
}

#[test]
fn a_part_of_a_component_is_marked() {
    let bucket = res(
        "aws_s3_bucket.data",
        json!({"bucket": "data", "arn": "arn:aws:s3:::data", "region": R, "policy": "",
               "server_side_encryption_configuration": [], "replication_configuration": []}),
    );
    let table = res(
        "aws_dynamodb_table.carts",
        json!({"name": "carts", "arn": arn("dynamodb", "table/carts"), "region": R, "server_side_encryption": [], "replica": []}),
    );
    for (of, action, on, item) in [
        (
            &bucket,
            "s3:GetObject",
            "arn:aws:s3:::data/*",
            "read(S3BucketData)",
        ),
        (
            &bucket,
            "s3:GetObject",
            "arn:aws:s3:::data/public/*",
            "read(S3BucketData).uncertain()",
        ),
        (
            &bucket,
            "s3:GetObject",
            "arn:aws:s3:::data/${aws:username}/*",
            "read(S3BucketData).uncertain()",
        ),
        (
            &table,
            "dynamodb:Query",
            "arn:aws:dynamodb:*:*:table/carts",
            "read(DynamodbTableCarts)",
        ),
        (
            &table,
            "dynamodb:Query",
            "arn:aws:dynamodb:*:*:table/carts/index/*",
            "read(DynamodbTableCarts).uncertain()",
        ),
    ] {
        let got = import([vec![of.clone()], atk(json!([allow(action, on)]))].concat());
        got.is("IamRoleAtk", "allow", &[item]);
    }
}

/// What an action does may rest on the component.
#[test]
fn a_fact_that_the_state_does_not_show_is_no_proof() {
    let signs = with(
        key(json!([everything_to_the_account()])),
        json!({"key_usage": "SIGN_VERIFY"}),
    );
    let wide = with(
        key(json!([everything_to_the_account()])),
        json!({"multi_region": true}),
    );
    // The tenant databases of a container go first.
    let tenants = with(db(), json!({"engine": "oracle-ee-cdb"}));
    let copied = with(secret(), json!({"replica": [{"region": "eu-west-1"}]}));
    let mut unshown = secret();
    unshown["values"].as_object_mut().unwrap().remove("replica");
    let (d, k, s) = (
        arn("rds", "db:orders"),
        arn("kms", "key/k-1"),
        arn("secretsmanager", "secret:login-AbCdEf"),
    );
    for (of, action, on, item) in [
        (
            key(json!([everything_to_the_account()])),
            "kms:Decrypt",
            &k,
            "read(KmsKeyMain)",
        ),
        (signs, "kms:Decrypt", &k, "read(KmsKeyMain).uncertain()"),
        (
            key(json!([everything_to_the_account()])),
            "kms:ScheduleKeyDeletion",
            &k,
            "delete(KmsKeyMain)",
        ),
        (
            wide,
            "kms:ScheduleKeyDeletion",
            &k,
            "delete(KmsKeyMain).uncertain()",
        ),
        (db(), "rds:DeleteDBInstance", &d, "delete(DbInstanceOrders)"),
        (
            tenants,
            "rds:DeleteDBInstance",
            &d,
            "delete(DbInstanceOrders).uncertain()",
        ),
        (
            secret(),
            "secretsmanager:DeleteSecret",
            &s,
            "delete(SecretsmanagerSecretLogin)",
        ),
        (
            copied,
            "secretsmanager:DeleteSecret",
            &s,
            "delete(SecretsmanagerSecretLogin).uncertain()",
        ),
        (
            unshown,
            "secretsmanager:DeleteSecret",
            &s,
            "delete(SecretsmanagerSecretLogin).uncertain()",
        ),
    ] {
        let got = import([vec![of], atk(json!([allow(action, on)]))].concat());
        got.is("IamRoleAtk", "allow", &[item]);
    }
}

/// "Cross-account use: No" (AWS KMS, ScheduleKeyDeletion): the policy of the key lets nobody of another account
/// delete it, whatever it says.
#[test]
fn a_delete_in_another_account_is_marked() {
    let far = "arn:aws:iam::222222222222:role/atk";
    let lets =
        json!({"Effect": "Allow", "Principal": {"AWS": far}, "Action": "kms:*", "Resource": "*"});
    let mut role = atk(json!([
        allow("kms:Decrypt", "*"),
        allow("kms:ScheduleKeyDeletion", "*")
    ]));
    role[0]["values"]["arn"] = json!(far);
    let got = import([vec![key(json!([everything_to_the_account(), lets]))], role].concat());
    got.has("IamRoleAtk", "allow", "read(KmsKeyMain)");
    got.has("IamRoleAtk", "allow", "delete(KmsKeyMain).uncertain()");
}

#[test]
fn a_trust_under_a_condition_is_marked() {
    let caller = || json!({"AWS": format!("arn:aws:iam::{A}:role/atk")});
    let two = |trust: Value| {
        let mut mid = role(
            "mid",
            json!([allow("rds:DeleteDBInstance", "*")]),
            json!({}),
        );
        mid[0]["values"]["assume_role_policy"] = json!(doc(trust));
        import([vec![db()], atk(json!([])), mid].concat())
    };
    let one = || json!({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": caller()});
    two(json!([one()])).is("IamRoleMid", "trusts", &["IamRoleAtk"]);
    let may = two(json!([when(one())]));
    may.is("IamRoleMid", "trusts", &["uncertain(IamRoleAtk)"]);
    two(json!([when(one()), one()])).is("IamRoleMid", "trusts", &["IamRoleAtk"]);
    // One session is not every one, and a token of a web identity takes a provider.
    let session = format!("arn:aws:sts::{A}:assumed-role/atk/me");
    let session =
        json!({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": session}});
    two(json!([session])).is("IamRoleMid", "trusts", &["uncertain(IamRoleAtk)"]);
    let web = json!({"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity", "Principal": caller()});
    two(json!([web])).is("IamRoleMid", "trusts", &["uncertain(IamRoleAtk)"]);
    let shut = json!({"Effect": "Deny", "Action": "sts:AssumeRole", "Principal": "*"});
    let shut = two(json!([one(), when(shut)]));
    shut.is("UnreadTrusts", "deny", &["assume(IamRoleMid).uncertain()"]);
    // Anyone comes with the credentials of an account, which a Deny on the set that asks may stop.
    let open = json!({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": "*"});
    let open = two(json!([open]));
    open.is(
        "IdentityAnyone",
        "allow",
        &["assume(IamRoleMid).uncertain()"],
    );
}

/// Who is outside the state: no state shows what their own account lets them do, nor who gets a token.
#[test]
fn an_identity_outside_the_state_may_not_get_in() {
    let trusted = |trust: Value| {
        let mut mid = role(
            "mid",
            json!([allow("rds:DeleteDBInstance", "*")]),
            json!({}),
        );
        mid[0]["values"]["assume_role_policy"] = json!(doc(json!([trust])));
        import([vec![db()], mid].concat())
    };
    let provider = format!("arn:aws:iam::{A}:oidc-provider/token.actions.githubusercontent.com");
    let token = trusted(
        json!({"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                               "Principal": {"Federated": provider}}),
    );
    let far = trusted(json!({"Effect": "Allow", "Action": "sts:AssumeRole",
                             "Principal": {"AWS": "arn:aws:iam::222222222222:root"}}));
    let name = |got: &Import| {
        let line = got.text.lines().find(|l| l.starts_with("const Identity"));
        let line = line.unwrap_or_else(|| panic!("no identity in\n{}", got.text));
        line["const ".len()..line.find(':').unwrap()].to_string()
    };
    let (github, other) = (name(&token), name(&far));
    token.is(&github, "allow", &["assume(IamRoleMid).uncertain()"]);
    token.is("IamRoleMid", "trusts", &[&format!("uncertain({github})")]);
    far.is(&other, "allow", &["assume(IamRoleMid).uncertain()"]);
    far.is("IamRoleMid", "trusts", &[&other]);
    // One role of the account is not the account.
    let one = trusted(json!({"Effect": "Allow", "Action": "sts:AssumeRole",
                             "Principal": {"AWS": "arn:aws:iam::222222222222:role/ci"}}));
    one.is("IamRoleMid", "trusts", &[&format!("uncertain({other})")]);
}

/// Whom the policy of a secret lets in: a role of the state, one of another account, and all but one.
#[test]
fn whom_a_secret_may_let_in_is_marked() {
    let lets = |of: &str, who: Value| {
        let mut st =
            json!({"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"});
        st[of] = who;
        let secret = with(secret(), json!({"policy": doc(json!([st]))}));
        import([vec![secret], atk(json!([]))].concat())
    };
    let read = "read(SecretsmanagerSecretLogin)";
    let may = format!("{read}.uncertain()");
    let mine = json!({"AWS": format!("arn:aws:iam::{A}:role/atk")});
    let far = json!({"AWS": "arn:aws:iam::222222222222:role/x"});
    lets("Principal", mine).is("IamRoleAtk", "allow", &[read]);
    lets("Principal", far.clone()).is("IdentityAccount222222222222", "allow", &[&may]);
    lets("NotPrincipal", far).is("IdentityAnyone", "allow", &[&may]);
}

/// Neither the lists of its objects nor the role of an access grant is in the state.
#[test]
fn what_gets_at_a_bucket_past_its_policy_is_marked() {
    let bucket = json!({"id": "data", "bucket": "data", "arn": "arn:aws:s3:::data", "region": R, "policy": ""});
    let owns =
        json!({"id": "data", "bucket": "data", "rule": [{"object_ownership": "ObjectWriter"}]});
    let grant = json!({"account_id": A, "permission": "READ", "grant_scope": "s3://data/*",
        "grantee": [{"grantee_type": "IAM", "grantee_identifier": format!("arn:aws:iam::{A}:role/atk")}]});
    let at = format!("arn:aws:s3:{R}:{A}:access-grants/default");
    let got = import(
        [
            vec![
                res("aws_s3_bucket.data", bucket),
                res("aws_s3_bucket_ownership_controls.data", owns),
                res("aws_s3control_access_grant.g", grant),
            ],
            atk(json!([allow("s3:GetDataAccess", &at)])),
        ]
        .concat(),
    );
    let may = "read(S3BucketData).uncertain()";
    got.is("IdentityAnyone", "allow", &[may]);
    got.is("S3AccessGrants111111111111Atk", "allow", &[may]);
}

/// The key that AWS manages for Secrets Manager lets in its own account alone, whatever the policy of the secret says.
#[test]
fn a_secret_of_another_account_under_the_key_of_aws_is_marked() {
    let far = "arn:aws:iam::222222222222:role/atk";
    let read = "secretsmanager:GetSecretValue";
    let lets = doc(
        json!([{"Effect": "Allow", "Principal": {"AWS": far}, "Action": read, "Resource": "*"}]),
    );
    let mut role = atk(json!([allow(read, "*")]));
    role[0]["values"]["arn"] = json!(far);
    let secret = with(secret(), json!({"policy": lets}));
    let got = import([vec![secret], role].concat());
    got.has(
        "IamRoleAtk",
        "allow",
        "read(SecretsmanagerSecretLogin).uncertain()",
    );
}

// ---- a deny --------------------------------------------------------------------------------------

#[test]
fn a_deny_that_is_not_read_is_a_marked_deny() {
    let any = || allow("rds:DeleteDBInstance", "*");
    let narrow =
        json!({"Effect": "Deny", "Action": "rds:*", "NotResource": arn("rds", "db:other")});
    for left_out in [when(deny("rds:DeleteDBInstance", "*")), narrow] {
        let got = import([vec![db(), queue("")], atk(json!([any(), left_out]))].concat());
        got.has("IamRoleAtk", "deny", "delete(DbInstanceOrders).uncertain()");
        let deny = got.field("IamRoleAtk", "deny").unwrap();
        assert!(!deny.iter().any(|d| d.contains("SqsQueueJobs")), "{deny:?}");
    }
    // One that is read is no mark, and one that takes some of the actions of the deed is.
    let read = import(
        [
            vec![db()],
            atk(json!([any(), deny("rds:DeleteDBInstance", "*")])),
        ]
        .concat(),
    );
    assert!(
        !read
            .text
            .contains("deny: [delete(DbInstanceOrders).uncertain()]"),
        "{}",
        read.text
    );
    let on = arn("sqs", "jobs");
    let marked = "delete(SqsQueueJobs).uncertain()";
    let part = |action| {
        let policy = json!([allow("sqs:*", &on), deny(action, &on)]);
        import([vec![queue("")], atk(policy)].concat())
    };
    part("sqs:DeleteQueue").has("IamRolePolicyAtk", "deny", marked);
    // To empty the queue is not to delete it, so who may not still deletes it.
    let emptied = part("sqs:PurgeQueue");
    assert!(!emptied.text.contains(marked), "{}", emptied.text);
    emptied.has("IamRolePolicyAtk", "allow", "delete(SqsQueueJobs)");
}

/// `sqs:PurgeQueue` empties a queue and leaves it (docs/permission-questions.md, Which rows prove). An attacker who
/// does it has the damage of a `delete`, so the right is there, and marked.
#[test]
fn to_empty_a_queue_is_not_to_delete_it() {
    let on = arn("sqs", "jobs");
    let may = |action| {
        import([vec![queue("")], atk(json!([allow(action, &on)]))].concat())
            .field("IamRoleAtk", "allow")
            .unwrap()
    };
    assert_eq!(may("sqs:PurgeQueue"), ["delete(SqsQueueJobs).uncertain()"]);
    assert_eq!(may("sqs:DeleteQueue"), ["delete(SqsQueueJobs)"]);
}

/// A Deny that the state shows is told from the policies that it does not show, so that an `override` can leave out
/// the second and keep the first.
#[test]
fn a_user_may_have_a_policy_that_the_state_does_not_show() {
    let policy = json!([
        allow("rds:DeleteDBInstance", "*"),
        when(deny("rds:DeleteDBInstance", "*"))
    ]);
    let user = vec![
        res(
            "aws_iam_user.usr",
            json!({"name": "usr", "arn": format!("arn:aws:iam::{A}:user/usr"), "permissions_boundary": ""}),
        ),
        res(
            "aws_iam_user_policy.usr",
            json!({"name": "p", "user": "usr", "policy": doc(policy)}),
        ),
    ];
    let got = import([vec![db()], user].concat());
    // What nobody has seen is apart from the Deny that the state shows, so that who says that there is none
    // does not say it of the other.
    let seen = "delete(DbInstanceOrders).uncertain()";
    got.is("IamUserUsr", "deny", &[seen]);
    got.is(
        "UnreadAttachmentsOfUsers",
        "deny",
        &["any(\"*\").uncertain()"],
    );
    got.is("UnreadAttachmentsOfUsers", "bounds", &["IamUserUsr"]);
    // A refresh writes every policy of a role into its resource. Without them it may have any.
    let mut role = atk(json!([allow("rds:DeleteDBInstance", "*")]));
    assert!(import([vec![db()], role.clone()].concat())
        .field("IamRoleAtk", "deny")
        .is_none());
    role[0]["values"]
        .as_object_mut()
        .unwrap()
        .remove("managed_policy_arns");
    let got = import([vec![db()], role].concat());
    got.is("UnreadAttachmentsOfRoles", "bounds", &["IamRoleAtk"]);
}

#[test]
fn a_boundary_that_is_not_in_the_state_is_a_marked_deny() {
    let limit = format!("arn:aws:iam::{A}:policy/limit");
    let mut role = atk(json!([allow("rds:DeleteDBInstance", "*")]));
    role[0]["values"]["permissions_boundary"] = json!(limit);
    let got = import([vec![db()], role.clone()].concat());
    got.is("IamRoleAtk", "deny", &["any(\"*\").uncertain()"]);
    let policy = |st: Value| {
        res(
            "aws_iam_policy.limit",
            json!({"id": limit, "arn": limit, "name": "limit", "policy": doc(json!([st]))}),
        )
    };
    let read = import([vec![db(), policy(allow("rds:*", "*"))], role.clone()].concat());
    read.has("BoundaryAtk", "allow", "delete(DbInstanceOrders)");
    let may = import([vec![db(), policy(when(allow("rds:*", "*")))], role].concat());
    may.has(
        "BoundaryAtk",
        "allow",
        "delete(DbInstanceOrders).uncertain()",
    );
}

/// The pages do not settle for each kind of principal whether what a resource policy gives passes the boundary.
#[test]
fn what_a_resource_policy_gives_may_pass_a_boundary() {
    let limit = format!("arn:aws:iam::{A}:policy/limit");
    let usr = format!("arn:aws:iam::{A}:user/usr");
    let lets = json!({"Effect": "Allow", "Principal": {"AWS": usr}, "Action": "sqs:SendMessage",
                      "Resource": arn("sqs", "jobs")});
    let got = import(vec![
        db(),
        queue(&doc(json!([lets]))),
        res(
            "aws_iam_user.usr",
            json!({"name": "usr", "arn": usr, "permissions_boundary": limit}),
        ),
        res(
            "aws_iam_policy.limit",
            json!({"id": limit, "arn": limit, "name": "limit", "policy": doc(json!([allow("rds:DeleteDBInstance", "*")]))}),
        ),
    ]);
    got.has("IamUserUsr", "allow", "write(SqsQueueJobs)");
    got.has("BoundaryUsr", "allow", "delete(DbInstanceOrders)");
    got.has("BoundaryUsr", "allow", "write(SqsQueueJobs).uncertain()");
}

#[test]
fn anyone_may_pull_from_a_public_registry() {
    let got = import(vec![res(
        "aws_ecrpublic_repository.tools",
        json!({"repository_name": "tools", "id": "tools", "region": "us-east-1",
               "arn": format!("arn:aws:ecr-public::{A}:repository/tools")}),
    )]);
    got.is(
        "IdentityAnyone",
        "allow",
        &["read(EcrpublicRepositoryTools).uncertain()"],
    );
}

/// A cluster with an access entry that makes `atk` its administrator.
fn cluster_of_atk() -> Vec<Value> {
    let who = format!("arn:aws:iam::{A}:role/atk");
    let of = |address: &str, more: Value| {
        with(
            res(
                address,
                json!({"cluster_name": "main", "region": R, "principal_arn": who}),
            ),
            more,
        )
    };
    let cluster = res(
        "aws_eks_cluster.main",
        json!({"name": "main", "id": "main", "region": R, "arn": arn("eks", "cluster/main"),
               "role_arn": format!("arn:aws:iam::{A}:role/control"), "identity": [], "compute_config": [],
               "access_config": [{"authentication_mode": "API", "bootstrap_cluster_creator_admin_permissions": false}]}),
    );
    let entry = of(
        "aws_eks_access_entry.atk",
        json!({"type": "STANDARD", "kubernetes_groups": []}),
    );
    let policy = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy";
    let admin = of(
        "aws_eks_access_policy_association.atk",
        json!({"policy_arn": policy}),
    );
    vec![cluster, entry, admin]
}

/// How far the policy of an access entry goes in the cluster is not read.
#[test]
fn whom_a_cluster_lets_in_is_marked() {
    let got = import([cluster_of_atk(), atk(json!([]))].concat());
    got.is(
        "IamRoleAtk",
        "allow",
        &["write(EksClusterMain).uncertain()"],
    );
}

#[test]
fn a_deny_of_a_resource_policy_is_marked_for_whom_it_may_bind() {
    let arn = arn("sqs", "jobs");
    let policy = |who: &str, principal: Value| {
        let mut st = deny("sqs:*", &arn);
        st[who] = principal;
        doc(json!([st]))
    };
    let mid = json!({"AWS": format!("arn:aws:iam::{A}:role/mid")});
    let sets = || {
        [
            atk(json!([allow("sqs:*", &arn)])),
            role("mid", json!([]), json!({"Service": "ec2.amazonaws.com"})),
        ]
        .concat()
    };
    let spares = import([vec![queue(&policy("NotPrincipal", mid.clone()))], sets()].concat());
    spares.is("UnreadDeniesOfSqsQueueJobs", "bounds", &["\"*\""]);
    spares.has(
        "UnreadDeniesOfSqsQueueJobs",
        "deny",
        "read(SqsQueueJobs).uncertain()",
    );
    spares.has(
        "UnreadDeniesOfSqsQueueJobs",
        "deny",
        "delete(SqsQueueJobs).uncertain()",
    );
    let read = import([vec![queue(&policy("Principal", mid))], sets()].concat());
    assert!(
        !read.declares("UnreadDeniesOfSqsQueueJobs"),
        "{}",
        read.text
    );
    // One session of the role is denied, and the state does not say which one asks.
    let one = json!({"AWS": format!("arn:aws:sts::{A}:assumed-role/atk/me")});
    let one = import([vec![queue(&policy("Principal", one))], sets()].concat());
    one.is("UnreadDeniesOfSqsQueueJobs", "bounds", &["IamRoleAtk"]);
    one.has(
        "UnreadDeniesOfSqsQueueJobs",
        "deny",
        "delete(SqsQueueJobs).uncertain()",
    );
}

#[test]
fn the_policy_of_a_function_is_in_no_state() {
    let got = import(
        [
            vec![function(), queue("")],
            atk(json!([allow("lambda:*", "*")])),
        ]
        .concat(),
    );
    got.is(
        "UnreadPolicies",
        "deny",
        &[
            "read(LambdaFunctionWorker).uncertain()",
            "write(LambdaFunctionWorker, LambdaFunctionWorkerCalls).uncertain()",
            "delete(LambdaFunctionWorker).uncertain()",
        ],
    );
}

#[test]
fn a_policy_that_the_state_does_not_show_may_hold_a_deny() {
    let mut queue = queue("");
    queue["values"].as_object_mut().unwrap().remove("policy");
    let mut hidden = key(json!([]));
    hidden["values"].as_object_mut().unwrap().remove("policy");
    let wide = with(
        key(json!([everything_to_the_account()])),
        json!({"multi_region": true}),
    );
    let write = "write(SqsQueueJobs).uncertain()";
    import(vec![queue]).has("UnreadPolicyOfSqsQueueJobs", "deny", write);
    for key in [hidden, wide] {
        import(vec![key]).is(
            "UnreadPolicyOfKmsKeyMain",
            "deny",
            &[
                "read(KmsKeyMain).uncertain()",
                "delete(KmsKeyMain).uncertain()",
            ],
        );
    }
}

#[test]
fn a_reader_may_need_a_key_that_is_not_in_the_state() {
    let got = import(vec![with(
        secret(),
        json!({"kms_key_id": arn("kms", "key/other")}),
    )]);
    let deny = got
        .field("UnreadKeyOfSecretsmanagerSecretLogin", "deny")
        .unwrap();
    assert!(
        deny.iter()
            .any(|d| d == "read(SecretsmanagerSecretLogin).uncertain()"),
        "{deny:?}"
    );
}

#[test]
fn a_reader_may_need_the_key_that_the_state_does_not_prove() {
    let k = arn("kms", "key/k-1");
    let secret = with(secret(), json!({"kms_key_id": k}));
    let got = import(
        [
            vec![secret, key(json!([everything_to_the_account()]))],
            atk(json!([allow("secretsmanager:GetSecretValue", "*")])),
        ]
        .concat(),
    );
    got.is(
        "SecretsmanagerSecretLogin",
        "encryptedWith",
        &["uncertain(caller(KmsKeyMain))"],
    );
    let under = import(vec![key(json!([when(everything_to_the_account())]))]);
    under.has(
        "KmsKeyMain",
        "admits",
        "read(AwsAccount111111111111, KmsKeyMainGrantee).uncertain()",
    );
}

/// Whom a key lets in: by its policy, by a grant, and by being somebody who may get one.
#[test]
fn whom_a_key_may_let_in_is_marked() {
    let far = "arn:aws:iam::222222222222";
    let user = || {
        res(
            "aws_iam_user.usr",
            json!({"name": "usr", "arn": format!("arn:aws:iam::{A}:user/usr"), "permissions_boundary": ""}),
        )
    };
    let lets = |principal: Value| json!({"Effect": "Allow", "Principal": principal, "Action": "kms:Decrypt", "Resource": "*"});
    let import = |st: Value, more: Vec<Value>| {
        import([vec![key(json!([st])), user()], atk(json!([])), more].concat())
    };
    let admits = |st: Value| import(st, vec![]).field("KmsKeyMain", "admits").unwrap();
    let aws = |who: String| lets(json!({"AWS": who}));
    let own = "read(AwsAccount111111111111)";
    let grantee = "read(KmsKeyMainGrantee).uncertain()";
    let all = admits(everything_to_the_account());
    assert_eq!(all[..2], [own, grantee]);
    let mut spares = lets(json!("*"));
    spares.as_object_mut().unwrap().remove("Principal");
    spares["NotPrincipal"] = json!({"AWS": format!("{far}:role/x")});
    for (st, want) in [
        (
            aws(format!("arn:aws:iam::{A}:role/atk")),
            "read(IamRoleAtk)",
        ),
        (
            aws(format!("arn:aws:sts::{A}:assumed-role/atk/me")),
            "read(IamRoleAtk).uncertain()",
        ),
        (
            aws(format!("arn:aws:sts::{A}:federated-user/me")),
            "read(AwsAccount111111111111, IamUserUsr).uncertain()",
        ),
        (aws(format!("{far}:root")), "read(AwsAccount222222222222)"),
        (
            aws(format!("{far}:role/x")),
            "read(AwsAccount222222222222).uncertain()",
        ),
        (
            lets(json!("*")),
            "read(IamRoleAtk, IamUserUsr, IdentityAnyone)",
        ),
        (
            spares,
            "read(IamRoleAtk, IamUserUsr, IdentityAnyone).uncertain()",
        ),
    ] {
        assert_eq!(admits(st), [want]);
    }
    let grant = res(
        "aws_kms_grant.g",
        json!({"key_id": "k-1", "grantee_principal": format!("arn:aws:iam::{A}:role/atk"), "operations": ["Decrypt"],
               "constraints": [], "grant_id": "g", "name": "g"}),
    );
    let granted = import(everything_to_the_account(), vec![grant]);
    granted.has(
        "KmsKeyMain",
        "admits",
        "read(IamRoleAtk, KmsKeyMainGrantee).uncertain()",
    );
    granted.is("IamRoleAtk", "allow", &["read(KmsKeyMain).uncertain()"]);
    // The state does not say of which account the role is.
    let mut lost = role("lost", json!([]), json!({"Service": "ec2.amazonaws.com"}));
    lost[0]["values"].as_object_mut().unwrap().remove("arn");
    let lost = import(everything_to_the_account(), lost);
    lost.has(
        "KmsKeyMain",
        "admits",
        "read(IamRoleLost, KmsKeyMainGrantee).uncertain()",
    );
}

// ---- the organization ----------------------------------------------------------------------------

fn organization(listed: bool) -> Vec<Value> {
    let (org, root) = ("o-exampleorg", "r-ex12");
    let account = json!({"id": A, "name": "prod", "email": "a@example.com", "status": "ACTIVE",
                         "arn": format!("arn:aws:organizations::999999999999:account/{org}/{A}")});
    let mut out = vec![
        res(
            "aws_organizations_organization.org",
            json!({"id": org, "arn": format!("arn:aws:organizations::999999999999:organization/{org}"),
                   "master_account_id": "999999999999", "accounts": [account], "feature_set": "ALL",
                   "enabled_policy_types": ["SERVICE_CONTROL_POLICY"],
                   "roots": [{"id": root, "name": "Root", "arn": format!("arn:aws:organizations::999999999999:root/{org}/{root}"),
                              "policy_types": [{"type": "SERVICE_CONTROL_POLICY", "status": "ENABLED"}]}]}),
        ),
        res(
            "aws_organizations_account.prod",
            json!({"id": A, "name": "prod", "email": "a@example.com", "parent_id": root,
                   "arn": format!("arn:aws:organizations::999999999999:account/{org}/{A}")}),
        ),
    ];
    if listed {
        let at = [("root", root), ("prod", A)];
        let kinds = [
            ("SERVICE_CONTROL_POLICY", "p-FullAWSAccess"),
            ("RESOURCE_CONTROL_POLICY", "p-RCPFullAWSAccess"),
        ];
        for ((name, at), (kind, full)) in at.iter().flat_map(|a| kinds.map(|k| (a, k))) {
            let name = format!("{name}_{}", kind.to_lowercase());
            out.push(json!({"address": format!("data.aws_organizations_policies_for_target.{name}"), "mode": "data",
                "type": "aws_organizations_policies_for_target", "name": name, "schema_version": 0,
                "values": {"id": at, "target_id": at, "filter": kind, "ids": [full]}}));
        }
    }
    out
}

#[test]
fn the_guardrails_of_an_organization_that_no_state_shows_are_one_marked_deny() {
    let role = || [vec![db()], atk(json!([allow("rds:DeleteDBInstance", "*")]))].concat();
    let alone = import(role());
    alone.is("UnreadGuardrails", "deny", &["any(\"*\").uncertain()"]);
    alone.is("UnreadGuardrails", "bounds", &["AwsAccount111111111111"]);
    // The user says with `--guardrails` that these states hold it.
    let given = import_with(&role(), Some(&organization(true)));
    assert!(!given.declares("UnreadGuardrails"), "{}", given.text);
    // In the state itself, only the listing of each level shows that nothing is attached by another state.
    let whole = import([role(), organization(true)].concat());
    assert!(!whole.declares("UnreadGuardrails"), "{}", whole.text);
    let part = import([role(), organization(false)].concat());
    assert!(part.declares("UnreadGuardrails"), "{}", part.text);
}

/// It is a target of nothing, so the marks change no verdict and no text of today's commands.
/// A service control policy of the organization, attached to its root.
fn scp(statements: Value) -> Vec<Value> {
    vec![
        res(
            "aws_organizations_policy.limit",
            json!({"id": "p-limit", "name": "limit", "type": "SERVICE_CONTROL_POLICY", "content": doc(statements)}),
        ),
        res(
            "aws_organizations_policy_attachment.limit",
            json!({"id": "r-ex12:p-limit", "policy_id": "p-limit", "target_id": "r-ex12"}),
        ),
    ]
}

/// The state does not give the ARN of the role, so that a condition on it may hold.
#[test]
fn whom_a_service_control_policy_may_bind_is_marked() {
    let mut st = deny("rds:DeleteDBInstance", "*");
    st["Condition"] =
        json!({"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/break-glass"}});
    let mut role = atk(json!([allow("rds:DeleteDBInstance", "*")]));
    role[0]["values"].as_object_mut().unwrap().remove("arn");
    let got = import([vec![db()], role, organization(true), scp(json!([st]))].concat());
    let may = "delete(DbInstanceOrders).uncertain()";
    got.is("UnreadScpLimit111111111111", "deny", &[may]);
    got.is("UnreadScpLimit111111111111", "bounds", &["IamRoleAtk"]);
}

/// A cluster asks no policy of IAM whom it lets in, so no ceiling keeps the set from it.
#[test]
fn a_ceiling_leaves_a_cluster_open_and_marks_it() {
    let role = atk(json!([allow("rds:DeleteDBInstance", "*")]));
    let limit = scp(json!([allow("rds:*", "*")]));
    let mut org = organization(true);
    for list in &mut org {
        if list["values"]["ids"] == json!(["p-FullAWSAccess"])
            && list["values"]["target_id"] == "r-ex12"
        {
            list["values"]["ids"] = json!(["p-limit"]);
        }
    }
    let got = import([vec![db()], cluster_of_atk(), role, org, limit].concat());
    let open = "write(DbInstanceOrders, EksClusterMain).uncertain()";
    got.has("ScpCeiling111111111111", "allow", open);
}

#[test]
fn an_account_block_that_names_no_account_is_marked() {
    let bucket = json!({"id": "data", "bucket": "data", "arn": "arn:aws:s3:::data", "region": R, "policy": ""});
    let owns =
        json!({"id": "data", "bucket": "data", "rule": [{"object_ownership": "ObjectWriter"}]});
    let off = json!({"id": "data", "bucket": "data", "block_public_acls": false, "ignore_public_acls": false,
                     "block_public_policy": false, "restrict_public_buckets": false});
    let on = json!({"id": "x", "block_public_acls": true, "ignore_public_acls": true,
                    "block_public_policy": true, "restrict_public_buckets": true});
    let got = import(vec![
        res("aws_s3_bucket.data", bucket),
        res("aws_s3_bucket_ownership_controls.data", owns),
        res("aws_s3_bucket_public_access_block.data", off),
        res("aws_s3_account_public_access_block.a", on),
    ]);
    got.is(
        "UnreadAccessBlockOfS3BucketData",
        "deny",
        &["read(S3BucketData).uncertain()"],
    );
}

/// The guardrails over what an account holds bind the sets of others, and a set may be in an account that no state names.
#[test]
fn the_guardrails_of_each_account_are_marked() {
    let far = |arn: Value| {
        let mut role = atk(json!([allow("sqs:*", "*")]));
        role[0]["values"]["arn"] = arn;
        import([vec![queue("")], role].concat())
    };
    let two = far(json!("arn:aws:iam::222222222222:role/atk"));
    two.is("UnreadGuardrails", "bounds", &["AwsAccount111111111111"]);
    two.is("UnreadGuardrails2", "over", &["AwsAccount111111111111"]);
    two.is("UnreadGuardrails2", "bounds", &["\"*\""]);
    two.is("UnreadGuardrails3", "bounds", &["AwsAccount222222222222"]);
    let mut role = atk(json!([]));
    role[0]["values"].as_object_mut().unwrap().remove("arn");
    let nowhere = import(role);
    nowhere.is("UnreadGuardrails", "deny", &["any(\"*\").uncertain()"]);
    nowhere.is("UnreadGuardrails", "bounds", &["\"*\""]);
}

#[test]
fn what_no_state_shows_is_a_target_of_nothing() {
    let got = import([vec![db()], atk(json!([allow("*", "*")]))].concat());
    let path = |name: &str| got.dir.path().join(name).display().to_string();
    let less: Vec<&str> = got
        .text
        .lines()
        .map(|l| {
            if l.starts_with("const UnreadGuardrails") {
                ""
            } else {
                l
            }
        })
        .collect();
    let less = less.join("\n") + "\n";
    assert_ne!(less, got.text);
    // One that revokes whatever there is, and one that everything is asked of.
    let asked = "\nconst Lifts: PermissionSet = { label: \"lifts\", allow: [revoke(\"*\"), any(\"Unread*\")] }\n\
                 cannot(Lifts, \"any\", \"*\")\ncannot(\"*\", \"any\", \"*\")\ncannot(IamRoleAtk, \"hold\", \"*\")\n";
    std::fs::write(path("with.infra"), got.text.clone() + asked).unwrap();
    std::fs::write(path("less.infra"), less + asked).unwrap();
    for command in ["verify", "compromise", "diagram"] {
        let one = |name: &str| {
            let r = infracle(&[command, &path(name)]);
            assert!(!r.stdout.contains("error["), "{}", r.stdout);
            r.stdout.replace(name, "x.infra")
        };
        assert_eq!(one("with.infra"), one("less.infra"), "{command}");
    }
}

// ---- Google Cloud --------------------------------------------------------------------------------

#[test]
fn a_grant_of_google_cloud_is_marked_where_it_may_not_hold() {
    let set = |more: Vec<Value>| import([vec![sql()], more].concat());
    let delete = format!("delete({SQL})");
    set(vec![account(json!({})), member(ADMIN, json!({}))]).has(
        "ServiceAccountAtk",
        "allow",
        &delete,
    );
    let ended = json!({"condition": [{"title": "t", "expression": "request.time < timestamp(\"2020-01-01T00:00:00Z\")"}]});
    let marked = format!("{delete}.uncertain()");
    set(vec![account(json!({})), member(ADMIN, ended)]).has("ServiceAccountAtk", "allow", &marked);
    // The instance has a replica, which has to go first.
    let replica = json!({"replica_names": ["copy"]});
    import(vec![
        with(sql(), replica),
        account(json!({})),
        member(ADMIN, json!({})),
    ])
    .has("ServiceAccountAtk", "allow", &marked);
    for disabled in [json!(null), json!(true)] {
        let off = set(vec![
            account(json!({"disabled": disabled})),
            member(ADMIN, json!({})),
        ]);
        off.has("ServiceAccountAtk", "deny", "any(\"*\").uncertain()");
    }
}

#[test]
fn a_deny_policy_that_is_read_in_part_is_marked() {
    let own = || vec![sql(), account(json!({})), member(ADMIN, json!({}))];
    let marked = format!("delete({SQL}).uncertain()");
    let group = json!(["principalSet://goog/group/devs@example.com"]);
    for rule in [
        json!({"denial_condition": [{"title": "t", "expression": "resource.matchTag(\"1/env\", \"prod\")"}]}),
        json!({"denied_principals": group}),
        json!({"exception_principals": group}),
    ] {
        let got = import([own(), vec![denied(rule)]].concat());
        got.is("UnreadDenyD", "deny", &[&marked]);
    }
    let read = import([own(), vec![denied(json!({}))]].concat());
    assert!(!read.declares("UnreadDenyD"), "{}", read.text);
}

/// A managed folder is a part of its bucket.
#[test]
fn a_grant_on_a_folder_of_a_bucket_is_marked() {
    let bucket = res(
        "google_storage_bucket.data",
        json!({"name": "data", "project": P, "location": "ASIA-NORTHEAST1", "public_access_prevention": "enforced",
               "uniform_bucket_level_access": true, "encryption": []}),
    );
    let granted = |ty: &str| {
        let grant = res(
            &format!("google_storage_{ty}_iam_member.atk"),
            json!({"bucket": "data", "managed_folder": "public/", "role": "roles/storage.objectViewer", "condition": [],
                   "member": format!("serviceAccount:atk@{P}.iam.gserviceaccount.com")}),
        );
        import(vec![account(json!({})), bucket.clone(), grant])
    };
    let read = "read(StorageBucketData)";
    granted("bucket").is("ServiceAccountAtk", "allow", &[read]);
    let part = granted("managed_folder");
    part.is(
        "ServiceAccountAtk",
        "allow",
        &[&format!("{read}.uncertain()")],
    );
}

/// A group of a global datastore has to leave it before it is deleted.
#[test]
fn a_cache_of_a_global_datastore_is_marked() {
    let deletes = |global: Value| {
        let cache = res(
            "aws_elasticache_replication_group.cache",
            json!({"id": "cache", "replication_group_id": "cache", "arn": arn("elasticache", "replicationgroup:cache"),
                   "region": R, "engine": "redis", "global_replication_group_id": global, "num_cache_clusters": 1,
                   "preferred_cache_cluster_azs": [format!("{R}a")], "automatic_failover_enabled": false,
                   "multi_az_enabled": false, "cluster_mode": "disabled", "member_clusters": ["cache-001"]}),
        );
        let got = import(
            [
                vec![cache],
                atk(json!([allow("elasticache:DeleteReplicationGroup", "*")])),
            ]
            .concat(),
        );
        got.field("IamRoleAtk", "allow").unwrap()
    };
    let (alone, member) = (deletes(json!("")), deletes(json!("ldgnf-shop")));
    assert!(
        alone[0].starts_with("delete(") && !alone[0].contains("uncertain"),
        "{alone:?}"
    );
    assert_eq!(member, [format!("{}.uncertain()", alone[0])]);
}

/// The replicas of an instance go first, and what a subscription pushes goes to nobody who pulls.
#[test]
fn a_fact_of_google_cloud_that_does_not_hold_is_no_proof() {
    let deletes = |replicas: Value| {
        import(vec![
            with(sql(), json!({"replica_names": replicas})),
            account(json!({})),
            member(ADMIN, json!({})),
        ])
    };
    deletes(json!([])).has("ServiceAccountAtk", "allow", &format!("delete({SQL})"));
    deletes(json!(["orders-2"])).has(
        "ServiceAccountAtk",
        "allow",
        &format!("delete({SQL}).uncertain()"),
    );
    let reads = |push: Value| {
        let topic = res(
            "google_pubsub_topic.jobs",
            json!({"id": format!("projects/{P}/topics/jobs"), "name": "jobs", "project": P}),
        );
        let all = res(
            "google_pubsub_subscription.jobs",
            json!({"id": format!("projects/{P}/subscriptions/jobs"), "name": "jobs", "project": P,
                   "topic": format!("projects/{P}/topics/jobs"), "push_config": push, "filter": ""}),
        );
        import(vec![
            topic,
            all,
            account(json!({})),
            member("roles/pubsub.subscriber", json!({})),
        ])
    };
    reads(json!([])).has("ServiceAccountAtk", "allow", "read(PubsubTopicJobs)");
    let pushed = reads(json!([{"push_endpoint": "https://example.com/"}]));
    pushed.has(
        "ServiceAccountAtk",
        "allow",
        "read(PubsubTopicJobs).uncertain()",
    );
}

/// Only a key of that purpose decapsulates, and the state may not say what a key is for.
#[test]
fn a_right_to_decapsulate_is_marked_where_the_purpose_is_not_shown() {
    let reads = |purpose: Value| {
        let ring = format!("projects/{P}/locations/asia-northeast1/keyRings/main");
        let key = res(
            "google_kms_crypto_key.k",
            json!({"id": format!("{ring}/cryptoKeys/k"), "name": "k", "key_ring": ring, "purpose": purpose}),
        );
        let ring = res(
            "google_kms_key_ring.main",
            json!({"id": ring, "name": "main", "project": P, "location": "asia-northeast1"}),
        );
        import(vec![
            account(json!({})),
            ring,
            key,
            member("roles/cloudkms.decapsulator", json!({})),
        ])
    };
    let read = "read(KmsCryptoKeyK)";
    reads(json!("KEY_ENCAPSULATION")).has("ServiceAccountAtk", "allow", read);
    reads(Value::Null).has("ServiceAccountAtk", "allow", &format!("{read}.uncertain()"));
}

/// Whom a deny policy names may set the policy of the project, and open it to somebody whom the deny policy leaves out.
#[test]
fn whom_a_policy_may_be_opened_to_is_marked() {
    let me = format!(
        "principal://iam.googleapis.com/projects/-/serviceAccounts/atk@{P}.iam.gserviceaccount.com"
    );
    let admin = member("roles/resourcemanager.projectIamAdmin", json!({}));
    let policy = denied(json!({"denied_principals": [me]}));
    let got = import(vec![sql(), account(json!({})), admin, policy]);
    let allow = got.field("ServiceAccountAtk", "allow").unwrap();
    let opened = allow.iter().find(|i| i.starts_with("assume(Opened"));
    assert!(
        opened.is_some_and(|i| i.ends_with(".uncertain()")),
        "{allow:?}"
    );
}

/// A bucket whose project the state does not say may lie outside the project of the grant.
#[test]
fn a_grant_on_a_project_is_marked_where_the_bucket_may_be_of_another() {
    let reads = |project: Value| {
        let bucket = res(
            "google_storage_bucket.data",
            json!({"name": "data", "project": project, "location": "ASIA-NORTHEAST1", "encryption": [],
                   "public_access_prevention": "enforced", "uniform_bucket_level_access": true}),
        );
        import(vec![
            account(json!({})),
            bucket,
            member("roles/storage.objectViewer", json!({})),
        ])
    };
    let read = "read(StorageBucketData)";
    reads(json!(P)).is("ServiceAccountAtk", "allow", &[read]);
    reads(Value::Null).is(
        "ServiceAccountAtk",
        "allow",
        &[&format!("{read}.uncertain()")],
    );
}

/// An organization may keep the public out of every bucket below it.
#[test]
fn what_the_public_reads_may_be_kept_from_it() {
    let open = |prevention: &str| {
        let bucket = res(
            "google_storage_bucket.data",
            json!({"name": "data", "project": P, "location": "ASIA-NORTHEAST1", "encryption": [],
                   "public_access_prevention": prevention, "uniform_bucket_level_access": true}),
        );
        let grant = res(
            "google_storage_bucket_iam_member.all",
            json!({"bucket": "data", "role": "roles/storage.objectViewer", "condition": [], "member": "allUsers"}),
        );
        import(vec![bucket, grant])
    };
    let may = open("inherited");
    let read = "read(StorageBucketData).uncertain()";
    may.is(
        "UnreadPublicAccessPreventionOfStorageBucketData",
        "deny",
        &[read],
    );
    assert!(!open("enforced").declares("UnreadPublicAccessPreventionOfStorageBucketData"));
}

/// The access control lists of a bucket and the values that stand for the members of a project.
#[test]
fn what_the_lists_of_a_bucket_give_is_marked() {
    let import = |uniform: bool, prevention: &str, more: Vec<Value>| {
        let bucket = res(
            "google_storage_bucket.data",
            json!({"name": "data", "project": P, "location": "ASIA-NORTHEAST1", "encryption": [],
                   "public_access_prevention": prevention, "uniform_bucket_level_access": uniform}),
        );
        import([vec![account(json!({})), bucket], more].concat())
    };
    let read = "read(StorageBucketData)";
    let may = format!("{read}.uncertain()");
    let entity = format!("OWNER:user-atk@{P}.iam.gserviceaccount.com");
    let list = res(
        "google_storage_bucket_acl.data",
        json!({"bucket": "data", "role_entity": [entity], "predefined_acl": ""}),
    );
    let listed = import(false, "enforced", vec![list]);
    let sets = "grant(StorageBucketData).uncertain()";
    listed.has("ServiceAccountAtk", "allow", sets);
    let open = import(false, "inherited", vec![]);
    open.has("IdentityAnyone", "allow", &may);
    let viewers = |condition: Value, basic: Vec<Value>| {
        let grant = json!({"bucket": "data", "role": "roles/storage.objectViewer", "member": format!("projectViewer:{P}"),
                           "condition": condition});
        let grant = res("google_storage_bucket_iam_member.viewers", grant);
        import(true, "enforced", [vec![grant], basic].concat())
    };
    let viewer = || vec![member("roles/viewer", json!({}))];
    viewers(json!([]), viewer()).has("ServiceAccountAtk", "allow", read);
    let when =
        json!([{"title": "t", "expression": "resource.name.startsWith(\"x\")", "description": ""}]);
    viewers(when, viewer()).has("ServiceAccountAtk", "allow", &may);
    // Google speaks of the members of a role on the project, and this one is granted above it.
    let project =
        json!({"project_id": P, "name": P, "number": "111", "folder_id": "77", "org_id": ""});
    let mut above = viewer().remove(0);
    above["address"] = json!("google_folder_iam_member.atk");
    above["type"] = json!("google_folder_iam_member");
    above["values"]["folder"] = json!("folders/77");
    let above = viewers(json!([]), vec![res("google_project.own", project), above]);
    above.has("ServiceAccountAtk", "allow", &may);
}

/// Whether a deny policy is above the project at all may be what the state does not say.
#[test]
fn a_deny_policy_that_may_lie_above_the_project_is_marked() {
    let under = |parent: &str| {
        let parent = format!(
            "cloudresourcemanager.googleapis.com%2F{}",
            parent.replace('/', "%2F")
        );
        let policy = with(denied(json!({})), json!({"parent": parent}));
        import(vec![
            sql(),
            account(json!({})),
            member(ADMIN, json!({})),
            policy,
        ])
    };
    let marked = format!("delete({SQL}).uncertain()");
    for parent in [
        "projects/12345",
        "folders/77",
        "organizations/99",
        "things/1",
    ] {
        let got = under(parent);
        got.is("UnreadDenyD", "deny", &[&marked]);
        got.is("UnreadDenyD", "bounds", &["\"*\""]);
    }
}

/// A rule that spares somebody is not read as binding who holds what everybody does.
#[test]
fn whom_a_rule_leaves_out_by_being_anybody_is_marked() {
    let bucket = res(
        "google_storage_bucket.data",
        json!({"name": "data", "project": P, "location": "ASIA-NORTHEAST1", "encryption": [],
               "public_access_prevention": "inherited", "uniform_bucket_level_access": true}),
    );
    let open = res(
        "google_storage_bucket_iam_member.all",
        json!({"bucket": "data", "role": "roles/storage.objectViewer", "condition": [], "member": "allUsers"}),
    );
    let me = format!(
        "principal://iam.googleapis.com/projects/-/serviceAccounts/atk@{P}.iam.gserviceaccount.com"
    );
    let rule = denied(
        json!({"denied_permissions": ["storage.googleapis.com/objects.get"], "exception_principals": [me]}),
    );
    let admin = member("roles/storage.admin", json!({}));
    let got = import(vec![bucket, open, account(json!({})), admin, rule]);
    got.is(
        "UnreadDenyD",
        "deny",
        &["read(StorageBucketData).uncertain()"],
    );
    got.is("UnreadDenyD", "bounds", &["IdentityAnyone"]);
}

/// The state names an account by its email alone, and nothing else of the model is about it.
#[test]
fn an_account_that_the_model_lacks_is_in_no_marked_deny() {
    let job = res(
        "google_cloud_run_v2_job.batch",
        json!({"name": "batch", "project": P, "location": "asia-northeast1",
               "id": format!("projects/{P}/locations/asia-northeast1/jobs/batch"),
               "template": [{"template": [{"service_account": format!("ext@{P}.iam.gserviceaccount.com"),
                                           "containers": [{"image": "i"}]}]}]}),
    );
    let assume = ["iam.googleapis.com/serviceAccounts.getAccessToken"];
    let policy = denied(json!({"denied_permissions": assume,
                               "exception_principals": ["principalSet://goog/group/ops@example.com"]}));
    let got = import(vec![account(json!({})), job, policy]);
    let deny = got.field("UnreadDenyD", "deny").unwrap();
    assert_eq!(
        deny,
        ["assume(ServiceAccountAtk).uncertain()"],
        "{}",
        got.text
    );
}

#[test]
fn what_is_above_a_project_is_settled_by_the_states_of_the_organization_alone() {
    let project = res(
        "google_project.p",
        json!({"id": format!("projects/{P}"), "project_id": P, "name": P, "number": "123456789012", "org_id": "999", "folder_id": ""}),
    );
    let own = || {
        vec![
            project.clone(),
            sql(),
            account(json!({})),
            member(ADMIN, json!({})),
        ]
    };
    let alone = import(own());
    alone.is("UnreadGuardrails", "deny", &["any(\"*\").uncertain()"]);
    alone.is("UnreadGuardrails", "bounds", &["\"*\""]);
    let given = import_with(&own(), Some(&[]));
    assert!(!given.declares("UnreadGuardrails"), "{}", given.text);
    // The import does not read a perimeter, so the states of the organization settle nothing.
    let perimeter = res(
        "google_access_context_manager_service_perimeter.x",
        json!({"name": "x"}),
    );
    let limited = import_with(&own(), Some(&[perimeter]));
    assert!(limited.declares("UnreadGuardrails"), "{}", limited.text);
    // Nor does a project whose place no state gives.
    let nowhere = import_with(&own()[1..], Some(&[]));
    assert!(nowhere.declares("UnreadGuardrails"), "{}", nowhere.text);
}

// ---- `drift` -------------------------------------------------------------------------------------

const ASKS: &str = "cannot(IamRoleAtk, \"write\", DbInstanceOrders)";

fn drifting() -> Import {
    let role = atk(json!([
        allow("sqs:SendMessage", "*"),
        when(allow("rds:DeleteDBInstance", "*"))
    ]));
    let got = import([vec![db(), queue("")], role].concat());
    got.has("IamRoleAtk", "allow", &format!("delete({DB}).uncertain()"));
    got.has("IamRoleAtk", "allow", "write(SqsQueueJobs)");
    got
}

#[test]
fn drift_compares_the_marks() {
    let got = drifting();
    let (code, out) = got.drift(str::to_string, ASKS);
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("note:"), "{out}");
    let marked = format!("delete({DB}).uncertain()");
    let (code, out) = got.drift(|t| t.edit(&marked, &format!("delete({DB})")), ASKS);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("[DriftMismatch]") && out.contains(".uncertain()"),
        "{out}"
    );
    let (code, out) = got.drift(
        |t| t.edit("write(SqsQueueJobs)", "write(SqsQueueJobs).uncertain()"),
        ASKS,
    );
    assert_eq!(code, 1, "{out}");
    // A `can` asks as well.
    let can = "can(IamRoleAtk, \"delete\", DbInstanceOrders)";
    let (code, out) = got.drift(|t| t.edit(&marked, &format!("delete({DB})")), can);
    assert_eq!(code, 1, "{out}");
    // Nothing asks for a permission, so none is compared.
    let (code, out) = got.drift(|t| t.edit(&marked, &format!("delete({DB})")), "");
    assert_eq!(code, 0, "{out}");
}

#[test]
fn drift_compares_the_mark_of_a_key() {
    let secret = with(secret(), json!({"kms_key_id": arn("kms", "key/k-1")}));
    let got = import(vec![secret, key(json!([everything_to_the_account()]))]);
    let asks = "cannot(\"*\", \"read\", SecretsmanagerSecretLogin)";
    let marked = "uncertain(caller(KmsKeyMain))";
    let (code, out) = got.drift(str::to_string, asks);
    assert_eq!(code, 0, "{out}");
    let (code, out) = got.drift(|t| t.edit(marked, "KmsKeyMain"), asks);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("uncertain(caller("), "{out}");
}

#[test]
fn drift_lets_an_override_settle_what_the_state_does_not_prove() {
    let got = drifting();
    let settle = |allow: &str| {
        let rest = format!("override UnreadGuardrails {{ deny: [] }}\noverride IamRoleAtk {{ allow: [{allow}] }}\n{ASKS}");
        got.drift(str::to_string, &rest)
    };
    for good in [
        format!("write(SqsQueueJobs), delete({DB})"),
        format!("write(SqsQueueJobs), delete({DB}).uncertain()"),
        "write(SqsQueueJobs)".to_string(),
    ] {
        let (code, out) = settle(&good);
        assert_eq!(code, 0, "{good}: {out}");
    }
    // What the state proves, and what it does not have, is no question.
    for bad in [
        format!("delete({DB})"),
        format!("write(SqsQueueJobs, {DB})"),
    ] {
        let (code, out) = settle(&bad);
        assert_eq!(code, 1, "{bad}: {out}");
    }
}

#[test]
fn drift_misses_the_guardrails_that_no_state_shows() {
    let got = drifting();
    let without = |t: &str| -> String {
        let kept = t
            .split_inclusive('\n')
            .filter(|l| !l.starts_with("const UnreadGuardrails"));
        kept.collect()
    };
    let (code, out) = got.drift(without, ASKS);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("no guardrail has that label"), "{out}");
}

/// A file from before the marks is read as it was, and the user hears how to get them.
#[test]
fn a_file_from_before_the_marks_does_not_drift() {
    let got = drifting();
    let old = unmarked::unmarked(&got.state, &got.text);
    assert!(
        !old.contains("uncertain") && !old.contains("marked"),
        "{old}"
    );
    let (code, out) = got.drift(|_| old.clone(), ASKS);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("without `marked: true`"), "{out}");
    assert!(
        out.contains("infracle import terraform <state> -o <file>"),
        "{out}"
    );
    let (code, out) = got.drift(|_| old.clone(), "");
    assert_eq!((code, out.contains("note:")), (0, false), "{out}");
    // It still hears of a right that is gone.
    let (code, out) = got.drift(
        |_| old.edit("write(SqsQueueJobs)", "read(SqsQueueJobs)"),
        ASKS,
    );
    assert_eq!(code, 1, "{out}");

    let path = got.dir.path().join("old.infra").display().to_string();
    std::fs::write(&path, &old).unwrap();
    let check = infracle(&["import", "terraform", &got.state, "-o", &path, "--check"]);
    assert_eq!(check.code, 1);
    assert!(
        check.stderr.contains("write it again with"),
        "{}",
        check.stderr
    );
    assert!(
        check.stderr.contains("before the import marked"),
        "{}",
        check.stderr
    );
}

// ---- what compute runs as ------------------------------------------------------------------------

/// The role of a machine stays its role where nothing on the machine gets its credentials: `drift` does not let a model
/// leave it out.
#[test]
fn a_role_whose_credentials_may_not_arrive_is_marked_and_stays() {
    let profile = || {
        res(
            "aws_iam_instance_profile.atk",
            json!({"name": "atk", "role": "atk", "arn": format!("arn:aws:iam::{A}:instance-profile/atk")}),
        )
    };
    let options = |endpoint: &str| json!([{"http_endpoint": endpoint}]);
    let machine = |endpoint: &str| {
        res(
            "aws_instance.web",
            json!({"id": "i-1", "arn": arn("ec2", "instance/i-1"), "region": R, "availability_zone": format!("{R}a"),
                   "iam_instance_profile": "atk", "metadata_options": options(endpoint)}),
        )
    };
    let group = |endpoint: &str| {
        let template = res(
            "aws_launch_template.t",
            json!({"id": "lt-1", "name": "t", "latest_version": 1, "default_version": 1, "arn": arn("ec2", "launch-template/lt-1"),
                   "metadata_options": options(endpoint), "iam_instance_profile": [{"name": "atk"}]}),
        );
        let group = res(
            "aws_autoscaling_group.web",
            json!({"name": "web", "arn": arn("autoscaling", "autoScalingGroup:u:autoScalingGroupName/web"), "region": R,
                   "availability_zones": [format!("{R}a")], "launch_template": [{"id": "lt-1", "version": "$Latest"}]}),
        );
        vec![template, group]
    };
    let configuration = |endpoint: &str| {
        let configuration = res(
            "aws_launch_configuration.c",
            json!({"name": "c", "arn": arn("autoscaling", "launchConfiguration:u:launchConfigurationName/c"), "region": R,
                   "metadata_options": options(endpoint), "iam_instance_profile": "atk"}),
        );
        let mut group = group(endpoint).remove(1);
        group["values"]["launch_template"] = json!([]);
        vec![
            configuration,
            with(group, json!({"launch_configuration": "c"})),
        ]
    };
    let trusting = |statements: Value, more: Vec<Value>| {
        let mut role = role("atk", json!([allow("sqs:ReceiveMessage", "*")]), json!({}));
        role[0]["values"]["assume_role_policy"] = json!(doc(statements));
        import([vec![queue(""), profile()], role, more].concat())
    };
    let of = |service: Value, more: Vec<Value>| {
        let role = role("atk", json!([allow("sqs:ReceiveMessage", "*")]), service);
        import([vec![queue(""), profile()], role, more].concat())
    };
    let ec2 = || json!({"Service": "ec2.amazonaws.com"});
    let lambda = || json!({"Service": "lambda.amazonaws.com"});
    for (name, on, off) in [
        (
            "InstanceWeb",
            vec![machine("enabled")],
            vec![machine("disabled")],
        ),
        ("AutoscalingGroupWeb", group("enabled"), group("disabled")),
        (
            "AutoscalingGroupWeb",
            configuration("enabled"),
            configuration("disabled"),
        ),
    ] {
        // A condition of the trust, or a Deny in it, may keep the service out.
        let lets = json!({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": ec2()});
        let mut denies = when(lets.clone());
        denies["Effect"] = json!("Deny");
        trusting(json!([lets]), on.clone()).is(name, "runsAs", &["IamRoleAtk"]);
        for some in [json!([when(lets.clone())]), json!([lets, denies])] {
            let some = trusting(some, on.clone());
            some.is(name, "runsAs", &["uncertain(IamRoleAtk)"]);
        }
        of(ec2(), on.clone()).is(name, "runsAs", &["IamRoleAtk"]);
        for barred in [of(ec2(), off), of(lambda(), on)] {
            barred.is(name, "runsAs", &["uncertain(IamRoleAtk)"]);
            let asks = "cannot(IamRoleAtk, \"delete\", SqsQueueJobs)";
            let (code, out) = barred.drift(str::to_string, asks);
            assert_eq!(code, 0, "{out}");
            let without = format!("override {name} {{ runsAs: [] }}\n{asks}");
            let (code, out) = barred.drift(str::to_string, &without);
            assert_eq!(code, 1, "{name} may leave its role out: {out}");
        }
    }
}

/// The scopes of a machine of Google Cloud limit it beside the roles of its account.
#[test]
fn an_account_behind_access_scopes_is_marked_and_stays() {
    let of = |name: &str, block: Value| {
        res(
            name,
            json!({"id": format!("projects/{P}/zones/asia-northeast1-a/x/web"), "name": "web", "project": P,
                   "zone": "asia-northeast1-a", "location": "asia-northeast1-a", "network_interface": [],
                   "service_account": block, "node_config": block, "cluster": "c"}),
        )
    };
    let email = format!("atk@{P}.iam.gserviceaccount.com");
    let whole = "https://www.googleapis.com/auth/cloud-platform";
    let some = "https://www.googleapis.com/auth/devstorage.read_only";
    let machine = |scope: &str| {
        of(
            "google_compute_instance.web",
            json!([{"email": email, "scopes": [scope]}]),
        )
    };
    let nodes = |scope: &str| {
        of(
            "google_container_node_pool.web",
            json!([{"service_account": email, "oauth_scopes": [scope]}]),
        )
    };
    let base = || vec![sql(), account(json!({})), member(ADMIN, json!({}))];
    for (name, open, narrow) in [
        ("InstanceWeb", machine(whole), machine(some)),
        ("ContainerNodePoolWeb", nodes(whole), nodes(some)),
    ] {
        import([base(), vec![open]].concat()).has(name, "runsAs", "ServiceAccountAtk");
        let narrow = import([base(), vec![narrow]].concat());
        narrow.has(name, "runsAs", "uncertain(ServiceAccountAtk)");
        let without =
            format!("override {name} {{ runsAs: [] }}\ncannot(ServiceAccountAtk, \"read\", {SQL})");
        let (code, out) = narrow.drift(str::to_string, &without);
        assert_eq!(code, 1, "{name} may leave its account out: {out}");
    }
}

/// To pull is asked of the subscription. A grant on the topic does not give it.
#[test]
fn to_consume_by_a_grant_on_the_topic_is_marked() {
    let topic = format!("projects/{P}/topics/news");
    let on = |address: &str, more: Value| {
        let grant = json!({"project": P, "role": "roles/pubsub.subscriber", "condition": [],
                           "member": format!("serviceAccount:atk@{P}.iam.gserviceaccount.com")});
        let all = vec![
            res(
                "google_pubsub_topic.news",
                json!({"id": topic, "name": "news", "project": P}),
            ),
            res(
                "google_pubsub_subscription.s",
                json!({"id": format!("projects/{P}/subscriptions/s"), "name": "s", "project": P, "topic": topic, "filter": "",
                       "push_config": [], "bigquery_config": [], "cloud_storage_config": []}),
            ),
            account(json!({})),
            with(res(address, grant), more),
        ];
        import(all)
    };
    let sub = on(
        "google_pubsub_subscription_iam_member.m",
        json!({"subscription": "s"}),
    );
    sub.is("ServiceAccountAtk", "allow", &["read(PubsubTopicNews)"]);
    let topic = on("google_pubsub_topic_iam_member.m", json!({"topic": topic}));
    topic.is(
        "ServiceAccountAtk",
        "allow",
        &["read(PubsubTopicNews).uncertain()"],
    );
}

// ---- what a state never shows (Decision 12) ----------------------------------------------------------

/// `unseenIn` stands on what lies wholly outside the state, and nowhere else.
#[test]
fn the_import_says_where_the_denials_lie_that_no_state_shows() {
    let trust = json!([
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "ec2.amazonaws.com"}},
        {"Effect": "Deny", "Action": "sts:*", "Principal": "*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}
    ]);
    let mut role = atk(json!([allow("lambda:*", "*")]));
    role[0]["values"]["assume_role_policy"] = json!(doc(trust));
    role[0]["values"]["managed_policy_arns"] = json!(null);
    role[0]["values"]
        .as_object_mut()
        .unwrap()
        .remove("managed_policy_arns");
    let mut abroad = atk(json!([allow("sqs:SendMessage", "*")]));
    for r in &mut abroad {
        let text = r.to_string();
        let text = text
            .replace("aws_iam_role.atk", "aws_iam_role.far")
            .replace("aws_iam_role_policy.atk", "aws_iam_role_policy.far")
            .replace("role/atk", "role/far")
            .replace("\"atk\"", "\"far\"")
            .replace("111111111111:role", "222222222222:role");
        *r = serde_json::from_str(&text).unwrap();
    }
    let got = import([vec![function(), queue("")], role, abroad].concat());
    let unread: Vec<&str> = got
        .text
        .lines()
        .filter(|l| l.starts_with("const Unread"))
        .collect();
    assert!(
        unread
            .iter()
            .any(|l| l.contains("UnreadAttachmentsOfRoles")),
        "{unread:#?}"
    );
    assert!(
        unread.iter().any(|l| l.contains("UnreadTrusts")),
        "{unread:#?}"
    );
    for line in unread {
        let unseen = line.contains("unseenIn: [AwsAccount");
        let outside =
            line.starts_with("const UnreadGuardrails") || line.starts_with("const UnreadPolicies:");
        assert_eq!(unseen, outside, "{line}");
    }
    got.is("UnreadPolicies", "unseenIn", &["AwsAccount111111111111"]);
    got.is("UnreadGuardrails2", "unseenIn", &["AwsAccount111111111111"]);
    got.is("UnreadGuardrails3", "unseenIn", &["AwsAccount222222222222"]);
}

/// A policy that the state holds, or that a refresh would show, is nothing that no state shows: the word of an account
/// that no denial is missing does not settle it.
#[test]
fn a_policy_that_the_state_holds_unread_is_settled_by_no_account() {
    let unread = |r: Value, base: &str| {
        let got = import(vec![function(), r]);
        got.is("UnreadPolicies", "unseenIn", &["AwsAccount111111111111"]);
        let own = got.field("UnreadPolicies", "deny").unwrap();
        assert!(
            own.iter().all(|i| i.contains("(LambdaFunctionWorker)")),
            "{own:?}"
        );
        assert!(got.declares(base), "no {base} in\n{}", got.text);
        assert_eq!(got.field(base, "unseenIn"), None, "{}", got.text);
    };
    unread(queue("{oops"), "UnreadPolicyOfSqsQueueJobs");
    let mut hidden = queue("");
    hidden["values"].as_object_mut().unwrap().remove("policy");
    unread(hidden, "UnreadPolicyOfSqsQueueJobs");
    let bucket = json!({"arn": "arn:aws:s3:::lost", "bucket": "lost", "region": R});
    unread(
        res("aws_s3_bucket.lost", bucket),
        "UnreadPolicyOfS3BucketLost",
    );
    // Whom a key lets in is not known either, and nobody has said so.
    let mut hidden = key(json!([]));
    hidden["values"].as_object_mut().unwrap().remove("policy");
    unread(hidden, "UnreadPolicyOfKmsKeyMain");
    let wide = with(
        key(json!([everything_to_the_account()])),
        json!({"multi_region": true}),
    );
    unread(wide, "UnreadPolicyOfKmsKeyMain");
}

fn repository() -> Value {
    let arn = arn("ecr", "repository/r");
    res(
        "aws_ecr_repository.r",
        json!({"id": "r", "name": "r", "arn": arn, "registry_id": A, "region": R, "image_tag_mutability": "MUTABLE",
               "encryption_configuration": []}),
    )
}

/// No attribute of a repository shows its policy, so one that no resource holds lies outside the state. One that is
/// there and is not read does not. The policy of the registry counts for each repository.
#[test]
fn the_policy_of_a_repository_lies_outside_until_a_resource_holds_it() {
    let policy = |tf: &str, text: Value| {
        res(
            tf,
            json!({"id": "r", "repository": "r", "registry_id": A, "region": R, "policy": text}),
        )
    };
    let own = "aws_ecr_repository_policy.r";
    let registry = "aws_ecr_registry_policy.r";
    let outside = [vec![], vec![policy(own, json!(doc(json!([]))))]];
    for more in outside {
        let got = import([vec![repository()], more].concat());
        got.is("UnreadPolicies", "unseenIn", &["AwsAccount111111111111"]);
        got.has(
            "UnreadPolicies",
            "deny",
            "delete(EcrRepositoryR).uncertain()",
        );
        assert!(
            !got.declares("UnreadPolicyOfEcrRepositoryR"),
            "{}",
            got.text
        );
    }
    let bad = [
        vec![policy(own, json!("{oops"))],
        vec![policy(own, json!(null))],
        vec![
            policy(registry, json!("{oops")),
            policy(own, json!(doc(json!([])))),
        ],
    ];
    for more in bad {
        let got = import([vec![repository()], more].concat());
        got.has(
            "UnreadPolicyOfEcrRepositoryR",
            "deny",
            "delete(EcrRepositoryR).uncertain()",
        );
        assert_eq!(
            got.field("UnreadPolicyOfEcrRepositoryR", "unseenIn"),
            None,
            "{}",
            got.text
        );
    }
    let both = vec![
        repository(),
        policy(own, json!(doc(json!([])))),
        policy(registry, json!(doc(json!([])))),
    ];
    let got = import(both);
    assert!(!got.declares("UnreadPolicies"), "{}", got.text);
    assert!(
        !got.declares("UnreadPolicyOfEcrRepositoryR"),
        "{}",
        got.text
    );
}

/// A policy that the state holds and that denies, or that is not read, is no policy that no state shows.
#[test]
fn the_policy_of_a_project_or_a_function_lies_outside_until_a_resource_holds_it() {
    let on = arn("codebuild", "project/ci");
    let project = res(
        "aws_codebuild_project.ci",
        json!({"id": on, "arn": on, "name": "ci", "region": R, "service_role": "", "environment": [], "source": []}),
    );
    let function = function();
    let its = function["values"]["arn"].as_str().unwrap().to_string();
    let kinds = [
        (
            project,
            on.clone(),
            "aws_codebuild_resource_policy.x",
            "CodebuildProjectCi",
        ),
        (
            function.clone(),
            its.clone(),
            "aws_lambda_resource_policy.x",
            "LambdaFunctionWorker",
        ),
        (
            function,
            format!("{its}:live"),
            "aws_lambda_resource_policy.x",
            "LambdaFunctionWorker",
        ),
    ];
    for (one, on, holder, name) in kinds {
        let own = |more: Vec<Value>| {
            let role = atk(json!([allow("*", "*")]));
            import([vec![one.clone()], role, more].concat())
        };
        let elsewhere = res(
            holder,
            json!({"resource_arn": format!("{}-other", one["values"]["arn"].as_str().unwrap()), "policy": "{}"}),
        );
        for more in [vec![], vec![elsewhere]] {
            own(more).is("UnreadPolicies", "unseenIn", &["AwsAccount111111111111"]);
        }
        let base = format!("UnreadPolicyOf{name}");
        for text in [
            json!(doc(json!([deny("*", "*")]))),
            json!("{oops"),
            json!(null),
        ] {
            let got = own(vec![res(
                holder,
                json!({"resource_arn": on, "policy": text}),
            )]);
            got.has(&base, "deny", &format!("delete({name}).uncertain()"));
            assert_eq!(got.field(&base, "unseenIn"), None, "{}", got.text);
            assert!(!got.declares("UnreadPolicies"), "{}", got.text);
        }
    }
}

/// The state holds a trace of a service control policy that it does not say the reach or the content of. The word that
/// no denial is missing which no state shows is not about that one.
#[test]
fn a_trace_of_an_organization_policy_is_settled_by_no_account() {
    let own = || [vec![db()], atk(json!([allow("rds:DeleteDBInstance", "*")]))].concat();
    let policy = |ty: &str, content: Value| {
        res(
            "aws_organizations_policy.x",
            json!({"id": "p-x", "name": "x", "type": ty, "content": content}),
        )
    };
    let at = |id: &str, target: &str| {
        res(
            "aws_organizations_policy_attachment.x",
            json!({"id": format!("{target}:{id}"), "policy_id": id, "target_id": target}),
        )
    };
    let listed = |target: &str, ids: Value| {
        json!({"address": "data.aws_organizations_policies_for_target.x", "mode": "data",
               "type": "aws_organizations_policies_for_target", "name": "x", "schema_version": 0,
               "values": {"id": target, "target_id": target, "filter": "SERVICE_CONTROL_POLICY", "ids": ids}})
    };
    let scp = "SERVICE_CONTROL_POLICY";
    let no = json!(doc(json!([deny("rds:*", "*")])));
    let list = json!(doc(json!([allow("s3:*", "*")])));
    let settled = |more: Vec<Value>| {
        let got = import([own(), more].concat());
        got.is("UnreadGuardrails", "deny", &["any(\"*\").uncertain()"]);
        got.field("UnreadGuardrails", "unseenIn").is_some()
    };
    let org = || organization(false);
    // No trace, one of a kind that denies nothing, and one that is read or binds another account.
    assert!(settled(vec![]));
    assert!(settled(vec![
        policy("TAG_POLICY", json!("{}")),
        at("p-x", A)
    ]));
    assert!(settled(vec![listed(A, json!(["p-FullAWSAccess"]))]));
    assert!(settled(org()));
    assert!(settled(
        [org(), vec![policy(scp, no.clone()), at("p-x", A)]].concat()
    ));
    let traces = [
        vec![policy(scp, no.clone()), at("p-x", A)],
        vec![policy(scp, no.clone()), at("p-x", "ou-zzzz-aaaa1111")],
        vec![policy(scp, no.clone())],
        vec![at("p-x", A)],
        vec![listed(A, json!(["p-FullAWSAccess", "p-x"]))],
        vec![listed(A, json!(null))],
        [org(), vec![at("p-x", A)]].concat(),
        [org(), vec![policy(scp, json!("{oops")), at("p-x", A)]].concat(),
        [org(), vec![policy(scp, json!(null)), at("p-x", A)]].concat(),
        [org(), vec![policy(scp, list), at("p-x", A)]].concat(),
        [org(), vec![policy(scp, no), at("p-x", "ou-zzzz-aaaa1111")]].concat(),
        [
            org(),
            vec![listed("r-ex12", json!(["p-FullAWSAccess", "p-x"]))],
        ]
        .concat(),
    ];
    for (i, more) in traces.into_iter().enumerate() {
        assert!(!settled(more), "trace {i}");
    }
}

/// The import reads no access boundary and no perimeter. One that the state itself holds is no less a limit than one of
/// the states of the organization.
#[test]
fn a_limit_of_google_cloud_that_is_not_read_is_settled_by_nobody() {
    let project = res(
        "google_project.p",
        json!({"id": format!("projects/{P}"), "project_id": P, "name": P, "number": "123456789012", "org_id": "999", "folder_id": ""}),
    );
    let own = |more: Vec<Value>| {
        [
            vec![
                project.clone(),
                sql(),
                account(json!({})),
                member(ADMIN, json!({})),
            ],
            more,
        ]
        .concat()
    };
    let alone = import(own(vec![]));
    alone.is("UnreadGuardrails", "unseenIn", &["GcpProjectShopProd"]);
    for tf in [
        "google_access_context_manager_service_perimeter.x",
        "google_iam_principal_access_boundary_policy.x",
    ] {
        let limit = res(tf, json!({"name": "x"}));
        let got = import(own(vec![limit.clone()]));
        assert_eq!(
            got.field("UnreadGuardrails", "unseenIn"),
            None,
            "{}",
            got.text
        );
        let given = import_with(&own(vec![limit]), Some(&[]));
        assert!(given.declares("UnreadGuardrails"), "{}", given.text);
    }
}

/// A deny policy of which the state does not show the rules may deny everything it can.
#[test]
fn a_deny_policy_without_its_rules_is_a_marked_deny() {
    let mut policy = denied(json!({}));
    policy["values"].as_object_mut().unwrap().remove("rules");
    let got = import(vec![
        sql(),
        account(json!({})),
        member(ADMIN, json!({})),
        policy,
    ]);
    got.has("UnreadDenyD", "deny", &format!("delete({SQL}).uncertain()"));
    assert_eq!(got.field("UnreadDenyD", "unseenIn"), None, "{}", got.text);
}

#[test]
fn drift_reads_a_claim_as_an_override_of_each() {
    let got = drifting();
    let claim = format!("override AwsAccount{A} {{ noUnseenDenials: true }}");
    let (code, out) = got.drift(str::to_string, &format!("{claim}\n{ASKS}"));
    let each = "override UnreadGuardrails { deny: [] }";
    let (want, say) = got.drift(str::to_string, &format!("{each}\n{ASKS}"));
    assert_eq!((code, out), (want, say));
    assert_eq!(code, 0);
    // A generated file that somebody changed is reported, where a claim would settle more by it.
    let field = ", unseenIn: [AwsAccount111111111111]";
    let (code, out) = got.drift(|t| t.replace(field, ""), ASKS);
    assert_eq!(code, 0, "{out}");
    let user = res(
        "aws_iam_user.usr",
        json!({"arn": format!("arn:aws:iam::{A}:user/usr"), "name": "usr", "path": "/"}),
    );
    let got = import(vec![db(), user]);
    let bounds = "bounds: [IamUserUsr]";
    let (code, out) = got.drift(
        |t| t.edit(bounds, &format!("{bounds}{field}")),
        "cannot(IamUserUsr, \"read\", DbInstanceOrders)",
    );
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("unseenIn: model"), "{out}");
}

/// What a set or a component needs besides is no part of a state, so neither the `override` that says it for a
/// `can(...).during(S)` nor one written into the file is a difference.
#[test]
fn drift_takes_what_a_set_requires_from_the_user() {
    let got = drifting();
    let outage = "const Idp: Role = { label: \"i\", needs: 1 }\nconst IdpVm: Component = { label: \"v\", type: \"vm\", scope: \"global\", fulfils: Idp }\nconst Lose: Scenario = { label: \"l\", fails: [IdpVm] }";
    let can = "can(IamRoleAtk, \"write\", SqsQueueJobs).during(Lose)";
    for requires in ["[Idp]", "[]"] {
        let over = format!("override IamRoleAtk {{ requires: {requires} }}");
        for more in [
            "",
            "\noverride SqsQueueJobs { requires: [] }",
            "\noverride SqsQueueJobs { requires: [Idp] }",
        ] {
            let (code, out) = got.drift(str::to_string, &format!("{outage}\n{over}{more}\n{can}"));
            assert_eq!(code, 0, "{requires}{more}: {out}");
        }
    }
}
