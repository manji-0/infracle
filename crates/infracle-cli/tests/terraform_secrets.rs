//! What a secret unlocks, what a restore gives and what the Data API needs, as the import reads them
//! (docs/data-policies.md, Decisions 9 and 10), through the binary. Each rule that could leave a
//! reader out stands beside the case that must still reach the database.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};

const HOME: &str = "111111111111";
const FAR: &str = "222222222222";
const SECRET: &str = "arn:aws:secretsmanager:ap-northeast-1:111111111111:secret:db-AbCdEf";
const MANAGED: &str =
    "arn:aws:secretsmanager:ap-northeast-1:111111111111:secret:rds!db-0000-XyZaBc";
const KEY: &str = "arn:aws:kms:ap-northeast-1:111111111111:key/k1";
const PASSWORD: &str = "fake-password-of-orders";
const HOST: &str = "orders.fake00.ap-northeast-1.rds.amazonaws.com";
const GET: &str = "secretsmanager:GetSecretValue";
const DB: &str = "DbInstanceOrders";
const CLUSTER: &str = "RdsClusterLedger";

fn res(address: &str, mut values: Value) -> Value {
    let data = address.strip_prefix("data.");
    let (tf_type, name) = data.unwrap_or(address).split_once('.').unwrap();
    if values.get("id").is_none() {
        values["id"] = json!(name);
    }
    let mode = if data.is_some() { "data" } else { "managed" };
    json!({"address": address, "mode": mode, "type": tf_type, "name": name,
           "schema_version": 0, "values": values})
}

/// A state of these resources. A cluster has an instance, which it needs one of.
fn state(resources: &[Value]) -> Value {
    let mut resources = resources.to_vec();
    let has = |ty: &str| resources.iter().any(|r| r["type"] == ty);
    if has("aws_rds_cluster") && !has("aws_rds_cluster_instance") {
        resources.push(res("aws_rds_cluster_instance.a", member(json!({}))));
    }
    json!({"format_version": "1.0", "terraform_version": "1.9.0",
           "values": {"root_module": {"resources": resources}}})
}

fn member(mut more: Value) -> Value {
    more["cluster_identifier"] = json!("ledger");
    more["identifier"] = json!("ledger-a");
    more["region"] = json!("ap-northeast-1");
    more["availability_zone"] = json!("ap-northeast-1a");
    more["arn"] = json!(format!("arn:aws:rds:ap-northeast-1:{HOME}:db:ledger-a"));
    more
}

fn state_file(state: &Value) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    std::fs::write(&path, state.to_string()).unwrap();
    let path = path.display().to_string();
    (dir, path)
}

fn import(resources: &[Value]) -> String {
    let (_dir, path) = state_file(&state(resources));
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    let (_dir, model) = fixture(&run.stdout);
    let check = infracle(&["check", &model]);
    assert_eq!(check.code, 0, "{}{}", check.stdout, check.stderr);
    unmarked(&path, &run.stdout)
}

fn doc(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn allow(actions: Value, resource: &str) -> Value {
    json!({"Effect": "Allow", "Action": actions, "Resource": resource})
}

fn deny(actions: Value, resource: &str) -> Value {
    json!({"Effect": "Deny", "Action": actions, "Resource": resource})
}

fn role(account: &str, name: &str, statements: Value) -> Vec<Value> {
    vec![
        res(
            &format!("aws_iam_role.{name}"),
            json!({"name": name, "arn": format!("arn:aws:iam::{account}:role/{name}"),
                   "unique_id": format!("AROA{name}"), "assume_role_policy": doc(json!([]))}),
        ),
        res(
            &format!("aws_iam_role_policy.{name}"),
            json!({"name": name, "role": name, "policy": doc(statements)}),
        ),
    ]
}

/// A role that may read the secret, and nothing else.
fn reader() -> Vec<Value> {
    role(HOME, "atk", json!([allow(json!(GET), SECRET)]))
}

fn db_with(address: &str, id: &str, mut more: Value) -> Value {
    let base = json!({"arn": format!("arn:aws:rds:ap-northeast-1:{HOME}:db:{id}"), "id": id,
        "identifier": id, "region": "ap-northeast-1", "availability_zone": "ap-northeast-1a",
        "engine": "postgres", "username": "app"});
    for (k, v) in base.as_object().unwrap() {
        if more.get(k).is_none() {
            more[k] = v.clone();
        }
    }
    res(address, more)
}

fn orders(more: Value) -> Value {
    db_with("aws_db_instance.orders", "orders", more)
}

/// The database with a known password and address.
fn known() -> Value {
    orders(json!({"password": PASSWORD, "address": HOST, "endpoint": format!("{HOST}:5432")}))
}

fn ledger(more: Value) -> Value {
    let mut more = more;
    more["arn"] = json!(format!("arn:aws:rds:ap-northeast-1:{HOME}:cluster:ledger"));
    more["id"] = json!("ledger");
    more["cluster_identifier"] = json!("ledger");
    more["engine"] = json!("aurora-postgresql");
    more["region"] = json!("ap-northeast-1");
    res("aws_rds_cluster.ledger", more)
}

fn secret() -> Value {
    res(
        "aws_secretsmanager_secret.db",
        json!({"arn": SECRET, "id": SECRET, "name": "db", "region": "ap-northeast-1"}),
    )
}

fn version(name: &str, more: Value) -> Value {
    let mut more = more;
    if more.get("secret_id").is_none() {
        more["secret_id"] = json!(SECRET);
        more["arn"] = json!(SECRET);
    }
    res(&format!("aws_secretsmanager_secret_version.{name}"), more)
}

fn value(text: &str) -> Value {
    version("db", json!({"secret_string": text}))
}

fn decl<'t>(out: &'t str, name: &str) -> &'t str {
    out.lines()
        .find(|l| l.starts_with(&format!("const {name}: ")))
        .unwrap_or_else(|| panic!("no {name} in\n{out}"))
}

fn field(out: &str, name: &str, field: &str) -> Option<String> {
    let line = decl(out, name);
    let at = line.find(&format!(", {field}: ["))? + field.len() + 4;
    let end = line[at..].find(']').unwrap() + at + 1;
    Some(line[at..end].to_string())
}

fn unlocks(out: &str) -> String {
    field(out, "SecretsmanagerSecretDb", "unlocks").unwrap_or_default()
}

fn noted(out: &str, part: &str) -> bool {
    out.lines()
        .any(|l| l.starts_with("// note: ") && l.contains(part))
}

fn note(out: &str, part: &str) {
    assert!(noted(out, part), "no note {part:?} in\n{out}");
}

const WAY_OUT: &str = "write `override SecretsmanagerSecretDb { unlocks: [] }`";

/// Whether the check, added to the generated file, is unmet.
fn reaches(out: &str, set: &str, deed: &str, target: &str) -> bool {
    let check = format!("cannot({set}, \"{deed}\", {target})");
    let (_dir, path) = fixture(&format!("{out}\n{check}\n"));
    let run = infracle(&["verify", &path]);
    let verdict = run
        .stdout
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{check}: ")).map(str::to_string));
    verdict.unwrap_or_else(|| panic!("no verdict of {check} in\n{}{}", run.stdout, run.stderr))
        == "unmet"
}

/// The reader, these resources and the secret with this value.
fn with_value(text: &str, more: Vec<Value>) -> String {
    let mut all = reader();
    all.extend([secret(), value(text)]);
    all.extend(more);
    import(&all)
}

fn with(more: Vec<Value>) -> String {
    let mut all = reader();
    all.extend(more);
    import(&all)
}

// ---- Decision 9: the evidence table --------------------------------------------------------------

#[test]
fn a_value_that_is_or_holds_the_password_unlocks_the_database() {
    let url = format!("postgres://app:{PASSWORD}@db.internal/orders");
    let nested = json!({"outer": json!({"pw": PASSWORD}).to_string()}).to_string();
    // The text above and its percent-encoded and Base64 forms are fakes made for this test.
    for text in [
        PASSWORD.to_string(),
        json!({"password": PASSWORD}).to_string(),
        json!({"a": [{"b": PASSWORD}]}).to_string(),
        url,
        nested,
        "ZmFrZS1wYXNzd29yZC1vZi1vcmRlcnM=".to_string(),
        "fake%2Dpassword%2Dof%2Dorders".to_string(),
    ] {
        let out = with_value(&text, vec![known()]);
        assert_eq!(unlocks(&out), "[DbInstanceOrdersLogin]", "{text}\n{out}");
        assert!(!noted(&out, "not proved"), "{text}\n{out}");
        assert!(reaches(&out, "IamRoleAtk", "read", DB), "{text}\n{out}");
        assert!(reaches(&out, "IamRoleAtk", "write", DB), "{text}\n{out}");
        assert!(!reaches(&out, "IamRoleAtk", "delete", DB), "{text}\n{out}");
    }
}

#[test]
fn a_value_that_names_an_address_of_the_database_unlocks_it() {
    for host in [
        HOST.to_string(),
        HOST.to_uppercase(),
        format!("{HOST}:5432"),
        format!("{HOST}."),
    ] {
        let text = json!({"host": host, "username": "report", "password": "fake-other-user"});
        let out = with_value(&text.to_string(), vec![known()]);
        assert_eq!(unlocks(&out), "[DbInstanceOrdersLogin]", "{host}\n{out}");
    }
    let by_id = json!({"dbInstanceIdentifier": "orders", "password": "fake-other-user"});
    let out = with_value(&by_id.to_string(), vec![known()]);
    assert_eq!(unlocks(&out), "[DbInstanceOrdersLogin]", "{out}");
}

#[test]
fn an_address_explains_one_password_beside_it_and_no_other_credential() {
    // One value with the settings of a whole application: the host of `orders`, and what may be the
    // password of `ledger`, which the state does not give.
    let more = || vec![known(), ledger(json!({"master_password": null}))];
    let env = |a: &str| {
        format!("# app\nDB_HOST={HOST}\nDB_PASSWORD='{a}'\nexport REPORT_PASSWORD=fake-second\n")
    };
    for text in [
        json!({"DB_HOST": HOST, "DB_PASSWORD": PASSWORD, "REPORT_PASSWORD": "fake-second"}).to_string(),
        json!({"DB_HOST": HOST, "DB_PASSWORD": "fake-other-user", "REPORT_PASSWORD": "fake-second"})
            .to_string(),
        json!({"DB_HOST": HOST, "DB_PASSWORD": PASSWORD, "REPORT": "fake-second"}).to_string(),
        json!({"DB_URL": format!("postgres://app:fake-other-user@{HOST}/x"), "REPORT_PASSWORD": "fake-second"})
            .to_string(),
        json!({"URLS": format!("postgres://app:{PASSWORD}@{HOST}/x,postgres://app:fake-second@db.internal/y")})
            .to_string(),
        env(PASSWORD),
        env("fake-other-user"),
    ] {
        let out = with_value(&text, more());
        assert!(reaches(&out, "IamRoleAtk", "read", DB), "{text}\n{out}");
        assert!(reaches(&out, "IamRoleAtk", "read", CLUSTER), "{text}\n{out}");
        note(&out, WAY_OUT);
    }
    // What the address does explain opens nothing else.
    for text in [
        json!({"host": HOST, "username": "report-user", "password": "fake-other-user"}).to_string(),
        format!("postgres://app:fake-other-user@{HOST}/x"),
        format!("host={HOST} user=app password=fake-other-user"),
        format!("HOST={HOST}\nPASSWORD=fake-other-user\n"),
    ] {
        let out = with_value(&text, more());
        assert_eq!(unlocks(&out), "[DbInstanceOrdersLogin]", "{text}\n{out}");
    }
}

#[test]
fn an_address_or_a_key_explains_no_credential_of_the_other_kind() {
    let id = "AKIAFAKEFAKEFAKEFAKE";
    let fake = "fakefakefakefakefakefakefakefakefakefake";
    let user = |key: Option<Value>| {
        let ci = json!({"name": "ci", "arn": format!("arn:aws:iam::{HOME}:user/ci")});
        let mut all = vec![
            res("aws_iam_user.ci", ci),
            res(
                "aws_iam_user_policy.ci",
                json!({"name": "ci", "user": "ci", "policy": doc(json!([allow(json!("s3:GetObject"), "*")]))}),
            ),
            known(),
        ];
        all.extend(key.map(|k| res("aws_iam_access_key.ci", k)));
        all
    };
    let held = |out: &str| reaches(out, "IamRoleAtk", "hold", "IamUserCi");
    // The key is of no resource of the state.
    let text = json!({"DB_HOST": HOST, "DB_PASSWORD": PASSWORD, "AWS_ACCESS_KEY_ID": id,
                      "AWS_SECRET_ACCESS_KEY": fake});
    assert!(held(&with_value(&text.to_string(), user(None))));
    // The state has the key without its secret, and the value has a text as long as one.
    let text = json!({"DB_HOST": HOST, "DB_PASSWORD": PASSWORD, "TOKEN": fake});
    let key = json!({"user": "ci", "id": id, "secret": null});
    assert!(held(&with_value(&text.to_string(), user(Some(key)))));
    // The address names a login, which an access key is not.
    let text = json!({"DB_HOST": HOST, "AWS_SECRET_ACCESS_KEY": fake});
    let key = json!({"user": "ci", "id": id, "secret": null});
    assert!(held(&with_value(&text.to_string(), user(Some(key)))));
    // The key is the user's, and the password beside it may be the database's.
    let text = json!({"id": id, "secret": fake, "db_password": "fake-maybe-it"});
    let mut all = user(Some(json!({"user": "ci", "id": id, "secret": null})));
    all.retain(|r| r["type"] != "aws_db_instance");
    all.push(orders(json!({"password": null})));
    let out = with_value(&text.to_string(), all.clone());
    assert!(held(&out), "{out}");
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    // The secret of a key explains itself by the id beside it.
    let text = json!({"id": id, "secret": fake});
    let out = with_value(&text.to_string(), all);
    assert_eq!(unlocks(&out), "[IamUserCi]", "{out}");
}

#[test]
fn an_address_the_state_does_not_give_is_matched_by_the_identifier() {
    // `address` is known after apply; RDS builds it from the identifier.
    let text = json!({"host": HOST, "password": "fake-other-user"}).to_string();
    let db = orders(json!({"password": PASSWORD, "address": null, "endpoint": null}));
    let out = with_value(&text, vec![db]);
    assert_eq!(unlocks(&out), "[DbInstanceOrdersLogin]", "{out}");
}

#[test]
fn a_host_of_a_cluster_its_instance_its_proxy_or_a_record_names_the_database() {
    let part = |name: &str| format!("{name}.fake00.ap-northeast-1.rds.amazonaws.com");
    let cluster = ledger(
        json!({"master_password": PASSWORD, "endpoint": part("ledger.cluster"),
                                "reader_endpoint": part("ledger.cluster-ro")}),
    );
    let more = vec![
        cluster,
        res(
            "aws_rds_cluster_instance.a",
            member(json!({"endpoint": part("ledger-a")})),
        ),
        res(
            "aws_db_proxy.p",
            json!({"name": "p", "endpoint": part("p.proxy-1"), "auth": [], "region": "ap-northeast-1",
                   "arn": format!("arn:aws:rds:ap-northeast-1:{HOME}:db-proxy:prx-1")}),
        ),
        res(
            "aws_db_proxy_target.p",
            json!({"db_proxy_name": "p", "db_cluster_identifier": "ledger"}),
        ),
        res(
            "aws_route53_record.db",
            json!({"name": "db.example.test", "fqdn": "db.example.test", "type": "CNAME",
                   "records": [part("ledger.cluster")]}),
        ),
    ];
    for host in [
        part("ledger.cluster"),
        part("ledger.cluster-ro"),
        part("ledger-a"),
        part("p.proxy-1"),
        "db.example.test".to_string(),
    ] {
        let text = json!({"host": host, "password": "fake-other-user"}).to_string();
        let out = with_value(&text, more.clone());
        assert_eq!(unlocks(&out), "[RdsClusterLedgerLogin]", "{host}\n{out}");
    }
}

#[test]
fn a_value_that_is_nothing_of_the_state_unlocks_nothing() {
    for text in [
        r#"{"token": "of another service"}"#,
        r#"{"host": "api.example.test", "port": 443}"#,
        // Another database's address that only starts or ends alike.
        r#"{"host": "my-orders.fake00.ap-northeast-1.rds.amazonaws.com"}"#,
        "short",
    ] {
        let out = with_value(text, vec![known()]);
        assert_eq!(unlocks(&out), "", "{text}\n{out}");
        assert!(!reaches(&out, "IamRoleAtk", "read", DB), "{text}\n{out}");
    }
}

#[test]
fn what_the_state_does_not_show_of_a_secret_is_read_as_every_open_login() {
    let cases: Vec<(&str, Vec<Value>)> = vec![
        ("no version", vec![]),
        (
            "a null value",
            vec![version("db", json!({"secret_string": null}))],
        ),
        (
            "a write-only value",
            vec![version("db", json!({"secret_string_wo_version": 1}))],
        ),
        (
            "a binary",
            vec![version("db", json!({"secret_binary": "AAEC"}))],
        ),
        ("broken JSON", vec![value(r#"{"password": "fake"#)]),
        (
            "a password that is no database's",
            vec![value(r#"{"password": "fake-unknown-one"}"#)],
        ),
        (
            "a login in a URL",
            vec![value("mysql://app:fake-unknown-one@db.internal/x")],
        ),
        (
            "one version known and one not",
            vec![
                value(r#"{"token": "x"}"#),
                version("other", json!({"secret_string": null})),
            ],
        ),
        (
            "a version of a secret not known yet",
            vec![
                value(r#"{"token": "x"}"#),
                version(
                    "other",
                    json!({"secret_id": null, "secret_string": PASSWORD}),
                ),
            ],
        ),
        (
            "rotation",
            vec![
                value(r#"{"token": "x"}"#),
                res(
                    "aws_secretsmanager_secret_rotation.db",
                    json!({"secret_id": SECRET, "rotation_enabled": true}),
                ),
            ],
        ),
    ];
    for (name, versions) in cases {
        let mut all = vec![secret(), known()];
        all.extend(versions);
        let out = with(all);
        assert_eq!(unlocks(&out), "[DbInstanceOrdersLogin]", "{name}\n{out}");
        // The value of that version is known: it is a login of whichever secret it is of.
        assert!(
            name.contains("not known yet") || noted(&out, WAY_OUT),
            "{name}\n{out}"
        );
        assert!(reaches(&out, "IamRoleAtk", "read", DB), "{name}\n{out}");
    }
}

#[test]
fn a_known_value_is_compared_only_with_passwords_the_state_gives() {
    // Under the key `token` stands what may be the password nobody wrote in the state.
    let db = || orders(json!({"password": null, "password_wo_version": 1}));
    let out = with_value(r#"{"token": "fake-maybe-it"}"#, vec![db()]);
    assert_eq!(unlocks(&out), "[DbInstanceOrdersLogin]", "{out}");
    note(
        &out,
        "the password of aws_db_instance.orders is not in the state",
    );
    note(&out, WAY_OUT);
    // Too short for any engine: no password.
    let out = with_value(r#"{"token": "short"}"#, vec![db()]);
    assert_eq!(unlocks(&out), "", "{out}");
}

#[test]
fn a_login_whose_own_place_is_proven_is_not_read_into_an_unknown_secret() {
    // RDS keeps the password of `orders` itself, so a secret nobody can read holds that of `ledger`.
    let db = orders(json!({"master_user_secret": [{"secret_arn": MANAGED,
        "kms_key_id": "alias/aws/secretsmanager", "secret_status": "active"}],
        "manage_master_user_password": true}));
    let out = with(vec![
        secret(),
        db,
        ledger(json!({"master_password": PASSWORD})),
    ]);
    assert_eq!(unlocks(&out), "[RdsClusterLedgerLogin]", "{out}");
    assert_eq!(
        field(&out, "DbInstanceOrdersMasterSecret", "unlocks").unwrap(),
        "[DbInstanceOrdersLogin]"
    );
    assert!(!reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    assert!(reaches(&out, "IamRoleAtk", "read", CLUSTER), "{out}");
}

#[test]
fn a_user_other_than_the_master_proves_no_place() {
    // The first secret names the database's host with another user's password: where the master's
    // is stays open, so the unknown one may hold it.
    let second = "arn:aws:secretsmanager:ap-northeast-1:111111111111:secret:two-AbCdEf";
    let text = json!({"host": HOST, "username": "report", "password": "fake-other-user"});
    let mut all = role(HOME, "atk", json!([allow(json!(GET), second)]));
    all.extend([
        secret(),
        value(&text.to_string()),
        known(),
        res(
            "aws_secretsmanager_secret.two",
            json!({"arn": second, "id": second, "name": "two"}),
        ),
    ]);
    let out = import(&all);
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
}

#[test]
fn one_secret_unlocks_two_databases_and_a_login_is_written_once() {
    let other = db_with(
        "aws_db_instance.audit",
        "audit",
        json!({"password": PASSWORD}),
    );
    let out = with_value(PASSWORD, vec![known(), other]);
    let list = unlocks(&out);
    assert!(
        list.contains("DbInstanceOrdersLogin") && list.contains("DbInstanceAuditLogin"),
        "{out}"
    );
    assert!(
        reaches(&out, "IamRoleAtk", "write", "DbInstanceAudit"),
        "{out}"
    );
}

#[test]
fn a_replica_has_the_logins_of_its_source_and_a_restored_copy_may_keep_them() {
    let replica = db_with(
        "aws_db_instance.replica",
        "replica",
        json!({"replicate_source_db": "orders"}),
    );
    let restored = db_with(
        "aws_db_instance.restored",
        "restored",
        json!({"password": "fake-new-password",
               "restore_to_point_in_time": [{"source_db_instance_identifier": "orders"}]}),
    );
    let out = with_value(PASSWORD, vec![known(), replica, restored]);
    for db in [
        "DbInstanceOrders",
        "DbInstanceReplica",
        "DbInstanceRestored",
    ] {
        assert!(reaches(&out, "IamRoleAtk", "read", db), "{db}\n{out}");
    }
    note(
        &out,
        "aws_db_instance.restored was restored or replicated from aws_db_instance.orders",
    );
}

#[test]
fn a_proxy_opens_its_targets_with_its_secret() {
    let proxy = |arn: Value| {
        res(
            "aws_db_proxy.p",
            json!({"name": "p", "region": "ap-northeast-1",
                   "arn": format!("arn:aws:rds:ap-northeast-1:{HOME}:db-proxy:prx-1"),
                   "auth": [{"auth_scheme": "SECRETS", "secret_arn": arn}]}),
        )
    };
    let target = res(
        "aws_db_proxy_target.p",
        json!({"db_proxy_name": "p", "db_instance_identifier": "orders"}),
    );
    let other = || ledger(json!({"master_password": "fake-of-ledger"}));
    let out = with(vec![
        secret(),
        known(),
        other(),
        proxy(json!(SECRET)),
        target.clone(),
    ]);
    assert_eq!(unlocks(&out), "[DbInstanceOrdersLogin]", "{out}");
    // No target in the state: it may be any database.
    let out = with(vec![secret(), known(), other(), proxy(json!(SECRET))]);
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    assert!(reaches(&out, "IamRoleAtk", "read", CLUSTER), "{out}");
    note(&out, "does not show every target");
    // A secret of no resource of the state.
    let out = with(vec![known(), proxy(json!(SECRET)), target.clone()]);
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    // An ARN known only after apply.
    let out = with(vec![known(), proxy(Value::Null), target]);
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
}

#[test]
fn an_identifier_two_databases_share_proves_no_place_of_either() {
    // One identifier may be used in each Region. The replica's source is the one of its Region or
    // named by its ARN, and what is known of one says nothing of the other.
    let far = "arn:aws:rds:eu-west-1:111111111111:db:orders";
    let second = |more: Value| {
        let mut more = more;
        more["arn"] = json!(far);
        more["region"] = json!("eu-west-1");
        more["availability_zone"] = json!("eu-west-1a");
        db_with("aws_db_instance.far", "orders", more)
    };
    let replica = |source: &str| {
        db_with(
            "aws_db_instance.replica",
            "replica",
            json!({"replicate_source_db": source}),
        )
    };
    let block = json!([{"secret_arn": MANAGED, "kms_key_id": "alias/aws/secretsmanager"}]);
    let out = with(vec![
        secret(),
        managed_db(block.clone()),
        second(json!({})),
        replica("orders"),
    ]);
    assert!(
        reaches(&out, "IamRoleAtk", "read", "DbInstanceFar"),
        "{out}"
    );
    let other = || second(json!({"password": "fake-of-the-far-one"}));
    let out = with_value(PASSWORD, vec![known(), other(), replica(far)]);
    assert!(
        !reaches(&out, "IamRoleAtk", "read", "DbInstanceReplica"),
        "{out}"
    );
    let out = with_value(PASSWORD, vec![known(), other(), replica("orders")]);
    assert!(
        reaches(&out, "IamRoleAtk", "read", "DbInstanceReplica"),
        "{out}"
    );
    assert!(
        !reaches(&out, "IamRoleAtk", "read", "DbInstanceFar"),
        "{out}"
    );
    // A name no database of the replica's Region has may be that of each: assumed, not proven.
    let mut lost = replica("orders");
    lost["values"]["arn"] = json!("arn:aws:rds:us-east-1:111111111111:db:replica");
    lost["values"]["region"] = json!("us-east-1");
    let out = with_value(PASSWORD, vec![known(), other(), lost]);
    assert!(
        reaches(&out, "IamRoleAtk", "read", "DbInstanceReplica"),
        "{out}"
    );
}

#[test]
fn a_secret_name_two_regions_share_shows_neither_secret_whole() {
    let far = SECRET.replace("ap-northeast-1", "eu-west-1");
    let second = res(
        "aws_secretsmanager_secret.far",
        json!({"arn": far, "id": far, "name": "db", "region": "eu-west-1"}),
    );
    // The version is of the first, by its ARN or by nothing but the name.
    for arn in [json!(SECRET), Value::Null] {
        let mut all = role(HOME, "atk", json!([allow(json!(GET), &far)]));
        let v = json!({"secret_id": "db", "arn": arn, "secret_string": r#"{"token": "x"}"#});
        all.extend([secret(), second.clone(), version("db", v), known()]);
        let out = import(&all);
        assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    }
    // The other secret is in no resource: its version still shows what it holds.
    let mut all = role(HOME, "atk", json!([allow(json!(GET), &far)]));
    let v = json!({"secret_id": "db", "arn": far, "secret_string": PASSWORD});
    all.extend([
        secret(),
        version(
            "own",
            json!({"secret_string": r#"{"token": "x"}"#,
                "secret_id": SECRET, "arn": SECRET}),
        ),
        version("db", v),
        known(),
    ]);
    let out = import(&all);
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
}

#[test]
fn a_database_whose_engine_is_not_given_may_be_oracle() {
    let run = |engine: Value| {
        let mut all = role(
            HOME,
            "maker",
            json!([allow(json!([RESTORE, "secretsmanager:CreateSecret"]), "*")]),
        );
        all.extend(role(HOME, "atk", json!([allow(json!(GET), "*")])));
        let mut db = orders(json!({}));
        db["values"]["engine"] = engine;
        all.push(db);
        reaches(&import(&all), "IamRoleAtk", "read", DB)
    };
    assert!(run(Value::Null));
    assert!(!run(json!("mysql")));
}

#[test]
fn two_proxies_whose_secrets_nobody_can_name_yet_have_two() {
    let proxy = |name: &str| {
        res(
            &format!("aws_db_proxy.{name}"),
            json!({"name": name, "region": "ap-northeast-1",
                   "arn": format!("arn:aws:rds:ap-northeast-1:{HOME}:db-proxy:prx-{name}"),
                   "auth": [{"auth_scheme": "SECRETS", "secret_arn": null}]}),
        )
    };
    let out = with(vec![
        known(),
        ledger(json!({"master_password": "fake-of-ledger"})),
        proxy("p"),
        proxy("q"),
        res(
            "aws_db_proxy_target.p",
            json!({"db_proxy_name": "p", "db_instance_identifier": "orders"}),
        ),
        res(
            "aws_db_proxy_target.q",
            json!({"db_proxy_name": "q", "db_cluster_identifier": "ledger"}),
        ),
    ]);
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    assert!(reaches(&out, "IamRoleAtk", "read", CLUSTER), "{out}");
}

#[test]
fn a_version_of_a_secret_nobody_names_is_of_one_and_proves_no_other_whole() {
    let loose = || version("x", json!({"secret_id": null, "secret_string": PASSWORD}));
    let out = with(vec![known(), loose()]);
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    // The secret has no version of its own: this one says nothing of the rest of what it holds.
    let other = ledger(json!({"master_password": "fake-of-ledger"}));
    let out = with(vec![secret(), known(), other, loose()]);
    assert!(reaches(&out, "IamRoleAtk", "read", CLUSTER), "{out}");
}

#[test]
fn a_guardrail_on_the_account_closes_the_secret_and_the_copy_only_whole() {
    let run = |denied: Value| {
        let mut all = role(
            HOME,
            "atk",
            json!([allow(json!([RESTORE, "rds:ModifyDBInstance", GET]), "*")]),
        );
        all.extend([
            orders(json!({"manage_master_user_password": true, "resource_id": "db-ORDERS",
                          "master_user_secret": [{"secret_arn": MANAGED}]})),
            res(
                "aws_organizations_organization.o",
                json!({"id": "o-1", "master_account_id": "333333333333",
                       "roots": [{"id": "r-1", "arn": "arn:aws:organizations::333333333333:root/o-1/r-1"}],
                       "accounts": []}),
            ),
            res(
                "aws_organizations_policy.p",
                json!({"id": "p-1", "name": "p", "type": "SERVICE_CONTROL_POLICY",
                       "arn": "arn:aws:organizations::333333333333:policy/o-1/service_control_policy/p-1",
                       "content": doc(json!([allow(json!("*"), "*"), denied]))}),
            ),
            res(
                "aws_organizations_policy_attachment.p",
                json!({"policy_id": "p-1", "target_id": HOME}),
            ),
        ]);
        let out = import(&all);
        assert!(!noted(&out, "it binds none"), "{out}");
        reaches(&out, "IamRoleAtk", "read", DB)
    };
    assert!(run(deny(json!("s3:*"), "*")));
    // The secret alone is closed: a new master password still opens the database and a copy.
    assert!(run(deny(json!("secretsmanager:*"), "*")));
    assert!(run(deny(
        json!(["secretsmanager:*", "rds:*", "rds-db:*"]),
        "arn:aws:rds:ap-northeast-1:111111111111:db:orders"
    )));
    assert!(!run(deny(
        json!(["secretsmanager:*", "rds:*", "rds-db:*"]),
        "*"
    )));
}

#[test]
fn an_access_key_in_a_secret_is_the_user() {
    let id = "AKIAFAKEFAKEFAKEFAKE";
    let fake = "fakefakefakefakefakefakefakefakefakefake";
    let user = |key: Value| {
        vec![
            res(
                "aws_iam_user.ci",
                json!({"name": "ci", "arn": format!("arn:aws:iam::{HOME}:user/ci")}),
            ),
            res(
                "aws_iam_user_policy.ci",
                json!({"name": "ci", "user": "ci",
                       "policy": doc(json!([allow(json!("rds:DeleteDBInstance"), "*")]))}),
            ),
            res("aws_iam_access_key.ci", key),
            known(),
        ]
    };
    let whole = || json!({"user": "ci", "id": id, "secret": fake});
    for text in [
        json!({"AWS_ACCESS_KEY_ID": id}).to_string(),
        json!({"secretAccessKey": fake}).to_string(),
        format!("[default]\naws_access_key_id = {id}\n"),
    ] {
        let out = with_value(&text, user(whole()));
        assert!(unlocks(&out).contains("IamUserCi"), "{text}\n{out}");
        assert!(reaches(&out, "IamRoleAtk", "hold", "IamUserCi"), "{out}");
        assert!(reaches(&out, "IamRoleAtk", "delete", DB), "{text}\n{out}");
    }
    // The secret part is not in the state, and the value has a text as long as one.
    let text = json!({"token": fake}).to_string();
    let out = with_value(&text, user(json!({"user": "ci", "id": id, "secret": null})));
    assert!(reaches(&out, "IamRoleAtk", "hold", "IamUserCi"), "{out}");
    note(
        &out,
        "the access key of aws_iam_user.ci is not in the state",
    );
    // A key of no resource: some user of the account.
    let text = json!({"AWS_ACCESS_KEY_ID": "AKIAOTHEROTHEROTHER0"}).to_string();
    let mut all = user(whole());
    all.retain(|r| r["type"] != "aws_iam_access_key");
    let out = with_value(&text, all);
    note(
        &out,
        "an access key that is no aws_iam_access_key of the state",
    );
    assert!(reaches(&out, "IamRoleAtk", "hold", "IamUserCi"), "{out}");
}

#[test]
fn a_database_with_a_secret_has_one_note_about_users_made_with_sql() {
    let out = with_value(PASSWORD, vec![known()]);
    let lines = out
        .lines()
        .filter(|l| l.contains("made in it with SQL"))
        .count();
    assert_eq!(lines, 1, "{out}");
    let out = with(vec![known()]);
    assert!(!noted(&out, "made in it with SQL"), "{out}");
}

#[test]
fn what_is_made_outside_terraform_and_may_be_in_a_secret_has_a_note() {
    let later = "a version added to it outside Terraform is in no state";
    let made = "a key made outside Terraform is in no state";
    let user = || {
        let arn = format!("arn:aws:iam::{HOME}:user/ci");
        res("aws_iam_user.ci", json!({"name": "ci", "arn": arn}))
    };
    // The value is known, and it holds no login of the database.
    let out = with_value("nothing", vec![known(), user()]);
    note(&out, later);
    assert!(!noted(&out, made), "{out}");
    // It holds the only login there is.
    let out = with_value(PASSWORD, vec![known()]);
    assert!(!noted(&out, later), "{out}");
    // The value is not known: every login and key of the state is read, and no other.
    let out = with(vec![secret(), known(), user()]);
    note(&out, made);
    assert!(!noted(&out, later), "{out}");
    let out = with(vec![secret(), known()]);
    assert!(!noted(&out, made), "{out}");
    // RDS alone writes the secret of a master password.
    let managed = json!([{"secret_arn": MANAGED, "secret_status": "active"}]);
    let out = with(vec![managed_db(managed), user()]);
    assert!(!noted(&out, later) && !noted(&out, made), "{out}");
}

#[test]
fn an_administrator_pattern_matches_no_login() {
    let mut all = role(
        HOME,
        "admin",
        json!([allow(json!("*"), "*"), deny(json!("rds-db:connect"), "*")]),
    );
    all.extend(reader());
    all.extend([secret(), value(PASSWORD), known()]);
    let out = import(&all);
    assert!(
        decl(&out, "DbInstanceOrdersLogin").contains("account: Derived"),
        "{out}"
    );
    assert!(
        decl(&out, "DbInstanceOrdersLogin").contains("trusts: []"),
        "{out}"
    );
}

// ---- the secret RDS manages ---------------------------------------------------------------------

fn managed_db(secret: Value) -> Value {
    orders(json!({"manage_master_user_password": true, "master_user_secret": secret}))
}

#[test]
fn a_managed_secret_whose_arn_is_not_known_yet_is_read_by_who_may_read_one_of_rds() {
    for resource in [
        "*",
        "arn:aws:secretsmanager:*:*:secret:rds!*",
        MANAGED,
        "arn:aws:secretsmanager:ap-northeast-1:111111111111:secret:rds!db-*",
    ] {
        let mut all = role(HOME, "atk", json!([allow(json!(GET), resource)]));
        all.push(managed_db(json!([])));
        let out = import(&all);
        assert!(reaches(&out, "IamRoleAtk", "read", DB), "{resource}\n{out}");
        note(&out, "the state does not give its ARN");
    }
    // Another service's, or a name of one's own.
    let mut all = role(HOME, "atk", json!([allow(json!(GET), SECRET)]));
    all.push(managed_db(json!([])));
    let out = import(&all);
    assert!(!reaches(&out, "IamRoleAtk", "read", DB), "{out}");
}

#[test]
fn a_deny_of_one_managed_secret_does_not_cover_the_one_not_known_yet() {
    let run = |denied: &str| {
        let mut all = role(
            HOME,
            "atk",
            json!([allow(json!(GET), "*"), deny(json!(GET), denied)]),
        );
        all.push(managed_db(json!([])));
        reaches(&import(&all), "IamRoleAtk", "read", DB)
    };
    assert!(run(MANAGED));
    assert!(!run("arn:aws:secretsmanager:*:*:secret:rds!*"));
}

#[test]
fn a_sealed_secret_needs_the_key_and_then_gives_the_login() {
    let key = res(
        "aws_kms_key.k",
        json!({"arn": KEY, "key_id": "k1", "id": "k1", "policy": doc(json!([
            {"Effect": "Allow", "Principal": {"AWS": format!("arn:aws:iam::{HOME}:root")},
             "Action": "kms:*", "Resource": "*"}]))}),
    );
    let block = json!([{"secret_arn": MANAGED, "kms_key_id": KEY, "secret_status": "active"}]);
    let run = |statements: Value| {
        let mut all = role(HOME, "atk", statements);
        all.extend([key.clone(), managed_db(block.clone())]);
        import(&all)
    };
    let out = run(json!([allow(json!(GET), MANAGED)]));
    assert!(!reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    let out = run(json!([
        allow(json!(GET), MANAGED),
        allow(json!("kms:Decrypt"), KEY)
    ]));
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
}

#[test]
fn a_secret_with_no_arn_is_matched_by_every_arn_its_name_allows() {
    let bare = |name: Value| {
        res(
            "aws_secretsmanager_secret.db",
            json!({"arn": null, "id": null, "name": name}),
        )
    };
    let versioned = version("db", json!({"secret_id": null, "secret_string": PASSWORD}));
    let run = |name: Value, resource: &str| {
        let mut all = role(HOME, "atk", json!([allow(json!(GET), resource)]));
        all.extend([bare(name), versioned.clone(), known()]);
        reaches(&import(&all), "IamRoleAtk", "read", DB)
    };
    assert!(run(json!("db"), SECRET));
    assert!(run(
        json!("db"),
        "arn:aws:secretsmanager:*:*:secret:db-??????"
    ));
    assert!(run(Value::Null, SECRET));
    assert!(!run(json!("other"), SECRET));
}

#[test]
fn a_replica_of_a_secret_holds_its_value_in_another_region() {
    let mut s = secret();
    s["values"]["replica"] = json!([{"region": "eu-west-1"}]);
    let far = SECRET.replace("ap-northeast-1", "eu-west-1");
    let run = |statements: Value| {
        let mut all = role(HOME, "atk", statements);
        all.extend([s.clone(), value(PASSWORD), known()]);
        reaches(&import(&all), "IamRoleAtk", "read", DB)
    };
    assert!(run(json!([allow(json!(GET), &far)])));
    // A deny of the primary leaves the replica open.
    assert!(run(json!([
        allow(json!(GET), "*"),
        deny(json!(GET), SECRET)
    ])));
    assert!(!run(json!([
        allow(json!(GET), "*"),
        {"Effect": "Deny", "Action": GET, "Resource": [SECRET, far]}
    ])));
}

#[test]
fn a_secret_read_by_data_or_named_by_a_version_only_is_a_component() {
    let data = res(
        "data.aws_secretsmanager_secret_version.db",
        json!({"secret_id": SECRET, "arn": SECRET, "secret_string": PASSWORD}),
    );
    let out = with(vec![known(), data]);
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    let by_name = version("db", json!({"secret_id": "db", "secret_string": PASSWORD}));
    let out = with(vec![known(), by_name]);
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
}

// ---- boundaries, sessions, accounts -------------------------------------------------------------

#[test]
fn a_boundary_that_keeps_a_role_from_the_secret_keeps_it_from_the_login() {
    let boundary = |statements: Value| {
        res(
            "aws_iam_policy.b",
            json!({"name": "b", "arn": format!("arn:aws:iam::{HOME}:policy/b"),
                   "policy": doc(statements)}),
        )
    };
    let run = |statements: Value| {
        let mut all = reader();
        all[0]["values"]["permissions_boundary"] = json!(format!("arn:aws:iam::{HOME}:policy/b"));
        all.extend([secret(), value(PASSWORD), known(), boundary(statements)]);
        reaches(&import(&all), "IamRoleAtk", "read", DB)
    };
    // The boundary limits the request of the secret, not what its reader then logs in to.
    assert!(run(json!([allow(json!(GET), "*")])));
    assert!(!run(json!([allow(json!("rds:*"), "*")])));
}

#[test]
fn a_session_the_secrets_policy_names_reads_it_past_the_boundary() {
    let session = format!("arn:aws:sts::{HOME}:assumed-role/atk/one");
    let mut s = secret();
    s["values"]["policy"] = json!(doc(json!([
        {"Effect": "Allow", "Principal": {"AWS": session}, "Action": GET, "Resource": "*"}
    ])));
    let mut all = role(HOME, "atk", json!([]));
    all[0]["values"]["permissions_boundary"] = json!(format!("arn:aws:iam::{HOME}:policy/b"));
    all.extend([
        s,
        value(PASSWORD),
        known(),
        res(
            "aws_iam_policy.b",
            json!({"name": "b", "arn": format!("arn:aws:iam::{HOME}:policy/b"),
                   "policy": doc(json!([allow(json!("s3:*"), "*")]))}),
        ),
    ]);
    let out = import(&all);
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
}

#[test]
fn a_secret_in_another_account_than_the_database_still_opens_it() {
    let far = SECRET.replace(HOME, FAR);
    let s = res(
        "aws_secretsmanager_secret.db",
        json!({"arn": far, "id": far, "name": "db", "region": "ap-northeast-1"}),
    );
    let v = version("db", json!({"secret_id": far, "secret_string": PASSWORD}));
    let mut all = role(FAR, "atk", json!([allow(json!(GET), &far)]));
    all.extend([s, v, known()]);
    let out = import(&all);
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
}

// ---- Decision 10: a restored copy ----------------------------------------------------------------

const RESTORE: &str = "rds:RestoreDBInstanceFromDBSnapshot";

fn copy_run(mut more: Value, statements: Value) -> String {
    more["resource_id"] = json!("db-ORDERS");
    let mut all = role(HOME, "atk", statements);
    all.push(orders(more));
    import(&all)
}

#[test]
fn a_restore_alone_opens_nothing_and_each_way_in_opens_the_copy() {
    let restore = allow(json!(RESTORE), "*");
    let out = copy_run(json!({}), json!([restore]));
    assert!(!reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    note(&out, "whether a copy exists is not");
    assert!(
        decl(&out, "DbInstanceOrdersCopy").contains("createdBy: [IamRoleAtk]"),
        "{out}"
    );
    for more in [
        allow(json!("rds:ModifyDBInstance"), "*"),
        allow(
            json!("rds:ModifyDBInstance"),
            "arn:aws:rds:ap-northeast-1:111111111111:db:copy-*",
        ),
        allow(
            json!("rds-db:connect"),
            "arn:aws:rds-db:*:*:dbuser:db-*/app",
        ),
    ] {
        let out = copy_run(json!({}), json!([restore, more]));
        assert!(reaches(&out, "IamRoleAtk", "read", DB), "{more}\n{out}");
    }
    for more in [
        // Another database's user, a made secret nobody may create, a secret of one's own.
        allow(
            json!("rds-db:connect"),
            "arn:aws:rds-db:ap-northeast-1:111111111111:dbuser:db-OTHER/app",
        ),
        allow(json!(GET), "*"),
        allow(json!([GET, "secretsmanager:CreateSecret"]), SECRET),
    ] {
        for engine in ["postgres", "oracle-ee"] {
            let out = copy_run(json!({"engine": engine}), json!([restore, more]));
            assert!(!reaches(&out, "IamRoleAtk", "read", DB), "{more}\n{out}");
        }
    }
}

/// `ManageMasterUserPassword` of a restore "Applies to RDS for Oracle only", and RDS Custom has no
/// password in Secrets Manager.
#[test]
fn a_restore_hands_the_password_to_a_secret_for_oracle_only() {
    for more in [
        allow(json!([GET, "secretsmanager:CreateSecret"]), "*"),
        allow(
            json!([
                "secretsmanager:CreateSecret",
                "secretsmanager:PutResourcePolicy"
            ]),
            "*",
        ),
    ] {
        for (engine, opens) in [
            (json!("oracle-ee"), true),
            (json!("oracle-se2-cdb"), true),
            (Value::Null, true),
            (json!("postgres"), false),
            (json!("custom-oracle-ee"), false),
        ] {
            let mut all = role(HOME, "atk", json!([allow(json!(RESTORE), "*"), more]));
            let mut db = orders(json!({"resource_id": "db-ORDERS"}));
            db["values"]["engine"] = engine.clone();
            all.push(db);
            let out = import(&all);
            assert_eq!(
                reaches(&out, "IamRoleAtk", "read", DB),
                opens,
                "{engine} {more}\n{out}"
            );
            assert_eq!(
                noted(&out, "or read the secret RDS makes for one"),
                opens,
                "{engine}\n{out}"
            );
        }
    }
}

// ---- tenant databases -----------------------------------------------------------------------------

/// Engine and `multi_tenant` of an instance, and whether it may hold tenant databases: "supported
/// only for RDS for Oracle CDB instances using the multi-tenant configuration".
fn tenancy() -> Vec<(Value, Value, bool)> {
    vec![
        (json!("oracle-ee-cdb"), json!(true), true),
        (json!("oracle-se2-cdb"), Value::Null, true),
        (Value::Null, Value::Null, true),
        (json!("oracle-ee-cdb"), json!(false), false),
        (json!("oracle-ee"), Value::Null, false),
        (json!("custom-oracle-ee-cdb"), Value::Null, false),
        (json!("postgres"), Value::Null, false),
    ]
}

fn tenant_run(engine: &Value, tenants: &Value, statements: Value) -> String {
    let mut all = role(HOME, "atk", statements);
    let mut db = orders(json!({"resource_id": "db-ORDERS", "multi_tenant": tenants}));
    db["values"]["engine"] = engine.clone();
    all.push(db);
    import(&all)
}

#[test]
fn who_modifies_a_tenant_database_resets_its_master_password() {
    let action = json!("rds:ModifyTenantDatabase");
    for (engine, tenants, holds) in tenancy() {
        let out = tenant_run(&engine, &tenants, json!([allow(action.clone(), "*")]));
        for deed in ["read", "write"] {
            assert_eq!(
                reaches(&out, "IamRoleAtk", deed, DB),
                holds,
                "{engine} {tenants} {deed}\n{out}"
            );
        }
        assert!(!reaches(&out, "IamRoleAtk", "delete", DB), "{out}");
    }
    let cdb = json!("oracle-ee-cdb");
    let run = |resource: &str| {
        let out = tenant_run(&cdb, &json!(true), json!([allow(action.clone(), resource)]));
        reaches(&out, "IamRoleAtk", "read", DB)
    };
    assert!(run("arn:aws:rds:*:*:db:orders"));
    assert!(!run("arn:aws:rds:*:*:db:other"));
}

#[test]
fn a_deny_need_cover_tenant_databases_only_where_an_instance_may_hold_them() {
    let ways = json!([
        "rds:ModifyDBInstance",
        "rds-db:connect",
        "rds:CreateDBSnapshot",
        "rds:StartExportTask"
    ]);
    for (engine, tenants, holds) in tenancy() {
        let out = tenant_run(
            &engine,
            &tenants,
            json!([allow(json!("rds:*"), "*"), deny(ways.clone(), "*")]),
        );
        assert_eq!(
            reaches(&out, "IamRoleAtk", "write", DB),
            holds,
            "{engine} {tenants}\n{out}"
        );
    }
}

#[test]
fn a_copy_with_tenant_databases_is_opened_by_modifying_one() {
    for (engine, tenants, holds) in tenancy() {
        let out = tenant_run(
            &engine,
            &tenants,
            json!([
                allow(json!(RESTORE), "*"),
                allow(
                    json!("rds:ModifyTenantDatabase"),
                    "arn:aws:rds:ap-northeast-1:111111111111:db:copy-*"
                )
            ]),
        );
        assert_eq!(
            reaches(&out, "IamRoleAtk", "read", DB),
            holds,
            "{engine} {tenants}\n{out}"
        );
        assert!(!reaches(&out, "IamRoleAtk", "write", DB), "{out}");
    }
}

#[test]
fn who_deletes_a_tenant_database_deletes_data_of_the_instance() {
    for (engine, tenants, holds) in tenancy() {
        let out = tenant_run(
            &engine,
            &tenants,
            json!([allow(json!("rds:DeleteTenantDatabase"), "*")]),
        );
        assert_eq!(
            reaches(&out, "IamRoleAtk", "delete", DB),
            holds,
            "{engine} {tenants}\n{out}"
        );
        assert!(!reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    }
}

#[test]
fn a_copy_is_read_and_never_written_or_deleted_as_the_database() {
    let out = copy_run(
        json!({}),
        json!([
            allow(json!(RESTORE), "*"),
            allow(
                json!("rds:ModifyDBInstance"),
                "arn:aws:rds:ap-northeast-1:111111111111:db:copy-*"
            )
        ]),
    );
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    assert!(!reaches(&out, "IamRoleAtk", "write", DB), "{out}");
    assert!(!reaches(&out, "IamRoleAtk", "delete", DB), "{out}");
}

#[test]
fn two_roles_may_restore_and_open_a_copy_together() {
    let run = |engine: &str, opener: Value| {
        let mut all = role(
            HOME,
            "maker",
            json!([allow(json!([RESTORE, "secretsmanager:CreateSecret"]), "*")]),
        );
        all.extend(role(HOME, "atk", json!([opener])));
        all.push(orders(json!({"engine": engine})));
        reaches(&import(&all), "IamRoleAtk", "read", DB)
    };
    assert!(run("postgres", allow(json!("rds:ModifyDBInstance"), "*")));
    // Only for Oracle does a restore hand the password to a secret by itself.
    assert!(run("oracle-ee", allow(json!(GET), "*")));
    assert!(!run("postgres", allow(json!(GET), "*")));
}

#[test]
fn a_deny_closes_a_copy_only_when_every_way_in_is_covered() {
    let run = |engine: &str, denied: Value| {
        let mine = "arn:aws:rds:ap-northeast-1:111111111111:db:orders";
        let out = copy_run(
            json!({"engine": engine}),
            json!([
                allow(
                    json!([
                        RESTORE,
                        "rds:ModifyDBInstance",
                        "secretsmanager:*",
                        "rds-db:*"
                    ]),
                    "*"
                ),
                deny(json!("rds:*"), mine),
                denied
            ]),
        );
        let denies = field(&out, "IamRolePolicyAtk", "deny").unwrap_or_default();
        let closed = denies.contains("assume(DbInstanceOrdersCopy)");
        assert_eq!(
            !closed,
            reaches(&out, "IamRoleAtk", "hold", "DbInstanceOrdersCopy"),
            "{out}"
        );
        !closed
    };
    for engine in ["postgres", "oracle-ee"] {
        // The guard of the one database leaves a copy of another name open.
        assert!(run(engine, deny(json!("rds:DeleteDBInstance"), "*")));
        assert!(run(
            engine,
            deny(
                json!(["rds:Modify*", "rds-db:*", "secretsmanager:*"]),
                "arn:aws:rds:*:*:db:copy-*"
            )
        ));
        assert!(!run(
            engine,
            deny(json!(["rds:Modify*", "rds-db:*", "secretsmanager:*"]), "*")
        ));
    }
    // The secret is a way in for Oracle only.
    let direct = deny(json!(["rds:Modify*", "rds-db:*"]), "*");
    assert!(run("oracle-ee", direct.clone()));
    assert!(!run("postgres", direct));
}

fn data_api(more: Vec<Value>, statements: Value) -> String {
    let mut all = role(HOME, "atk", statements);
    all.push(ledger(json!({"master_password": PASSWORD})));
    all.extend(more);
    import(&all)
}

#[test]
fn the_data_api_needs_a_secret_that_may_hold_a_login_of_the_cluster() {
    let call = allow(json!("rds-data:ExecuteStatement"), "*");
    let out = data_api(vec![], json!([call]));
    assert!(!reaches(&out, "IamRoleAtk", "read", CLUSTER), "{out}");
    note(&out, "needs secretsmanager:GetSecretValue");
    for resource in [
        "*",
        "arn:aws:secretsmanager:*:*:secret:rds-db-credentials/*",
        "arn:aws:secretsmanager:ap-northeast-1:111111111111:secret:elsewhere-AbCdEf",
    ] {
        let out = data_api(vec![], json!([call, allow(json!(GET), resource)]));
        assert!(
            reaches(&out, "IamRoleAtk", "write", CLUSTER),
            "{resource}\n{out}"
        );
    }
    // The secret is in the state and holds something else.
    let token = vec![secret(), value(r#"{"token": "x"}"#)];
    let out = data_api(token.clone(), json!([call, allow(json!(GET), SECRET)]));
    assert!(!reaches(&out, "IamRoleAtk", "read", CLUSTER), "{out}");
    let half = "arn:aws:secretsmanager:ap-northeast-1:111111111111:secret:db-??????";
    let out = data_api(token, json!([call, allow(json!(GET), half)]));
    assert!(!reaches(&out, "IamRoleAtk", "read", CLUSTER), "{out}");
}

#[test]
fn a_deny_of_the_secret_does_not_take_the_data_api_away() {
    // Which secret the caller uses is not known, so a Deny of one, or one under a condition, proves
    // nothing. One of every secret is read the same way, which is wider than AWS.
    let out = data_api(
        vec![],
        json!([
            allow(json!(["rds-data:ExecuteStatement", GET]), "*"),
            deny(json!(GET), SECRET)
        ]),
    );
    assert!(reaches(&out, "IamRoleAtk", "read", CLUSTER), "{out}");
    note(
        &out,
        "a Deny, a condition or a permissions boundary on secretsmanager:GetSecretValue",
    );
}

#[test]
fn a_boundary_that_leaves_one_way_into_a_copy_leaves_them_all() {
    let run = |engine: &str, limit: Value| {
        let mut all = role(
            HOME,
            "atk",
            json!([
                allow(
                    json!([RESTORE, "rds:ModifyDBInstance"]),
                    "arn:aws:rds:ap-northeast-1:111111111111:db:copy-*"
                ),
                allow(json!(RESTORE), "*")
            ]),
        );
        all[0]["values"]["permissions_boundary"] = json!(format!("arn:aws:iam::{HOME}:policy/b"));
        all.extend([
            orders(json!({"resource_id": "db-ORDERS", "engine": engine})),
            res(
                "aws_iam_policy.b",
                json!({"name": "b", "arn": format!("arn:aws:iam::{HOME}:policy/b"),
                       "policy": doc(json!([limit]))}),
            ),
        ]);
        reaches(&import(&all), "IamRoleAtk", "read", DB)
    };
    for engine in ["postgres", "oracle-ee"] {
        assert!(run(engine, allow(json!("rds:*"), "*")));
        assert!(!run(engine, allow(json!("s3:*"), "*")));
    }
    // Wider than AWS: this boundary leaves only the secret, and the role may only reset.
    assert!(run("oracle-ee", allow(json!(GET), "*")));
    assert!(!run("postgres", allow(json!(GET), "*")));
}

#[test]
fn a_role_that_may_write_its_own_policies_opens_a_copy_within_its_boundary() {
    let run = |limit: Value| {
        let mut all = role(
            HOME,
            "atk",
            json!([allow(
                json!("iam:PutRolePolicy"),
                &format!("arn:aws:iam::{HOME}:role/atk")
            )]),
        );
        all[0]["values"]["permissions_boundary"] = json!(format!("arn:aws:iam::{HOME}:policy/b"));
        all.extend([
            orders(json!({"resource_id": "db-ORDERS", "engine": "oracle-ee"})),
            res(
                "aws_iam_policy.b",
                json!({"name": "b", "arn": format!("arn:aws:iam::{HOME}:policy/b"),
                       "policy": doc(json!([allow(json!("iam:PutRolePolicy"), "*"), limit]))}),
            ),
        ]);
        reaches(&import(&all), "IamRoleAtk", "read", DB)
    };
    assert!(run(allow(
        json!([RESTORE, "secretsmanager:CreateSecret", GET]),
        "*"
    )));
    assert!(!run(allow(json!("s3:*"), "*")));
}

#[test]
fn a_replicated_secret_asks_its_reader_for_no_key() {
    // Each replica is under a key of its own Region, which the state may not name.
    let arn = MANAGED;
    let s = res(
        "aws_secretsmanager_secret.db",
        json!({"arn": arn, "id": arn, "name": "rds!db-0000", "kms_key_id": KEY,
               "replica": [{"region": "eu-west-1"}]}),
    );
    let key = res(
        "aws_kms_key.k",
        json!({"arn": KEY, "key_id": "k1", "id": "k1", "policy": ""}),
    );
    let db = orders(json!({"master_user_secret": [{"secret_arn": arn, "kms_key_id": KEY}]}));
    let mut all = role(
        HOME,
        "atk",
        json!([allow(
            json!(GET),
            &arn.replace("ap-northeast-1", "eu-west-1")
        )]),
    );
    all.extend([s, key, db]);
    let out = import(&all);
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    note(&out, "its replicas do not name one key");
}

#[test]
fn a_secret_whose_policy_names_the_caller_serves_the_data_api() {
    let mut s = secret();
    s["values"]["policy"] = json!(doc(
        json!([{"Effect": "Allow", "Action": GET, "Resource": "*",
        "Principal": {"AWS": format!("arn:aws:iam::{HOME}:role/atk")}}])
    ));
    let out = data_api(
        vec![s, value(PASSWORD)],
        json!([allow(json!("rds-data:ExecuteStatement"), "*")]),
    );
    assert!(reaches(&out, "IamRoleAtk", "read", CLUSTER), "{out}");
}

// ---- the values never leave ------------------------------------------------------------------------

/// Every attribute a credential may stand in, each with a value of its own.
fn planted() -> (Value, Vec<String>) {
    let mark = |n: &str| format!("ZQXJ-planted-{n}");
    let marks: Vec<String> = [
        "password", "json", "user", "host", "broken", "binary", "key", "login", "cluster",
        "nested", "name", "data", "proxy",
    ]
    .iter()
    .map(|n| mark(n))
    .collect();
    let mut all = reader();
    let secret_of = |n: usize| {
        let arn = format!("arn:aws:secretsmanager:ap-northeast-1:{HOME}:secret:s{n}-AbCdEf");
        res(
            &format!("aws_secretsmanager_secret.s{n}"),
            json!({"arn": arn, "id": arn, "name": format!("s{n}")}),
        )
    };
    let texts = [
        mark("password"),
        json!({"password": mark("json"), "username": mark("user"), "host": mark("host"),
               "dbname": mark("name"), "in": json!({"password": mark("nested")}).to_string()})
        .to_string(),
        format!("{{\"password\": \"{}", mark("broken")),
    ];
    for (n, text) in texts.iter().enumerate() {
        let s = secret_of(n);
        let arn = s["values"]["arn"].clone();
        all.push(s);
        all.push(version(
            &format!("v{n}"),
            json!({"secret_id": arn, "secret_string": text}),
        ));
    }
    let s = secret_of(8);
    let arn = s["values"]["arn"].clone();
    all.push(s);
    all.push(version(
        "v8",
        json!({"secret_id": arn, "secret_binary": mark("binary")}),
    ));
    all.push(res(
        "data.aws_secretsmanager_secret_version.v",
        json!({"secret_id": SECRET, "arn": SECRET, "secret_string": mark("data")}),
    ));
    all.push(res(
        "aws_db_proxy.p",
        json!({"name": "p", "arn": format!("arn:aws:rds:ap-northeast-1:{HOME}:db-proxy:prx-1"),
               "auth": [{"auth_scheme": "SECRETS", "secret_arn": null, "username": mark("proxy")}]}),
    ));
    all.push(orders(json!({"password": mark("password")})));
    all.push(ledger(json!({"master_password": mark("cluster")})));
    all.push(res(
        "aws_iam_user.ci",
        json!({"name": "ci", "arn": format!("arn:aws:iam::{HOME}:user/ci")}),
    ));
    all.push(res(
        "aws_iam_access_key.ci",
        json!({"user": "ci", "secret": mark("key")}),
    ));
    all.push(res(
        "aws_iam_user_login_profile.ci",
        json!({"user": "ci", "password": mark("login")}),
    ));
    (state(&all), marks)
}

fn silent(run: &Run, what: &str) {
    for text in [&run.stdout, &run.stderr] {
        assert!(
            !text.contains("ZQXJ"),
            "{what} prints a planted value:\n{text}"
        );
        assert!(
            !text.contains("planted"),
            "{what} prints a planted value:\n{text}"
        );
    }
}

#[test]
fn no_value_of_a_secret_is_printed() {
    let (state, marks) = planted();
    let text = state.to_string();
    for m in &marks {
        assert!(text.contains(m), "{m} is not planted");
    }
    let (_dir, path) = state_file(&state);
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    silent(&run, "import");
    let out = run.stdout.clone();
    let target = "cannot(IamRoleAtk, \"read\", DbInstanceOrders)";
    // A model that differs in what the values prove, so that drift has something to say.
    let stale: String = out
        .lines()
        .filter(|l| !l.starts_with("const DbInstanceOrdersLogin"))
        .map(|l| {
            let at = l.find(", unlocks: [");
            at.map_or(l.to_string(), |at| {
                let end = l[at..].find(']').unwrap() + at + 1;
                format!("{}{}", &l[..at], &l[end..])
            }) + "\n"
        })
        .collect();
    assert_ne!(stale, out);
    for (name, text) in [("the same", &out), ("a stale", &stale)] {
        let (_model_dir, model) = fixture(&format!("{text}\n{target}\n"));
        for args in [
            vec!["check", &model],
            vec!["verify", &model],
            vec!["compromise", &model],
            vec!["drift", &model, &path],
        ] {
            let run = infracle(&args);
            assert!(!run.stderr.contains("Usage:"), "{args:?}: {}", run.stderr);
            silent(&run, &format!("{args:?} of {name} model"));
            if args[0] == "drift" {
                let differs = run.stdout.contains("unlocks:") || run.stderr.contains("unlocks:");
                assert_eq!(differs, name == "a stale", "{}{}", run.stdout, run.stderr);
            }
        }
        // `--check` compares with a file the import wrote.
        let (_file_dir, file) = fixture(text);
        let run = infracle(&["import", "terraform", &path, "-o", &file, "--check"]);
        assert!(!run.stderr.contains("Usage:"), "{}", run.stderr);
        assert_eq!(
            run.code,
            i32::from(name == "a stale"),
            "{}{}",
            run.stdout,
            run.stderr
        );
        silent(&run, &format!("import --check of {name} file"));
    }
}

#[test]
fn a_state_that_cannot_be_read_prints_no_value() {
    let (state, _) = planted();
    let at = |s: &Value, key: &str, value: Option<Value>| {
        let mut s = s.clone();
        let list = s["values"]["root_module"]["resources"]
            .as_array_mut()
            .unwrap();
        for r in list.iter_mut() {
            match &value {
                Some(v) => r[key] = v.clone(),
                None => {
                    r.as_object_mut().unwrap().remove(key);
                }
            }
        }
        s
    };
    for broken in [
        at(&state, "address", None),
        at(&state, "type", None),
        at(&state, "name", None),
        at(&state, "index", Some(json!({"ZQXJ": "planted"}))),
        at(&state, "values", Some(json!("ZQXJ-planted"))),
    ] {
        let (_dir, path) = state_file(&broken);
        silent(&infracle(&["import", "terraform", &path]), "import");
    }
    let text = state.to_string();
    for cut in [text.len() / 3, text.len() / 2, text.len() - 9] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        std::fs::write(&path, &text[..cut]).unwrap();
        let run = infracle(&["import", "terraform", &path.display().to_string()]);
        assert_ne!(run.code, 0);
        silent(&run, "import of a cut file");
    }
}

// ---- drift --------------------------------------------------------------------------------------------

fn drift(model: &str, resources: &[Value]) -> String {
    let (_dir, path) = state_file(&state(resources));
    let (_model, model) = fixture(&format!("{model}\ncannot(IamRoleAtk, \"delete\", {DB})\n"));
    let run = infracle(&["drift", &model, &path]);
    format!("{}{}", run.stdout, run.stderr)
}

#[test]
fn drift_compares_what_a_secret_unlocks() {
    let mut all = reader();
    all.extend([secret(), value(PASSWORD), known()]);
    let out = import(&all);
    assert!(
        !drift(&out, &all).contains("unlocks"),
        "{}",
        drift(&out, &all)
    );
    let none = out.replace("unlocks: [DbInstanceOrdersLogin]", "unlocks: []");
    assert!(
        drift(&none, &all).contains("unlocks: model"),
        "{}",
        drift(&none, &all)
    );
    // The state changed: the value is another one's now.
    let mut later = reader();
    later.extend([secret(), value(r#"{"token": "x"}"#), known()]);
    let text = drift(&out, &later);
    assert!(text.contains("unlocks: model"), "{text}");
    // What is only assumed may be ruled out by the model.
    let mut open = reader();
    open.extend([secret(), known()]);
    let assumed = import(&open);
    let ruled = assumed.replace("unlocks: [DbInstanceOrdersLogin]", "unlocks: []");
    assert_ne!(assumed, ruled);
    assert!(
        !drift(&ruled, &open).contains("unlocks"),
        "{}",
        drift(&ruled, &open)
    );
}

#[test]
fn drift_follows_a_secret_the_state_only_proves() {
    let block = json!([{"secret_arn": MANAGED, "kms_key_id": "alias/aws/secretsmanager",
                        "secret_status": "active"}]);
    let mut all = role(HOME, "atk", json!([allow(json!(GET), MANAGED)]));
    all.push(managed_db(block));
    let out = import(&all);
    let same = drift(&out, &all);
    assert!(!same.contains("secret RDS manages"), "{same}");
    let gone = out.replace(", unlocks: [DbInstanceOrdersLogin]", "");
    assert_ne!(gone, out);
    let text = drift(&gone, &all);
    assert!(
        text.contains("DbInstanceOrdersMasterSecret` differs"),
        "{text}"
    );
    let plain = import(&{
        let mut all = role(HOME, "atk", json!([]));
        all.push(orders(json!({})));
        all
    });
    let text = drift(&plain, &all);
    assert!(text.contains("no declaration has the label"), "{text}");
}
