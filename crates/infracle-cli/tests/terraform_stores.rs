//! Data stores, their policies and their keys as the import reads them (docs/data-policies.md),
//! through the binary. `prototype/permissions/datastores/checks.py` gives the verdicts; these give
//! the declarations and the notes.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};

const ACCOUNT: &str = "111111111111";
const BUCKET: &str = "arn:aws:s3:::data";
const TABLE: &str = "arn:aws:dynamodb:ap-northeast-1:111111111111:table/orders";
const SECRET: &str = "arn:aws:secretsmanager:ap-northeast-1:111111111111:secret:db-AbCdEf";
const KEY: &str = "arn:aws:kms:ap-northeast-1:111111111111:key/k1";
const PROJECT: &str = "shop-prod";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    if values.get("id").is_none() {
        values["id"] = json!(name);
    }
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name,
           "schema_version": 0, "values": values})
}

fn import(resources: Vec<Value>) -> String {
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                       "values": {"root_module": {"resources": resources}}});
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    std::fs::write(&path, state.to_string()).unwrap();
    let run = infracle(&["import", "terraform", &path.display().to_string()]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    let model = dir.path().join("generated.infra");
    std::fs::write(&model, &run.stdout).unwrap();
    let check = infracle(&["check", &model.display().to_string()]);
    assert_eq!(check.code, 0, "{}{}", check.stdout, check.stderr);
    unmarked(&path.display().to_string(), &run.stdout)
}

fn doc(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn allow(actions: Value, resource: &str) -> Value {
    json!({"Effect": "Allow", "Action": actions, "Resource": resource})
}

fn role(name: &str, statements: Value) -> Vec<Value> {
    vec![
        res(
            &format!("aws_iam_role.{name}"),
            json!({"name": name, "arn": format!("arn:aws:iam::{ACCOUNT}:role/{name}"),
                   "assume_role_policy": doc(json!([]))}),
        ),
        res(
            &format!("aws_iam_role_policy.{name}"),
            json!({"name": name, "role": name, "policy": doc(statements)}),
        ),
    ]
}

fn bucket() -> Value {
    res(
        "aws_s3_bucket.data",
        json!({"arn": BUCKET, "bucket": "data", "id": "data", "region": "ap-northeast-1", "policy": ""}),
    )
}

fn table() -> Value {
    res(
        "aws_dynamodb_table.orders",
        json!({"arn": TABLE, "name": "orders"}),
    )
}

fn decl<'t>(out: &'t str, name: &str) -> &'t str {
    out.lines()
        .find(|l| l.starts_with(&format!("const {name}: ")))
        .unwrap_or_else(|| panic!("no {name} in\n{out}"))
}

fn has(out: &str, name: &str, part: &str) {
    let line = decl(out, name);
    assert!(line.contains(part), "{name} has no {part:?}:\n{line}");
}

fn note(out: &str, part: &str) {
    assert!(noted(out, part), "no note {part:?} in\n{out}");
}

fn noted(out: &str, part: &str) -> bool {
    out.lines()
        .any(|l| l.starts_with("// note: ") && l.contains(part))
}

// ---- Decision 1: a store is a plain component -------------------------------------------------

#[test]
fn a_store_is_a_plain_component_in_its_region() {
    let out = import(vec![
        bucket(),
        table(),
        res(
            "aws_secretsmanager_secret.db",
            json!({"arn": SECRET, "name": "db"}),
        ),
        res("aws_kms_key.k", json!({"arn": KEY, "key_id": "k1"})),
    ]);
    for (name, word) in [
        ("S3BucketData", "s3"),
        ("DynamodbTableOrders", "dynamodb"),
        ("SecretsmanagerSecretDb", "secret"),
        ("KmsKeyK", "key"),
    ] {
        has(&out, name, &format!("type: \"{word}\", in: ApNortheast1"));
        assert!(
            !decl(&out, name).contains("sla") && !decl(&out, name).contains("estimate"),
            "{out}"
        );
        assert!(!out.contains("// not modeled"), "{out}");
    }
    // Decision 13: a table, a secret and a key are in the account of their ARN; a bucket's ARN
    // names none.
    has(
        &out,
        "DynamodbTableOrders",
        "account: AwsAccount111111111111",
    );
    assert!(!decl(&out, "S3BucketData").contains("account"), "{out}");
    note(
        &out,
        "aws_s3_bucket.data: its ARN names no account, so it is read as in every account",
    );
    note(&out, "aws_kms_key.k: no action writes a key");
    note(&out, "met but for who may change its policy");
    // P50d, Decision 9: what a secret unlocks is read, and there is no database here to unlock.
    assert!(!noted(&out, "unlock"), "{out}");
}

#[test]
fn a_store_of_no_single_region_is_global_with_a_note() {
    let gcs = |location: &str| {
        import(vec![res(
            "google_storage_bucket.data",
            json!({"name": "data", "project": PROJECT, "location": location,
                   "uniform_bucket_level_access": true}),
        )])
    };
    let out = gcs("ASIA-NORTHEAST1");
    has(
        &out,
        "StorageBucketData",
        "type: \"gcs\", in: AsiaNortheast1",
    );
    let out = gcs("EU");
    has(
        &out,
        "StorageBucketData",
        "type: \"gcs\", scope: \"global\"",
    );
    note(&out, "its location eu is no single region");
}

#[test]
fn a_store_names_the_key_that_encrypts_it_in_a_note() {
    let sse = |key: &str| {
        import(vec![
            bucket(),
            res(
                "aws_s3_bucket_server_side_encryption_configuration.data",
                json!({"bucket": "data", "rule": [{"apply_server_side_encryption_by_default":
                       [{"sse_algorithm": "aws:kms", "kms_master_key_id": key}]}]}),
            ),
        ])
    };
    note(
        &sse(KEY),
        &format!("aws_s3_bucket.data: it is encrypted with the key {KEY}"),
    );
    assert!(!noted(&sse("alias/aws/s3"), "it is encrypted"));
    // Deleting the key of a database deletes its data as well.
    let db = |key: Value| {
        import(vec![res(
            "aws_db_instance.orders",
            json!({"arn": format!("arn:aws:rds:ap-northeast-1:{ACCOUNT}:db:orders"), "identifier": "orders",
                   "region": "ap-northeast-1", "availability_zone": "ap-northeast-1a", "multi_az": false, "engine": "postgres",
                   "storage_encrypted": true, "kms_key_id": key}),
        )])
    };
    note(
        &db(json!(KEY)),
        &format!("aws_db_instance.orders: it is encrypted with the key {KEY}"),
    );
    assert!(!noted(&db(json!("")), "it is encrypted"));
}

// ---- Decisions 2 and 3: the rows, and the parts of a store ----------------------------------------

#[test]
fn an_allow_of_a_part_is_an_allow_of_the_store_and_says_so() {
    let mut r = role(
        "app",
        json!([allow(json!(["s3:GetObject"]), "arn:aws:s3:::data/public/*")]),
    );
    r.push(bucket());
    let out = import(r);
    has(&out, "IamRoleApp", "allow: [read(S3BucketData)]");
    note(
        &out,
        "aws_iam_role.app: s3:GetObject on arn:aws:s3:::data/public/* is read as on the whole of \
         aws_s3_bucket.data",
    );
    // The objects of the bucket, whole: no note. The bucket alone holds no object.
    let on = |resource: &str| {
        let mut r = role("app", json!([allow(json!(["s3:GetObject"]), resource)]));
        r.push(bucket());
        import(r)
    };
    assert!(!noted(
        &on("arn:aws:s3:::data/*"),
        "is read as on the whole"
    ));
    has(&on(BUCKET), "IamRoleApp", "allow: []");
}

#[test]
fn a_deny_of_a_part_denies_nothing() {
    let with = |deny: Value| {
        let mut r = role("app", json!([allow(json!(["s3:*"]), "*"), deny]));
        r.push(bucket());
        import(r)
    };
    let deny = |actions: Value, resource: &str| json!({"Effect": "Deny", "Action": actions, "Resource": resource});
    // Every reading action on every object.
    let out = with(deny(json!(["s3:GetObject*"]), "arn:aws:s3:::data/*"));
    assert!(out.contains("deny: [read(S3BucketData)]"), "{out}");
    // One prefix, and one of the two actions.
    for (d, why) in [
        (
            deny(json!(["s3:GetObject*"]), "arn:aws:s3:::data/private/*"),
            "a Deny of read on part of aws_s3_bucket.data is dropped",
        ),
        (
            deny(json!(["s3:GetObject"]), "arn:aws:s3:::data/*"),
            "a Deny denies no read on aws_s3_bucket.data: s3:GetObjectVersion also give it",
        ),
    ] {
        let out = with(d);
        assert!(!out.contains("deny: ["), "{out}");
        note(&out, why);
    }
}

#[test]
fn a_table_is_read_through_its_index_and_its_stream_where_it_may_have_them() {
    let read = |table: Value, action: &str, resource: String| {
        let mut r = role("app", json!([allow(json!([action]), &resource)]));
        r.push(table);
        decl(&import(r), "IamRoleApp").contains("read(DynamodbTableOrders)")
    };
    let index = format!("{TABLE}/index/by-day");
    let stream = format!("{TABLE}/stream/*");
    assert!(read(table(), "dynamodb:Query", index.clone()));
    assert!(read(table(), "dynamodb:GetRecords", stream.clone()));
    let bare = res(
        "aws_dynamodb_table.orders",
        json!({"arn": TABLE, "name": "orders", "global_secondary_index": [],
               "local_secondary_index": [], "stream_enabled": false}),
    );
    assert!(!read(bare.clone(), "dynamodb:Query", index));
    assert!(!read(bare, "dynamodb:GetRecords", stream));
}

#[test]
fn an_action_of_a_store_without_a_row_is_named() {
    let mut r = role(
        "app",
        json!([allow(
            json!(["s3:PutBucketTagging", "s3:DeleteBucket", "ec2:AttachVolume"]),
            "*"
        )]),
    );
    r.push(bucket());
    let out = import(r);
    has(&out, "IamRoleApp", "allow: []");
    // DeleteBucket is known to give nothing, and a bucket is no declaration of EC2.
    note(
        &out,
        "aws_iam_role.app: s3:PutBucketTagging map to no deed of the action table",
    );
}

// ---- Decisions 3 and 5: rewriting a policy, and what a grant gives ---------------------------------

/// The verdict of a check appended to a generated file.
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

fn with(mut resources: Vec<Value>, more: Vec<Value>) -> Vec<Value> {
    resources.extend(more);
    resources
}

fn to(principal: Value, effect: &str, actions: Value, resource: &str) -> Value {
    json!({"Effect": effect, "Principal": principal, "Action": actions, "Resource": resource})
}

fn bucket_policy(statements: Value) -> Value {
    res(
        "aws_s3_bucket_policy.data",
        json!({"bucket": "data", "policy": doc(statements)}),
    )
}

/// The lists of the bucket are off.
fn no_lists() -> Value {
    res(
        "aws_s3_bucket_ownership_controls.data",
        json!({"bucket": "data", "rule": [{"object_ownership": "BucketOwnerEnforced"}]}),
    )
}

fn app_arn() -> String {
    format!("arn:aws:iam::{ACCOUNT}:role/app")
}

#[test]
fn who_may_rewrite_a_policy_is_granted_the_store() {
    for (store, name, action, arn) in [
        (bucket(), "S3BucketData", "s3:PutBucketPolicy", BUCKET),
        (
            table(),
            "DynamodbTableOrders",
            "dynamodb:PutResourcePolicy",
            TABLE,
        ),
        (
            res(
                "aws_secretsmanager_secret.db",
                json!({"arn": SECRET, "name": "db"}),
            ),
            "SecretsmanagerSecretDb",
            "secretsmanager:PutResourcePolicy",
            SECRET,
        ),
        (
            res("aws_kms_key.k", json!({"arn": KEY, "key_id": "k1"})),
            "KmsKeyK",
            "kms:PutKeyPolicy",
            KEY,
        ),
    ] {
        let out = import(with(
            role("app", json!([allow(json!([action]), arn)])),
            vec![store],
        ));
        has(&out, "IamRoleApp", &format!("allow: [grant({name})]"));
        has(&out, name, "shareable: true");
    }
}

#[test]
fn a_kms_grant_gives_its_grantee_and_a_grant_maker_a_set_of_its_own() {
    let out = import(with(
        with(
            role("app", json!([allow(json!(["kms:CreateGrant"]), KEY)])),
            role("reader", json!([])),
        ),
        vec![
            res("aws_kms_key.k", json!({"arn": KEY, "key_id": "k1"})),
            res(
                "aws_kms_grant.g",
                json!({"key_id": KEY, "operations": ["Decrypt"],
                       "grantee_principal": format!("arn:aws:iam::{ACCOUNT}:role/reader")}),
            ),
        ],
    ));
    has(&out, "IamRoleReader", "allow: [read(KmsKeyK)]");
    has(&out, "IamRoleApp", "assume(KmsKeyKGrantee)");
    has(&out, "KmsKeyKGrantee", "trusts: [IamRoleApp]");
}

/// The set of an administrator of another account holds a pattern, which stops at its own account
/// (docs/grant-scope.md, Scope); what both sides allow is written by name beside it.
#[test]
fn a_pattern_does_not_hide_what_another_account_admits() {
    let far = |statement: Value| {
        import(vec![
            res(
                "aws_iam_role.far",
                json!({"name": "far", "arn": "arn:aws:iam::222222222222:role/far",
                       "assume_role_policy": doc(json!([]))}),
            ),
            res(
                "aws_iam_role_policy.far",
                json!({"name": "far", "role": "far", "policy": doc(json!([statement]))}),
            ),
            res(
                "aws_secretsmanager_secret.db",
                json!({"arn": SECRET, "name": "db", "policy": doc(json!([
                    {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::222222222222:root"},
                     "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]))}),
            ),
        ])
    };
    for actions in [json!("*"), json!("secretsmanager:GetSecretValue")] {
        has(
            &far(allow(actions, "*")),
            "IamRoleFar",
            "read(SecretsmanagerSecretDb)",
        );
    }
    // One side is not enough.
    let out = far(allow(json!("s3:*"), "*"));
    assert!(!decl(&out, "IamRoleFar").contains("read("), "{out}");
}

/// `Null: true` asks that the key is missing: every caller but a service.
#[test]
fn a_condition_that_asks_for_no_source_lets_everyone_in() {
    let with = |condition: Value| {
        import(vec![res(
            "aws_secretsmanager_secret.db",
            json!({"arn": SECRET, "name": "db", "policy": doc(json!([
                {"Effect": "Allow", "Principal": "*", "Action": "secretsmanager:GetSecretValue",
                 "Resource": "*", "Condition": condition}]))}),
        )])
    };
    let open = with(json!({"Null": {"aws:SourceArn": "true"}}));
    has(&open, "IdentityAnyone", "read(SecretsmanagerSecretDb)");
    let service = with(json!({"ArnLike": {"aws:SourceArn": "arn:aws:s3:::data"}}));
    assert!(!service.contains("const IdentityAnyone"), "{service}");
}

// ---- Decision 4: what a resource policy gives -----------------------------------------------------

#[test]
fn a_policy_gives_a_set_of_its_account_a_store_on_its_own() {
    let out = import(with(
        role("app", json!([])),
        vec![
            bucket(),
            no_lists(),
            bucket_policy(json!([to(
                json!({"AWS": app_arn()}),
                "Allow",
                json!(["s3:GetObject"]),
                "arn:aws:s3:::data/*"
            )])),
        ],
    ));
    has(&out, "IamRoleApp", "allow: [read(S3BucketData)]");
    assert!(!out.contains("IdentityAnyone"), "{out}");
}

#[test]
fn a_deny_of_a_policy_is_a_guardrail_that_whoever_rewrites_the_policy_lifts() {
    let policy = bucket_policy(json!([to(
        json!("*"),
        "Deny",
        json!(["s3:GetObject*"]),
        "arn:aws:s3:::data/*"
    )]));
    let read = allow(json!(["s3:GetObject"]), "arn:aws:s3:::data/*");
    let check = r#"cannot(IamRoleApp, "read", S3BucketData)"#;
    let out = import(with(
        role("app", json!([read])),
        vec![bucket(), no_lists(), policy.clone()],
    ));
    has(
        &out,
        "S3BucketDataDeny",
        "deny: [read(S3BucketData)], bounds: [\"*\"]",
    );
    assert_eq!(verdict(&out, check), "met", "{out}");
    let out = import(with(
        role(
            "app",
            json!([read, allow(json!(["s3:DeleteBucketPolicy"]), BUCKET)]),
        ),
        vec![bucket(), no_lists(), policy],
    ));
    has(&out, "IamRoleApp", "revoke(S3BucketDataDeny)");
    assert_eq!(verdict(&out, check), "unmet", "{out}");
}

#[test]
fn a_deny_of_a_policy_the_import_cannot_read_is_a_note() {
    let deny = |principal: Value| {
        to(
            principal,
            "Deny",
            json!(["s3:GetObject*"]),
            "arn:aws:s3:::data/*",
        )
    };
    let mut conditioned = deny(json!("*"));
    conditioned["Condition"] = json!({"StringNotEquals": {"aws:PrincipalTag/team": "data"}});
    let mut others = deny(json!("*"));
    others.as_object_mut().unwrap().remove("Principal");
    others["NotPrincipal"] = json!({"AWS": app_arn()});
    for (statement, why) in [
        (conditioned, "a Deny whose condition on"),
        (others, "a Deny with NotPrincipal is not read"),
    ] {
        let out = import(with(
            role("app", json!([])),
            vec![bucket(), no_lists(), bucket_policy(json!([statement]))],
        ));
        note(&out, why);
        assert!(!out.contains("Guardrail"), "{out}");
    }
}

#[test]
fn a_public_access_block_closes_a_public_policy_until_someone_lifts_it() {
    let public = bucket_policy(json!([to(
        json!("*"),
        "Allow",
        json!(["s3:GetObject"]),
        "arn:aws:s3:::data/*"
    )]));
    let block = |restrict: bool| {
        res(
            "aws_s3_bucket_public_access_block.data",
            json!({"bucket": "data", "restrict_public_buckets": restrict, "ignore_public_acls": true,
                   "block_public_acls": true, "block_public_policy": true}),
        )
    };
    let check = r#"cannot(IdentityAnyone, "read", S3BucketData)"#;
    let open = import(vec![bucket(), no_lists(), public.clone()]);
    note(
        &open,
        "the state holds no aws_s3_bucket_public_access_block for it; read as off",
    );
    assert_eq!(verdict(&open, check), "unmet", "{open}");
    let off = import(vec![bucket(), no_lists(), public.clone(), block(false)]);
    assert_eq!(verdict(&off, check), "unmet", "{off}");
    let on = import(with(
        role(
            "app",
            json!([allow(json!(["s3:PutBucketPublicAccessBlock"]), BUCKET)]),
        ),
        vec![bucket(), no_lists(), public, block(true)],
    ));
    has(&on, "S3BucketDataPublicAccessBlock", "IdentityAnyone");
    // "Authorized users within the bucket owner's account" keep what the policy gives everyone.
    has(
        &on,
        "IamRoleApp",
        "allow: [read(S3BucketData), revoke(S3BucketDataPublicAccessBlock)]",
    );
    assert_eq!(verdict(&on, check), "met", "{on}");
}

#[test]
fn a_bucket_whose_lists_may_be_on_is_read_by_anyone() {
    let out = import(vec![bucket()]);
    has(&out, "IdentityAnyone", "allow: [read(S3BucketData)]");
    note(
        &out,
        "an aws_s3_bucket_ownership_controls with BucketOwnerEnforced settles it",
    );
    let out = import(vec![bucket(), no_lists()]);
    assert!(!out.contains("IdentityAnyone"), "{out}");
    // A list that lets anyone write, and one that names an account by its canonical id.
    let grant = |who: Value, permission: &str| json!({"permission": permission, "grantee": [who]});
    let out = import(vec![
        bucket(),
        res(
            "aws_s3_bucket_acl.data",
            json!({"bucket": "data", "access_control_policy": [{"owner": [{"id": "me"}], "grant": [
                grant(json!({"type": "CanonicalUser", "id": "me"}), "FULL_CONTROL"),
                grant(json!({"type": "CanonicalUser", "id": "them"}), "WRITE"),
                grant(json!({"type": "Group", "uri": "http://acs.amazonaws.com/groups/global/AllUsers"}), "WRITE")
            ]}]}),
        ),
    ]);
    has(
        &out,
        "IdentityAnyone",
        "read(S3BucketData), write(S3BucketData)",
    );
    note(&out, "names the account of the canonical id them");
    assert!(!noted(&out, "canonical id me"), "{out}");
}

#[test]
fn a_policy_the_state_does_not_hold_is_named() {
    let mut unknown = bucket();
    unknown["values"].as_object_mut().unwrap().remove("policy");
    let text = "its resource policy is not in the state";
    note(&import(vec![unknown.clone(), no_lists()]), text);
    assert!(!noted(&import(vec![bucket(), no_lists()]), text));
    // The resource of the policy is the policy, whatever the bucket's own attribute says.
    assert!(!noted(
        &import(vec![unknown, no_lists(), bucket_policy(json!([]))]),
        text
    ));
}

#[test]
fn a_part_of_a_store_the_state_does_not_hold_is_not_modeled() {
    let out = import(vec![
        res(
            "aws_s3_bucket_policy.gone",
            json!({"bucket": "gone", "policy": doc(json!([]))}),
        ),
        res(
            "aws_lambda_permission.gone",
            json!({"function_name": "gone", "action": "lambda:InvokeFunction"}),
        ),
        res(
            "google_storage_bucket_acl.gone",
            json!({"bucket": "gone", "role_entity": []}),
        ),
    ]);
    for address in [
        "aws_s3_bucket_policy.gone",
        "aws_lambda_permission.gone",
        "google_storage_bucket_acl.gone",
    ] {
        assert!(out.contains(&format!("// not modeled: {address}")), "{out}");
    }
}

// ---- Decision 8: a function's permission ----------------------------------------------------------

#[test]
fn a_permission_of_a_function_gives_the_principal_what_it_names() {
    let function = || {
        res(
            "aws_lambda_function.worker",
            json!({"arn": format!("arn:aws:lambda:ap-northeast-1:{ACCOUNT}:function:worker"),
                   "function_name": "worker"}),
        )
    };
    let permission = |action: &str, principal: &str| {
        res(
            "aws_lambda_permission.p",
            json!({"function_name": "worker", "action": action, "principal": principal}),
        )
    };
    let given = |action: &str| {
        import(with(
            role("app", json!([])),
            vec![function(), permission(action, &app_arn())],
        ))
    };
    has(
        &given("lambda:UpdateFunctionCode"),
        "IamRoleApp",
        "allow: [write(LambdaFunctionWorker)]",
    );
    has(
        &given("lambda:AddPermission"),
        "IamRoleApp",
        "allow: [grant(LambdaFunctionWorker, LambdaFunctionWorkerCalls)]",
    );
    has(
        &given("lambda:InvokeFunction"),
        "IamRoleApp",
        "allow: [write(LambdaFunctionWorkerCalls)]",
    );
}

// ---- Decision 11: Cloud Storage -------------------------------------------------------------------

fn gcs(uniform: bool, prevention: &str) -> Value {
    res(
        "google_storage_bucket.data",
        json!({"name": "data", "location": "ASIA-NORTHEAST1", "project": PROJECT,
               "uniform_bucket_level_access": uniform, "public_access_prevention": prevention}),
    )
}

fn member(role: &str, who: &str) -> Value {
    res(
        &format!(
            "google_project_iam_member.{}",
            who.split(['@', ':']).nth(1).unwrap_or(who)
        ),
        json!({"project": PROJECT, "role": role, "member": who}),
    )
}

fn sa(name: &str) -> Value {
    res(
        &format!("google_service_account.{name}"),
        json!({"email": format!("{name}@{PROJECT}.iam.gserviceaccount.com"), "project": PROJECT}),
    )
}

fn sa_member(name: &str) -> String {
    format!("serviceAccount:{name}@{PROJECT}.iam.gserviceaccount.com")
}

#[test]
fn a_basic_role_reads_a_new_bucket_through_its_convenience_values() {
    for (role, deeds) in [
        ("roles/viewer", "read(StorageBucketData)"),
        // Reads through the object owner's role, and writes and deletes through the bucket owner's.
        (
            "roles/editor",
            "read(StorageBucketData), write(StorageBucketData), delete(StorageBucketData)",
        ),
    ] {
        let state = |more: Vec<Value>| {
            import(with(
                vec![
                    gcs(true, "inherited"),
                    sa("app"),
                    member(role, &sa_member("app")),
                ],
                more,
            ))
        };
        has(&state(vec![]), "ServiceAccountApp", deeds);
        // An authoritative policy that leaves the values out takes them away.
        let policy = res(
            "google_storage_bucket_iam_policy.data",
            json!({"bucket": "data", "policy_data": "{\"bindings\":[]}"}),
        );
        assert!(
            !decl(&state(vec![policy]), "ServiceAccountApp").contains("StorageBucketData"),
            "{role}"
        );
    }
}

#[test]
fn a_public_grant_of_a_bucket_is_anyone_s_and_prevention_is_a_guardrail() {
    let public = res(
        "google_storage_bucket_iam_member.public",
        json!({"bucket": "data", "role": "roles/storage.objectViewer", "member": "allUsers"}),
    );
    let check = r#"cannot(IdentityAnyone, "read", StorageBucketData)"#;
    let out = import(vec![gcs(true, "inherited"), public.clone()]);
    has(&out, "IdentityAnyone", "allow: [read(StorageBucketData)]");
    note(&out, "whether the organization prevents public access");
    assert_eq!(verdict(&out, check), "unmet", "{out}");
    let out = import(vec![
        gcs(true, "enforced"),
        public,
        sa("ops"),
        member("roles/storage.admin", &sa_member("ops")),
    ]);
    has(
        &out,
        "StorageBucketDataPublicAccessPrevention",
        "deny: [read(StorageBucketData)]",
    );
    has(
        &out,
        "ServiceAccountOps",
        "revoke(StorageBucketDataPublicAccessPrevention)",
    );
    assert_eq!(verdict(&out, check), "met", "{out}");
}

#[test]
fn the_lists_of_a_bucket_without_uniform_access_are_read() {
    let list = |entries: Value| {
        res(
            "google_storage_bucket_acl.data",
            json!({"bucket": "data", "role_entity": entries}),
        )
    };
    let out = import(vec![gcs(false, "inherited")]);
    has(&out, "IdentityAnyone", "allow: [read(StorageBucketData)]");
    let out = import(vec![
        gcs(false, "inherited"),
        sa("app"),
        list(json!([
            format!("WRITER:user-app@{PROJECT}.iam.gserviceaccount.com"),
            "OWNER:allUsers"
        ])),
    ]);
    has(&out, "ServiceAccountApp", "write(StorageBucketData)");
    has(&out, "IdentityAnyone", "grant(StorageBucketData)");
    // With uniform access the lists give nothing.
    let out = import(vec![
        gcs(true, "inherited"),
        list(json!(["OWNER:allUsers"])),
    ]);
    assert!(!out.contains("IdentityAnyone"), "{out}");
}

#[test]
fn a_signing_key_acts_as_its_account_on_buckets_and_nowhere_else() {
    let topic = res(
        "google_pubsub_topic.jobs",
        json!({"name": "jobs", "project": PROJECT}),
    );
    let out = import(vec![
        gcs(true, "inherited"),
        topic,
        sa("app"),
        sa("ops"),
        member("roles/storage.hmacKeyAdmin", &sa_member("app")),
        member("roles/storage.objectAdmin", &sa_member("ops")),
        res(
            "google_project_iam_member.publisher",
            json!({"project": PROJECT, "role": "roles/pubsub.publisher", "member": sa_member("ops")}),
        ),
    ]);
    has(&out, "ServiceAccountApp", "assume(ServiceAccountOpsHmac)");
    let key = decl(&out, "ServiceAccountOpsHmac");
    assert!(key.contains("write(StorageBucketData)"), "{out}");
    assert!(!key.contains("PubsubTopicJobs"), "{out}");
    has(&out, "ServiceAccountOps", "PubsubTopicJobs");
}

#[test]
fn a_deny_of_signing_keys_names_only_the_sets_that_are_written() {
    let deny = res(
        "google_iam_deny_policy.keys",
        json!({"parent": format!("cloudresourcemanager.googleapis.com%2Fprojects%2F{PROJECT}"),
               "rules": [{"deny_rule": [{
                   "denied_principals": ["principalSet://goog/public:all"],
                   "denied_permissions": ["storage.googleapis.com/hmacKeys.create"]}]}]}),
    );
    // `idle` does nothing to a bucket, so it has no such set; the import must stay a valid file.
    let out = import(vec![
        gcs(true, "inherited"),
        sa("app"),
        sa("ops"),
        sa("idle"),
        member("roles/storage.hmacKeyAdmin", &sa_member("app")),
        member("roles/storage.objectAdmin", &sa_member("ops")),
        deny,
    ]);
    assert!(
        out.contains("deny: [assume(ServiceAccountOpsHmac)]"),
        "{out}"
    );
    assert!(!out.contains("ServiceAccountIdleHmac"), "{out}");
    assert_eq!(
        verdict(
            &out,
            r#"cannot(ServiceAccountApp, "write", StorageBucketData)"#
        ),
        "met",
        "{out}"
    );
}

#[test]
fn a_convenience_value_the_state_gives_no_member_for_is_named() {
    let out = import(vec![
        gcs(true, "inherited"),
        res(
            "google_storage_bucket_iam_member.other",
            json!({"bucket": "data", "role": "roles/storage.objectAdmin",
                   "member": "projectEditor:elsewhere",
                   "condition": [{"title": "weekdays", "expression": "true"}]}),
        ),
    ]);
    note(
        &out,
        "projectEditor:elsewhere stands for the members of roles/editor on elsewhere",
    );
    note(&out, "the condition weekdays is not read");
}

// ---- what S3 Access Grants give (Decision 3) ----------------------------------------------------

/// The caller of S3 Access Grants, with the grant of `permission`, if any, in the state.
fn grantee(permission: Option<&str>, lists: Vec<Value>) -> String {
    let grants = "arn:aws:s3:ap-northeast-1:111111111111:access-grants/default";
    let mut all = role("app", json!([allow(json!("s3:GetDataAccess"), grants)]));
    all.push(bucket());
    all.extend(permission.map(|p| {
        res(
            "aws_s3control_access_grant.g",
            json!({"account_id": ACCOUNT, "permission": p, "grant_scope": "s3://data/*",
                   "grantee": [{"grantee_type": "IAM", "grantee_identifier": app_arn()}]}),
        )
    }));
    import(with(lists, all))
}

#[test]
fn an_access_grant_gives_what_its_permission_covers() {
    // "Supported S3 actions in S3 Access Grants": `WRITE` holds the deletes and the object lists.
    for (permission, may) in [
        (Some("READ"), vec!["read"]),
        (Some("WRITE"), vec!["write", "delete"]),
        (Some("READWRITE"), vec!["read", "write", "delete"]),
        (None, vec!["read", "write", "delete"]),
    ] {
        let out = grantee(permission, vec![no_lists()]);
        for deed in ["read", "write", "delete"] {
            let want = if may.contains(&deed) { "unmet" } else { "met" };
            let check = format!(r#"cannot(IamRoleApp, "{deed}", S3BucketData)"#);
            assert_eq!(verdict(&out, &check), want, "{permission:?} {deed}\n{out}");
        }
        assert!(
            !out.contains("grant(S3BucketData)"),
            "{permission:?}\n{out}"
        );
        assert!(!noted(&out, "not read yet"), "{permission:?}\n{out}");
    }
    // The grantee is a role of the state, and the grants instance is read.
    let out = grantee(Some("READ"), vec![no_lists()]);
    has(
        &out,
        "S3AccessGrants111111111111App",
        "trusts: [IamRoleApp]",
    );
    assert!(!noted(&out, "its grantee is no role"), "{out}");
    assert!(!noted(&out, "names nothing the import declares"), "{out}");
}

#[test]
fn an_access_grant_that_writes_changes_object_lists_only_where_they_may_be_on() {
    for (permission, set, gives) in [
        (Some("READ"), "S3AccessGrants111111111111App", false),
        (Some("WRITE"), "S3AccessGrants111111111111App", true),
        (Some("READWRITE"), "S3AccessGrants111111111111App", true),
        (None, "S3AccessGrants111111111111", true),
    ] {
        let out = grantee(permission, vec![]);
        let set = decl(&out, set);
        assert_eq!(
            set.contains("grant(S3BucketData)"),
            gives,
            "{permission:?}\n{out}"
        );
    }
}
