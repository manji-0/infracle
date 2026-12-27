//! KMS keys as the import reads them (docs/data-policies.md, Decisions 6 and 7), through the
//! binary: `admits` from the key policy and the grants, `encryptedWith` of the stores, and their
//! drift. `admits` takes reach away, so for each thing the state does not prove, a test asks that
//! the set still reaches the key and that a note says so; beside it stands the case it proves.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};

const HOME: &str = "111111111111";
const FAR: &str = "222222222222";
const KEY: &str = "arn:aws:kms:ap-northeast-1:111111111111:key/k1";
const SECRET: &str = "arn:aws:secretsmanager:ap-northeast-1:111111111111:secret:db-AbCdEf";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    if values.get("id").is_none() {
        values["id"] = json!(name);
    }
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name,
           "schema_version": 0, "values": values})
}

fn state(resources: &[Value]) -> Value {
    json!({"format_version": "1.0", "terraform_version": "1.9.0",
           "values": {"root_module": {"resources": resources}}})
}

fn import(resources: &[Value]) -> String {
    let (_dir, path) = fixture_named("state.json", &state(resources).to_string());
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    let (_dir, model) = fixture(&run.stdout);
    let check = infracle(&["check", &model]);
    assert_eq!(check.code, 0, "{}{}", check.stdout, check.stderr);
    unmarked(&path, &run.stdout)
}

fn fixture_named(name: &str, text: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    std::fs::write(&path, text).unwrap();
    let path = path.display().to_string();
    (dir, path)
}

fn doc(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn allow(actions: Value, resource: &str) -> Value {
    json!({"Effect": "Allow", "Action": actions, "Resource": resource})
}

fn to(principal: Value, actions: Value) -> Value {
    json!({"Effect": "Allow", "Principal": principal, "Action": actions, "Resource": "*"})
}

fn root(account: &str) -> Value {
    json!({"AWS": format!("arn:aws:iam::{account}:root")})
}

fn arn(account: &str, name: &str) -> String {
    format!("arn:aws:iam::{account}:role/{name}")
}

/// A role of an account with one inline policy.
fn role(account: &str, name: &str, statements: Value) -> Vec<Value> {
    vec![
        res(
            &format!("aws_iam_role.{name}"),
            json!({"name": name, "arn": arn(account, name), "unique_id": format!("AROA{name}"),
                   "assume_role_policy": doc(json!([]))}),
        ),
        res(
            &format!("aws_iam_role_policy.{name}"),
            json!({"name": name, "role": name, "policy": doc(statements)}),
        ),
    ]
}

/// The key with this `policy` attribute.
fn key(policy: Value) -> Value {
    res(
        "aws_kms_key.k",
        json!({"arn": KEY, "key_id": "k1", "id": "k1", "policy": policy}),
    )
}

/// The key with a policy of these statements.
fn under(statements: Value) -> Value {
    key(json!(doc(statements)))
}

fn decl<'t>(out: &'t str, name: &str) -> &'t str {
    out.lines()
        .find(|l| l.starts_with(&format!("const {name}: ")))
        .unwrap_or_else(|| panic!("no {name} in\n{out}"))
}

/// The text of a field of a declaration that holds a list; `None` when it is left out.
fn field(out: &str, name: &str, field: &str) -> Option<String> {
    let line = decl(out, name);
    let at = line.find(&format!(", {field}: ["))? + field.len() + 4;
    let end = line[at..].find(']').unwrap() + at + 1;
    Some(line[at..end].to_string())
}

fn admits(out: &str) -> Option<String> {
    field(out, "KmsKeyK", "admits")
}

fn noted(out: &str, part: &str) -> bool {
    out.lines()
        .any(|l| l.starts_with("// note: ") && l.contains(part))
}

fn note(out: &str, part: &str) {
    assert!(noted(out, part), "no note {part:?} in\n{out}");
}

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

/// What the import makes of a role of the key's account that may do everything to the key, a role
/// with no right to it, and this key.
fn with(key: Value, more: Vec<Value>) -> String {
    let mut all = role(HOME, "own", json!([allow(json!("kms:*"), KEY)]));
    all.extend(role(HOME, "none", json!([])));
    all.push(key);
    all.extend(more);
    import(&all)
}

/// Whether the role with rights of its own, and the one with none, read the key.
fn readers(out: &str) -> (bool, bool) {
    (
        reaches(out, "IamRoleOwn", "read", "KmsKeyK"),
        reaches(out, "IamRoleNone", "read", "KmsKeyK"),
    )
}

// ---- Decision 6: what a key policy proves ------------------------------------------------------

#[test]
fn a_key_policy_that_names_the_account_leaves_it_to_the_sets_policies() {
    for principal in [root(HOME), json!({"AWS": HOME})] {
        let out = with(under(json!([to(principal, json!("kms:*"))])), vec![]);
        assert_eq!(
            admits(&out).unwrap(),
            "[read(AwsAccount111111111111, KmsKeyKGrantee), delete(AwsAccount111111111111), \
             grant(AwsAccount111111111111)]"
        );
        assert_eq!(readers(&out), (true, false));
    }
    // One that leaves only the delete to the account.
    let out = with(
        under(json!([to(root(HOME), json!("kms:ScheduleKeyDeletion"))])),
        vec![],
    );
    assert_eq!(readers(&out), (false, false));
    assert!(reaches(&out, "IamRoleOwn", "delete", "KmsKeyK"));
}

#[test]
fn a_key_policy_that_names_a_role_admits_that_role_alone() {
    let out = with(
        under(json!([to(
            json!({"AWS": arn(HOME, "none")}),
            json!("kms:Decrypt")
        )])),
        vec![],
    );
    assert_eq!(readers(&out), (false, true));
    assert!(!reaches(&out, "IamRoleOwn", "delete", "KmsKeyK"));
    // A session of it, and its unique id, are the role.
    for principal in [
        format!("arn:aws:sts::{HOME}:assumed-role/none/session"),
        "AROAnone".to_string(),
    ] {
        let out = with(
            under(json!([to(json!({"AWS": principal}), json!("kms:Decrypt"))])),
            vec![],
        );
        assert_eq!(readers(&out), (false, true), "{principal}");
    }
}

/// What the note on a key says of `write`.
#[test]
fn nobody_writes_a_key_but_who_may_change_its_policy() {
    for (action, reached) in [("kms:PutKeyPolicy", true), ("kms:Decrypt", false)] {
        let key = under(json!([to(json!({"AWS": arn(HOME, "app")}), json!(action))]));
        let mut all = role(HOME, "app", json!([]));
        all.push(key);
        let out = import(&all);
        assert_eq!(
            reaches(&out, "IamRoleApp", "write", "KmsKeyK"),
            reached,
            "{out}"
        );
    }
}

/// `kms:PutKeyPolicy` of a set's own policies rewrites nothing where the key policy does not let
/// it, and neither does `kms:CreateGrant` make a grant.
#[test]
fn a_right_the_key_policy_leaves_out_opens_no_other_way() {
    let app = under(json!([to(
        json!({"AWS": arn(HOME, "none")}),
        json!("kms:*")
    )]));
    let out = with(app, vec![]);
    assert_eq!(readers(&out), (false, true));
    assert!(!decl(&out, "IamRoleOwn").contains("assume("), "{out}");
    // Left to the account's policies, each is a way to the key.
    for action in ["kms:PutKeyPolicy", "kms:CreateGrant"] {
        let out = with(under(json!([to(root(HOME), json!(action))])), vec![]);
        assert_eq!(readers(&out), (true, false), "{action}");
    }
}

#[test]
fn a_key_policy_for_a_service_admits_no_set() {
    let service = with(
        under(json!([to(
            json!({"Service": "logs.amazonaws.com"}),
            json!("kms:*")
        )])),
        vec![],
    );
    assert_eq!(readers(&service), (false, false));
    note(&service, "it lets logs.amazonaws.com act on aws_kms_key.k");
    let mut st = to(json!("*"), json!("kms:Decrypt"));
    st["Condition"] = json!({"ArnLike": {"aws:SourceArn": "arn:aws:s3:::data"}});
    assert_eq!(readers(&with(under(json!([st])), vec![])), (false, false));
}

// ---- Decision 6: what is not proved is read as admitting -----------------------------------------

#[test]
fn a_key_policy_the_state_does_not_give_whole_leaves_admits_out() {
    let role = json!({"AWS": arn(HOME, "none")});
    let fine = to(role.clone(), json!("kms:*"));
    let policies = [
        json!(null),
        json!(""),
        json!("not json"),
        json!("{}"),
        json!(doc(json!([]))),
        // A statement or a principal of a form the import does not know.
        json!(doc(json!([fine, "x"]))),
        json!(doc(
            json!([fine, {"Effect": "Maybe", "Principal": root(HOME), "Action": "kms:*", "Resource": "*"}])
        )),
        json!(doc(
            json!([fine, {"Effect": "Allow", "Action": "kms:*", "Resource": "*"}])
        )),
        json!(doc(json!([
            fine,
            to(json!(arn(HOME, "none")), json!("kms:*"))
        ]))),
        json!(doc(json!([
            fine,
            to(json!({"AWS": 111111111111u64}), json!("kms:*"))
        ]))),
        json!(doc(json!([
            fine,
            to(json!({"AWS": [HOME, 1]}), json!("kms:*"))
        ]))),
        json!(doc(json!([
            fine,
            to(json!({"CanonicalUser": "79a5"}), json!("kms:*"))
        ]))),
        json!(doc(json!([fine, to(root(HOME), json!({"a": 1}))]))),
    ];
    for policy in policies {
        let out = with(key(policy.clone()), vec![]);
        assert_eq!(admits(&out), None, "{policy}");
        assert!(readers(&out).0, "{policy}");
        note(
            &out,
            "aws_kms_key.k: its key policy is not in the state in a form this import reads, so \
             every set whose own policies allow the key is read as reaching it",
        );
    }
    // No attribute at all.
    let bare = res("aws_kms_key.k", json!({"arn": KEY, "key_id": "k1"}));
    assert_eq!(admits(&with(bare, vec![])), None);
}

#[test]
fn a_policy_resource_holds_the_policy_before_the_attribute() {
    let role = json!({"AWS": arn(HOME, "none")});
    let resource = |policy: Value| {
        res(
            "aws_kms_key_policy.k",
            json!({"key_id": "k1", "policy": policy}),
        )
    };
    let named = json!(doc(json!([to(role, json!("kms:*"))])));
    let open = under(json!([to(root(HOME), json!("kms:*"))]));
    // The attribute may be from before the resource was attached, in either direction.
    let out = with(open.clone(), vec![resource(named.clone())]);
    assert_eq!(readers(&out), (false, true));
    let out = with(open, vec![resource(json!(null))]);
    assert_eq!(admits(&out), None);
    let out = with(key(json!(null)), vec![resource(named)]);
    assert_eq!(readers(&out), (false, true));
}

#[test]
fn a_principal_the_import_cannot_place_is_read_as_its_account() {
    for principal in [
        json!({"AWS": arn(HOME, "gone")}),
        json!({"AWS": "AIDAEXAMPLE"}),
        json!({"AWS": format!("arn:aws:iam::{HOME}:role/*")}),
        json!({"AWS": format!("arn:aws:sts::{HOME}:assumed-role/gone/session")}),
        json!({"Federated": "cognito-identity.amazonaws.com"}),
    ] {
        let out = with(
            under(json!([to(principal.clone(), json!("kms:*"))])),
            vec![],
        );
        assert_eq!(readers(&out), (true, false), "{principal}");
        note(
            &out,
            "which is not in the state; it is read as naming account 111111111111",
        );
    }
    // A federated user session is one of any user of the account, whatever its own policies say.
    let user = res(
        "aws_iam_user.bob",
        json!({"name": "bob", "arn": format!("arn:aws:iam::{HOME}:user/bob")}),
    );
    let session = format!("arn:aws:sts::{HOME}:federated-user/visitor");
    let out = with(
        under(json!([to(json!({"AWS": session}), json!("kms:Decrypt"))])),
        vec![user],
    );
    assert!(reaches(&out, "IamUserBob", "read", "KmsKeyK"));
    assert_eq!(readers(&out), (true, false));
}

#[test]
fn a_condition_the_import_does_not_read_is_left_out_with_a_note() {
    let with_condition = |principal: Value, condition: Value| {
        let mut st = to(principal, json!("kms:*"));
        st["Condition"] = condition;
        with(under(json!([st])), vec![])
    };
    for condition in [
        json!({"StringEquals": {"kms:ViaService": "s3.ap-northeast-1.amazonaws.com"}}),
        json!({"StringEqualsIfExists": {"aws:SourceVpc": "vpc-1"}}),
        json!({"StringEquals": {"aws:SourceVpc": "vpc-gone"}}),
        json!({"Bool": {"kms:GrantIsForAWSResource": "true"}}),
    ] {
        let out = with_condition(root(HOME), condition.clone());
        assert_eq!(readers(&out), (true, false), "{condition}");
        note(&out, "is not read; the Allow is read without it");
    }
    // On "*", a source key under an operator that also holds without it ties it to no service.
    for operator in ["StringNotEquals", "StringEqualsIfExists", "Null"] {
        let condition = json!({operator: {"aws:SourceAccount": "true"}});
        let out = with_condition(json!("*"), condition);
        assert_eq!(readers(&out), (true, true), "{operator}");
    }
}

#[test]
fn a_condition_on_the_network_is_kept() {
    let vpc = |name: &str| {
        res(
            &format!("aws_vpc.{name}"),
            json!({"id": format!("vpc-{name}"), "region": "ap-northeast-1", "cidr_block": "10.0.0.0/16"}),
        )
    };
    let mut st = to(root(HOME), json!(["kms:Decrypt", "kms:CreateGrant"]));
    st["Condition"] = json!({"StringEquals": {"aws:SourceVpc": "vpc-main"}});
    let out = with(under(json!([st])), vec![vpc("main"), vpc("other")]);
    assert!(
        admits(&out)
            .unwrap()
            .contains("read(AwsAccount111111111111).from(VpcMain)"),
        "{out}"
    );
    // The grant it may create is under the same condition.
    assert!(
        decl(&out, "IamRoleOwn").contains("assume(KmsKeyKGrantee).from(VpcMain)"),
        "{out}"
    );
    let from = |net: &str| {
        let check = "cannot(IamRoleOwn, \"read\", KmsKeyK)";
        let (_dir, path) = fixture(&format!("{out}\n{check}.from({net})\n"));
        let run = infracle(&["verify", &path]);
        let line = format!("{check} from {net}: ");
        assert!(run.stdout.contains(&line), "{}{}", run.stdout, run.stderr);
        run.stdout.contains(&format!("{line}unmet"))
    };
    assert!(from("VpcMain"));
    assert!(!from("VpcOther"));
}

/// "An asterisk gives every identity in every AWS account permission": each set of the account
/// without a right of its own, one it may create, and those of the other accounts.
#[test]
fn a_key_for_everyone_names_everyone() {
    let star = |statement: Value| {
        let mut more = role(HOME, "maker", json!([allow(json!("iam:CreateRole"), "*")]));
        more.extend(role(FAR, "far", json!([allow(json!("kms:Decrypt"), KEY)])));
        more.extend(role(FAR, "idle", json!([])));
        with(under(json!([statement])), more)
    };
    let mut but = to(json!("*"), json!("kms:Decrypt"));
    but.as_object_mut().unwrap().remove("Principal");
    but["NotPrincipal"] = json!({"AWS": arn(HOME, "none")});
    for statement in [
        to(json!("*"), json!("kms:Decrypt")),
        to(json!({"AWS": "*"}), json!("kms:Decrypt")),
        but,
    ] {
        let out = star(statement);
        assert_eq!(readers(&out), (true, true));
        let entries = admits(&out).unwrap();
        for name in [
            "IamRoleCreated111111111111",
            "IamRoleMaker",
            "IdentityAnyone",
            "AwsAccount222222222222",
        ] {
            assert!(entries.contains(name), "{name}: {entries}");
        }
    }
}

#[test]
fn a_role_with_no_account_is_named_where_the_key_names_its_account() {
    let mut own = role(HOME, "own", json!([allow(json!("kms:Decrypt"), "*")]));
    own[0]["values"].as_object_mut().unwrap().remove("arn");
    own.push(under(json!([to(root(HOME), json!("kms:*"))])));
    let out = import(&own);
    assert!(reaches(&out, "IamRoleOwn", "read", "KmsKeyK"), "{out}");
    note(
        &out,
        "aws_iam_role.own: the state does not give its account",
    );
}

#[test]
fn a_multi_region_key_is_proved_to_leave_out_no_one() {
    let policy = doc(json!([to(
        json!({"AWS": arn(HOME, "app")}),
        json!("kms:*")
    )]));
    let mut k = key(json!(policy));
    k["values"]["multi_region"] = json!(true);
    let out = with(k.clone(), vec![]);
    assert_eq!(admits(&out), None);
    assert_eq!(readers(&out), (true, false));
    note(
        &out,
        "aws_kms_key.k: it is a multi-Region key, and each replica has a key policy of its own",
    );
    // Whom the policy of a replica names reads what the primary encrypts.
    let replica = res(
        "aws_kms_replica_key.r",
        json!({"arn": "arn:aws:kms:us-east-1:111111111111:key/k1", "primary_key_arn": KEY,
               "policy": doc(json!([to(json!({"AWS": arn(HOME, "none")}), json!("kms:Decrypt"))]))}),
    );
    assert_eq!(
        readers(&with(k.clone(), vec![replica.clone()])),
        (true, true)
    );
    // So does whoever writes the policy of a new one. A key of one Region has no replica.
    let replicates = |k: Value| {
        let mut all = role(HOME, "rep", json!([allow(json!("kms:ReplicateKey"), KEY)]));
        all.push(k);
        reaches(&import(&all), "IamRoleRep", "read", "KmsKeyK")
    };
    assert!(replicates(k));
    assert!(!replicates(under(json!([to(root(HOME), json!("kms:*"))]))));
}

/// "a key policy statement without an Action element" or a Resource "has no effect": as a Deny it
/// denies nothing.
#[test]
fn a_deny_without_an_action_or_a_resource_denies_nothing() {
    let policy = |deny: Value| with(under(json!([to(root(HOME), json!("kms:*")), deny])), vec![]);
    let deny = json!({"Effect": "Deny", "Principal": "*", "Action": "kms:*", "Resource": "*"});
    assert!(policy(deny.clone()).contains(": Guardrail"));
    for part in ["Action", "Resource"] {
        let mut st = deny.clone();
        st.as_object_mut().unwrap().remove(part);
        let out = policy(st);
        assert!(!out.contains(": Guardrail"), "{part}: {out}");
        assert_eq!(readers(&out), (true, false), "{part}");
    }
}

/// A Deny goes with the policy it is in, so whom the policy itself lets rewrite it is past the Deny,
/// with no right of its own.
#[test]
fn whom_a_policy_lets_rewrite_it_lifts_its_denies() {
    let deny = |actions: Value| json!({"Effect": "Deny", "Principal": "*", "Action": actions, "Resource": "*"});
    let policy = |action: &str| {
        under(json!([
            to(
                json!({"AWS": arn(HOME, "none")}),
                json!(["kms:Decrypt", action])
            ),
            deny(json!(["kms:Decrypt", "kms:ReEncryptFrom"])),
        ]))
    };
    assert!(readers(&with(policy("kms:PutKeyPolicy"), vec![])).1);
    assert!(!readers(&with(policy("kms:Encrypt"), vec![])).1);
    let bucket = |action: &str| {
        let mut all = role(HOME, "none", json!([]));
        all.push(res(
            "aws_s3_bucket.data",
            json!({"arn": "arn:aws:s3:::data", "bucket": "data", "id": "data", "region": "ap-northeast-1",
                   "policy": doc(json!([
                       to(json!({"AWS": arn(HOME, "none")}), json!(["s3:GetObject*", action])),
                       deny(json!(["s3:GetObject*", "s3:GetDataAccess"])),
                   ]))}),
        ));
        all.push(res(
            "aws_s3_bucket_ownership_controls.data",
            json!({"bucket": "data", "rule": [{"object_ownership": "BucketOwnerEnforced"}]}),
        ));
        reaches(&import(&all), "IamRoleNone", "read", "S3BucketData")
    };
    assert!(bucket("s3:PutBucketPolicy"));
    assert!(!bucket("s3:PutObject"));
}

// ---- grants ----------------------------------------------------------------------------------------

fn grant(values: Value) -> Value {
    let mut v =
        json!({"key_id": "k1", "grantee_principal": arn(HOME, "none"), "operations": ["Decrypt"]});
    for (k, x) in values.as_object().unwrap() {
        v[k] = x.clone();
    }
    res("aws_kms_grant.g", v)
}

fn nobody() -> Value {
    under(json!([to(
        json!({"Service": "logs.amazonaws.com"}),
        json!("kms:*")
    )]))
}

#[test]
fn a_grant_of_the_state_admits_its_grantee() {
    let out = with(nobody(), vec![grant(json!({}))]);
    assert_eq!(admits(&out).unwrap(), "[read(IamRoleNone, KmsKeyKGrantee)]");
    assert_eq!(readers(&out), (false, true));
    assert_eq!(
        readers(&with(
            nobody(),
            vec![grant(json!({"operations": ["Encrypt"]}))]
        )),
        (false, false)
    );
    // The grantee may pass it on.
    let out = with(
        nobody(),
        vec![grant(json!({"operations": ["CreateGrant"]}))],
    );
    assert_eq!(readers(&out), (false, true));
}

#[test]
fn a_grant_the_state_does_not_give_whole_is_read_as_any() {
    let out = with(nobody(), vec![grant(json!({"operations": []}))]);
    assert_eq!(readers(&out), (false, true));
    note(
        &out,
        "aws_kms_grant.g: the state does not give its operations; it is read as any",
    );
    let out = with(nobody(), vec![grant(json!({"grantee_principal": null}))]);
    assert_eq!(readers(&out), (true, false));
    note(
        &out,
        "aws_kms_grant.g: the state does not give its grantee; it is read as any",
    );
    let out = with(
        nobody(),
        vec![grant(json!({"grantee_principal": arn(HOME, "gone")}))],
    );
    assert_eq!(readers(&out), (true, false));
    let context = json!([{"encryption_context_equals": {"a": "b"}}]);
    let out = with(nobody(), vec![grant(json!({"constraints": context}))]);
    note(
        &out,
        "aws_kms_grant.g: its constraints on the encryption context are not read",
    );
}

/// A grant alone is enough across accounts; an entry of the key policy is one of two sides.
#[test]
fn a_grant_reaches_another_account_and_a_key_policy_needs_its_policies() {
    let far = |statements: Value, key: Value, more: Vec<Value>| {
        let mut all = role(FAR, "far", statements);
        all.push(key);
        all.extend(more);
        reaches(&import(&all), "IamRoleFar", "read", "KmsKeyK")
    };
    let given = grant(json!({"grantee_principal": arn(FAR, "far")}));
    assert!(far(json!([]), nobody(), vec![given]));
    let own = json!([allow(json!("kms:Decrypt"), KEY)]);
    assert!(!far(own.clone(), nobody(), vec![]));
    for principal in [json!({"AWS": arn(FAR, "far")}), root(FAR), json!("*")] {
        let key = under(json!([to(principal.clone(), json!("kms:Decrypt"))]));
        assert!(far(own.clone(), key.clone(), vec![]), "{principal}");
        if principal != json!("*") {
            assert!(!far(json!([]), key, vec![]), "{principal}");
        }
    }
    // A session of the role is the role, and one of a federated user is one of any user there.
    let session = |name: &str| json!({"AWS": format!("arn:aws:sts::{FAR}:{name}")});
    for principal in [
        "assumed-role/far/session",
        "federated-user/visitor",
        "assumed-role/other/session",
    ] {
        let key = under(json!([to(session(principal), json!("kms:Decrypt"))]));
        assert!(far(own.clone(), key.clone(), vec![]), "{principal}");
        assert!(!far(json!([]), key, vec![]), "{principal}");
    }
    // An account outside the state is read as allowing its own sets.
    let out = import(&[under(json!([to(
        root("444455556666"),
        json!("kms:Decrypt")
    )]))]);
    assert!(reaches(
        &out,
        "IdentityAccount444455556666",
        "read",
        "KmsKeyK"
    ));
}

/// A role some set may grant `any` creates a grant then, where the key policy leaves only that to
/// the account.
#[test]
fn a_granted_role_reaches_the_grantee_of_a_key_that_leaves_only_grants_to_the_account() {
    let state = |actions: Value| {
        let mut all = role(
            HOME,
            "ops",
            json!([allow(json!("iam:PutRolePolicy"), &arn(HOME, "ops"))]),
        );
        all.push(under(json!([to(root(HOME), actions)])));
        import(&all)
    };
    assert!(reaches(
        &state(json!("kms:CreateGrant")),
        "IamRoleOps",
        "read",
        "KmsKeyK"
    ));
    assert!(!reaches(
        &state(json!("kms:Encrypt")),
        "IamRoleOps",
        "read",
        "KmsKeyK"
    ));
}

// ---- Decision 7: the keys of the stores --------------------------------------------------------------

const NOT_COUNTED: &str = "so a set that reads it is read as needing no key; if it does, write \
                           `caller(...)` in an `override` of `encryptedWith`";

fn keys(out: &str, name: &str) -> Option<String> {
    field(out, name, "encryptedWith")
}

fn default_policy() -> Value {
    under(json!([to(root(HOME), json!("kms:*"))]))
}

#[test]
fn each_store_names_its_key_and_says_why_the_reader_s_is_not_counted() {
    let secret = |k: &str| {
        res(
            "aws_secretsmanager_secret.db",
            json!({"arn": SECRET, "name": "db", "policy": "", "kms_key_id": k}),
        )
    };
    let table = res(
        "aws_dynamodb_table.orders",
        json!({"arn": format!("arn:aws:dynamodb:ap-northeast-1:{HOME}:table/orders"), "name": "orders",
               "server_side_encryption": [{"enabled": true, "kms_key_arn": KEY}]}),
    );
    let sse = json!([{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms", "kms_master_key_id": KEY}]}]);
    let bucket = |inline: Value| {
        res(
            "aws_s3_bucket.data",
            json!({"arn": "arn:aws:s3:::data", "bucket": "data", "id": "data",
            "region": "ap-northeast-1", "policy": "", "server_side_encryption_configuration": inline}),
        )
    };
    let config = res(
        "aws_s3_bucket_server_side_encryption_configuration.data",
        json!({"bucket": "data", "rule": sse}),
    );
    let object = res(
        "aws_s3_object.o",
        json!({"bucket": "data", "key": "o", "kms_key_id": KEY}),
    );
    let queue = res(
        "aws_sqs_queue.jobs",
        json!({"arn": format!("arn:aws:sqs:ap-northeast-1:{HOME}:jobs"), "name": "jobs", "policy": "",
               "kms_master_key_id": "alias/jobs"}),
    );
    let alias = res(
        "aws_kms_alias.jobs",
        json!({"name": "alias/jobs", "arn": format!("arn:aws:kms:ap-northeast-1:{HOME}:alias/jobs"),
               "target_key_id": "k1", "target_key_arn": KEY}),
    );
    let cases: Vec<(&str, Vec<Value>, &str)> = vec![
        (
            "SecretsmanagerSecretDb",
            vec![secret(KEY)],
            "an older key may still open it",
        ),
        (
            "SecretsmanagerSecretDb",
            vec![secret("k1")],
            "an older key may still open it",
        ),
        (
            "DynamodbTableOrders",
            vec![table],
            "leave open whether its reader needs the key",
        ),
        (
            "S3BucketData",
            vec![bucket(json!([])), config],
            "objects from before the setting",
        ),
        (
            "S3BucketData",
            vec![bucket(json!([{"rule": sse}]))],
            "objects from before the setting",
        ),
        (
            "S3BucketData",
            vec![bucket(json!([])), object],
            "objects from before the setting",
        ),
        (
            "SqsQueueJobs",
            vec![queue, alias],
            "messages from before the setting",
        ),
    ];
    for (name, stores, why) in cases {
        let out = with(default_policy(), stores);
        assert_eq!(keys(&out, name).as_deref(), Some("[KmsKeyK]"), "{out}");
        note(&out, "it is encrypted with aws_kms_key.k: ");
        note(&out, why);
        note(&out, NOT_COUNTED);
        // Whoever deletes the key deletes the data; whoever reads the key does not.
        assert!(reaches(&out, "IamRoleOwn", "delete", name), "{name}");
        assert!(!reaches(&out, "IamRoleNone", "delete", name), "{name}");
    }
    // A key AWS manages, or none.
    for k in ["alias/aws/secretsmanager", ""] {
        let out = with(default_policy(), vec![secret(k)]);
        assert_eq!(keys(&out, "SecretsmanagerSecretDb"), None);
        assert!(!noted(&out, "it is encrypted with"), "{out}");
    }
}

#[test]
fn a_key_the_state_does_not_hold_is_a_note_and_no_component() {
    let other = format!("arn:aws:kms:us-east-1:{HOME}:key/other");
    let secret = res(
        "aws_secretsmanager_secret.db",
        json!({"arn": SECRET, "name": "db", "policy": "", "kms_key_id": other}),
    );
    let out = with(default_policy(), vec![secret]);
    assert_eq!(keys(&out, "SecretsmanagerSecretDb"), None);
    note(
        &out,
        &format!(
            "aws_secretsmanager_secret.db: it is encrypted with the key {other}, which is no \
             aws_kms_key of the state; that whoever deletes the key deletes the data, and that a \
             reader may need the key, are not read"
        ),
    );
}

#[test]
fn every_part_of_a_database_and_an_instance_go_with_their_key() {
    let db = |multi_az: bool| {
        res(
            "aws_db_instance.orders",
            json!({"arn": format!("arn:aws:rds:ap-northeast-1:{HOME}:db:orders"), "identifier": "orders",
                   "region": "ap-northeast-1", "availability_zone": "ap-northeast-1a",
                   "multi_az": multi_az, "engine": "postgres", "storage_encrypted": true, "kms_key_id": KEY}),
        )
    };
    let count = |out: &str| out.matches("encryptedWith: [KmsKeyK]").count();
    assert_eq!(count(&with(default_policy(), vec![db(false)])), 1);
    let out = with(default_policy(), vec![db(true)]);
    assert_eq!(count(&out), 2, "{out}");
    // The service decrypts: there is nothing to say of its reader.
    assert!(!noted(&out, NOT_COUNTED), "{out}");
    assert!(reaches(&out, "IamRoleOwn", "delete", "DbInstanceOrders"));
    let cluster = vec![
        res(
            "aws_rds_cluster.ledger",
            json!({"arn": format!("arn:aws:rds:ap-northeast-1:{HOME}:cluster:ledger"), "id": "ledger",
                   "cluster_identifier": "ledger", "engine": "aurora-postgresql", "region": "ap-northeast-1", "kms_key_id": KEY}),
        ),
        res(
            "aws_rds_cluster_instance.a",
            json!({"arn": format!("arn:aws:rds:ap-northeast-1:{HOME}:db:a"), "identifier": "a",
                   "cluster_identifier": "ledger", "engine": "aurora-postgresql", "region": "ap-northeast-1",
                   "availability_zone": "ap-northeast-1a"}),
        ),
    ];
    let out = with(default_policy(), cluster);
    assert_eq!(count(&out), 1, "{out}");
    let vm = res(
        "aws_instance.app",
        json!({"arn": format!("arn:aws:ec2:ap-northeast-1:{HOME}:instance/i-1"), "id": "i-1",
               "region": "ap-northeast-1", "availability_zone": "ap-northeast-1a", "instance_type": "m5.large",
               "root_block_device": [{"volume_id": "vol-1", "kms_key_id": KEY}]}),
    );
    let out = with(default_policy(), vec![vm]);
    assert_eq!(keys(&out, "InstanceApp").as_deref(), Some("[KmsKeyK]"));
}

/// The secret of a master password RDS manages with a customer key, and its database.
fn managed(db_key: &str, secret_key: &str, policy: Value) -> Vec<Value> {
    vec![
        res(
            "aws_secretsmanager_secret.master",
            json!({"arn": SECRET, "name": "master", "policy": policy, "kms_key_id": secret_key}),
        ),
        res(
            "aws_db_instance.orders",
            json!({"arn": format!("arn:aws:rds:ap-northeast-1:{HOME}:db:orders"), "identifier": "orders",
                   "region": "ap-northeast-1", "availability_zone": "ap-northeast-1a", "multi_az": false,
                   "engine": "postgres",
                   "master_user_secret": [{"secret_arn": SECRET, "kms_key_id": db_key}]}),
        ),
    ]
}

const MASTER: &str = "SecretsmanagerSecretMaster";

#[test]
fn the_reader_of_a_secret_rds_manages_needs_the_key() {
    let reader = |secret_policy: Value| {
        let mut all = managed(KEY, KEY, secret_policy);
        let read = allow(json!("secretsmanager:GetSecretValue"), SECRET);
        all.extend(role(HOME, "data", json!([read])));
        all.extend(role(
            HOME,
            "both",
            json!([read, allow(json!("kms:Decrypt"), KEY)]),
        ));
        all.extend(role(
            HOME,
            "maker",
            json!([read, allow(json!("kms:CreateGrant"), KEY)]),
        ));
        with(default_policy(), all)
    };
    let out = reader(json!(""));
    assert_eq!(keys(&out, MASTER).as_deref(), Some("[caller(KmsKeyK)]"));
    assert!(!noted(&out, NOT_COUNTED), "{out}");
    assert!(!reaches(&out, "IamRoleData", "read", MASTER));
    assert!(reaches(&out, "IamRoleBoth", "read", MASTER));
    // Whoever may create a grant gives itself the key.
    assert!(reaches(&out, "IamRoleMaker", "read", MASTER));
    note(&out, "aws_kms_key.k: whoever may create a grant on it is read as reading aws_secretsmanager_secret.master");
    // A secret open to everyone is open to the one that holds the key, by one identity.
    let out = reader(json!(doc(json!([to(
        json!("*"),
        json!("secretsmanager:GetSecretValue")
    )]))));
    assert!(reaches(&out, "IamRoleOwn", "read", MASTER), "{out}");
    assert!(!reaches(&out, "IamRoleNone", "read", MASTER), "{out}");
}

#[test]
fn an_account_outside_reads_a_public_secret_with_the_key_it_is_let_use() {
    let mut all = managed(
        KEY,
        KEY,
        json!(doc(json!([to(
            json!("*"),
            json!("secretsmanager:GetSecretValue")
        )]))),
    );
    all.push(under(json!([to(
        root("444455556666"),
        json!("kms:Decrypt")
    )])));
    let out = import(&all);
    assert!(
        reaches(&out, "IdentityAccount444455556666", "read", MASTER),
        "{out}"
    );
}

/// A set of another account that holds the data and not the key, or the key and not the data, is let
/// in by whoever rewrites the other's policy: the principal outside has only what was rewritten.
#[test]
fn a_set_of_another_account_reads_a_sealed_secret_once_a_policy_is_rewritten() {
    let far = |own: Value, key: Value, secret: Value, home: Value| {
        let mut all = managed(KEY, KEY, secret);
        all.push(key);
        all.extend(role(FAR, "far", own));
        all.extend(role(HOME, "ops", home));
        let assumes = json!([{"Effect": "Allow", "Principal": {"AWS": arn(HOME, "ops")}, "Action": "sts:AssumeRole"}]);
        for r in &mut all {
            if r["address"] == json!("aws_iam_role.far") {
                r["values"]["assume_role_policy"] = json!(doc(assumes.clone()));
            }
        }
        import(&all)
    };
    let get = json!("secretsmanager:GetSecretValue");
    let assume = allow(json!("sts:AssumeRole"), &arn(FAR, "far"));
    let secret = json!(doc(json!([to(
        json!({"AWS": arn(FAR, "far")}),
        get.clone()
    )])));
    let data = allow(get.clone(), SECRET);
    let rewrites = allow(json!("kms:PutKeyPolicy"), KEY);
    // It uses the key by a grant, or by its own policies, once the key policy is rewritten.
    let out = far(
        json!([data]),
        default_policy(),
        secret.clone(),
        json!([assume, rewrites]),
    );
    assert!(reaches(&out, "IamRoleOps", "read", MASTER), "{out}");
    let out = far(json!([data]), default_policy(), secret, json!([assume]));
    assert!(!reaches(&out, "IamRoleOps", "read", MASTER), "{out}");
    // It is let use the key, and the secret's policy is rewritten.
    let key = under(json!([to(root(FAR), json!("kms:Decrypt"))]));
    let own = json!([data, allow(json!("kms:Decrypt"), KEY)]);
    let puts = allow(json!("secretsmanager:PutResourcePolicy"), SECRET);
    let out = far(own.clone(), key.clone(), json!(""), json!([assume, puts]));
    assert!(reaches(&out, "IamRoleOps", "read", MASTER), "{out}");
    note(
        &out,
        "of another account is read as allowed by its resource policy, which someone may rewrite",
    );
}

/// Whoever may write its own policies gives itself `kms:CreateGrant` or `kms:PutKeyPolicy`, and the
/// grantee it then makes may be a set of another account that holds the secret. The secret's policy
/// denies it to the set itself, and is out of its reach.
#[test]
fn a_set_that_grants_itself_makes_the_grantee_of_a_sealed_secret() {
    let far_secret = SECRET.replace(HOME, FAR);
    let ops = |key: Value, more: Value| {
        let policy = to(
            json!({"AWS": arn(FAR, "far")}),
            json!("secretsmanager:GetSecretValue"),
        );
        let deny = json!({"Effect": "Deny", "Principal": {"AWS": arn(HOME, "ops")},
                          "Action": "secretsmanager:GetSecretValue", "Resource": "*"});
        let mut all = managed(KEY, KEY, json!(doc(json!([policy, deny]))));
        all[0]["values"]["arn"] = json!(far_secret);
        all[1]["values"]["master_user_secret"][0]["secret_arn"] = json!(far_secret);
        all.push(key);
        all.extend(role(
            FAR,
            "far",
            json!([allow(json!("secretsmanager:GetSecretValue"), &far_secret)]),
        ));
        for r in &mut all {
            if r["address"] == json!("aws_iam_role.far") {
                r["values"]["assume_role_policy"] = json!(doc(json!([{"Effect": "Allow",
                    "Principal": {"AWS": arn(HOME, "ops")}, "Action": "sts:AssumeRole"}])));
            }
        }
        let own = json!([allow(json!("sts:AssumeRole"), &arn(FAR, "far")), more]);
        all.extend(role(HOME, "ops", own));
        import(&all)
    };
    let itself = || allow(json!("iam:PutRolePolicy"), &arn(HOME, "ops"));
    let nothing = || allow(json!("iam:ListRoles"), "*");
    let read = |out: &str| reaches(out, "IamRoleOps", "read", MASTER);
    for actions in [
        json!("kms:*"),
        json!(["kms:Decrypt", "kms:CreateGrant"]),
        json!("kms:CreateGrant"),
        json!("kms:PutKeyPolicy"),
        json!(["kms:Decrypt", "kms:ReEncryptFrom", "kms:PutKeyPolicy"]),
    ] {
        let key = under(json!([to(root(HOME), actions.clone())]));
        let out = ops(key.clone(), itself());
        assert!(read(&out), "{actions}\n{out}");
        let out = ops(key, nothing());
        assert!(!read(&out), "{actions}\n{out}");
    }
    // The key policy leaves neither action to the account; or it is not known, and no statement of
    // the state names either.
    let out = ops(
        under(json!([to(root(HOME), json!("kms:Decrypt"))])),
        itself(),
    );
    assert!(!read(&out), "{out}");
    let out = ops(key(json!(null)), itself());
    assert!(read(&out), "{out}");
}

/// What one set may be granted does not leave its account, so a role another set may take over is
/// read as allowed to use a key of another account that names it.
#[test]
fn a_role_another_set_takes_over_uses_a_key_of_another_account() {
    let import = |boss: Value, named: &str| {
        let mut all = role(FAR, "boss", json!([boss]));
        all.extend(role(FAR, "worker", json!([])));
        all.push(under(json!([to(
            json!({"AWS": arn(FAR, named)}),
            json!("kms:Decrypt")
        )])));
        import(&all)
    };
    let itself = allow(json!("iam:PutRolePolicy"), &arn(FAR, "boss"));
    let out = import(itself.clone(), "worker");
    assert!(reaches(&out, "IamRoleBoss", "read", "KmsKeyK"), "{out}");
    note(&out, "aws_iam_role.worker may be given a policy that allows it to use this, which is of another account, so it is read as having one");
    // KMS lets no other account delete a key.
    assert!(!reaches(&out, "IamRoleBoss", "delete", "KmsKeyK"), "{out}");
    let out = import(itself, "nobody");
    assert!(reaches(&out, "IamRoleBoss", "read", "KmsKeyK"), "{out}");
    let out = import(allow(json!("iam:ListRoles"), "*"), "worker");
    assert!(!reaches(&out, "IamRoleBoss", "read", "KmsKeyK"), "{out}");
    let mut all = role(
        FAR,
        "boss",
        json!([allow(json!("iam:PutRolePolicy"), &arn(FAR, "boss"))]),
    );
    all.push(under(json!([to(root(HOME), json!("kms:Decrypt"))])));
    let out = crate::import(&all);
    assert!(!reaches(&out, "IamRoleBoss", "read", "KmsKeyK"), "{out}");
}

/// The same for what the policy of any component of another account gives the account, or a role of it
/// that another set may take over. The accounts both hold a queue, so that no set stands for either.
#[test]
fn a_set_that_grants_itself_uses_what_another_account_gives_its_account() {
    let import = |mine: &str, named: Option<String>| {
        let mut all = role(
            HOME,
            "boss",
            json!([allow(json!(mine), &arn(HOME, "boss"))]),
        );
        all.extend(role(HOME, "worker", json!([])));
        all.extend(role(FAR, "other", json!([])));
        let policy = |actions: Value| match &named {
            Some(p) => json!(doc(json!([to(json!({"AWS": p}), actions)]))),
            None => json!(""),
        };
        let at =
            |service: &str, rest: &str| format!("arn:aws:{service}:ap-northeast-1:{FAR}:{rest}");
        let queue = |name: &str, account: &str, policy: Value| {
            res(
                &format!("aws_sqs_queue.{name}"),
                json!({"arn": format!("arn:aws:sqs:ap-northeast-1:{account}:{name}"), "name": name,
                       "region": "ap-northeast-1", "policy": policy}),
            )
        };
        all.push(queue("own", HOME, json!("")));
        all.push(queue("jobs", FAR, policy(json!("sqs:ReceiveMessage"))));
        all.push(res(
            "aws_secretsmanager_secret.s",
            json!({"arn": at("secretsmanager", "secret:s-AbCdEf"), "name": "s",
                   "policy": policy(json!("secretsmanager:GetSecretValue"))}),
        ));
        all.push(res(
            "aws_lambda_function.f",
            json!({"arn": at("lambda", "function:f"), "function_name": "f", "role": ""}),
        ));
        if let Some(p) = &named {
            all.push(res(
                "aws_lambda_permission.f",
                json!({"function_name": "f", "action": "lambda:*", "principal": p, "statement_id": "s"}),
            ));
        }
        import(&all)
    };
    let all = |out: &str, want: bool| {
        for target in ["SqsQueueJobs", "SecretsmanagerSecretS", "LambdaFunctionF"] {
            assert_eq!(
                reaches(out, "IamRoleBoss", "read", target),
                want,
                "{target}\n{out}"
            );
        }
    };
    let root = format!("arn:aws:iam::{HOME}:root");
    for named in [arn(HOME, "worker"), root.clone()] {
        all(&import("iam:PutRolePolicy", Some(named.clone())), true);
        all(&import("iam:GetRole", Some(named)), false);
    }
    all(&import("iam:PutRolePolicy", Some(arn(FAR, "other"))), false);
    all(&import("iam:PutRolePolicy", None), false);
    // A policy the state does not give may name it.
    let secret = |mine: &str| {
        let mut all = role(
            HOME,
            "boss",
            json!([allow(json!(mine), &arn(HOME, "boss"))]),
        );
        all.push(res(
            "aws_secretsmanager_secret.s",
            json!({"arn": SECRET.replace(HOME, FAR), "name": "s", "policy": null}),
        ));
        reaches(
            &crate::import(&all),
            "IamRoleBoss",
            "read",
            "SecretsmanagerSecretS",
        )
    };
    assert!(secret("iam:PutRolePolicy"));
    assert!(!secret("iam:GetRole"));
}

/// A Deny binds nobody it spares, and one under a condition the import does not read binds nobody.
#[test]
fn a_deny_that_spares_a_role_or_asks_for_more_leaves_the_key_open() {
    let deny = |extra: Value| {
        let mut st = json!({"Effect": "Deny", "Action": "kms:*", "Resource": "*"});
        for (k, v) in extra.as_object().unwrap() {
            st[k] = v.clone();
        }
        let names = to(
            json!({"AWS": [arn(HOME, "own"), arn(HOME, "none")]}),
            json!("kms:Decrypt"),
        );
        readers(&with(under(json!([names, st])), vec![]))
    };
    assert!(deny(json!({"NotPrincipal": {"AWS": arn(HOME, "none")}})).1);
    assert!(!deny(json!({"Principal": "*"})).1);
    let mfa = json!({"Bool": {"aws:MultiFactorAuthPresent": "false"}});
    assert_eq!(
        deny(json!({"Principal": "*", "Condition": mfa})),
        (true, true)
    );
}

/// So is one of another account that gives itself `kms:CreateGrant`, where the key's policy lets that
/// account create grants and not use the key.
#[test]
fn a_set_of_another_account_that_grants_itself_makes_the_grantee_of_a_key() {
    for (action, reached) in [("kms:CreateGrant", true), ("kms:PutKeyPolicy", false)] {
        let mut all = role(
            FAR,
            "boss",
            json!([allow(json!("iam:PutRolePolicy"), &arn(FAR, "boss"))]),
        );
        all.push(under(json!([to(root(FAR), json!(action))])));
        let out = import(&all);
        assert_eq!(
            reaches(&out, "IamRoleBoss", "read", "KmsKeyK"),
            reached,
            "{action}\n{out}"
        );
    }
}

/// A condition that also holds when the key is missing ties the request to no service.
#[test]
fn a_source_condition_that_holds_without_the_key_lets_everyone_in() {
    let open = |operator: &str| {
        let mut st = to(json!("*"), json!("kms:Decrypt"));
        st["Condition"] = json!({operator: {"aws:SourceAccount": HOME}});
        readers(&with(under(json!([st])), vec![])).1
    };
    for operator in [
        "StringNotEquals",
        "StringEqualsIfExists",
        "ForAllValues:StringEquals",
        "ArnNotLike",
    ] {
        assert!(open(operator), "{operator}");
    }
    for operator in ["StringEquals", "StringLike", "ForAnyValue:StringEquals"] {
        assert!(!open(operator), "{operator}");
    }
}

/// The same lift on a channel, whose policy is read beside the stores': for a role it names, and for
/// everyone.
#[test]
fn whom_a_queue_policy_lets_rewrite_it_lifts_its_denies() {
    let queue = format!("arn:aws:sqs:ap-northeast-1:{HOME}:jobs");
    let read = |principal: Value, action: &str| {
        let mut all = role(HOME, "none", json!([]));
        let deny = json!({"Effect": "Deny", "Principal": "*", "Action": "sqs:ReceiveMessage", "Resource": "*"});
        all.push(res(
            "aws_sqs_queue.jobs",
            json!({"arn": queue, "name": "jobs", "region": "ap-northeast-1",
                   "policy": doc(json!([to(principal, json!(["sqs:ReceiveMessage", action])), deny]))}),
        ));
        reaches(&import(&all), "IamRoleNone", "read", "SqsQueueJobs")
    };
    for principal in [json!({"AWS": arn(HOME, "none")}), json!("*")] {
        assert!(
            read(principal.clone(), "sqs:SetQueueAttributes"),
            "{principal}"
        );
        assert!(!read(principal.clone(), "sqs:SendMessage"), "{principal}");
    }
}

#[test]
fn a_managed_secret_whose_two_resources_disagree_proves_nothing() {
    let second = "arn:aws:kms:ap-northeast-1:111111111111:key/k2";
    let mut all = managed(KEY, second, json!(""));
    all.push(res(
        "aws_kms_key.k2",
        json!({"arn": second, "key_id": "k2", "id": "k2",
        "policy": doc(json!([to(root(HOME), json!("kms:*"))]))}),
    ));
    let out = with(default_policy(), all);
    assert_eq!(keys(&out, MASTER).as_deref(), Some("[KmsKeyK, KmsKeyK2]"));
    note(&out, NOT_COUNTED);
}

// ---- drift -------------------------------------------------------------------------------------------

#[test]
fn drift_compares_whom_a_key_admits_and_the_keys_of_a_store() {
    let base = |policy: Value, secret_key: &str| {
        let mut all = role(HOME, "own", json!([allow(json!("kms:*"), KEY)]));
        all.push(key(policy));
        all.push(res(
            "aws_secretsmanager_secret.db",
            json!({"arn": SECRET, "name": "db", "policy": "", "kms_key_id": secret_key}),
        ));
        all
    };
    let open = json!(doc(json!([to(root(HOME), json!("kms:Decrypt"))])));
    let model = |edit: &dyn Fn(String) -> String| {
        format!(
            "{}\ncannot(IamRoleOwn, \"read\", KmsKeyK)\n",
            edit(import(&base(open.clone(), KEY)))
        )
    };
    let drift = |model: String, now: Vec<Value>| -> Vec<String> {
        let (_m, model) = fixture(&model);
        let (_s, path) = fixture_named("state.json", &state(&now).to_string());
        let run = infracle(&["drift", &model, &path]);
        run.stdout
            .lines()
            .filter_map(|l| {
                l.split_once("[DriftMismatch]: ")
                    .map(|(_, m)| m.to_string())
            })
            .collect()
    };
    let same = |m: String| m;
    assert_eq!(
        drift(model(&same), base(open.clone(), KEY)),
        Vec::<String>::new()
    );
    let named = json!(doc(json!([to(
        json!({"AWS": arn(HOME, "own")}),
        json!("kms:Decrypt")
    )])));
    for (now, want) in [
        (
            base(named, KEY),
            "state [read(`a grantee of aws_kms_key.k`), read(`aws_iam_role.own`)]",
        ),
        (
            base(json!(null), KEY),
            "admits: model [read(`111111111111`), read(`a grantee of aws_kms_key.k`)], state left out",
        ),
        (
            base(open.clone(), ""),
            "encryptedWith: model [`aws_kms_key.k`], state []",
        ),
    ] {
        let found = drift(model(&same), now);
        assert!(found.iter().any(|m| m.contains(want)), "{want}: {found:?}");
    }
    // `caller(K)` where the state does not prove it is the model's claim, and no difference; the
    // key left out is one.
    let claim = |m: String| {
        m.replace(
            "encryptedWith: [KmsKeyK]",
            "encryptedWith: [caller(KmsKeyK)]",
        )
    };
    assert_eq!(
        drift(model(&claim), base(open.clone(), KEY)),
        Vec::<String>::new()
    );
    let without = |m: String| m.replace("encryptedWith: [KmsKeyK], ", "");
    let found = drift(model(&without), base(open, KEY));
    assert!(
        found[0].contains("encryptedWith: model [], state [`aws_kms_key.k`]"),
        "{found:?}"
    );
}

const BOUNDARY: &str = "arn:aws:iam::111111111111:policy/bound";

/// A role or a user (`kind`) of the key's account, `bound`, whose boundary allows only `ec2:*`.
fn bounded(kind: &str) -> Vec<Value> {
    let arn = format!("arn:aws:iam::{HOME}:{kind}/bound");
    vec![
        res(
            &format!("aws_iam_{kind}.bound"),
            json!({"name": "bound", "arn": arn, "permissions_boundary": BOUNDARY,
                   "assume_role_policy": doc(json!([]))}),
        ),
        res(
            "aws_iam_policy.bound",
            json!({"name": "bound", "arn": BOUNDARY, "id": BOUNDARY,
                   "policy": doc(json!([allow(json!("ec2:*"), "*")]))}),
        ),
    ]
}

/// "Permissions granted directly to a session are not limited by an implicit deny in ... a permissions
/// boundary", nor are those granted to a user's ARN; those granted to a role's ARN are.
#[test]
fn what_names_a_session_or_a_user_passes_the_boundary() {
    let user = format!("arn:aws:iam::{HOME}:user/bound");
    let session = format!("arn:aws:sts::{HOME}:assumed-role/bound/s");
    for (kind, set, named, passes) in [
        ("role", "IamRoleBound", arn(HOME, "bound"), false),
        ("role", "IamRoleBound", session, true),
        ("user", "IamUserBound", user, true),
    ] {
        let who = json!({"AWS": named});
        let with = |r: Value| {
            let mut all = bounded(kind);
            all.push(r);
            import(&all)
        };
        let out = with(under(json!([to(who.clone(), json!("kms:Decrypt"))])));
        assert_eq!(
            reaches(&out, set, "read", "KmsKeyK"),
            passes,
            "{named}\n{out}"
        );
        let policy = doc(json!([to(
            who.clone(),
            json!("secretsmanager:GetSecretValue")
        )]));
        let out = with(res(
            "aws_secretsmanager_secret.s",
            json!({"arn": SECRET, "name": "s", "policy": policy}),
        ));
        let secret = "SecretsmanagerSecretS";
        assert_eq!(reaches(&out, set, "read", secret), passes, "{named}\n{out}");
        let out = with(res(
            "aws_sqs_queue.q",
            json!({"arn": format!("arn:aws:sqs:ap-northeast-1:{HOME}:q"), "name": "q",
                   "policy": doc(json!([to(who, json!("sqs:SendMessage"))]))}),
        ));
        assert_eq!(
            reaches(&out, set, "write", "SqsQueueQ"),
            passes,
            "{named}\n{out}"
        );
    }
}

/// A grantee uses the key "just as they would if the permissions came from a key policy".
#[test]
fn a_grant_to_a_user_passes_the_boundary() {
    for (kind, set, passes) in [
        ("user", "IamUserBound", true),
        ("role", "IamRoleBound", false),
    ] {
        let mut all = bounded(kind);
        all.push(default_policy());
        all.push(grant(json!({
            "key_id": "k1", "operations": ["Decrypt"],
            "grantee_principal": format!("arn:aws:iam::{HOME}:{kind}/bound")
        })));
        let out = import(&all);
        assert_eq!(reaches(&out, set, "read", "KmsKeyK"), passes, "{out}");
    }
}

/// `caller(K)` asks that the secret and the database name one key. Where one of them names a key that
/// the state lacks, the secret may be under that one.
#[test]
fn a_secret_under_two_keys_asks_its_reader_for_none() {
    let other = "arn:aws:kms:ap-northeast-1:111111111111:key/k2";
    for (secret, database) in [(KEY, other), (other, KEY)] {
        let mut all = managed(secret, database, json!(""));
        let read = allow(json!("secretsmanager:GetSecretValue"), SECRET);
        all.extend(role(HOME, "data", json!([read])));
        all.push(default_policy());
        let out = import(&all);
        assert_eq!(keys(&out, MASTER).as_deref(), Some("[KmsKeyK]"), "{out}");
        assert!(reaches(&out, "IamRoleData", "read", MASTER), "{out}");
        note(&out, "do not name one key of the state");
    }
}

/// A trust policy that names a session of a role lets the role assume, past its boundary; one that
/// names the role's ARN is stopped by it.
#[test]
fn a_trust_that_names_a_session_lets_its_role_assume() {
    let session = format!("arn:aws:sts::{HOME}:assumed-role/bound/s");
    for (named, passes) in [(session, true), (arn(HOME, "bound"), false)] {
        let trust = json!([{"Effect": "Allow", "Principal": {"AWS": named},
                            "Action": "sts:AssumeRole"}]);
        let mut all = bounded("role");
        all.push(res(
            "aws_iam_role.next",
            json!({"name": "next", "arn": arn(HOME, "next"), "assume_role_policy": doc(trust)}),
        ));
        let out = import(&all);
        let held = reaches(&out, "IamRoleBound", "hold", "IamRoleNext");
        assert_eq!(held, passes, "{named}\n{out}");
        assert!(!noted(&out, "which is not in the state"), "{out}");
    }
}
