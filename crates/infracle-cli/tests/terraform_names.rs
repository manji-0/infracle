//! One name of IAM in several accounts (docs/iam-import.md, Names and accounts): what `infracle import
//! terraform` reads of it, and the verdicts that follow. `prototype/permissions/compute/names.py` checks the
//! same over random states.

mod common;
use common::unmarked::unmarked_with;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";
const F: &str = "222222222222";
const ZAP: &str = "ec2:TerminateInstances";

fn res(address: &str, mut values: Value) -> Value {
    let data = address.strip_prefix("data.");
    let (tf_type, name) = data.unwrap_or(address).split_once('.').unwrap();
    let values_ = values.as_object_mut().unwrap();
    values_.entry("id").or_insert(json!(name));
    json!({"address": address, "mode": if data.is_some() { "data" } else { "managed" }, "type": tf_type,
           "name": name, "schema_version": 0, "values": values})
}

fn document(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn does(effect: &str, action: &str, resource: &str) -> Value {
    json!({"Effect": effect, "Action": action, "Resource": resource})
}

fn trust() -> String {
    document(json!([{"Effect": "Allow", "Action": "sts:AssumeRole",
                     "Principal": {"Service": ["ec2.amazonaws.com", "lambda.amazonaws.com"]}}]))
}

/// A role, a user, a group or an instance profile; with no account, one whose ARN the state lacks.
fn thing(kind: &str, address: &str, account: Option<&str>, name: &str, more: Value) -> Value {
    let mut values = json!({"name": name});
    if let Some(account) = account {
        values["arn"] = json!(format!("arn:aws:iam::{account}:{kind}/{name}"));
    }
    if kind == "role" {
        values["assume_role_policy"] = json!(trust());
    }
    for (k, v) in more.as_object().unwrap() {
        values[k] = v.clone();
    }
    res(address, values)
}

fn role(address: &str, account: &str, name: &str) -> Value {
    thing("role", address, Some(account), name, json!({}))
}

fn user(address: &str, account: &str, name: &str) -> Value {
    thing("user", address, Some(account), name, json!({}))
}

fn group(address: &str, account: &str, name: &str) -> Value {
    thing("group", address, Some(account), name, json!({}))
}

/// An inline policy, by the type of its resource without `_policy`: `role`, `user` or `group`.
fn inline(kind: &str, label: &str, on: &str, name: &str, statements: Value) -> Value {
    res(
        &format!("aws_iam_{kind}_policy.{label}"),
        json!({"name": name, kind: on, "policy": document(statements)}),
    )
}

fn instance_arn(account: &str, name: &str) -> String {
    format!("arn:aws:ec2:ap-northeast-1:{account}:instance/i-{name}")
}

fn instance(name: &str, account: &str, profile: Option<&str>) -> Value {
    res(
        &format!("aws_instance.{name}"),
        json!({"id": format!("i-{name}"), "arn": instance_arn(account, name), "region": "ap-northeast-1",
               "availability_zone": "ap-northeast-1a", "iam_instance_profile": profile.unwrap_or_default()}),
    )
}

struct Import {
    _dir: tempfile::TempDir,
    state: String,
    /// Without the marks, and with them.
    out: String,
    marked: String,
}

fn import_with(resources: Vec<Value>, more: &[&str]) -> Import {
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                       "values": {"root_module": {"resources": resources}}});
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json").display().to_string();
    std::fs::write(&path, state.to_string()).unwrap();
    let run = infracle(&[&["import", "terraform", &path], more].concat());
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    let guardrails: Vec<&str> = more
        .iter()
        .copied()
        .filter(|m| *m != "--guardrails")
        .collect();
    Import {
        _dir: dir,
        state: path.clone(),
        out: unmarked_with(&path, &guardrails, &run.stdout),
        marked: run.stdout,
    }
}

fn import(resources: Vec<Value>) -> Import {
    import_with(resources, &[])
}

impl Import {
    /// The verdict of each `cannot` line, in order.
    fn verdicts(&self, checks: &[&str]) -> Vec<String> {
        let (_dir, path) = fixture(&format!("{}\n{}\n", self.out, checks.join("\n")));
        let run = infracle(&["verify", &path]);
        let verdicts: Vec<String> = checks
            .iter()
            .filter_map(|c| {
                run.stdout
                    .lines()
                    .find_map(|l| l.strip_prefix(&format!("{c}: ")))
            })
            .map(String::from)
            .collect();
        assert_eq!(verdicts.len(), checks.len(), "{}{}", run.stdout, run.stderr);
        verdicts
    }

    /// The declaration of a name.
    fn line(&self, name: &str) -> &str {
        let front = format!("const {name}: ");
        let mut lines = self.out.lines();
        lines
            .find(|l| l.starts_with(&front))
            .unwrap_or_else(|| panic!("no {name} in {}", self.out))
    }

    fn has_note(&self, text: &str) -> bool {
        let line = format!("// note: {text}");
        self.out.lines().filter(|l| *l == line).count() == 1
    }

    /// `drift` and `--check` find nothing between the state and its own import, and each resource is the
    /// `terraform` of one declaration at most.
    fn is_followed(&self) {
        for text in [&self.out, &self.marked] {
            let (_dir, path) = fixture(text);
            let run = infracle(&["drift", &path, &self.state]);
            assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
        }
        let (_dir, path) = fixture(&self.marked);
        let run = infracle(&["import", "terraform", &self.state, "-o", &path, "--check"]);
        assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    }
}

#[test]
fn an_instance_runs_as_the_role_of_its_own_account() {
    let profile = |address: &str, account| {
        thing(
            "instance-profile",
            address,
            Some(account),
            "app",
            json!({"role": "app"}),
        )
    };
    let got = import(vec![
        role("aws_iam_role.app1", A, "app"),
        profile("aws_iam_instance_profile.p1", A),
        role("aws_iam_role.app2", F, "app"),
        profile("aws_iam_instance_profile.p2", F),
        instance("app", A, Some("app")),
        role("aws_iam_role.atk", A, "atk"),
        inline(
            "role",
            "atk",
            "atk",
            "x",
            json!([does("Allow", "ssm:SendCommand", &instance_arn(A, "app"))]),
        ),
    ]);
    assert!(got.line("InstanceApp").contains("runsAs: [IamRoleApp1]"));
    assert_eq!(
        got.verdicts(&[
            "cannot(IamRoleAtk, \"hold\", IamRoleApp1)",
            "cannot(IamRoleAtk, \"hold\", IamRoleApp2)",
        ]),
        ["unmet", "met"]
    );
}

/// Its role is one the state lacks, as with no role of the name at all.
#[test]
fn an_instance_does_not_run_as_the_only_role_of_the_name_in_another_account() {
    let got = import(vec![
        role("aws_iam_role.app", F, "app"),
        thing(
            "instance-profile",
            "aws_iam_instance_profile.p",
            Some(A),
            "app",
            json!({"role": "app"}),
        ),
        instance("app", A, Some("app")),
    ]);
    let line = got.line("InstanceApp");
    assert!(!line.contains("runsAs"), "{line}");
}

#[test]
fn an_instance_whose_role_the_state_does_not_place_runs_as_each() {
    let got = import(vec![
        role("aws_iam_role.app1", A, "app"),
        role("aws_iam_role.app2", F, "app"),
        thing(
            "instance-profile",
            "aws_iam_instance_profile.p",
            None,
            "web",
            json!({"role": "app"}),
        ),
        res(
            "aws_instance.app",
            json!({"id": "i-app", "region": "ap-northeast-1", "availability_zone": "ap-northeast-1a",
                   "iam_instance_profile": "web"}),
        ),
    ]);
    let line = got.line("InstanceApp");
    assert!(
        line.contains("runsAs: [IamRoleApp1, IamRoleApp2]"),
        "{line}"
    );
    assert!(got.has_note(
        "aws_instance.app: the state does not show whether it runs as aws_iam_role.app1 or \
         aws_iam_role.app2; it is read as running as each"
    ));
    got.is_followed();
}

/// Its ARN names the role, and one role of that name is the one, whether the state gives its ARN or not.
#[test]
fn a_function_runs_as_a_role_whose_arn_the_state_does_not_give() {
    let got = import(vec![
        thing("role", "aws_iam_role.app", None, "app", json!({})),
        role("aws_iam_role.far", F, "app"),
        res(
            "aws_lambda_function.f",
            json!({"function_name": "f", "arn": format!("arn:aws:lambda:ap-northeast-1:{A}:function:f"),
                   "role": format!("arn:aws:iam::{A}:role/app"), "region": "ap-northeast-1"}),
        ),
    ]);
    let line = got.line("LambdaFunctionF");
    assert!(line.contains("runsAs: [IamRoleApp]"), "{line}");
}

#[test]
fn a_deny_on_one_of_two_roles_keeps_nothing_from_either() {
    let got = import(vec![
        role("aws_iam_role.app1", A, "app"),
        role("aws_iam_role.app2", F, "app"),
        instance("app", A, None),
        inline(
            "role",
            "a",
            "app",
            "allow",
            json!([does("Allow", ZAP, "*")]),
        ),
        inline("role", "b", "app", "deny", json!([does("Deny", ZAP, "*")])),
    ]);
    assert_eq!(
        got.verdicts(&["cannot(IamRoleApp1, \"delete\", InstanceApp)"]),
        ["unmet"]
    );
    assert!(!got.out.contains(": Policy = "), "{}", got.out);
    for p in ["a", "b"] {
        assert!(got.has_note(&format!(
            "aws_iam_role_policy.{p}: the state does not show whether it is on aws_iam_role.app1 or \
             aws_iam_role.app2; what it allows is read on each, and what it denies on none"
        )));
    }
    got.is_followed();
}

#[test]
fn two_inline_policies_of_one_name_are_both_read() {
    let policies = |roles: Vec<Value>| {
        let mut all = roles;
        all.extend([
            instance("app", A, None),
            inline("role", "a", "app", "p", json!([does("Allow", ZAP, "*")])),
            inline(
                "role",
                "b",
                "app",
                "p",
                json!([does("Allow", "s3:ListBucket", "*"), does("Deny", ZAP, "*")]),
            ),
        ]);
        import(all)
    };
    let check = ["cannot(IamRoleApp1, \"delete\", InstanceApp)"];
    let both = policies(vec![
        role("aws_iam_role.app1", A, "app"),
        role("aws_iam_role.app2", F, "app"),
    ]);
    assert_eq!(both.verdicts(&check), ["unmet"]);
    both.is_followed();
    // One of them is on a role the state does not hold.
    let one = policies(vec![role("aws_iam_role.app1", A, "app")]);
    assert_eq!(one.verdicts(&check), ["unmet"]);
    assert!(one.has_note(
        "aws_iam_role_policy.a: aws_iam_role_policy.a and aws_iam_role_policy.b have one name, p, for one \
         role, app, so they are of several accounts; what each allows is read on the app of the state, and \
         what it denies is not"
    ));
    one.is_followed();
}

/// A role's own block is on it for certain, but for a policy of its name that may have taken its place.
#[test]
fn a_block_of_a_role_keeps_its_deny_unless_a_policy_of_its_name_differs() {
    let of = |statements: Value| {
        let deny = document(json!([does("Allow", ZAP, "*"), does("Deny", ZAP, "*")]));
        import(vec![
            thing(
                "role",
                "aws_iam_role.app1",
                Some(A),
                "app",
                json!({"inline_policy": [{"name": "p", "policy": deny}]}),
            ),
            role("aws_iam_role.app2", F, "app"),
            instance("app", A, None),
            inline("role", "a", "app", "p", statements),
        ])
    };
    let check = ["cannot(IamRoleApp1, \"delete\", InstanceApp)"];
    let same = of(json!([does("Allow", ZAP, "*"), does("Deny", ZAP, "*")]));
    assert_eq!(same.verdicts(&check), ["met"]);
    same.is_followed();
    let other = of(json!([does("Allow", ZAP, "*")]));
    assert_eq!(other.verdicts(&check), ["unmet"]);
    assert!(other.has_note(
        "aws_iam_role.app1: a policy of the name of its inline policy p, with another document, may have \
         taken its place; what each allows is read, and what each denies is not"
    ));
}

/// "You can then attach the policies to identities (users, groups, and roles) in your AWS account".
#[test]
fn a_customer_policy_is_on_the_role_of_its_account() {
    let own = format!("arn:aws:iam::{A}:policy/own");
    let managed = "arn:aws:iam::aws:policy/Stop";
    let attach = |arn: &str| {
        res(
            "aws_iam_role_policy_attachment.a",
            json!({"role": "app", "policy_arn": arn}),
        )
    };
    let all = |attached: Value| {
        let stop = document(json!([does("Deny", ZAP, "*")]));
        import(vec![
            role("aws_iam_role.app2", F, "app"),
            role("aws_iam_role.app1", A, "app"),
            instance("app", A, None),
            instance("far", F, None),
            inline(
                "role",
                "a",
                "app",
                "allow",
                json!([does("Allow", ZAP, "*")]),
            ),
            res(
                "aws_iam_policy.own",
                json!({"name": "own", "arn": own, "policy": stop}),
            ),
            res(
                "data.aws_iam_policy.stop",
                json!({"arn": managed, "policy": stop}),
            ),
            attached,
        ])
    };
    let checks = [
        "cannot(IamRoleApp1, \"delete\", InstanceApp)",
        "cannot(IamRoleApp2, \"delete\", InstanceFar)",
    ];
    let decided = all(attach(&own));
    assert_eq!(decided.verdicts(&checks), ["met", "unmet"]);
    let line = decided.line("IamPolicyOwnOnIamRoleApp1");
    assert!(line.contains("terraform: \"aws_iam_role_policy_attachment.a\""));
    assert!(!decided
        .out
        .contains("note: aws_iam_role_policy_attachment.a"));
    decided.is_followed();
    let open = all(attach(managed));
    assert_eq!(open.verdicts(&checks), ["unmet", "unmet"]);
    open.is_followed();
}

/// One resource is of one account, so a user the state holds once places the role beside it.
#[test]
fn what_one_attachment_names_is_of_one_account() {
    let stop = document(json!([does("Allow", ZAP, "*"), does("Deny", ZAP, "*")]));
    let got = import(vec![
        role("aws_iam_role.app1", A, "app"),
        role("aws_iam_role.app2", F, "app"),
        user("aws_iam_user.bob", F, "bob"),
        inline(
            "role",
            "a",
            "app",
            "allow",
            json!([does("Allow", ZAP, "*")]),
        ),
        instance("app", A, None),
        instance("far", F, None),
        res(
            "data.aws_iam_policy.stop",
            json!({"arn": "arn:aws:iam::aws:policy/Stop", "policy": stop}),
        ),
        res(
            "aws_iam_policy_attachment.x",
            json!({"name": "x", "roles": ["app"], "users": ["bob"], "groups": [],
                   "policy_arn": "arn:aws:iam::aws:policy/Stop"}),
        ),
    ]);
    assert_eq!(
        got.verdicts(&[
            "cannot(IamRoleApp1, \"delete\", InstanceApp)",
            "cannot(IamRoleApp2, \"delete\", InstanceFar)",
        ]),
        ["unmet", "met"]
    );
    got.is_followed();
}

fn membership(label: &str, user: &str, groups: &[&str]) -> Value {
    res(
        &format!("aws_iam_user_group_membership.{label}"),
        json!({"user": user, "groups": groups}),
    )
}

#[test]
fn a_user_is_in_the_group_of_its_own_account() {
    let got = import(vec![
        user("aws_iam_user.bob", A, "bob"),
        user("aws_iam_user.eve", F, "eve"),
        group("aws_iam_group.dev1", A, "dev"),
        group("aws_iam_group.dev2", F, "dev"),
        membership("bob", "bob", &["dev"]),
        instance("app", A, None),
        instance("far", F, None),
        res(
            "aws_iam_policy.zap",
            json!({"name": "zap", "arn": format!("arn:aws:iam::{A}:policy/zap"),
                   "policy": document(json!([does("Allow", ZAP, "*")]))}),
        ),
        res(
            "aws_iam_group_policy_attachment.zap",
            json!({"group": "dev", "policy_arn": format!("arn:aws:iam::{A}:policy/zap")}),
        ),
        membership("eve", "eve", &["dev"]),
    ]);
    assert_eq!(
        got.verdicts(&[
            "cannot(IamUserBob, \"delete\", InstanceApp)",
            "cannot(IamUserEve, \"delete\", InstanceFar)",
        ]),
        ["unmet", "met"]
    );
    assert!(!got.out.contains("the state does not show"), "{}", got.out);
    got.is_followed();
}

/// A user of an account where the state holds no group of the name is in one it lacks, so a policy of the
/// group may be of either.
#[test]
fn a_group_the_state_lacks_may_have_the_policy_of_its_name() {
    let got = import(vec![
        user("aws_iam_user.bob", A, "bob"),
        user("aws_iam_user.eve", F, "eve"),
        group("aws_iam_group.dev", F, "dev"),
        membership("bob", "bob", &["dev"]),
        membership("eve", "eve", &["dev"]),
        instance("app", A, None),
        instance("far", F, None),
        inline(
            "user",
            "eve",
            "eve",
            "zap",
            json!([does("Allow", ZAP, "*")]),
        ),
        inline("group", "a", "dev", "a", json!([does("Allow", ZAP, "*")])),
        inline(
            "group",
            "b",
            "dev",
            "b",
            json!([does("Deny", ZAP, &instance_arn(F, "far"))]),
        ),
    ]);
    assert_eq!(
        got.verdicts(&[
            "cannot(IamUserBob, \"delete\", InstanceApp)",
            "cannot(IamUserEve, \"delete\", InstanceFar)",
        ]),
        ["unmet", "unmet"]
    );
    assert!(got.has_note(&format!(
        "aws_iam_group_policy.b: the state does not show whether it is on aws_iam_group.dev or a group dev \
         of {A} that the state lacks; what it allows is read on each, and what it denies on none"
    )));
    got.is_followed();
}

/// `iam:AddUserToGroup` needs one group of the user's account that no Deny covers.
#[test]
fn a_deny_on_the_group_of_another_account_leaves_a_user_open() {
    let group_arn = |account: &str| format!("arn:aws:iam::{account}:group/adm");
    let got = |denied: &str| {
        import(vec![
            user("aws_iam_user.eve", A, "eve"),
            group("aws_iam_group.adm1", A, "adm"),
            group("aws_iam_group.adm2", F, "adm"),
            role("aws_iam_role.atk", A, "atk"),
            inline(
                "role",
                "atk",
                "atk",
                "x",
                json!([does("Allow", "iam:AddUserToGroup", "*"),
                       {"Effect": "Deny", "Action": "iam:*",
                        "Resource": [group_arn(denied), format!("arn:aws:iam::{A}:user/*")]}]),
            ),
        ])
    };
    let deny = |i: &Import| {
        let line = i.line("IamRolePolicyAtk").to_string();
        let (_, denies) = line.split_once("deny: ").unwrap();
        denies.contains("grant(IamUserEve)")
    };
    assert!(!deny(&got(F)));
    assert!(deny(&got(A)));
}

#[test]
fn a_secret_with_the_key_of_one_of_two_users_opens_both() {
    let secret = format!("arn:aws:secretsmanager:ap-northeast-1:{A}:secret:s-AbCdEf");
    let key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let got = import(vec![
        user("aws_iam_user.bob1", A, "bob"),
        user("aws_iam_user.bob2", F, "bob"),
        user("aws_iam_user.eve", F, "eve"),
        res(
            "aws_iam_access_key.k",
            json!({"id": "AKIAIOSFODNN7EXAMPLE", "secret": key, "user": "bob"}),
        ),
        res(
            "aws_secretsmanager_secret.s",
            json!({"id": secret, "arn": secret, "name": "s", "policy": ""}),
        ),
        res(
            "aws_secretsmanager_secret_version.s",
            json!({"id": format!("{secret}|1"), "arn": secret, "secret_id": secret, "secret_string": key}),
        ),
    ]);
    let line = got.line("SecretsmanagerSecretS");
    assert!(
        line.contains("unlocks: [IamUserBob1, IamUserBob2]"),
        "{line}"
    );
    assert!(
        got.out
            .contains("the state does not show which user aws_iam_access_key.k is of"),
        "{}",
        got.out
    );
    assert!(got.has_note(
        "aws_iam_access_key.k: the state does not show whether it is of aws_iam_user.bob1 or \
         aws_iam_user.bob2; whoever has it is read as each"
    ));
    got.is_followed();
}

/// The senders of a queue are read by the same rule (docs/compromise.md, S3b).
#[test]
fn the_sender_of_a_queue_is_the_instance_whose_role_may_send() {
    let queue = format!("arn:aws:sqs:ap-northeast-1:{A}:q");
    let of = |deny: Value| {
        import(vec![
            role("aws_iam_role.app1", A, "app"),
            role("aws_iam_role.app2", F, "app"),
            thing(
                "instance-profile",
                "aws_iam_instance_profile.p",
                Some(A),
                "app",
                json!({"role": "app"}),
            ),
            instance("app", A, Some("app")),
            res(
                "aws_sqs_queue.q",
                json!({"arn": queue, "id": "q", "url": "q", "name": "q", "policy": ""}),
            ),
            inline(
                "role",
                "a",
                "app",
                "p",
                json!([does("Allow", "sqs:SendMessage", &queue)]),
            ),
            inline("role", "b", "app", "p", deny),
        ])
    };
    for deny in [
        json!([does("Allow", "s3:ListBucket", "*")]),
        json!([does("Deny", "sqs:*", "*")]),
    ] {
        let got = of(deny);
        let line = got.line("SqsQueueQ");
        assert!(line.contains("senders: [InstanceApp]"), "{line}");
    }
}

/// `--guardrails` gives a principal of the other state another name, so nothing of this state is on it.
#[test]
fn a_role_of_a_guardrail_state_is_no_candidate() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("org.json").display().to_string();
    let other = json!({"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module":
        {"resources": [role("aws_iam_role.org", F, "app")]}}});
    std::fs::write(&path, other.to_string()).unwrap();
    let got = import_with(
        vec![
            role("aws_iam_role.app", A, "app"),
            instance("app", A, None),
            inline("role", "a", "app", "a", json!([does("Allow", ZAP, "*")])),
            inline("role", "b", "app", "b", json!([does("Deny", ZAP, "*")])),
            res(
                "aws_ssm_activation.x",
                json!({"id": "x", "iam_role": "app"}),
            ),
        ],
        &["--guardrails", &path],
    );
    assert_eq!(
        got.verdicts(&["cannot(IamRoleApp, \"delete\", InstanceApp)"]),
        ["met"]
    );
    assert!(!got.out.contains("the state does not show"), "{}", got.out);
    let named = "// note: aws_ssm_activation.x: it names aws_iam_role.app (iam_role)";
    assert!(got.out.contains(named), "{}", got.out);
}
