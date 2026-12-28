//! What the policy of a function or a build project allows, where a resource of its own holds the whole of it:
//! `aws_lambda_resource_policy` and `aws_codebuild_resource_policy` (docs/data-policies.md, Decision 8).

mod common;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";
const FN: &str = "arn:aws:lambda:ap-northeast-1:111111111111:function:worker";
const CI: &str = "arn:aws:codebuild:ap-northeast-1:111111111111:project/ci";
const F: &str = "LambdaFunctionWorker";
const P: &str = "CodebuildProjectCi";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    let v = values.as_object_mut().unwrap();
    v.entry("id").or_insert(json!(name));
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name, "schema_version": 0, "values": values})
}

fn role(name: &str, account: &str, statements: Value) -> Value {
    let trust = json!({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "ec2.amazonaws.com"}}]});
    let own = match statements.as_array().unwrap().is_empty() {
        true => json!([]),
        false => json!([{"name": "p", "policy": doc(statements)}]),
    };
    res(
        &format!("aws_iam_role.{name}"),
        json!({"name": name, "arn": arn_of(name, account), "assume_role_policy": trust.to_string(),
               "permissions_boundary": "", "managed_policy_arns": [], "inline_policy": own}),
    )
}

fn arn_of(role: &str, account: &str) -> String {
    format!("arn:aws:iam::{account}:role/{role}")
}

fn doc(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn atk() -> Value {
    json!({"AWS": arn_of("atk", A)})
}

fn st(effect: &str, principal: Value, action: Value, on: &str) -> Value {
    json!({"Effect": effect, "Principal": principal, "Action": action, "Resource": on})
}

fn function() -> Value {
    res(
        "aws_lambda_function.worker",
        json!({"function_name": "worker", "arn": FN, "region": "ap-northeast-1", "runtime": "python3.13",
               "role": arn_of("mid", A), "environment": [], "vpc_config": [], "kms_key_arn": "",
               "source_kms_key_arn": ""}),
    )
}

fn project() -> Value {
    res(
        "aws_codebuild_project.ci",
        json!({"id": CI, "arn": CI, "name": "ci", "region": "ap-northeast-1", "service_role": arn_of("mid", A),
               "environment": [], "source": []}),
    )
}

fn policy_on(on: &str, policy: Value) -> Value {
    let ty = match on.contains(":lambda:") {
        true => "aws_lambda_resource_policy",
        false => "aws_codebuild_resource_policy",
    };
    res(
        &format!("{ty}.x"),
        json!({"resource_arn": on, "policy": policy}),
    )
}

fn policy(on: &str, statements: Value) -> Value {
    policy_on(on, json!(doc(statements)))
}

struct Import(String);

fn import(more: Vec<Value>) -> Import {
    let mut all = vec![
        function(),
        project(),
        role("mid", A, json!([])),
        role("atk", A, json!([])),
    ];
    all.extend(more);
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                       "values": {"root_module": {"resources": all}}});
    let (_dir, path) = fixture(&state.to_string());
    let r = infracle(&["import", "terraform", &path]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    Import(r.stdout)
}

impl Import {
    /// What the check of `rest` says.
    fn says(&self, rest: &str) -> String {
        let (dir, path) = fixture(&format!("extends \"./base.infra\"\n{rest}\n"));
        std::fs::write(dir.path().join("base.infra"), &self.0).unwrap();
        let out = infracle(&["compromise", &path]).stdout;
        let name = rest.lines().last().unwrap().split('(').next().unwrap();
        let line = out.lines().find(|l| l.starts_with(name));
        let line = line.unwrap_or_else(|| panic!("no answer in {out}\n{}", self.0));
        line.rsplit_once("): ").unwrap().1.to_string()
    }

    /// The deeds that `set` may do on `on`.
    fn may(&self, set: &str, on: &str) -> Vec<&'static str> {
        let deeds = ["read", "write", "delete"];
        let can = |d: &&str| {
            let got = self.says(&format!("cannot({set}, \"{d}\", {on})"));
            assert!(got == "met" || got == "unmet", "{got}");
            got == "unmet"
        };
        deeds.into_iter().filter(can).collect()
    }

    fn noted(&self, text: &str) -> bool {
        self.0.contains(text)
    }
}

/// No role has a policy of its own here: what the function's says is all there is.
#[test]
fn the_policy_of_a_function_gives_whom_it_names_what_it_allows() {
    for (action, deeds) in [
        (json!("lambda:GetFunction"), vec!["read"]),
        (json!("lambda:UpdateFunctionCode"), vec!["write"]),
        (json!(["lambda:DeleteFunction"]), vec!["delete"]),
        (json!("lambda:InvokeFunction"), vec![]),
        (json!("lambda:*"), vec!["read", "write", "delete"]),
    ] {
        let got = import(vec![policy(
            FN,
            json!([st("Allow", atk(), action.clone(), FN)]),
        )]);
        assert_eq!(got.may("IamRoleAtk", F), deeds, "{action}\n{}", got.0);
        assert_eq!(got.may("IamRoleMid", F), Vec::<&str>::new());
        assert!(!got.noted("not modeled: aws_lambda_resource_policy"));
    }
}

/// "The Lambda function, version, or alias you want the statement to apply to".
#[test]
fn the_policy_of_a_version_or_an_alias_is_read_as_that_of_the_function() {
    let live = format!("{FN}:live");
    let every = format!("{FN}:*");
    for (holder, on) in [
        (live.as_str(), live.as_str()),
        (live.as_str(), "*"),
        (FN, live.as_str()),
        (FN, every.as_str()),
    ] {
        let got = import(vec![policy(
            holder,
            json!([st("Allow", atk(), json!("lambda:GetFunction"), on)]),
        )]);
        assert_eq!(
            got.may("IamRoleAtk", F),
            ["read"],
            "{holder} {on}\n{}",
            got.0
        );
        // It lets nobody at the function itself.
        let claim = "override AwsAccount111111111111 { noUnseenDenials: true }";
        let can = got.says(&format!("{claim}\ncan(IamRoleAtk, \"read\", {F})"));
        assert!(!can.starts_with("met"), "{holder} {on}: {can}");
    }
    // One on the function itself does.
    let one = st("Allow", atk(), json!("lambda:GetFunction"), FN);
    let got = import(vec![policy(FN, json!([one]))]);
    let claim = "override AwsAccount111111111111 { noUnseenDenials: true }";
    let can = got.says(&format!("{claim}\ncan(IamRoleAtk, \"read\", {F})"));
    assert!(can.starts_with("met"), "{can}\n{}", got.0);
    // Another function's.
    for on in [format!("{FN}-other"), format!("{FN}2:live")] {
        let got = import(vec![policy(
            &on,
            json!([st("Allow", atk(), json!("lambda:*"), &on)]),
        )]);
        assert_eq!(got.may("IamRoleAtk", F), Vec::<&str>::new());
        assert!(got.noted("not modeled: aws_lambda_resource_policy.x"));
    }
}

#[test]
fn a_statement_for_everyone_gives_a_role_that_has_no_policy_of_its_own() {
    let mut one = st("Allow", json!("*"), json!("lambda:UpdateFunctionCode"), FN);
    one["Condition"] = json!({"StringEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}});
    let got = import(vec![policy(FN, json!([one]))]);
    assert_eq!(got.may("IamRoleAtk", F), ["write"], "{}", got.0);
    // Nor without the condition is it a way in for a caller that is nobody, so it proves nothing.
    let one = st("Allow", json!("*"), json!("lambda:UpdateFunctionCode"), FN);
    let got = import(vec![policy(FN, json!([one]))]);
    assert_eq!(got.may("IamRoleAtk", F), ["write"], "{}", got.0);
    let claim = "override AwsAccount111111111111 { noUnseenDenials: true }";
    let can = got.says(&format!("{claim}\ncan(IamRoleAtk, \"write\", {F})"));
    assert!(can.starts_with("not decided"), "{can}");
}

#[test]
fn another_account_gets_what_the_policy_gives_it() {
    let out = json!({"AWS": "arn:aws:iam::999999999999:root"});
    let one = st("Allow", out, json!("lambda:UpdateFunctionCode"), FN);
    let got = import(vec![policy(FN, json!([one]))]);
    assert_eq!(
        got.may("IdentityAccount999999999999", F),
        ["write"],
        "{}",
        got.0
    );
    // Of the state: with its own policy, and without.
    let b = "222222222222";
    let own = json!([{"Effect": "Allow", "Action": "lambda:UpdateFunctionCode", "Resource": FN}]);
    let one = st(
        "Allow",
        json!({"AWS": arn_of("far", b)}),
        json!("lambda:*"),
        FN,
    );
    for (own, deeds) in [(own, vec!["write"]), (json!([]), vec![])] {
        let got = import(vec![role("far", b, own), policy(FN, json!([one.clone()]))]);
        assert_eq!(got.may("IamRoleFar", F), deeds, "{}", got.0);
    }
}

/// "every apply of one will overwrite statements managed by the other", so the state may hold both.
#[test]
fn a_permission_beside_the_policy_is_read_as_well() {
    let permission = res(
        "aws_lambda_permission.p",
        json!({"function_name": "worker", "action": "lambda:DeleteFunction", "principal": arn_of("atk", A)}),
    );
    let one = st("Allow", atk(), json!("lambda:UpdateFunctionCode"), FN);
    let got = import(vec![permission, policy(FN, json!([one]))]);
    assert_eq!(got.may("IamRoleAtk", F), ["write", "delete"], "{}", got.0);
}

/// Whoever may remove a statement lifts a `Deny`, and Lambda evaluates the policy for a part of the actions only.
/// So none is counted as a protection.
#[test]
fn a_deny_of_the_policy_protects_nothing_and_leaves_a_doubt() {
    let own = json!([{"Effect": "Allow", "Action": "lambda:*", "Resource": "*"}]);
    let far = |statements: Value| import(vec![role("adm", A, own.clone()), policy(FN, statements)]);
    let claim = "override AwsAccount111111111111 { noUnseenDenials: true }";
    let can = |got: &Import| got.says(&format!("{claim}\ncan(IamRoleAdm, \"delete\", {F})"));
    let got = far(json!([st("Deny", json!("*"), json!("lambda:*"), FN)]));
    assert_eq!(got.may("IamRoleAdm", F), ["read", "write", "delete"]);
    assert!(can(&got).starts_with("not decided"), "{}", can(&got));
    assert!(
        got.noted("aws_lambda_resource_policy.x: its Deny is not read"),
        "{}",
        got.0
    );
    // One that is on no action that counts, and none.
    for statements in [
        json!([st("Deny", json!("*"), json!("lambda:InvokeFunction"), FN)]),
        json!([]),
    ] {
        let got = far(statements);
        assert!(can(&got).starts_with("met"), "{}\n{}", can(&got), got.0);
        assert!(!got.noted("its Deny is not read"));
    }
}

/// So is a permission on a version or an alias, by its `qualifier` or by the name.
#[test]
fn a_permission_on_an_alias_proves_nothing_of_the_function() {
    let claim = "override AwsAccount111111111111 { noUnseenDenials: true }";
    for (more, sure) in [
        (json!({"function_name": "worker"}), true),
        (json!({"function_name": "worker", "qualifier": ""}), true),
        (json!({"function_name": FN}), true),
        (
            json!({"function_name": "worker", "qualifier": "live"}),
            false,
        ),
        (json!({"function_name": "worker:live"}), false),
        (json!({"function_name": format!("{FN}:live")}), false),
    ] {
        let mut one = json!({"action": "lambda:GetFunction", "principal": arn_of("atk", A)});
        for (k, v) in more.as_object().unwrap() {
            one[k] = v.clone();
        }
        let got = import(vec![res("aws_lambda_permission.p", one)]);
        assert_eq!(got.may("IamRoleAtk", F), ["read"], "{more}");
        let can = got.says(&format!("{claim}\ncan(IamRoleAtk, \"read\", {F})"));
        assert_eq!(can.starts_with("met"), sure, "{more}: {can}");
    }
}

#[test]
fn a_policy_that_is_not_readable_is_named() {
    for (on, address) in [
        (FN, "aws_lambda_function.worker"),
        (CI, "aws_codebuild_project.ci"),
    ] {
        for text in [json!(null), json!("{oops")] {
            let got = import(vec![policy_on(on, text)]);
            let note = format!("{address}: its resource policy is not in the state");
            assert!(got.noted(&note), "{}", got.0);
        }
        assert!(!import(vec![]).noted("its resource policy is not in the state"));
    }
}

#[test]
fn the_policy_of_a_project_gives_whom_it_names_what_it_allows() {
    let reads = json!([
        "codebuild:BatchGetProjects",
        "codebuild:BatchGetBuilds",
        "codebuild:ListBuildsForProject"
    ]);
    let got = import(vec![policy(CI, json!([st("Allow", atk(), reads, CI)]))]);
    assert_eq!(got.may("IamRoleAtk", P), ["read"], "{}", got.0);
    assert!(!got.noted("not modeled: aws_codebuild_resource_policy"));
    // What it surely gives is a proof. No row gives a `grant` on a project, so it takes none.
    let claim = "override AwsAccount111111111111 { noUnseenDenials: true }";
    let can = got.says(&format!("{claim}\ncan(IamRoleAtk, \"read\", {P})"));
    assert!(can.starts_with("met"), "{can}");
    let project = got
        .0
        .lines()
        .find(|l| l.starts_with(&format!("const {P}:")));
    assert!(!project.unwrap().contains("shareable"));
    // "A consumer cannot edit or run a project", so what a policy says of that is read and proves nothing.
    let all = st("Allow", atk(), json!("codebuild:*"), CI);
    let got = import(vec![policy(CI, json!([all]))]);
    assert_eq!(
        got.may("IamRoleAtk", P),
        ["read", "write", "delete"],
        "{}",
        got.0
    );
    let claim = "override AwsAccount111111111111 { noUnseenDenials: true }";
    let can = got.says(&format!("{claim}\ncan(IamRoleAtk, \"delete\", {P})"));
    assert!(!can.starts_with("met"), "{can}");
    // The policy of a report group is of no component.
    let group = CI.replace("project/ci", "report-group/ci");
    let got = import(vec![policy(
        &group,
        json!([st("Allow", atk(), json!("codebuild:*"), &group)]),
    )]);
    assert_eq!(got.may("IamRoleAtk", P), Vec::<&str>::new());
    assert!(got.noted("not modeled: aws_codebuild_resource_policy.x"));
}

/// Whoever writes the policy of a project lets anyone read it. "A consumer cannot edit or run a project", so it gives no more.
#[test]
fn whoever_writes_the_policy_of_a_project_reads_it() {
    for (on, action, deeds) in [
        (CI, "codebuild:PutResourcePolicy", vec!["read"]),
        ("*", "codebuild:PutResourcePolicy", vec!["read"]),
        (CI, "codebuild:DeleteResourcePolicy", vec![]),
        (
            "arn:aws:codebuild:ap-northeast-1:111111111111:project/other",
            "codebuild:PutResourcePolicy",
            vec![],
        ),
        (
            "arn:aws:codebuild:ap-northeast-1:111111111111:report-group/ci",
            "codebuild:PutResourcePolicy",
            vec![],
        ),
    ] {
        let own = json!([{"Effect": "Allow", "Action": action, "Resource": on}]);
        let got = import(vec![role("adm", A, own)]);
        assert_eq!(got.may("IamRoleAdm", P), deeds, "{action} {on}\n{}", got.0);
        // Somebody has to be let in first, so it is no proof.
        let claim = "override AwsAccount111111111111 { noUnseenDenials: true }";
        let can = got.says(&format!("{claim}\ncan(IamRoleAdm, \"read\", {P})"));
        assert!(!can.starts_with("met"), "{can}");
    }
}

/// The account outside is read without any role in the state.
#[test]
fn a_state_without_a_role_has_the_policy_of_a_project_read() {
    let out = json!({"AWS": "999999999999"});
    let one = st("Allow", out, json!("codebuild:BatchGetProjects"), CI);
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0", "values": {"root_module":
        {"resources": [project(), policy(CI, json!([one]))]}}});
    let (_dir, path) = fixture(&state.to_string());
    let got = Import(infracle(&["import", "terraform", &path]).stdout);
    assert_eq!(
        got.may("IdentityAccount999999999999", P),
        ["read"],
        "{}",
        got.0
    );
}
