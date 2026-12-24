//! The compute of AWS that runs as a role and is a component of the import (docs/compute-roles.md,
//! Implemented (P51b)): what it runs as, who may put code into it, and the verdicts that follow.
//! `prototype/permissions/compute/hosts.py` checks the same over random states.

mod common;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";
const B: &str = "222222222222";
const R: &str = "ap-northeast-1";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    let v = values.as_object_mut().unwrap();
    v.entry("id").or_insert(json!(name));
    v.retain(|_, v| !v.is_null());
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name,
           "schema_version": 0, "values": values})
}

fn with(mut r: Value, more: Value) -> Value {
    for (k, v) in more.as_object().unwrap() {
        if v.is_null() {
            r["values"].as_object_mut().unwrap().remove(k);
        } else {
            r["values"][k] = v.clone();
        }
    }
    r
}

fn document(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn role_arn(account: &str, name: &str) -> String {
    format!("arn:aws:iam::{account}:role/{name}")
}

/// `aws_iam_role.<label>` named `name`, which `service` runs as.
fn role_as(label: &str, account: &str, name: &str, service: &str) -> Value {
    let trust = json!([{"Effect": "Allow", "Action": "sts:AssumeRole",
                        "Principal": {"Service": service}}]);
    res(
        &format!("aws_iam_role.{label}"),
        json!({"name": name, "arn": role_arn(account, name), "assume_role_policy": document(trust)}),
    )
}

fn role(name: &str, service: &str) -> Value {
    role_as(name, A, name, service)
}

/// `aws_iam_role.atk` of `account` with the statements.
fn atk_in(account: &str, statements: Value) -> Vec<Value> {
    vec![
        role_as("atk", account, "atk", "events.amazonaws.com"),
        res(
            "aws_iam_role_policy.atk",
            json!({"name": "p", "role": "atk", "policy": document(statements)}),
        ),
    ]
}

fn atk(statements: Value) -> Vec<Value> {
    atk_in(A, statements)
}

fn allow(action: Value, resource: &str) -> Value {
    json!({"Effect": "Allow", "Action": action, "Resource": resource})
}

fn deny(action: Value, resource: &str) -> Value {
    json!({"Effect": "Deny", "Action": action, "Resource": resource})
}

fn arn(service: &str, region: &str, account: &str, rest: &str) -> String {
    format!("arn:aws:{service}:{region}:{account}:{rest}")
}

struct Import {
    _dir: tempfile::TempDir,
    state: String,
    out: String,
}

fn import(parts: Vec<Vec<Value>>) -> Import {
    let resources: Vec<Value> = parts.into_iter().flatten().collect();
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                       "values": {"root_module": {"resources": resources}}});
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json").display().to_string();
    std::fs::write(&path, state.to_string()).unwrap();
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    Import {
        _dir: dir,
        state: path,
        out: run.stdout,
    }
}

impl Import {
    fn verdict(&self, set: &str, deed: &str, target: &str) -> String {
        let check = format!("cannot({set}, \"{deed}\", {target})");
        let (_dir, path) = fixture(&format!("{}\n{check}\n", self.out));
        let run = infracle(&["verify", &path]);
        let front = format!("{check}: ");
        let line = run.stdout.lines().find_map(|l| l.strip_prefix(&front));
        line.unwrap_or_else(|| panic!("{check}: {}{}\n{}", run.stdout, run.stderr, self.out))
            .to_string()
    }

    /// Whether `aws_iam_role.atk` may come to hold the set.
    fn holds(&self, set: &str) -> bool {
        match self.verdict("IamRoleAtk", "hold", set).as_str() {
            "unmet" => true,
            "met" => false,
            other => panic!("{other}"),
        }
    }

    fn line(&self, name: &str) -> &str {
        let front = format!("const {name}: ");
        let mut lines = self.out.lines();
        lines
            .find(|l| l.starts_with(&front))
            .unwrap_or_else(|| panic!("no {name} in {}", self.out))
    }

    /// The `runsAs` of a declaration, as it is written.
    fn runs_as(&self, name: &str) -> &str {
        let line = self.line(name);
        line.split_once("runsAs: [")
            .map_or("", |(_, rest)| rest.split(']').next().unwrap())
    }

    fn notes(&self, owner: &str) -> Vec<&str> {
        let front = format!("// note: {owner}: ");
        let lines = self.out.lines();
        lines.filter_map(|l| l.strip_prefix(&front)).collect()
    }

    fn noted(&self, owner: &str, text: &str) {
        let n = self.notes(owner);
        assert!(n.iter().any(|n| n.contains(text)), "{text}\n{}", self.out);
    }

    /// `drift` and `--check` find nothing between the state and its own import.
    fn is_followed(&self) {
        let (_dir, path) = fixture(&self.out);
        let run = infracle(&["drift", &path, &self.state]);
        assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
        let run = infracle(&["import", "terraform", &self.state, "-o", &path, "--check"]);
        assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    }
}

/// Each kind: its resource, its declaration, the service its role trusts, and an action that writes it
/// with what it is on.
fn kinds() -> Vec<(Value, &'static str, &'static str, &'static str, String)> {
    vec![
        (
            res(
                "aws_sfn_state_machine.x",
                json!({"name": "x", "region": R, "role_arn": role_arn(A, "run"),
                       "arn": arn("states", R, A, "stateMachine:x")}),
            ),
            "SfnStateMachineX: Component = { label: \"aws_sfn_state_machine.x\", type: \"workflow\", in: ApNortheast1, compromisable: true, runsAs",
            "states.amazonaws.com",
            "states:UpdateStateMachine",
            arn("states", R, A, "stateMachine:x"),
        ),
    ]
}

#[test]
fn whoever_puts_code_into_a_job_holds_its_role() {
    for (r, line, service, action, on) in kinds() {
        let state = |st: Value| vec![vec![r.clone(), role("run", service)], atk(json!([st]))];
        let out = import(state(allow(json!(action), &on)));
        let name = line.split(':').next().unwrap();
        assert!(
            out.line(name).contains(&format!("{line}: [IamRoleRun]")),
            "{}",
            out.out
        );
        assert!(out.line(name).contains("account: AwsAccount111111111111"));
        assert!(out.holds("IamRoleRun"), "{action}");
        out.noted(
            r["address"].as_str().unwrap(),
            "its network, and the environment and the secrets it is given, are not read yet",
        );
        let trust = format!("{service} may run code as the role; that is not modeled");
        assert!(!out.notes("aws_iam_role.run").contains(&trust.as_str()));
        out.is_followed();
        // The same action on another one.
        let other = on.replace("/x", "/y").replace(":x", ":y");
        assert!(!import(state(allow(json!(action), &other))).holds("IamRoleRun"));
    }
}

/// Decision 4: the policy may name the one the state does not name.
#[test]
fn a_component_without_its_arn_is_reached_by_what_may_name_it() {
    for (r, line, service, action, on) in kinds() {
        let bare = with(r, json!({"arn": null, "id": null}));
        let name = line.split(':').next().unwrap();
        let state = |st: Value| vec![vec![bare.clone(), role("run", service)], atk(json!([st]))];
        let out = import(state(allow(json!(action), &on)));
        assert!(out.holds("IamRoleRun"), "{name}\n{}", out.out);
        out.noted(
            bare["address"].as_str().unwrap(),
            "the state does not give its ARN",
        );
        // A Deny of one of the ARNs it may have takes nothing away.
        let both = json!([allow(json!(action), "*"), deny(json!("*"), &on)]);
        let out = import(vec![vec![bare.clone(), role("run", service)], atk(both)]);
        assert!(out.holds("IamRoleRun"), "{name}\n{}", out.out);
    }
}

#[test]
fn an_account_with_one_name_runs_nothing_of_the_other() {
    for (r, line, service, action, _) in kinds() {
        let other: Value = serde_json::from_str(
            &with(r.clone(), json!({}))
                .to_string()
                .replace(A, B)
                .replace(".x\"", ".z\""),
        )
        .unwrap();
        let out = import(vec![
            vec![
                r,
                other,
                role("run", service),
                role_as("far", B, "run", service),
            ],
            atk(json!([allow(json!(action), "*")])),
        ]);
        let name = line.split(':').next().unwrap();
        assert_eq!(out.runs_as(name), "IamRoleRun", "{}", out.out);
        let there = format!("{name}2");
        assert_eq!(out.runs_as(&there), "IamRoleFar", "{}", out.out);
        assert!(out.holds("IamRoleRun"));
        assert!(!out.holds("IamRoleFar"));
    }
}

/// It fulfils no role on purpose, whether it runs as a role or not.
#[test]
fn a_component_the_import_writes_is_no_orphan() {
    let stack = res(
        "aws_sfn_state_machine.x",
        json!({"name": "x", "region": R, "arn": arn("states", R, A, "stateMachine:x"),
               "role_arn": role_arn(A, "elsewhere")}),
    );
    let out = import(vec![vec![stack]]);
    assert_eq!(out.runs_as("SfnStateMachineX"), "");
    let orphans = |text: &str| {
        let (_dir, path) = fixture(text);
        let run = infracle(&["check", &path]);
        assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
        run.stdout.contains("OrphanComponent")
    };
    assert!(!orphans(&out.out));
    let figure = "type: \"workflow\", sla: 99.9";
    assert!(orphans(&out.out.replace("type: \"workflow\"", figure)));
}
