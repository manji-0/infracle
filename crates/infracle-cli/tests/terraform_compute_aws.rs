//! The compute of AWS that runs as a role and is a component of the import (docs/compute-roles.md,
//! Implemented (P51b)): what it runs as, who may put code into it, and the verdicts that follow.
//! `prototype/permissions/compute/hosts.py` checks the same over random states.

mod common;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";
const B: &str = "222222222222";
const R: &str = "ap-northeast-1";
const Q: &str = "eu-west-1";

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

const TASKS: &str = "ecs-tasks.amazonaws.com";
const EC2: &str = "ec2.amazonaws.com";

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

fn profile_as(label: &str, account: &str, name: &str, role: &str) -> Value {
    res(
        &format!("aws_iam_instance_profile.{label}"),
        json!({"name": name, "role": role,
               "arn": format!("arn:aws:iam::{account}:instance-profile/{name}")}),
    )
}

fn arn(service: &str, region: &str, account: &str, rest: &str) -> String {
    format!("arn:aws:{service}:{region}:{account}:{rest}")
}

fn definition_in(label: &str, region: &str, account: &str, role: &str) -> Value {
    res(
        &format!("aws_ecs_task_definition.{label}"),
        json!({"family": "app", "revision": 3, "region": region,
               "arn": arn("ecs", region, account, "task-definition/app:3"),
               "requires_compatibilities": ["FARGATE"],
               "task_role_arn": role_arn(account, role)}),
    )
}

fn service_in(label: &str, region: &str, account: &str) -> Value {
    res(
        &format!("aws_ecs_service.{label}"),
        json!({"name": "web", "cluster": "shop", "launch_type": "FARGATE", "region": region,
               "enable_execute_command": true, "task_definition": "app:3",
               "arn": arn("ecs", region, account, "service/shop/web")}),
    )
}

fn definition(role: &str) -> Value {
    definition_in("app", R, A, role)
}

fn service() -> Value {
    service_in("app", R, A)
}

fn group_in(label: &str, region: &str, account: &str, launch: Value) -> Value {
    let name = "autoScalingGroup:x:autoScalingGroupName/web";
    with(
        res(
            &format!("aws_autoscaling_group.{label}"),
            json!({"name": "web", "min_size": 1, "region": region,
                   "arn": arn("autoscaling", region, account, name)}),
        ),
        launch,
    )
}

fn template_in(label: &str, region: &str, account: &str, id: &str, profile: &str) -> Value {
    res(
        &format!("aws_launch_template.{label}"),
        json!({"id": id, "name": "web", "default_version": 1, "latest_version": 1, "region": region,
               "arn": arn("ec2", region, account, &format!("launch-template/{id}")),
               "iam_instance_profile": [{"name": profile}]}),
    )
}

/// A group whose instances run as `role`, by the version `version` of its launch template.
fn group_as(role: &str, version: &str) -> Vec<Value> {
    vec![
        profile_as("host", A, "host", role),
        template_in("web", R, A, "lt-1", "host"),
        group_in(
            "web",
            R,
            A,
            json!({"launch_template": [{"id": "lt-1", "version": version}]}),
        ),
    ]
}

/// The capacity provider `cp` on `aws_autoscaling_group.web`, of the cluster `shop`.
fn capacity() -> Vec<Value> {
    vec![
        res(
            "aws_ecs_capacity_provider.cp",
            json!({"name": "cp", "region": R, "arn": arn("ecs", R, A, "capacity-provider/cp"),
                   "auto_scaling_group_provider": [{"auto_scaling_group_arn":
                       arn("autoscaling", R, A, "autoScalingGroup:x:autoScalingGroupName/web")}]}),
        ),
        res(
            "aws_ecs_cluster_capacity_providers.shop",
            json!({"cluster_name": "shop", "capacity_providers": ["cp"], "region": R}),
        ),
    ]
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

    fn may(&self, deed: &str, target: &str) -> bool {
        self.verdict("IamRoleAtk", deed, target) == "unmet"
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

// ---- the components ----------------------------------------------------------------------------------

/// Each kind: its resource, its declaration, the service its role trusts, and an action that writes it
/// with what it is on.
fn kinds() -> Vec<(Value, &'static str, &'static str, &'static str, String)> {
    let job = json!({"image": "x", "jobRoleArn": role_arn(A, "run")});
    vec![
        (
            res(
                "aws_codebuild_project.x",
                json!({"name": "x", "region": R, "service_role": role_arn(A, "run"),
                       "arn": arn("codebuild", R, A, "project/x")}),
            ),
            "CodebuildProjectX: Component = { label: \"aws_codebuild_project.x\", type: \"container\", in: ApNortheast1, runsAs",
            "codebuild.amazonaws.com",
            "codebuild:StartBuild",
            arn("codebuild", R, A, "project/x"),
        ),
        (
            res(
                "aws_cloudformation_stack.x",
                json!({"name": "x", "id": arn("cloudformation", R, A, "stack/x/1"),
                       "iam_role_arn": role_arn(A, "run")}),
            ),
            "CloudformationStackX: Component = { label: \"aws_cloudformation_stack.x\", type: \"stack\", in: ApNortheast1, compromisable: true, runsAs",
            "cloudformation.amazonaws.com",
            "cloudformation:UpdateStack",
            arn("cloudformation", R, A, "stack/x/*"),
        ),
        (
            res(
                "aws_glue_job.x",
                json!({"name": "x", "region": R, "role_arn": role_arn(A, "run"),
                       "arn": arn("glue", R, A, "job/x")}),
            ),
            "GlueJobX: Component = { label: \"aws_glue_job.x\", type: \"job\", in: ApNortheast1, compromisable: true, runsAs",
            "glue.amazonaws.com",
            "glue:StartJobRun",
            arn("glue", R, A, "job/x"),
        ),
        (
            res(
                "aws_batch_job_definition.x",
                json!({"name": "x", "region": R, "type": "container", "revision": 4,
                       "platform_capabilities": ["FARGATE"], "container_properties": job.to_string(),
                       "arn": arn("batch", R, A, "job-definition/x:4")}),
            ),
            "BatchJobDefinitionX: Component = { label: \"aws_batch_job_definition.x\", type: \"container\", in: ApNortheast1, runsAs",
            TASKS,
            "batch:SubmitJob",
            arn("batch", R, A, "job-definition/x"),
        ),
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

/// `StartBuild` in one Region starts nothing in another.
#[test]
fn a_region_of_the_policy_is_the_region_it_reaches() {
    let policy = json!([allow(json!("ecs:ExecuteCommand"), &arn("ecs", Q, A, "*"))]);
    let out = import(vec![
        vec![role("one", TASKS), role("two", TASKS)],
        vec![definition_in("one", R, A, "one"), service_in("one", R, A)],
        vec![definition_in("two", Q, A, "two"), service_in("two", Q, A)],
        atk(policy),
    ]);
    // `app:3` of each Region is another task definition.
    assert_eq!(out.runs_as("EcsServiceOne"), "IamRoleOne");
    assert_eq!(out.runs_as("EcsServiceTwo"), "IamRoleTwo");
    assert!(!out.holds("IamRoleOne"));
    assert!(out.holds("IamRoleTwo"));
    out.is_followed();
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

// ---- ECS ---------------------------------------------------------------------------------------------

#[test]
fn a_service_runs_as_the_task_role_and_not_as_the_execution_role() {
    let task = arn("ecs", R, A, "task-definition/app:3");
    for name in [task.as_str(), "app:3", "app"] {
        let out = import(vec![
            vec![
                role("admin", TASKS),
                role("pull", TASKS),
                with(
                    definition("admin"),
                    json!({"execution_role_arn": role_arn(A, "pull")}),
                ),
                with(service(), json!({"task_definition": name})),
            ],
            atk(json!([allow(
                json!("ecs:ExecuteCommand"),
                &arn("ecs", R, A, "task/shop/*")
            )])),
        ]);
        assert_eq!(out.runs_as("EcsServiceApp"), "IamRoleAdmin", "{}", out.out);
        assert!(out.holds("IamRoleAdmin"));
        assert!(!out.holds("IamRolePull"));
        out.noted("aws_ecs_service.app", "are started with aws_iam_role.pull");
        // The definition is read into its service.
        assert!(!out.out.contains("const EcsTaskDefinition"), "{}", out.out);
        assert!(
            !out.out.contains("not modeled: aws_ecs_task"),
            "{}",
            out.out
        );
    }
}

#[test]
fn a_command_in_a_task_needs_the_switch_or_the_right_to_turn_it_on() {
    let exec = allow(json!("ecs:ExecuteCommand"), "*");
    let service_arn = arn("ecs", R, A, "service/shop/web");
    let state = |switch: Value, statements: Value| {
        import(vec![
            vec![
                role("admin", TASKS),
                definition("admin"),
                with(service(), json!({"enable_execute_command": switch})),
            ],
            atk(statements),
        ])
    };
    assert!(state(json!(true), json!([exec])).holds("IamRoleAdmin"));
    assert!(state(json!(null), json!([exec])).holds("IamRoleAdmin"));
    let off = state(json!(false), json!([exec]));
    assert!(!off.holds("IamRoleAdmin"));
    off.noted("aws_iam_role.atk (p)", "needs ecs:UpdateService too");
    let update = allow(json!("ecs:UpdateService"), &service_arn);
    assert!(state(json!(false), json!([exec, update])).holds("IamRoleAdmin"));
    let other = allow(
        json!("ecs:UpdateService"),
        &arn("ecs", R, A, "service/shop/y"),
    );
    assert!(!state(json!(false), json!([exec, other])).holds("IamRoleAdmin"));
    // A Deny of the half that turns it on closes the way.
    let closed = json!([exec, update, deny(json!("ecs:UpdateService"), "*")]);
    assert!(!state(json!(false), closed.clone()).holds("IamRoleAdmin"));
    assert!(state(json!(true), closed).holds("IamRoleAdmin"));
}

#[test]
fn a_task_definition_no_service_names_is_a_component() {
    let out = import(vec![
        vec![role("admin", TASKS), definition("admin")],
        atk(json!([allow(json!("ecs:ExecuteCommand"), "*")])),
    ]);
    assert_eq!(out.runs_as("EcsTaskDefinitionApp"), "IamRoleAdmin");
    assert!(out.holds("IamRoleAdmin"));
    out.is_followed();
}

#[test]
fn a_service_whose_revision_the_state_lacks_may_run_as_any_task_role() {
    let state = |values: Value| {
        import(vec![
            vec![
                role("admin", TASKS),
                role("web", TASKS),
                role("host", EC2),
                definition("web"),
                with(service(), values),
            ],
            atk(json!([allow(json!("ecs:ExecuteCommand"), "*")])),
        ])
    };
    for name in [json!("app:9"), json!("gone:1"), json!(null)] {
        let out = state(json!({"task_definition": name}));
        assert!(
            out.runs_as("EcsServiceApp").contains("IamRoleAdmin"),
            "{}",
            out.out
        );
        assert!(!out.runs_as("EcsServiceApp").contains("IamRoleHost"));
        assert!(out.holds("IamRoleAdmin"));
        out.noted(
            "aws_ecs_service.app",
            "an override of its runsAs narrows it",
        );
    }
    assert_eq!(
        state(json!({"task_definition": "app:3"})).runs_as("EcsServiceApp"),
        "IamRoleWeb"
    );
}

/// `cp` is the group `web`: its instances hold the roles of the tasks, and the tasks those of the host.
fn on_hosts(statements: Value, values: Value) -> Import {
    let mut parts = vec![
        vec![
            role("admin", EC2),
            role("web", TASKS),
            with(
                definition("web"),
                json!({"requires_compatibilities": ["EC2"]}),
            ),
            with(service(), values),
        ],
        capacity(),
        atk(statements),
    ];
    parts.push(group_as("admin", "1"));
    import(parts)
}

#[test]
fn a_task_on_a_group_holds_the_host_s_role_and_the_group_the_task_s() {
    let strategy = json!({"launch_type": null,
                          "capacity_provider_strategy": [{"capacity_provider": "cp"}]});
    let none = json!({"launch_type": null});
    let ec2 = json!({"launch_type": "EC2"});
    let exec = || json!([allow(json!("ecs:ExecuteCommand"), "*")]);
    for values in [strategy.clone(), none, ec2] {
        let out = on_hosts(exec(), values);
        assert_eq!(out.runs_as("EcsServiceApp"), "IamRoleAdmin, IamRoleWeb");
        assert_eq!(
            out.runs_as("AutoscalingGroupWeb"),
            "IamRoleAdmin, IamRoleWeb"
        );
        assert!(out.holds("IamRoleAdmin"));
        out.is_followed();
    }
    let out = on_hosts(exec(), json!({"launch_type": "FARGATE"}));
    assert_eq!(out.runs_as("EcsServiceApp"), "IamRoleWeb");
    assert!(!out.holds("IamRoleAdmin"));
    // A task of the caller's own gets onto the hosts, and through them to the tasks.
    let run = json!([allow(json!("ecs:RunTask"), "*")]);
    let out = on_hosts(run.clone(), strategy.clone());
    assert!(out.may("write", "AutoscalingGroupWeb"));
    assert!(!out.may("write", "EcsServiceApp"));
    assert!(out.holds("IamRoleAdmin") && out.holds("IamRoleWeb"));
    let far = json!([allow(json!("ecs:RunTask"), &arn("ecs", Q, A, "*"))]);
    assert!(!on_hosts(far, strategy.clone()).holds("IamRoleAdmin"));
    // `UpdateService` with a definition of the caller's own.
    let update = |cluster: &str| {
        allow(
            json!("ecs:UpdateService"),
            &arn("ecs", R, A, &format!("service/{cluster}/*")),
        )
    };
    let register = allow(json!("ecs:RegisterTaskDefinition"), "*");
    let out = on_hosts(json!([update("shop")]), strategy.clone());
    assert!(!out.may("write", "AutoscalingGroupWeb"));
    assert!(out.may("delete", "EcsServiceApp"));
    let out = on_hosts(json!([update("shop"), register]), strategy.clone());
    assert!(out.holds("IamRoleAdmin"));
    let out = on_hosts(json!([update("else"), register]), strategy);
    assert!(!out.holds("IamRoleAdmin"));
}

/// The same cluster and the same provider, by name, in another account and in another Region.
#[test]
fn a_cluster_and_a_provider_are_those_of_the_account_and_the_region() {
    let there = |region: &str, account: &str| -> Vec<Value> {
        let move_to = |r: Value| -> Value {
            let text = r.to_string().replace(R, region).replace(A, account);
            let text = text.replace("lt-1", "lt-9");
            let mut r: Value = serde_json::from_str(&text).unwrap();
            let address = format!("{}2", r["address"].as_str().unwrap());
            r["address"] = json!(address);
            r["name"] = json!(address.split_once('.').unwrap().1);
            r
        };
        let mut all = group_as("far", "1");
        all[0]["values"]["name"] = json!("far-host");
        all[1]["values"]["iam_instance_profile"] = json!([{"name": "far-host"}]);
        all[0]["values"]["arn"] = json!(format!("arn:aws:iam::{A}:instance-profile/far-host"));
        all.extend(capacity());
        let mut all: Vec<Value> = all.into_iter().map(move_to).collect();
        all.push(role_as("far", account, "far", EC2));
        all
    };
    for (region, account) in [(R, B), (Q, A)] {
        let out = import(vec![
            vec![
                role("admin", EC2),
                role("web", TASKS),
                with(
                    definition("web"),
                    json!({"requires_compatibilities": ["EC2"]}),
                ),
                with(
                    service(),
                    json!({"launch_type": null,
                           "capacity_provider_strategy": [{"capacity_provider": "cp"}]}),
                ),
            ],
            there(region, account),
            group_as("admin", "1"),
            capacity(),
            atk(json!([allow(json!("ecs:ExecuteCommand"), "*")])),
        ]);
        assert_eq!(
            out.runs_as("EcsServiceApp"),
            "IamRoleAdmin, IamRoleWeb",
            "{}",
            out.out
        );
        assert_eq!(
            out.runs_as("AutoscalingGroupWeb2"),
            "IamRoleFar",
            "{}",
            out.out
        );
        assert!(out.holds("IamRoleAdmin"));
        assert!(!out.holds("IamRoleFar"), "{}", out.out);
    }
}

/// "What the state does not say": no provider of the cluster is in the state.
#[test]
fn a_service_on_hosts_the_state_does_not_tie_holds_every_instance_profile() {
    let out = import(vec![
        vec![
            role("admin", EC2),
            role("web", TASKS),
            role_as("far", B, "far", EC2),
            profile_as("far", B, "far", "far"),
            definition("web"),
            with(service(), json!({"launch_type": "EC2"})),
        ],
        group_as("admin", "1"),
        atk(json!([allow(json!("ecs:ExecuteCommand"), "*")])),
    ]);
    assert_eq!(
        out.runs_as("EcsServiceApp"),
        "IamRoleAdmin, IamRoleWeb",
        "{}",
        out.out
    );
    assert_eq!(
        out.runs_as("AutoscalingGroupWeb"),
        "IamRoleAdmin, IamRoleWeb"
    );
    assert!(out.holds("IamRoleAdmin"));
    out.noted(
        "aws_ecs_service.app",
        "the state does not tie its tasks to their hosts",
    );
    out.noted(
        "aws_ecs_service.app",
        "an override of its runsAs narrows it",
    );
}

#[test]
fn two_services_of_one_cluster_on_hosts_hold_each_other_s_roles() {
    let two = |cluster: &str| {
        let mut state = vec![
            role("web", TASKS),
            role("admin", TASKS),
            definition("web"),
            with(
                definition_in("other", R, A, "admin"),
                json!({"family": "other", "arn": arn("ecs", R, A, "task-definition/other:3")}),
            ),
            with(service(), json!({"launch_type": "EC2"})),
        ];
        state.push(with(
            service_in("other", R, A),
            json!({"name": "other", "cluster": cluster, "launch_type": "EC2",
                   "task_definition": "other:3",
                   "arn": arn("ecs", R, A, &format!("service/{cluster}/other"))}),
        ));
        import(vec![
            state,
            atk(json!([allow(
                json!("ecs:ExecuteCommand"),
                &arn("ecs", R, A, "task/shop/*")
            )])),
        ])
    };
    let shop = two("shop");
    assert_eq!(shop.runs_as("EcsServiceApp"), "IamRoleAdmin, IamRoleWeb");
    assert!(shop.holds("IamRoleAdmin"));
    assert_eq!(two("else").runs_as("EcsServiceApp"), "IamRoleWeb");
    assert!(!two("else").holds("IamRoleAdmin"));
}

/// The state ties the service to no host, so the instance may be one, and a host holds the task's role.
#[test]
fn an_instance_that_may_be_a_host_holds_the_role_of_the_tasks() {
    let id = "i-0123456789abcdef0";
    let state = |launch: &str| {
        let on = json!({"name": "host", "launch_type": launch});
        import(vec![
            vec![
                role("web", TASKS),
                role("host", EC2),
                profile_as("host", A, "host", "host"),
            ],
            vec![definition("web"), with(service(), on)],
            vec![res(
                "aws_instance.vm",
                json!({"id": id, "availability_zone": format!("{R}a"), "region": R,
                       "iam_instance_profile": "host",
                       "arn": arn("ec2", R, A, &format!("instance/{id}"))}),
            )],
            atk(json!([allow(
                json!("ssm:SendCommand"),
                &arn("ec2", R, A, &format!("instance/{id}"))
            )])),
        ])
    };
    let on = state("EC2");
    assert_eq!(on.runs_as("InstanceVm"), "IamRoleHost, IamRoleWeb");
    assert!(on.holds("IamRoleWeb"));
    on.is_followed();
    assert!(!state("FARGATE").holds("IamRoleWeb"));
    // Its profile is not in the state, and it has one.
    let mut state: Value =
        serde_json::from_str(&std::fs::read_to_string(&on.state).unwrap()).unwrap();
    let all = state["values"]["root_module"]["resources"]
        .as_array_mut()
        .unwrap();
    all.retain(|r| r["type"] != "aws_iam_instance_profile");
    assert!(import(vec![all.clone()]).holds("IamRoleWeb"));
}

/// Machines of AWS's own choosing, with a profile of the caller's account, and machines outside AWS.
#[test]
fn a_task_on_a_host_that_is_no_component_holds_the_host_s_role() {
    let state = |values: Value, more: Vec<Value>, action: Value| {
        import(vec![
            vec![
                role("admin", EC2),
                role("other", EC2),
                role("onprem", "ssm.amazonaws.com"),
                role("web", TASKS),
                profile_as("admin", A, "admin", "admin"),
                profile_as("other", A, "other", "other"),
                definition("web"),
                with(service(), json!({"launch_type": null})),
            ]
            .into_iter()
            .map(|r| match r["address"].as_str() {
                Some("aws_ecs_service.app") => with(r, values.clone()),
                _ => r,
            })
            .collect(),
            more,
            atk(json!([allow(action, "*")])),
        ])
    };
    let managed = || {
        vec![res(
            "aws_ecs_capacity_provider.cp",
            json!({"name": "cp", "region": R, "cluster": "shop", "arn": arn("ecs", R, A, "capacity-provider/cp"),
                   "managed_instances_provider": [{"instance_launch_template": [{
                       "ec2_instance_profile_arn": format!("arn:aws:iam::{A}:instance-profile/admin")}]}]}),
        )]
    };
    let on = json!({"capacity_provider_strategy": [{"capacity_provider": "cp"}]});
    for action in ["ecs:ExecuteCommand", "ecs:RunTask"] {
        let out = state(on.clone(), managed(), json!(action));
        assert_eq!(out.runs_as("EcsServiceApp"), "IamRoleAdmin, IamRoleWeb");
        assert!(out.holds("IamRoleAdmin"), "{action}\n{}", out.out);
        assert!(!out.holds("IamRoleOther"));
    }
    // AWS runs these machines, and none of the caller's registers with them.
    let register = json!("ecs:RegisterContainerInstance");
    assert!(!state(on, managed(), register.clone()).holds("IamRoleWeb"));
    let external = json!({"launch_type": "EXTERNAL"});
    let activation = vec![res(
        "aws_ssm_activation.a",
        json!({"iam_role": "onprem", "region": R}),
    )];
    let out = state(external.clone(), activation, register);
    assert_eq!(out.runs_as("EcsServiceApp"), "IamRoleOnprem, IamRoleWeb");
    assert!(out.holds("IamRoleOnprem"));
    // No activation in the state: any role that machines may have.
    let out = state(external, vec![], json!("ecs:RunTask"));
    assert!(out.holds("IamRoleAdmin") && out.holds("IamRoleOther"));
}

/// With the deployment controller `EXTERNAL` the service names no task definition.
#[test]
fn a_service_runs_what_its_task_sets_say() {
    let set = |values: Value| {
        with(
            res(
                "aws_ecs_task_set.t",
                json!({"service": arn("ecs", R, A, "service/shop/web"), "cluster": "shop",
                       "launch_type": "FARGATE", "region": R, "task_definition": "app:3"}),
            ),
            values,
        )
    };
    let state = |set: Value| {
        import(vec![
            vec![
                role("web", TASKS),
                role("admin", TASKS),
                definition("web"),
                with(
                    service(),
                    json!({"task_definition": null, "launch_type": null}),
                ),
                set,
            ],
            atk(json!([allow(json!("ecs:ExecuteCommand"), "*")])),
        ])
    };
    let out = state(set(json!({})));
    assert_eq!(out.runs_as("EcsServiceApp"), "IamRoleWeb", "{}", out.out);
    // One of another cluster says nothing, so any task role may be its.
    assert!(state(set(json!({"cluster": "other"}))).holds("IamRoleAdmin"));
}

#[test]
fn an_express_service_is_a_service_on_fargate() {
    let state = |action: &str| {
        import(vec![
            vec![
                role("web", TASKS),
                role("infra", "ecs.amazonaws.com"),
                res(
                    "aws_ecs_express_gateway_service.x",
                    json!({"service_name": "x", "cluster": "shop", "region": R,
                           "service_arn": arn("ecs", R, A, "service/shop/x"),
                           "infrastructure_role_arn": role_arn(A, "infra"),
                           "task_role_arn": role_arn(A, "web")}),
                ),
                service(),
            ],
            atk(json!([allow(
                json!(action),
                &arn("ecs", R, A, "service/shop/*")
            )])),
        ])
    };
    let out = state("ecs:UpdateExpressGatewayService");
    assert_eq!(out.runs_as("EcsExpressGatewayServiceX"), "IamRoleWeb");
    assert!(out.may("write", "EcsExpressGatewayServiceX"));
    assert!(!out.may("write", "EcsServiceApp"));
    assert!(out.holds("IamRoleWeb"));
    assert!(!out.holds("IamRoleInfra"));
    out.noted(
        "aws_ecs_express_gateway_service.x",
        "it names aws_iam_role.infra (infrastructure_role_arn) too",
    );
}

/// The machines of an unmanaged environment are its owner's, and what a definition may still run is said.
#[test]
fn a_batch_job_says_what_the_state_leaves_open() {
    let state = |values: Value| {
        import(vec![vec![
            role("web", TASKS),
            role("host", EC2),
            role("other", EC2),
            profile_as("host", A, "host", "host"),
            with(kinds().remove(3).0, json!({"container_properties": json!({"jobRoleArn": role_arn(A, "web")}).to_string()})),
            res(
                "aws_batch_compute_environment.e",
                json!({"region": R, "type": "UNMANAGED", "arn": arn("batch", R, A, "compute-environment/e")}),
            ),
        ]
        .into_iter()
        .map(|r| match r["address"].as_str() {
            Some("aws_batch_job_definition.x") => with(r, values.clone()),
            _ => r,
        })
        .collect()])
    };
    let on = "aws_batch_job_definition.x";
    let out = state(json!({"platform_capabilities": ["EC2"], "deregister_on_new_revision": false}));
    assert_eq!(
        out.runs_as("BatchJobDefinitionX"),
        "IamRoleHost, IamRoleOther, IamRoleWeb"
    );
    out.noted(on, "its older revisions stay active");
    let out =
        state(json!({"eks_properties": [{"pod_properties": []}], "container_properties": null}));
    assert_eq!(out.runs_as("BatchJobDefinitionX"), "");
    out.noted(on, "whose roles are not read");
    // One whose properties are missing or are not JSON may run as any task role.
    for bad in [json!(null), json!("{")] {
        let out = state(json!({"container_properties": bad}));
        assert_eq!(out.runs_as("BatchJobDefinitionX"), "IamRoleWeb");
        out.noted(on, "the state does not give what its jobs run");
    }
}

/// A pattern over everything needs each action that gives the deed on what the state holds, and none on what
/// it does not hold; a role by way of a launch template is named.
#[test]
fn a_pattern_asks_only_for_the_actions_on_what_is_there() {
    let state = |not: Value, more: Vec<Value>| {
        let st = json!({"Effect": "Allow", "NotAction": not, "Resource": "*"});
        import(vec![more, atk(json!([st]))])
    };
    let sets = |out: &Import| out.line("IamRoleAtk").to_string();
    let not = json!(["ecs:*", "iam:*"]);
    assert!(sets(&state(not.clone(), vec![])).contains("write(\"*\")"));
    let out = state(not, vec![role("web", TASKS), definition("web"), service()]);
    assert!(!sets(&out).contains("write(\"*\")"), "{}", out.out);
    let mut group = group_as("app", "$Latest");
    group.push(role("app", EC2));
    let out = state(json!(["iam:*"]), group.clone());
    assert!(
        sets(&out).contains("pass(IamRoleApp, IamRoleAtk)")
            || sets(&out).contains("pass(IamRoleApp)"),
        "{}",
        out.out
    );
    let st = json!([{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]);
    let out = import(vec![group, atk(st)]);
    assert!(sets(&out).contains("pass(\"*\""), "{}", out.out);
}

/// What a policy names and the import reads is not said to name nothing; the rest is, as before.
#[test]
fn a_policy_that_names_a_task_or_a_template_is_read() {
    let nothing = "names nothing the import declares";
    let state = |st: Value, more: Vec<Value>| {
        let out = import(vec![more, atk(json!([st]))]);
        let n = out.notes("aws_iam_role.atk").join("\n");
        (n.contains(nothing), n)
    };
    let there = || vec![role("web", TASKS), definition("web"), service()];
    let task = arn("ecs", R, A, "task/shop/*");
    let exec = || allow(json!("ecs:ExecuteCommand"), &task);
    assert!(!state(exec(), there()).0);
    assert!(state(exec(), vec![]).0);
    assert!(state(allow(json!("ecs:StopTask"), &task), there()).0);
    // The second action of a way is one that the table knows.
    let off = |r: Value| match r["address"].as_str() {
        Some("aws_ecs_service.app") => with(r, json!({"enable_execute_command": false})),
        _ => r,
    };
    let there = there().into_iter().map(off).collect();
    let (_, n) = state(
        allow(json!(["ecs:UpdateService", "ecs:ExecuteCommand"]), "*"),
        there,
    );
    assert!(!n.contains("map to no deed"), "{n}");
}

/// What reads the values in a project, or changes who starts its builds, has no row yet and a note.
#[test]
fn an_action_on_a_component_that_is_not_read_keeps_its_note() {
    let actions = json!([
        "codebuild:BatchGetProjects",
        "codebuild:UpdateWebhook",
        "codebuild:StartBuild"
    ]);
    let out = import(vec![
        vec![kinds().remove(0).0],
        atk(json!([allow(actions, "*")])),
    ]);
    out.noted(
        "aws_iam_role.atk",
        "codebuild:BatchGetProjects may read its settings",
    );
    let notes = out.notes("aws_iam_role.atk").join("\n");
    assert!(notes.contains("codebuild:UpdateWebhook may"), "{notes}");
    assert!(!notes.contains("StartBuild"), "{notes}");
}

/// The rows on compute are there where the state has some.
#[test]
fn a_service_without_compute_in_the_state_has_no_row() {
    let start = json!([allow(json!("glue:StartJobRun"), "*")]);
    let notes = |more: Vec<Value>| {
        let out = import(vec![more, atk(start.clone())]);
        out.notes("aws_iam_role.atk").join("\n")
    };
    let none = "the actions of glue have no row in the action table";
    assert!(notes(vec![]).contains(none));
    assert!(!notes(vec![kinds().remove(2).0]).contains("have no row"));
}

/// `aws_ecs_cluster_capacity_providers` gives no account, so another account that has the provider does not
/// settle where the cluster is.
#[test]
fn a_provider_held_in_another_account_only_may_be_missing_here() {
    let run = json!([allow(json!("ecs:RunTask"), "*")]);
    let mut other = capacity();
    other[0]["values"]["arn"] = json!(arn("ecs", R, B, "capacity-provider/cp"));
    let of = arn(
        "autoscaling",
        R,
        B,
        "autoScalingGroup:x:autoScalingGroupName/web",
    );
    other[0]["values"]["auto_scaling_group_provider"] = json!([{"auto_scaling_group_arn": of}]);
    let state = |capacity: Vec<Value>| {
        import(vec![
            atk(run.clone()),
            vec![role("host", EC2)],
            group_as("host", "1"),
            capacity,
        ])
    };
    assert!(state(other).may("write", "AutoscalingGroupWeb"));
    let mut fargate = capacity();
    fargate.remove(0);
    fargate[0]["values"]["capacity_providers"] = json!(["FARGATE"]);
    assert!(!state(fargate).may("write", "AutoscalingGroupWeb"));
}

/// `min_size` is 1: setting the capacity stays above it, and the others move the limits or go around them.
#[test]
fn whoever_takes_the_capacity_of_a_group_away_deletes_it() {
    let group = arn(
        "autoscaling",
        R,
        A,
        "autoScalingGroup:*:autoScalingGroupName/web",
    );
    for (action, deletes) in [
        ("UpdateAutoScalingGroup", true),
        ("DeleteAutoScalingGroup", true),
        ("PutScheduledUpdateGroupAction", true),
        ("BatchPutScheduledUpdateGroupAction", true),
        ("SetDesiredCapacity", false),
    ] {
        let st = json!([allow(json!(format!("autoscaling:{action}")), &group)]);
        let out = import(vec![
            atk(st),
            vec![role("host", EC2)],
            group_as("host", "1"),
        ]);
        assert_eq!(
            out.may("delete", "AutoscalingGroupWeb"),
            deletes,
            "{action}"
        );
        assert!(!out.may("write", "AutoscalingGroupWeb"), "{action}");
    }
}

/// The task sets of a service, and the daemons of a cluster whose machines are a group.
#[test]
fn a_task_set_and_a_daemon_are_ways_too() {
    let on = json!({"launch_type": "EC2"});
    let may = |st: Value, deed: &str, target: &str| on_hosts(st, on.clone()).may(deed, target);
    let set = arn("ecs", R, A, "task-set/shop/web/ecs-svc/1");
    for action in ["ecs:UpdateTaskSet", "ecs:DeleteTaskSet"] {
        let st = json!([allow(json!(action), &set)]);
        assert!(may(st, "delete", "EcsServiceApp"), "{action}");
    }
    let daemon = arn("ecs", R, A, "daemon/shop/log");
    for action in ["ecs:CreateDaemon", "ecs:UpdateDaemon"] {
        let one = allow(json!(action), &daemon);
        let both = json!([one, allow(json!("ecs:RegisterDaemonTaskDefinition"), "*")]);
        assert!(may(both, "write", "AutoscalingGroupWeb"), "{action}");
        assert!(
            !may(json!([one]), "write", "AutoscalingGroupWeb"),
            "{action}"
        );
    }
}

/// The provider that a service names is one of its account; the one the state holds may be of another.
#[test]
fn a_provider_whose_account_is_not_shown_may_be_another() {
    let runs = |arn: Value| {
        let mut parts = capacity();
        parts[0]["values"]["arn"] = arn;
        let on = json!({"launch_type": null, "capacity_provider_strategy": [{"capacity_provider": "cp"}]});
        let out = import(vec![
            vec![role("web", TASKS), role("host", EC2), role("other", EC2)],
            vec![profile_as("other", A, "other", "other")],
            vec![definition("web"), with(service(), on)],
            group_as("host", "1"),
            parts,
        ]);
        out.runs_as("EcsServiceApp").to_string()
    };
    let own = json!(arn("ecs", R, A, "capacity-provider/cp"));
    assert_eq!(runs(own), "IamRoleHost, IamRoleWeb");
    assert_eq!(runs(json!(null)), "IamRoleHost, IamRoleOther, IamRoleWeb");
}

/// The one default strategy of a cluster `shop` in the state is of either account.
#[test]
fn a_default_strategy_that_may_be_of_another_account_settles_no_host() {
    let mut shop = capacity().remove(1);
    shop["values"]["capacity_providers"] = json!(["FARGATE"]);
    shop["values"]["default_capacity_provider_strategy"] =
        json!([{"capacity_provider": "FARGATE"}]);
    let own = with(service(), json!({"launch_type": null}));
    let parts = |more: Vec<Value>| {
        vec![
            vec![
                role("web", TASKS),
                role("host", EC2),
                profile_as("host", A, "host", "host"),
            ],
            vec![definition("web"), own.clone(), shop.clone()],
            more,
        ]
    };
    let alone = import(parts(Vec::new()));
    assert_eq!(alone.runs_as("EcsServiceApp"), "IamRoleWeb");
    let two = import(parts(vec![service_in("other", R, B)]));
    assert_eq!(two.runs_as("EcsServiceApp"), "IamRoleHost, IamRoleWeb");
}

/// The profile named is one of this account; the one the state holds may be of another.
#[test]
fn a_profile_whose_account_is_not_shown_may_be_another() {
    let profile = |arn: Option<String>| {
        let mut parts = group_as("host", "1");
        parts[0]["values"]["arn"] = json!(arn);
        parts[0]["values"]["role"] = json!("host");
        import(vec![
            vec![
                role("host", EC2),
                role("other", EC2),
                profile_as("other", A, "other", "other"),
            ],
            parts,
        ])
    };
    let known = profile(Some(format!("arn:aws:iam::{A}:instance-profile/host")));
    assert_eq!(known.runs_as("AutoscalingGroupWeb"), "IamRoleHost");
    let open = profile(None);
    assert!(open.runs_as("AutoscalingGroupWeb").contains("IamRoleOther"));
    open.noted(
        "aws_autoscaling_group.web",
        "does not show the account of the instance profile",
    );
}

/// "it can expand to match beyond the colon boundaries": the caller names the trigger `z:job/x`. A part
/// that AWS makes holds no colon.
#[test]
fn a_wildcard_goes_over_a_colon_only_where_the_caller_chooses_the_name() {
    let job = res(
        "aws_glue_job.etl",
        json!({"name": "etl", "region": R, "arn": arn("glue", R, A, "job/etl"),
               "role_arn": role_arn(A, "etl")}),
    );
    let glue = import(vec![
        atk(json!([allow(
            json!("glue:CreateTrigger"),
            "arn:aws:glue:*:*:job/x"
        )])),
        vec![role("etl", "glue.amazonaws.com"), job],
    ]);
    assert!(glue.may("write", "GlueJobEtl"));
    let task = import(vec![
        atk(json!([allow(
            json!("ecs:ExecuteCommand"),
            "arn:aws:ecs:*:*:service/*"
        )])),
        vec![role("web", TASKS), definition("web"), service()],
    ]);
    assert!(!task.may("write", "EcsServiceApp"));
}

/// What it may send is for the network stage, and is said.
#[test]
fn a_service_that_may_send_is_no_sender_yet() {
    let queue = arn("sqs", R, A, "jobs");
    let send = document(json!([allow(json!("sqs:SendMessage"), "*")]));
    let out = import(vec![vec![
        role("web", TASKS),
        res(
            "aws_iam_role_policy.web",
            json!({"name": "p", "role": "web", "policy": send}),
        ),
        definition("web"),
        service(),
        res(
            "aws_sqs_queue.jobs",
            json!({"id": "x", "name": "jobs", "arn": queue, "region": R}),
        ),
    ]]);
    out.noted(
        "aws_iam_role.web",
        "may send to aws_sqs_queue.jobs; of what runs as it, aws_ecs_service.app is not read as a sender yet",
    );
}

/// The groups a service or a group is behind, by each attribute that names one.
#[test]
fn a_group_behind_a_target_group_asks_too() {
    let target = arn("elasticloadbalancing", R, A, "targetgroup/web/1");
    let attached = |address: &str, values: Value| {
        vec![res(
            address,
            with(json!({"values": values}), json!({}))["values"].clone(),
        )]
    };
    let launch = json!({"launch_template": [{"id": "lt-1", "version": "1"}]});
    for (values, more) in [
        (json!({"target_group_arns": [target]}), vec![]),
        (
            json!({"traffic_source": [{"identifier": target, "type": "elbv2"}]}),
            vec![],
        ),
        (
            json!({}),
            attached(
                "aws_autoscaling_attachment.a",
                json!({"autoscaling_group_name": "web", "lb_target_group_arn": target, "region": R}),
            ),
        ),
        (
            json!({}),
            attached(
                "aws_autoscaling_traffic_source_attachment.a",
                json!({"autoscaling_group_name": "web", "region": R,
                       "traffic_source": [{"identifier": target, "type": "elbv2"}]}),
            ),
        ),
    ] {
        let out = import(vec![
            vec![
                role("app", EC2),
                profile_as("host", A, "host", "app"),
                template_in("web", R, A, "lt-1", "host"),
                with(group_in("web", R, A, launch.clone()), values),
                res(
                    "aws_lb_target_group.web",
                    json!({"id": target, "arn": target, "name": "web", "region": R, "port": 80}),
                ),
            ],
            more,
        ]);
        out.noted(
            "aws_autoscaling_group.web",
            "it serves aws_lb_target_group.web",
        );
    }
}

// ---- Auto Scaling groups -------------------------------------------------------------------------------

#[test]
fn whoever_writes_an_instance_of_a_group_holds_its_role() {
    let state = |action: &str, on: &str| {
        import(vec![
            vec![role("admin", EC2)],
            group_as("admin", "1"),
            atk(json!([allow(json!(action), on)])),
        ])
    };
    let instance = arn("ec2", R, A, "instance/*");
    let out = state("ssm:SendCommand", &instance);
    assert!(out.line("AutoscalingGroupWeb").contains(
        "type: \"vm\", in: ApNortheast1, runsAs: [IamRoleAdmin], account: AwsAccount111111111111"
    ));
    assert!(out.holds("IamRoleAdmin"));
    out.is_followed();
    assert!(state("ec2:ModifyInstanceAttribute", &instance).holds("IamRoleAdmin"));
    let window = arn("ssm", R, A, "maintenancewindow/*");
    assert!(state("ssm:RegisterTaskWithMaintenanceWindow", &window).holds("IamRoleAdmin"));
    assert!(!state("ssm:SendCommand", &arn("ec2", Q, A, "instance/*")).holds("IamRoleAdmin"));
    let group = arn(
        "autoscaling",
        R,
        A,
        "autoScalingGroup:*:autoScalingGroupName/web",
    );
    let out = state("autoscaling:UpdateAutoScalingGroup", &group);
    assert!(out.may("delete", "AutoscalingGroupWeb"));
    assert!(!out.holds("IamRoleAdmin"));
    // The capacity stays between the limits, and the least of this group is one.
    let out = state("autoscaling:SetDesiredCapacity", &group);
    assert!(!out.may("delete", "AutoscalingGroupWeb"));
}

/// The ARN of an instance of the state names no instance of the group.
#[test]
fn an_instance_of_the_state_is_in_no_group() {
    let one = arn("ec2", R, A, "instance/i-1");
    let state = |on: &str| {
        import(vec![
            vec![role("admin", EC2)],
            group_as("admin", "1"),
            vec![res(
                "aws_instance.app",
                json!({"id": "i-1", "arn": one, "region": R,
                       "availability_zone": "ap-northeast-1a"}),
            )],
            atk(json!([allow(json!("ssm:SendCommand"), on)])),
        ])
    };
    assert!(!state(&one).holds("IamRoleAdmin"));
    assert!(state(&arn("ec2", R, A, "instance/i-2")).holds("IamRoleAdmin"));
}

#[test]
fn a_group_runs_as_what_its_template_or_configuration_of_its_account_and_region_gives() {
    let mixed = |spec: Value, over: Value| {
        json!({"mixed_instances_policy": [{"launch_template": [{
            "launch_template_specification": [spec],
            "override": [{"launch_template_specification": [over]}]}]}]})
    };
    let configuration = |label: &str, region: &str, account: &str, profile: &str| {
        res(
            &format!("aws_launch_configuration.{label}"),
            json!({"name": "web", "region": region, "iam_instance_profile": profile,
                   "arn": arn("autoscaling", region, account, "launchConfiguration:x:launchConfigurationName/web")}),
        )
    };
    for launch in [
        json!({"launch_template": [{"id": "lt-1", "version": "$Latest"}]}),
        json!({"launch_template": [{"name": "web", "version": "1"}]}),
        json!({"launch_template": [{"name": "web"}]}),
        mixed(json!({"launch_template_id": "lt-1"}), json!({})),
        mixed(json!({}), json!({"launch_template_name": "web"})),
        json!({"launch_configuration": "web"}),
    ] {
        let out = import(vec![
            vec![
                role("app", EC2),
                role_as("far", B, "app", EC2),
                role("region", EC2),
                profile_as("app", A, "app", "app"),
                profile_as("far", B, "app", "app"),
                profile_as("region", A, "region", "region"),
                template_in("far", R, B, "lt-2", "app"),
                template_in("region", Q, A, "lt-3", "region"),
                template_in("app", R, A, "lt-1", "app"),
                configuration("far", R, B, "app"),
                configuration("region", Q, A, "region"),
                configuration("app", R, A, "app"),
                group_in("web", R, A, launch.clone()),
            ],
            atk(json!([allow(json!("ssm:SendCommand"), "*")])),
        ]);
        assert_eq!(
            out.runs_as("AutoscalingGroupWeb"),
            "IamRoleApp",
            "{launch}\n{}",
            out.out
        );
        assert!(!out.holds("IamRoleFar"));
        assert!(!out.holds("IamRoleRegion"));
        // The one a group launches is read into it, and the others are listed.
        let used = if launch.get("launch_configuration").is_some() {
            "aws_launch_configuration.app"
        } else {
            "aws_launch_template.app"
        };
        assert!(
            !out.out.contains(&format!("not modeled: {used} ")),
            "{}",
            out.out
        );
        assert!(out.out.contains("not modeled: aws_launch_template.far "));
    }
}

/// The state holds the latest version of a template only.
#[test]
fn a_group_on_another_version_may_run_as_any_instance_profile() {
    let state = |version: Value, default: u64| {
        let mut group = group_as("app", "1");
        group[1]["values"]["latest_version"] = json!(5);
        group[1]["values"]["default_version"] = json!(default);
        group[2]["values"]["launch_template"] = json!([{"id": "lt-1", "version": version}]);
        import(vec![
            vec![
                role("app", EC2),
                role("admin", EC2),
                profile_as("admin", A, "admin", "admin"),
            ],
            group,
            atk(json!([allow(json!("ssm:SendCommand"), "*")])),
        ])
    };
    // No version is the default one.
    for (version, default) in [(json!("3"), 5), (json!("$Default"), 1), (json!(null), 1)] {
        let out = state(version.clone(), default);
        assert!(out.holds("IamRoleAdmin"), "{version}");
        out.noted(
            "aws_autoscaling_group.web",
            "an override of its runsAs narrows it",
        );
    }
    for (version, default) in [("5", 1), ("$Latest", 1), ("$Default", 5)] {
        let out = state(json!(version), default);
        assert_eq!(
            out.runs_as("AutoscalingGroupWeb"),
            "IamRoleApp",
            "{version}"
        );
        assert!(!out.holds("IamRoleAdmin"), "{version}");
    }
}

#[test]
fn a_group_whose_launch_configuration_is_not_in_the_state_may_run_as_any_instance_profile() {
    let launch = json!({"launch_configuration": "gone"});
    let out = import(vec![vec![
        role("admin", EC2),
        profile_as("admin", A, "admin", "admin"),
        group_in("web", R, A, launch),
    ]]);
    assert_eq!(out.runs_as("AutoscalingGroupWeb"), "IamRoleAdmin");
    out.noted(
        "aws_autoscaling_group.web",
        "the state does not show the launch configuration gone",
    );
}

/// "a user who is using the launch template could potentially update it to pass an IAM role to an
/// instance even if they don't have the iam:PassRole permission".
#[test]
fn whoever_writes_the_template_of_a_group_puts_any_instance_role_on_it() {
    let template = arn("ec2", R, A, "launch-template/lt-1");
    let state = |version: &str, statements: Value| {
        import(vec![
            vec![
                role("app", EC2),
                role("admin", EC2),
                profile_as("admin", A, "admin", "admin"),
                role("bare", EC2),
                role("task", TASKS),
                profile_as("task", A, "task", "task"),
                role_as("far", B, "far", EC2),
                profile_as("far", B, "far", "far"),
            ],
            group_as("app", version),
            atk(statements),
        ])
    };
    let create = allow(json!("ec2:CreateLaunchTemplateVersion"), &template);
    let modify = allow(json!("ec2:ModifyLaunchTemplate"), &template);
    let out = state("$Latest", json!([create]));
    assert!(out.holds("IamRoleAdmin") && out.holds("IamRoleApp"));
    // The profile of a role that EC2 may take is outside the state when the state has none.
    assert!(out.holds("IamRoleBare"));
    // One EC2 may not take, and one of another account.
    for other in ["IamRoleTask", "IamRoleFar"] {
        assert!(!out.holds(other), "{other}\n{}", out.out);
    }
    out.noted("aws_autoscaling_group.web", "without iam:PassRole");
    assert!(!state("$Default", json!([create])).holds("IamRoleAdmin"));
    assert!(!state("$Default", json!([modify])).holds("IamRoleAdmin"));
    assert!(state("$Default", json!([create, modify])).holds("IamRoleAdmin"));
    let out = state("1", json!([create, modify]));
    assert!(!out.holds("IamRoleAdmin") && !out.holds("IamRoleApp"));
    // The template of nobody's group.
    let other = allow(json!("ec2:*"), &arn("ec2", R, A, "launch-template/lt-9"));
    assert!(!state("$Latest", json!([other])).holds("IamRoleAdmin"));
}

// ---- jobs ------------------------------------------------------------------------------------------------

#[test]
fn a_stack_without_a_role_runs_as_its_caller() {
    let stack = arn("cloudformation", R, A, "stack/x/1");
    let state = |role_of: Value, statements: Value| {
        import(vec![
            vec![
                role("admin", "cloudformation.amazonaws.com"),
                res(
                    "aws_cloudformation_stack.x",
                    json!({"name": "x", "id": stack, "iam_role_arn": role_of}),
                ),
            ],
            atk(statements),
        ])
    };
    let update = json!([allow(json!("cloudformation:UpdateStack"), &stack)]);
    let out = state(json!(null), update);
    assert_eq!(out.runs_as("CloudformationStackX"), "");
    assert!(!out.holds("IamRoleAdmin"));
    // A change set is made, then run.
    let run = allow(json!("cloudformation:ExecuteChangeSet"), &stack);
    let make = allow(json!("cloudformation:CreateChangeSet"), "*");
    let admin = json!(role_arn(A, "admin"));
    assert!(!state(admin.clone(), json!([run])).holds("IamRoleAdmin"));
    assert!(state(admin, json!([run, make])).holds("IamRoleAdmin"));
}

#[test]
fn a_batch_job_on_ec2_holds_the_role_of_its_hosts() {
    let state = |capability: Value, environment: Value| {
        let mut more = vec![
            role("web", TASKS),
            role("host", EC2),
            role("other", EC2),
            profile_as("host", A, "host", "host"),
            profile_as("other", A, "other", "other"),
            res(
                "aws_batch_job_definition.x",
                json!({"name": "x", "region": R, "type": "container", "revision": 1,
                       "platform_capabilities": capability,
                       "ecs_properties": json!({"taskProperties": [{"taskRoleArn": role_arn(A, "web")}]}).to_string(),
                       "arn": arn("batch", R, A, "job-definition/x:1")}),
            ),
        ];
        if !environment.is_null() {
            more.push(res(
                "aws_batch_compute_environment.e",
                json!({"arn": arn("batch", R, A, "compute-environment/e"), "region": R,
                       "type": "MANAGED", "compute_resources": [environment]}),
            ));
        }
        let out = import(vec![
            more,
            atk(json!([allow(json!("batch:SubmitJob"), "*")])),
        ]);
        assert!(out.holds("IamRoleWeb"), "{}", out.out);
        out.runs_as("BatchJobDefinitionX").to_string()
    };
    let profile = format!("arn:aws:iam::{A}:instance-profile/host");
    let on_ec2 = json!({"type": "EC2", "instance_role": profile});
    assert_eq!(state(json!(["FARGATE"]), on_ec2.clone()), "IamRoleWeb");
    assert_eq!(
        state(json!(["EC2"]), on_ec2.clone()),
        "IamRoleHost, IamRoleWeb"
    );
    // "If no value is specified, it defaults to `EC2`."
    assert_eq!(state(json!(null), on_ec2), "IamRoleHost, IamRoleWeb");
    // No machine of the state: any that has a role.
    let all = "IamRoleHost, IamRoleOther, IamRoleWeb";
    assert_eq!(state(json!(["EC2"]), json!({"type": "FARGATE"})), all);
    assert_eq!(state(json!(["EC2"]), json!(null)), all);
}

/// A compute environment of another account, or one that may be, is not the one its jobs run on.
#[test]
fn a_batch_job_whose_environment_may_be_elsewhere_may_run_on_any_machine() {
    let state = |job: Value, environment: Value| {
        let out = import(vec![
            vec![
                role("web", TASKS),
                role("host", EC2),
                role_as("lent", B, "lent", EC2),
                profile_as("host", A, "host", "host"),
                profile_as("lent", B, "lent", "lent"),
                with(
                    res(
                        "aws_batch_job_definition.x",
                        json!({"name": "x", "region": R, "type": "container", "revision": 1,
                               "platform_capabilities": ["EC2"],
                               "container_properties": json!({"jobRoleArn": role_arn(A, "web")}).to_string(),
                               "arn": arn("batch", R, A, "job-definition/x:1")}),
                    ),
                    job,
                ),
                with(
                    res(
                        "aws_batch_compute_environment.e",
                        json!({"arn": arn("batch", R, B, "compute-environment/e"), "region": R,
                               "type": "MANAGED", "compute_resources": [{"type": "EC2",
                                   "instance_role": format!("arn:aws:iam::{B}:instance-profile/lent")}]}),
                    ),
                    environment,
                ),
            ],
            atk(json!([allow(json!("batch:SubmitJob"), "*")])),
        ]);
        (
            out.runs_as("BatchJobDefinitionX").to_string(),
            out.holds("IamRoleHost"),
        )
    };
    // Another account's is none of its own.
    let any = ("IamRoleHost, IamRoleWeb".to_string(), true);
    assert_eq!(state(json!({}), json!({})), any);
    // The state does not give the account of the definition.
    let (runs, held) = state(json!({"arn": null}), json!({}));
    assert_eq!(runs, "IamRoleHost, IamRoleLent, IamRoleWeb");
    assert!(held);
    // Nor that of the environment.
    let (_, held) = state(json!({}), json!({"arn": null}));
    assert!(held);
}

/// An activation has no ARN: in a state of two accounts one of them may be of the other.
#[test]
fn an_activation_that_may_be_of_another_account_settles_no_host() {
    let state = |accounts: &[&str]| {
        let mut parts = vec![
            role("web", TASKS),
            role("host", EC2),
            profile_as("host", A, "host", "host"),
            role("onprem", "ssm.amazonaws.com"),
            with(
                definition("web"),
                json!({"requires_compatibilities": ["EXTERNAL"]}),
            ),
            with(service(), json!({"launch_type": "EXTERNAL"})),
            res(
                "aws_ssm_activation.a",
                json!({"iam_role": "onprem", "region": R}),
            ),
        ];
        for a in accounts {
            parts.push(with(
                service_in("more", R, a),
                json!({"name": "more", "arn": arn("ecs", R, a, "service/shop/more")}),
            ));
        }
        import(vec![
            parts,
            atk(json!([allow(json!("ecs:ExecuteCommand"), "*")])),
        ])
    };
    assert_eq!(
        state(&[]).runs_as("EcsServiceApp"),
        "IamRoleOnprem, IamRoleWeb"
    );
    assert!(!state(&[]).holds("IamRoleHost"));
    let out = state(&[B]);
    assert!(
        out.holds("IamRoleHost") && out.holds("IamRoleOnprem"),
        "{}",
        out.out
    );
}

/// What may be of another account or Region settles nothing: the one that is meant may be outside the state.
#[test]
fn what_may_be_elsewhere_settles_no_host() {
    let own = with(service(), json!({"launch_type": null}));
    let runs = |own: &Value, more: Vec<Value>| {
        let base = vec![
            role("web", TASKS),
            role("host", EC2),
            profile_as("host", A, "host", "host"),
            definition("web"),
            own.clone(),
        ];
        let out = import(vec![base, more]);
        out.runs_as("EcsServiceApp").to_string()
    };
    let any = "IamRoleHost, IamRoleWeb";
    // The default strategy of a cluster of the name whose Region the state does not give.
    let mut shop = capacity().remove(1);
    shop["values"]["capacity_providers"] = json!(["FARGATE"]);
    shop["values"]["default_capacity_provider_strategy"] =
        json!([{"capacity_provider": "FARGATE"}]);
    assert_eq!(runs(&own, vec![shop.clone()]), "IamRoleWeb");
    let nowhere = with(shop.clone(), json!({"region": null}));
    assert_eq!(runs(&own, vec![nowhere]), any);
    // An account that the state shows by something else than ECS may have the cluster.
    let queue = res(
        "aws_sqs_queue.q",
        json!({"name": "q", "region": R, "arn": arn("sqs", R, B, "q"), "url": "https://sqs/q"}),
    );
    assert_eq!(runs(&own, vec![shop, queue.clone()]), any);
    // One account may have several activations.
    let external = with(service(), json!({"launch_type": "EXTERNAL"}));
    let activation = |label: &str| {
        res(
            &format!("aws_ssm_activation.{label}"),
            json!({"iam_role": "onprem", "region": R}),
        )
    };
    let more = vec![
        role("onprem", "ssm.amazonaws.com"),
        activation("a"),
        activation("b"),
    ];
    let onprem = "IamRoleHost, IamRoleOnprem, IamRoleWeb";
    assert_eq!(runs(&external, more.clone()), "IamRoleOnprem, IamRoleWeb");
    assert_eq!(runs(&external, [more, vec![queue]].concat()), onprem);
}

/// A group without its ARN has the name that a provider asks for, and may be another account's.
#[test]
fn a_group_without_its_arn_may_not_be_the_one_of_the_provider() {
    let runs = |group: Value| {
        let mut own = group_as("host", "1");
        own[2] = with(own[2].clone(), group);
        let on = json!({"launch_type": null, "capacity_provider_strategy": [{"capacity_provider": "cp"}]});
        let out = import(vec![
            vec![role("web", TASKS), role("host", EC2), role("other", EC2)],
            vec![profile_as("other", A, "other", "other")],
            vec![definition("web"), with(service(), on)],
            own,
            capacity(),
            atk(json!([allow(json!("ecs:RunTask"), "*")])),
        ]);
        assert!(out.holds("IamRoleHost"), "{}", out.out);
        out.runs_as("EcsServiceApp").to_string()
    };
    assert_eq!(runs(json!({})), "IamRoleHost, IamRoleWeb");
    assert_eq!(
        runs(json!({"arn": null})),
        "IamRoleHost, IamRoleOther, IamRoleWeb"
    );
}

/// A task set that may be of another account's service does not say what this one runs.
#[test]
fn a_task_set_that_may_be_elsewhere_leaves_the_service_open() {
    let runs = |set: Value| {
        let t = res(
            "aws_ecs_task_set.t",
            json!({"service": "web", "cluster": "shop", "launch_type": "FARGATE", "region": R,
                   "task_definition": arn("ecs", R, A, "task-definition/app:3"),
                   "arn": arn("ecs", R, A, "task-set/shop/web/ecs-svc/1")}),
        );
        let out = import(vec![vec![
            role("web", TASKS),
            role("admin", TASKS),
            definition("web"),
            with(
                service(),
                json!({"task_definition": null, "launch_type": null}),
            ),
            with(t, set),
        ]]);
        out.runs_as("EcsServiceApp").to_string()
    };
    assert_eq!(runs(json!({})), "IamRoleWeb");
    assert_eq!(runs(json!({"arn": null})), "IamRoleAdmin, IamRoleWeb");
    // The ARN of the service settles it.
    let by_arn = json!({"arn": null, "service": arn("ecs", R, A, "service/shop/web")});
    assert_eq!(runs(by_arn), "IamRoleWeb");
}

/// A cluster that lists the provider and may be another account's leaves room for one of its own.
#[test]
fn a_cluster_that_may_be_elsewhere_is_not_the_only_one_of_a_provider() {
    let holds = |more: Vec<Value>| {
        let on = arn("ecs", R, A, "service/own/*");
        let register = arn("ecs", R, A, "task-definition/*");
        import(vec![
            group_as("host", "1"),
            vec![role("host", EC2)],
            capacity(),
            more,
            atk(json!([
                allow(json!("ecs:UpdateService"), &on),
                allow(json!("ecs:RegisterTaskDefinition"), &register)
            ])),
        ])
        .holds("IamRoleHost")
    };
    assert!(!holds(vec![]));
    assert!(holds(vec![service_in("other", R, B)]));
}

/// A job is submitted by the name of its definition, with a revision or without.
#[test]
fn a_deny_of_a_job_covers_it_only_by_every_name() {
    let state = |on: Value| {
        let (r, _, service, ..) = kinds().remove(3);
        import(vec![
            vec![r, role("run", service)],
            atk(json!([allow(json!("batch:SubmitJob"), "*"),
                       {"Effect": "Deny", "Action": "batch:SubmitJob", "Resource": on}])),
        ])
    };
    let base = arn("batch", R, A, "job-definition/x");
    assert!(state(json!(format!("{base}:4"))).holds("IamRoleRun"));
    assert!(state(json!(base)).holds("IamRoleRun"));
    assert!(!state(json!([base, format!("{base}:*")])).holds("IamRoleRun"));
}

// ---- Decision 16 -------------------------------------------------------------------------------------------

/// A Deny takes a deed away only when it covers every action that gives it.
#[test]
fn a_deny_of_one_way_into_a_task_leaves_the_other() {
    let state = |denied: Value| {
        import(vec![
            vec![role("admin", TASKS), definition("admin"), service()],
            atk(json!([
                allow(json!(["ecs:ExecuteCommand", "ssm:StartSession"]), "*"),
                deny(denied, "*")
            ])),
        ])
    };
    let out = state(json!("ecs:ExecuteCommand"));
    assert!(out.holds("IamRoleAdmin"));
    out.noted(
        "aws_iam_role.atk (p)",
        "a Deny denies no write on aws_ecs_service.app: ssm:StartSession also give it",
    );
    let both = state(json!(["ecs:ExecuteCommand", "ssm:StartSession"]));
    assert!(!both.holds("IamRoleAdmin"));
}

/// The launch template is a way beside `iam:PassRole`.
#[test]
fn a_deny_of_the_pass_leaves_the_launch_template() {
    let state = |version: &str, denied: Value| {
        import(vec![
            vec![
                role("app", EC2),
                role("admin", EC2),
                profile_as("admin", A, "admin", "admin"),
            ],
            group_as("app", version),
            atk(json!([
                allow(json!(["iam:PassRole", "ec2:*"]), "*"),
                deny(denied, "*")
            ])),
        ])
    };
    // Whoever rewrites a trust may pass the role too.
    let pass = json!(["iam:PassRole", "iam:UpdateAssumeRolePolicy"]);
    let both = json!([
        "iam:PassRole",
        "iam:UpdateAssumeRolePolicy",
        "ec2:CreateLaunchTemplateVersion"
    ]);
    let out = state("$Latest", pass.clone());
    assert!(out.holds("IamRoleAdmin"), "{}", out.out);
    assert!(!state("$Latest", both.clone()).holds("IamRoleAdmin"));
    // With `$Default` the two actions go together, and a Deny of one closes it.
    assert!(!state("$Default", both).holds("IamRoleAdmin"));
    assert!(state("$Default", pass.clone()).holds("IamRoleAdmin"));
    assert!(!state("1", pass).holds("IamRoleAdmin"));
}

// ---- notes -------------------------------------------------------------------------------------------------

#[test]
fn a_role_outside_the_state_and_one_that_runs_nothing_are_notes() {
    let gone = role_arn(A, "gone");
    let mut project = kinds().remove(0).0;
    project["values"]["service_role"] = json!(gone);
    project["values"]["resource_access_role"] = json!(role_arn(A, "logs"));
    let out = import(vec![vec![project, role("logs", "codebuild.amazonaws.com")]]);
    assert_eq!(out.runs_as("CodebuildProjectX"), "");
    let on = "aws_codebuild_project.x";
    out.noted(on, &format!("it runs as {gone}, which is not in the state"));
    out.noted(on, "it names aws_iam_role.logs (resource_access_role) too");
}

#[test]
fn a_service_behind_a_target_group_asks_for_the_runs_as_of_a_member() {
    let group = arn("elasticloadbalancing", R, A, "targetgroup/web/1");
    let out = import(vec![vec![
        role("admin", TASKS),
        definition("admin"),
        with(
            service(),
            json!({"load_balancer": [{"target_group_arn": group, "container_name": "x"}]}),
        ),
        res(
            "aws_lb_target_group.web",
            json!({"id": group, "arn": group, "name": "web", "region": R, "port": 80,
                   "target_type": "ip"}),
        ),
    ]]);
    out.noted(
        "aws_ecs_service.app",
        "it serves aws_lb_target_group.web, and it is no member of that role: a member written by \
         hand needs the runsAs of this one, aws_iam_role.admin",
    );
}

#[test]
fn no_value_of_a_container_is_written() {
    let secret = json!([{"name": "app", "environment": [{"name": "PASSWORD", "value": "hunter2"}],
                         "secrets": [{"name": "K", "valueFrom": "arn:hunter3"}]}]);
    let job = json!({"jobRoleArn": role_arn(A, "admin"),
                     "environment": [{"name": "PASSWORD", "value": "hunter2"}]});
    let out = import(vec![vec![
        role("admin", TASKS),
        with(
            definition("admin"),
            json!({"container_definitions": secret.to_string()}),
        ),
        service(),
        res(
            "aws_batch_job_definition.x",
            json!({"name": "x", "container_properties": job.to_string()}),
        ),
    ]]);
    assert!(!out.out.contains("hunter"), "{}", out.out);
    let (_dir, path) = fixture(&out.out);
    let run = infracle(&["drift", &path, &out.state]);
    assert!(!run.stdout.contains("hunter"));
}

/// Decision 1: a hand-written `runsAs` stays, and `drift` says that it does not look at it.
#[test]
fn drift_does_not_compare_what_the_compute_runs_as() {
    let out = import(vec![vec![
        role("admin", TASKS),
        definition("admin"),
        service(),
    ]]);
    let narrowed = out.out.replace("runsAs: [IamRoleAdmin], ", "");
    assert_ne!(narrowed, out.out);
    // What a set may do is compared only in a model with a `cannot`.
    let checked = format!("{narrowed}\ncannot(IamRoleAdmin, \"write\", EcsServiceApp)\n");
    let (_dir, path) = fixture(&checked);
    let run = infracle(&["drift", &path, &out.state]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    let bounds = run.stdout.lines().next().unwrap();
    assert!(
        bounds.starts_with("bounds: ")
            && bounds
                .ends_with("the runsAs of a container, a group, a stack or a job is not compared"),
        "{bounds}"
    );
}
