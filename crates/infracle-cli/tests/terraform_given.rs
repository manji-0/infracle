//! What compute is given (docs/compute-roles.md, Decision 6 and Implemented (P51e)): who may read the
//! settings of a component, the secrets injected into it, and the values in plain text in an environment,
//! in user data or in arguments. `prototype/permissions/compute/given.py` checks the same over random states.

mod common;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";
const B: &str = "222222222222";
const R: &str = "ap-northeast-1";
const P: &str = "patterns-synthetic";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    values
        .as_object_mut()
        .unwrap()
        .entry("id")
        .or_insert(json!(name));
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name,
           "schema_version": 0, "values": values})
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

fn role_arn(name: &str) -> String {
    format!("arn:aws:iam::{A}:role/{name}")
}

fn document(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn role_in(account: &str, name: &str, service: &str) -> Value {
    let trust = json!([{"Effect": "Allow", "Action": "sts:AssumeRole",
                        "Principal": {"Service": service}}]);
    res(
        &format!("aws_iam_role.{name}"),
        json!({"name": name, "arn": format!("arn:aws:iam::{account}:role/{name}"),
               "assume_role_policy": document(trust)}),
    )
}

fn role(name: &str, service: &str) -> Value {
    role_in(A, name, service)
}

/// `aws_iam_role.atk` of `account` with the statements.
fn atk_in(account: &str, statements: Value) -> Vec<Value> {
    vec![
        role_in(account, "atk", "events.amazonaws.com"),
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
    /// Whether `set` may come to do `deed` on `target`.
    fn may(&self, set: &str, deed: &str, target: &str) -> bool {
        let check = format!("cannot({set}, \"{deed}\", {target})");
        let (_dir, path) = fixture(&format!("{}\n{check}\n", self.out));
        let run = infracle(&["verify", &path]);
        let front = format!("{check}: ");
        match run.stdout.lines().find_map(|l| l.strip_prefix(&front)) {
            Some("unmet") => true,
            Some("met") => false,
            _ => panic!("{check}: {}{}\n{}", run.stdout, run.stderr, self.out),
        }
    }

    fn is_followed(&self) {
        let (_dir, path) = fixture(&self.out);
        let run = infracle(&["drift", &path, &self.state]);
        assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    }
}

// ---- who may read the settings ----------------------------------------------------------------------

/// A kind of AWS: its resource, its declaration, and the actions that read it, each with what it is on.
type Kind = (Value, &'static str, Vec<(&'static str, String)>);

fn kinds() -> Vec<Kind> {
    let every = || "*".to_string();
    let instances = || {
        vec![
            ("ec2:DescribeInstanceAttribute", arn("ec2", "instance/*")),
            ("ec2:GetLaunchTemplateData", arn("ec2", "instance/*")),
        ]
    };
    let project = arn("codebuild", "project/x");
    let stack = arn("cloudformation", "stack/x/1");
    vec![
        (
            res(
                "aws_lambda_function.x",
                json!({"function_name": "x", "region": R, "arn": arn("lambda", "function:x"),
                       "role": role_arn("run"), "environment": []}),
            ),
            "LambdaFunctionX",
            vec![
                ("lambda:GetFunction", arn("lambda", "function:x")),
                (
                    "lambda:GetFunctionConfiguration",
                    arn("lambda", "function:x"),
                ),
                ("lambda:ListVersionsByFunction", arn("lambda", "function:x")),
                ("lambda:ListFunctions", every()),
            ],
        ),
        (
            res(
                "aws_ecs_task_definition.x",
                json!({"family": "x", "revision": 1, "region": R,
                       "arn": arn("ecs", "task-definition/x:1"), "container_definitions": "[]",
                       "requires_compatibilities": ["FARGATE"], "task_role_arn": role_arn("run")}),
            ),
            "EcsTaskDefinitionX",
            vec![("ecs:DescribeTaskDefinition", every())],
        ),
        (
            res(
                "aws_ecs_express_gateway_service.x",
                json!({"service_name": "x", "cluster": "c", "region": R,
                       "service_arn": arn("ecs", "service/c/x"), "task_role_arn": role_arn("run"),
                       "primary_container": [{"environment": [], "secret": []}]}),
            ),
            "EcsExpressGatewayServiceX",
            vec![
                ("ecs:DescribeTaskDefinition", every()),
                (
                    "ecs:DescribeExpressGatewayService",
                    arn("ecs", "service/c/x"),
                ),
            ],
        ),
        (
            res(
                "aws_autoscaling_group.x",
                json!({"name": "x", "min_size": 1, "region": R, "launch_configuration": "lc",
                       "arn": arn("autoscaling", "autoScalingGroup:1:autoScalingGroupName/x")}),
            ),
            "AutoscalingGroupX",
            [
                vec![("autoscaling:DescribeLaunchConfigurations", every())],
                instances(),
            ]
            .concat(),
        ),
        (
            res(
                "aws_codebuild_project.x",
                json!({"name": "x", "region": R, "service_role": role_arn("run"), "arn": project}),
            ),
            "CodebuildProjectX",
            [
                "codebuild:BatchGetProjects",
                "codebuild:BatchGetBuilds",
                "codebuild:BatchGetBuildBatches",
                "codebuild:BatchGetSandboxes",
            ]
            .map(|a| (a, project.clone()))
            .to_vec(),
        ),
        (
            res(
                "aws_cloudformation_stack.x",
                json!({"name": "x", "id": stack, "iam_role_arn": role_arn("run")}),
            ),
            "CloudformationStackX",
            [
                "cloudformation:DescribeStacks",
                "cloudformation:GetTemplate",
                "cloudformation:GetTemplateSummary",
                "cloudformation:DescribeChangeSet",
            ]
            .map(|a| (a, stack.clone()))
            .to_vec(),
        ),
        (
            res(
                "aws_glue_job.x",
                json!({"name": "x", "region": R, "role_arn": role_arn("run"), "arn": arn("glue", "job/x")}),
            ),
            "GlueJobX",
            vec![
                ("glue:GetJob", arn("glue", "job/x")),
                ("glue:BatchGetJobs", arn("glue", "job/x")),
                ("glue:GetJobs", every()),
            ],
        ),
        (
            res(
                "aws_batch_job_definition.x",
                json!({"name": "x", "region": R, "type": "container", "revision": 4,
                       "platform_capabilities": ["FARGATE"], "container_properties": "{}",
                       "arn": arn("batch", "job-definition/x:4")}),
            ),
            "BatchJobDefinitionX",
            vec![
                ("batch:DescribeJobDefinitions", every()),
                ("batch:DescribeJobs", every()),
            ],
        ),
        (
            res(
                "aws_sfn_state_machine.x",
                json!({"name": "x", "region": R, "role_arn": role_arn("run"),
                       "arn": arn("states", "stateMachine:x")}),
            ),
            "SfnStateMachineX",
            vec![
                (
                    "states:DescribeStateMachine",
                    arn("states", "stateMachine:x"),
                ),
                (
                    "states:DescribeStateMachineForExecution",
                    arn("states", "execution:x:*"),
                ),
            ],
        ),
        (
            res(
                "aws_eks_node_group.x",
                json!({"cluster_name": "c", "node_group_name": "x", "region": R,
                       "node_role_arn": role_arn("run"), "arn": arn("eks", "nodegroup/c/x/1")}),
            ),
            "EksNodeGroupX",
            [
                vec![("ec2:DescribeLaunchTemplateVersions", every())],
                instances(),
            ]
            .concat(),
        ),
    ]
}

#[test]
fn whoever_may_describe_a_kind_reads_it_and_a_deny_closes_it_only_with_every_call() {
    for (r, name, reads) in kinds() {
        let of = |statements: Value| {
            import(vec![
                vec![r.clone(), role("run", "x.amazonaws.com")],
                atk(statements),
            ])
            .may("IamRoleAtk", "read", name)
        };
        let all: Vec<&str> = reads.iter().map(|(a, _)| *a).collect();
        for (action, on) in &reads {
            assert!(of(json!([allow(json!(action), on)])), "{action} {name}");
            // One of another resource is none of this.
            let other = on.replace("/x", "/y").replace(":x", ":y");
            let other = other.replace("instance/*", "volume/*");
            if on != "*" {
                assert!(
                    !of(json!([allow(json!(action), &other)])),
                    "{action} {other}"
                );
            } else {
                // An action with no resource type is named on "*" alone.
                let named = arn(action.split(':').next().unwrap(), "*");
                assert!(
                    !of(json!([allow(json!(action), &named)])),
                    "{action} {named}"
                );
                let left = json!([allow(json!(all), "*"), deny(json!(all), &named)]);
                assert!(of(left), "{action}: a Deny on an ARN");
            }
            let others: Vec<&&str> = all.iter().filter(|a| *a != action).collect();
            let shut = json!([allow(json!(all), "*"), deny(json!(others), "*")]);
            assert!(of(shut), "{action}: a Deny that leaves it");
        }
        let shut = json!([allow(json!(all), "*"), deny(json!(all), "*")]);
        assert!(!of(shut), "{name}: a Deny of every call");
    }
}

#[test]
fn a_group_is_read_by_the_way_it_launches() {
    let of = |launch: Value, action: &str| {
        let group = res(
            "aws_autoscaling_group.x",
            json!({"name": "x", "min_size": 1, "region": R,
                   "arn": arn("autoscaling", "autoScalingGroup:1:autoScalingGroupName/x")}),
        );
        import(vec![
            vec![with(group, launch)],
            atk(json!([allow(json!(action), "*")])),
        ])
        .may("IamRoleAtk", "read", "AutoscalingGroupX")
    };
    let template = "ec2:DescribeLaunchTemplateVersions";
    let configuration = "autoscaling:DescribeLaunchConfigurations";
    let by_template = json!({"launch_template": [{"id": "lt-1", "version": "$Latest"}]});
    let by_configuration = json!({"launch_configuration": "lc"});
    assert!(of(by_template.clone(), template));
    assert!(!of(by_template, configuration));
    assert!(of(by_configuration.clone(), configuration));
    assert!(!of(by_configuration, template));
    // A state that says neither leaves both open.
    assert!(of(json!({}), template) && of(json!({}), configuration));
}

/// A function and a build project have a resource policy that may let another account read them.
#[test]
fn another_account_reads_by_name_what_a_resource_policy_may_share() {
    let of = |index: usize, action: &str| {
        let (r, name, reads) = kinds().remove(index);
        let on = &reads.iter().find(|(a, _)| *a == action).unwrap().1;
        import(vec![
            vec![r, role("run", "x.amazonaws.com")],
            atk_in(B, json!([allow(json!(action), on)])),
        ])
        .may("IamRoleAtk", "read", name)
    };
    assert!(of(0, "lambda:GetFunctionConfiguration"));
    assert!(of(0, "lambda:ListVersionsByFunction"));
    assert!(of(4, "codebuild:BatchGetProjects"));
    assert!(!of(0, "lambda:ListFunctions"));
    assert!(!of(1, "ecs:DescribeTaskDefinition"));
    assert!(!of(6, "glue:GetJob"));
}

// ---- Google Cloud -----------------------------------------------------------------------------------

fn holds(permissions: &[&str]) -> Vec<Value> {
    let role = format!("projects/{P}/roles/atk");
    vec![
        res(
            "google_service_account.atk",
            json!({"account_id": "atk", "project": P,
                   "email": format!("atk@{P}.iam.gserviceaccount.com")}),
        ),
        res(
            "google_project_iam_custom_role.atk",
            json!({"id": role, "name": role, "role_id": "atk", "project": P, "permissions": permissions}),
        ),
        res(
            "google_project_iam_member.atk",
            json!({"project": P, "role": role,
                   "member": format!("serviceAccount:atk@{P}.iam.gserviceaccount.com")}),
        ),
    ]
}

/// Each kind of Google Cloud: its resource, its declaration and the permissions that read it.
fn google_kinds() -> Vec<(Value, &'static str, Vec<&'static str>)> {
    let place = "asia-northeast1";
    let service = [
        "run.services.get",
        "run.services.list",
        "run.revisions.get",
        "run.revisions.list",
    ];
    let of = |more: Value| {
        with(
            res("x.x", json!({"project": P, "name": "x", "location": place})),
            more,
        )["values"]
            .clone()
    };
    vec![
        (
            res(
                "google_cloud_run_v2_service.x",
                of(json!({"template": [{}]})),
            ),
            "CloudRunV2ServiceX",
            service.to_vec(),
        ),
        (
            res(
                "google_cloudfunctions2_function.x",
                of(json!({"service_config": [{}]})),
            ),
            "Cloudfunctions2FunctionX",
            [
                &service[..],
                &[
                    "cloudfunctions.functions.get",
                    "cloudfunctions.functions.list",
                ],
            ]
            .concat(),
        ),
        (
            res("google_cloud_run_v2_job.x", of(json!({"template": [{}]}))),
            "CloudRunV2JobX",
            vec![
                "run.jobs.get",
                "run.jobs.list",
                "run.executions.get",
                "run.executions.list",
                "run.tasks.get",
                "run.tasks.list",
            ],
        ),
        (
            res(
                "google_compute_instance.x",
                of(json!({"zone": "asia-northeast1-a", "network_interface": []})),
            ),
            "InstanceX",
            vec!["compute.instances.get", "compute.instances.list"],
        ),
        (
            res(
                "google_compute_region_instance_group_manager.x",
                of(json!({"region": place, "version": [{"instance_template": "t"}]})),
            ),
            "RegionInstanceGroupManagerX",
            vec![
                "compute.instances.get",
                "compute.instances.list",
                "compute.instanceTemplates.get",
                "compute.instanceTemplates.list",
            ],
        ),
        (
            res(
                "google_composer_environment.x",
                of(json!({"region": place, "config": [{}]})),
            ),
            "ComposerEnvironmentX",
            vec!["composer.environments.get", "composer.environments.list"],
        ),
        (
            res("google_container_cluster.x", of(json!({"node_config": []}))),
            "ContainerClusterX",
            vec![
                "container.secrets.get",
                "container.secrets.list",
                "container.validatingWebhookConfigurations.create",
                "container.validatingWebhookConfigurations.update",
            ],
        ),
    ]
}

#[test]
fn whoever_may_get_a_kind_of_google_reads_it_and_a_deny_closes_it_only_with_every_permission() {
    for (r, name, reads) in google_kinds() {
        let of = |held: &[&str], denied: &[&str]| {
            let mut parts = vec![vec![r.clone()], holds(held)];
            if !denied.is_empty() {
                let denied: Vec<String> = denied
                    .iter()
                    .map(|p| p.replacen('.', ".googleapis.com/", 1))
                    .collect();
                parts.push(vec![res(
                    "google_iam_deny_policy.d",
                    json!({"parent": format!("cloudresourcemanager.googleapis.com%2Fprojects%2F{P}"),
                           "name": "d", "rules": [{"deny_rule": [{
                               "denied_principals": ["principalSet://goog/public:all"],
                               "denied_permissions": denied}]}]}),
                )]);
            }
            import(parts).may("ServiceAccountAtk", "read", name)
        };
        for p in &reads {
            assert!(of(&[p], &[]), "{p} {name}");
            let others: Vec<&str> = reads.iter().copied().filter(|x| x != p).collect();
            if !others.is_empty() {
                assert!(of(&reads, &others), "{p}: a deny that leaves it on {name}");
            }
        }
        assert!(!of(&["resourcemanager.projects.get"], &[]), "{name}");
        // No deny policy can name a permission on what is in a cluster.
        let named = name != "ContainerClusterX";
        assert_eq!(
            !of(&reads, &reads),
            named,
            "{name}: a deny of every permission"
        );
    }
}

/// A list is a call on the project: a grant on one service does not give it.
#[test]
fn a_grant_on_a_service_gives_the_get_and_not_the_list() {
    let of = |permission: &str| {
        let (r, name, _) = google_kinds().remove(0);
        let mut parts = holds(&[permission]);
        parts.pop();
        parts.push(res(
            "google_cloud_run_v2_service_iam_member.atk",
            json!({"project": P, "location": "asia-northeast1", "name": "x",
                   "role": format!("projects/{P}/roles/atk"),
                   "member": format!("serviceAccount:atk@{P}.iam.gserviceaccount.com")}),
        ));
        import(vec![vec![r], parts]).may("ServiceAccountAtk", "read", name)
    };
    assert!(of("run.services.get"));
    assert!(!of("run.services.list"));
}

#[test]
fn drift_finds_nothing_after_an_import() {
    let all = kinds().into_iter().map(|(r, ..)| r);
    let google = google_kinds().into_iter().map(|(r, ..)| r);
    import(vec![
        all.chain(google).collect(),
        atk(json!([allow(json!("*"), "*")])),
        holds(&["run.services.get"]),
    ])
    .is_followed();
}
