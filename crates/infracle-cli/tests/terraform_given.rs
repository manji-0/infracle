//! What compute is given (docs/compute-roles.md, Decision 6 and Implemented (P51e)): who may read the
//! settings of a component, the secrets injected into it, and the values in plain text in an environment,
//! in user data or in arguments. `prototype/permissions/compute/given.py` checks the same over random states.

mod common;
use common::unmarked::unmarked;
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
    /// Without the marks, and with them.
    out: String,
    marked: String,
}

/// The containers in `v` with each attribute that a provider writes for them, those left out as empty.
fn whole(v: &mut Value) {
    match v {
        Value::Array(l) => l.iter_mut().for_each(whole),
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let is_container =
                    ["containers", "container", "primary_container"].contains(&k.as_str());
                for c in v
                    .as_array_mut()
                    .into_iter()
                    .flatten()
                    .filter(|_| is_container)
                {
                    let c = c.as_object_mut().unwrap();
                    for name in ["env", "environment", "secret", "args", "command"] {
                        c.entry(name).or_insert(json!([]));
                    }
                }
                whole(v);
            }
            if map.contains_key("containers") {
                map.entry("volumes").or_insert(json!([]));
                map.entry("init_containers").or_insert(json!([]));
            }
        }
        _ => {}
    }
}

fn import(mut parts: Vec<Vec<Value>>) -> Import {
    for r in parts.iter_mut().flatten() {
        whole(&mut r["values"]);
    }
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
        out: unmarked(&path, &run.stdout),
        marked: run.stdout,
        state: path,
    }
}

impl Import {
    /// Whether `set` may come to hold the set `other`.
    fn holds(&self, set: &str, other: &str) -> bool {
        self.may(set, "hold", other)
    }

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

    /// What `drift` says of the import whose line of `name` has other sets in `field`.
    fn drift(&self, name: &str, fields: &[(&str, &str)]) -> Run {
        let front = format!("const {name}: ");
        let line = self.out.lines().find(|l| l.starts_with(&front)).unwrap();
        let mut other = line.to_string();
        for (field, sets) in fields {
            let at = other.find(&format!("{field}: [")).unwrap() + field.len() + 3;
            let end = at + other[at..].find(']').unwrap();
            other.replace_range(at..end, sets);
        }
        let text = self.out.replace(line, &other);
        let check = format!("cannot(IamRoleAtk, \"read\", {DB})");
        let (_dir, path) = fixture(&format!("{text}\n{check}\n"));
        infracle(&["drift", &path, &self.state])
    }

    fn is_followed(&self) {
        for text in [&self.out, &self.marked] {
            let (_dir, path) = fixture(text);
            let run = infracle(&["drift", &path, &self.state]);
            assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
        }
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
                "codebuild:PutResourcePolicy",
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
                of(json!({"template": [{}], "build_config": []})),
            ),
            "CloudRunV2ServiceX",
            service.to_vec(),
        ),
        (
            res(
                "google_cloudfunctions2_function.x",
                of(
                    json!({"service_config": [{"secret_environment_variables": [], "secret_volumes": []}], "build_config": []}),
                ),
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
                of(
                    json!({"zone": "asia-northeast1-a", "network_interface": [], "metadata_startup_script": null}),
                ),
            ),
            "InstanceX",
            vec!["compute.instances.get", "compute.instances.list"],
        ),
        (
            res(
                "google_compute_region_instance_group_manager.x",
                of(
                    json!({"region": place, "version": [{"instance_template": LINK}],
                    "all_instances_config": []}),
                ),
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
            res(
                "google_container_cluster.x",
                of(json!({"node_config": [], "node_pool": []})),
            ),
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

// ---- the injected secrets -----------------------------------------------------------------------------

fn secret_in(account: &str, name: &str) -> Value {
    let arn = format!("arn:aws:secretsmanager:{R}:{account}:secret:{name}-AbCdEf");
    res(
        &format!("aws_secretsmanager_secret.{name}"),
        json!({"name": name, "arn": arn, "region": R, "id": arn}),
    )
}

fn secret_arn(name: &str) -> String {
    arn("secretsmanager", &format!("secret:{name}-AbCdEf"))
}

fn task(definition: Value) -> Value {
    res(
        "aws_ecs_task_definition.x",
        json!({"family": "x", "revision": 1, "region": R, "arn": arn("ecs", "task-definition/x:1"),
               "container_definitions": json!([definition]).to_string(),
               "requires_compatibilities": ["FARGATE"], "task_role_arn": role_arn("run"),
               "proxy_configuration": [], "volume": []}),
    )
}

/// A caller that gets into any task.
fn inside() -> Vec<Value> {
    atk(json!([allow(json!("ecs:ExecuteCommand"), "*")]))
}

/// A caller that may describe a task definition.
fn viewer() -> Vec<Value> {
    atk(json!([allow(json!("ecs:DescribeTaskDefinition"), "*")]))
}

fn run() -> Value {
    role("run", "ecs-tasks.amazonaws.com")
}

const SECRET: &str = "SecretsmanagerSecretDb";

#[test]
fn a_secret_is_found_by_each_form_of_its_name() {
    let own = secret_arn("db");
    let short = own.strip_suffix("-AbCdEf").unwrap();
    let of = |from: &str| {
        let t = task(json!({"name": "c", "secrets": [{"name": "DB", "valueFrom": from}]}));
        import(vec![vec![t, run(), secret_in(A, "db")], inside()])
    };
    for from in [
        own.clone(),
        short.to_string(),
        format!("{own}:password::"),
        format!("{own}:password:AWSCURRENT:"),
        format!("{own}:::11111111-2222-3333-4444-555555555555"),
        "/aws/reference/secretsmanager/db".to_string(),
    ] {
        let out = of(&from);
        assert!(out.may("IamRoleAtk", "read", SECRET), "{from}");
        assert!(!out.may("IamRoleRun", "read", SECRET), "{from}");
    }
    for from in [
        secret_arn("other"),
        own.replace(A, B),
        own.replace(R, "eu-west-1"),
        "db".to_string(),
    ] {
        let out = of(&from);
        assert!(!out.may("IamRoleAtk", "read", SECRET), "{from}");
        assert!(out.out.contains(&from), "a note names {from}: {}", out.out);
    }
}

/// The secret is in the container: nothing on the caller, the secret or its key takes it out again.
#[test]
fn no_deny_takes_an_injected_secret_from_who_is_inside() {
    let key = |account: &str| format!("arn:aws:kms:{R}:{account}:key/k");
    for account in [A, B] {
        let arn = secret_arn("db").replace(A, account);
        let t = task(json!({"name": "c", "secrets": [{"name": "DB", "valueFrom": arn}]}));
        let everyone = |effect: &str| json!([{"Effect": effect, "Action": "*", "Resource": "*", "Principal": "*"}]);
        let root = json!([{"Effect": "Allow", "Action": "kms:*", "Resource": "*",
                           "Principal": {"AWS": format!("arn:aws:iam::{account}:role/other")}}]);
        let keyed = with(
            secret_in(account, "db"),
            json!({"kms_key_id": key(account)}),
        );
        let base = vec![t, run(), keyed];
        let kms = res(
            "aws_kms_key.k",
            json!({"arn": key(account), "key_id": "k", "region": R, "policy": document(root)}),
        );
        let policy = res(
            "aws_secretsmanager_secret_policy.db",
            json!({"secret_arn": arn, "policy": document(everyone("Deny"))}),
        );
        let boundary = {
            let mut a = inside();
            a[0]["values"]["permissions_boundary"] = json!(format!("arn:aws:iam::{A}:policy/b"));
            a.push(res(
                "aws_iam_policy.b",
                json!({"name": "b", "arn": format!("arn:aws:iam::{A}:policy/b"),
                       "policy": document(json!([allow(json!("ecs:*"), "*")]))}),
            ));
            a
        };
        let denied = atk(json!([
            allow(json!("ecs:ExecuteCommand"), "*"),
            deny(json!(["secretsmanager:*", "kms:*"]), "*")
        ]));
        let organization = vec![
            res(
                "aws_organizations_organization.o",
                json!({"id": "o-1", "master_account_id": "999999999999",
                       "arn": "arn:aws:organizations::999999999999:organization/o-1",
                       "roots": [{"id": "r-1", "arn": "x", "name": "Root", "policy_types": []}],
                       "accounts": [], "non_master_accounts": []}),
            ),
            res(
                "aws_organizations_policy.p",
                json!({"id": "p-1", "type": "SERVICE_CONTROL_POLICY", "name": "p",
                       "content": document(json!([deny(json!(["secretsmanager:*", "kms:*"]), "*")]))}),
            ),
            res(
                "aws_organizations_policy_attachment.p",
                json!({"policy_id": "p-1", "target_id": "r-1"}),
            ),
        ];
        for (what, more, caller) in [
            ("nothing", vec![], inside()),
            ("the policy of the secret", vec![policy], inside()),
            ("the policy of the key", vec![kms], inside()),
            ("a boundary", vec![], boundary),
            ("a Deny", vec![], denied),
            ("an SCP", organization, inside()),
        ] {
            let out = import(vec![base.clone(), more, caller]);
            assert!(
                out.may("IamRoleAtk", "read", SECRET),
                "{account}: {what}\n{}",
                out.out
            );
            out.is_followed();
        }
    }
}

/// A Deny on everyone still binds whoever is not in the container.
#[test]
fn a_deny_on_everyone_binds_every_other_set() {
    let arn = secret_arn("db");
    let t = task(json!({"name": "c", "secrets": [{"name": "DB", "valueFrom": arn}]}));
    let statement = json!([{"Effect": "Deny", "Action": "secretsmanager:GetSecretValue",
                            "Resource": "*", "Principal": "*"}]);
    let policy = res(
        "aws_secretsmanager_secret_policy.db",
        json!({"secret_arn": arn, "policy": document(statement)}),
    );
    let reader = atk(json!([allow(json!("secretsmanager:GetSecretValue"), "*")]));
    let out = import(vec![vec![t, run(), secret_in(A, "db"), policy], reader]);
    assert!(!out.may("IamRoleAtk", "read", SECRET), "{}", out.out);
}

#[test]
fn each_place_that_injects_a_secret_gives_it_to_who_is_inside() {
    let own = secret_arn("db");
    let named = json!([{"name": "DB", "valueFrom": own}]);
    let batch = |key: &str, value: Value| {
        res(
            "aws_batch_job_definition.x",
            json!({"name": "x", "region": R, "type": "container", "revision": 1,
                   "platform_capabilities": ["FARGATE"], key: value.to_string(), "parameters": {},
                   "arn": arn("batch", "job-definition/x:1")}),
        )
    };
    let build = |more: Value| {
        with(
            res(
                "aws_codebuild_project.x",
                json!({"name": "x", "region": R, "service_role": role_arn("run"),
                       "arn": arn("codebuild", "project/x"), "environment": [{"environment_variable": []}],
                       "source": [{"type": "NO_SOURCE", "buildspec": "a: 1\nb: 2"}], "secondary_sources": []}),
            ),
            more,
        )
    };
    let variable = |value: &str| {
        json!({"environment": [{"environment_variable": [
            {"name": "DB", "value": value, "type": "SECRETS_MANAGER"}]}]})
    };
    let yaml = "version: 0.2\nenv:\n  secrets-manager:\n    DB: db:password\nphases: {}\n";
    let json_spec = json!({"env": {"secrets-manager": {"DB": "db"}}}).to_string();
    let express = res(
        "aws_ecs_express_gateway_service.x",
        json!({"service_name": "x", "cluster": "c", "region": R, "service_arn": arn("ecs", "service/c/x"),
               "task_role_arn": role_arn("run"),
               "primary_container": [{"environment": [], "secret": [{"name": "DB", "value_from": own}]}]}),
    );
    let containers = json!({"containers": [{"name": "c", "secrets": named}]});
    let nodes = json!({"nodeRangeProperties": [{"container": {"secrets": named}}]});
    let places = vec![
        task(json!({"name": "c", "secrets": named})),
        task(json!({"name": "c", "logConfiguration": {"secretOptions": named}})),
        express,
        batch("container_properties", json!({"secrets": named})),
        batch("ecs_properties", json!({"taskProperties": [containers]})),
        batch("node_properties", nodes),
        build(variable(&own)),
        build(variable("db:password:AWSCURRENT")),
        build(json!({"source": [{"type": "S3", "buildspec": yaml}]})),
        build(json!({"secondary_sources": [{"type": "S3", "buildspec": json_spec}]})),
    ];
    for r in places {
        let ty = r["type"].as_str().unwrap().to_string();
        let caller = atk(json!([allow(
            json!([
                "ecs:ExecuteCommand",
                "ecs:Update*",
                "batch:SubmitJob",
                "codebuild:StartBuild"
            ]),
            "*"
        )]));
        let out = import(vec![vec![r, run(), secret_in(A, "db")], caller]);
        assert!(out.may("IamRoleAtk", "read", SECRET), "{ty}\n{}", out.out);
        out.is_followed();
    }
}

/// What the state does not show of a container may be a secret of it too.
#[test]
fn containers_that_cannot_be_read_may_be_given_each_secret() {
    for text in [json!("{not json"), json!(null), json!("")] {
        let mut t = task(json!({}));
        t["values"]["container_definitions"] = text.clone();
        let out = import(vec![
            vec![t, run(), secret_in(A, "db"), secret_in(B, "far")],
            inside(),
        ]);
        assert!(out.may("IamRoleAtk", "read", SECRET), "{text}");
        assert!(
            !out.may("IamRoleAtk", "read", "SecretsmanagerSecretFar"),
            "{text}"
        );
        assert!(out
            .out
            .contains("the state does not show every secret it is given"));
    }
}

fn google_secret(name: &str, project: &str) -> Value {
    res(
        &format!("google_secret_manager_secret.{name}"),
        json!({"secret_id": name, "project": project, "id": format!("projects/{project}/secrets/{name}"),
               "name": format!("projects/123456789012/secrets/{name}")}),
    )
}

#[test]
fn a_secret_of_google_is_found_by_each_form_of_its_name() {
    let (service, name, _) = google_kinds().remove(0);
    let writer = || {
        [
            holds(&["run.services.update", "iam.serviceAccounts.actAs"]),
            vec![res(
                "google_project.p",
                json!({"project_id": P, "number": "123456789012"}),
            )],
        ]
        .concat()
    };
    let of = |template: Value| {
        let own = with(service.clone(), json!({"template": [template]}));
        import(vec![vec![own, google_secret("db", P)], writer()])
    };
    let variable = |secret: &str| {
        json!({"containers": [{"env": [{"name": "DB", "value": null, "value_source": [
            {"secret_key_ref": [{"secret": secret, "version": "latest"}]}]}]}]})
    };
    let full = format!("projects/{P}/secrets/db");
    for (secret, is) in [
        ("db", true),
        (full.as_str(), true),
        ("projects/123456789012/secrets/db", true),
        ("other", false),
        ("projects/elsewhere/secrets/db", false),
    ] {
        let volume =
            json!({"containers": [], "volumes": [{"name": "v", "secret": [{"secret": secret}]}]});
        for template in [variable(secret), volume] {
            let out = of(template);
            let may = out.may("ServiceAccountAtk", "read", "SecretManagerSecretDb");
            assert_eq!(may, is, "{secret} on {name}\n{}", out.out);
            assert_eq!(
                !out.out.contains("is not in the state; what that holds"),
                is,
                "{secret}"
            );
        }
    }
}

// ---- the values in plain text ----------------------------------------------------------------------------

const PASSWORD: &str = "planted-pass-0123";
const KEY_ID: &str = "AKIAPLANTED000000001";
const KEY: &str = "plantedKeyPlantedKeyPlantedKeyPlanted0/+";

fn database(password: Value) -> Value {
    res(
        "aws_db_instance.db",
        json!({"identifier": "db", "arn": arn("rds", "db:db"), "region": R, "engine": "mysql",
               "address": "db.abc.ap-northeast-1.rds.amazonaws.com", "password": password, "multi_az": false,
               "availability_zone": "ap-northeast-1a", "instance_class": "db.t3.micro",
               "allocated_storage": 20, "db_subnet_group_name": null}),
    )
}

/// The database, and a user of IAM with an access key.
fn logins() -> Vec<Value> {
    vec![
        database(json!(PASSWORD)),
        res(
            "aws_iam_user.ops",
            json!({"name": "ops", "arn": format!("arn:aws:iam::{A}:user/ops")}),
        ),
        res(
            "aws_iam_access_key.ops",
            json!({"id": KEY_ID, "user": "ops", "secret": KEY}),
        ),
    ]
}

fn coded(text: &str) -> String {
    const SIGNS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in text.as_bytes().chunks(3) {
        let n = c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
        for i in 0..4 {
            out.push(match i <= c.len() {
                true => SIGNS[(n >> (18 - 6 * i) & 63) as usize] as char,
                false => '=',
            });
        }
    }
    out
}

const DB: &str = "DbInstanceDb";
const OPS: &str = "IamUserOps";

#[test]
fn a_login_in_plain_text_is_held_by_who_is_inside_and_by_who_may_describe_it() {
    let url = format!("mysql://app:{PASSWORD}@db.abc.ap-northeast-1.rds.amazonaws.com/x");
    let holds: Vec<(&str, Value, &str)> = vec![
        ("a password", json!([{"name": "X", "value": PASSWORD}]), DB),
        ("in a URL", json!([{"name": "X", "value": url}]), DB),
        (
            "in JSON",
            json!([{"name": "X", "value": json!({"p": PASSWORD}).to_string()}]),
            DB,
        ),
        (
            "in Base64",
            json!([{"name": "X", "value": coded(PASSWORD)}]),
            DB,
        ),
        (
            "the first of two",
            json!([{"name": "X", "value": PASSWORD}, {"name": "X", "value": "y"}]),
            DB,
        ),
        (
            "a key",
            json!([{"name": "I", "value": KEY_ID}, {"name": "S", "value": KEY}]),
            OPS,
        ),
        ("a key alone", json!([{"name": "S", "value": KEY}]), OPS),
    ];
    for (what, environment, login) in holds {
        let t = task(json!({"name": "c", "environment": environment}));
        for caller in [inside(), viewer()] {
            let out = import(vec![vec![t.clone(), run()], logins(), caller]);
            match login {
                DB => assert!(out.may("IamRoleAtk", "read", DB), "{what}\n{}", out.out),
                _ => assert!(out.holds("IamRoleAtk", OPS), "{what}\n{}", out.out),
            }
            for secret in [PASSWORD, KEY] {
                assert!(!out.out.contains(secret), "{what}");
            }
            out.is_followed();
        }
    }
}

/// A host, a name or the id of a key is no credential: it stands beside an injected one.
#[test]
fn what_matches_no_credential_gives_nothing() {
    let address = "db.abc.ap-northeast-1.rds.amazonaws.com";
    let nothing: Vec<(&str, Value)> = vec![
        (
            "an address",
            json!([{"name": "DB_HOST", "value": address}, {"name": "MODE", "value": "production"}]),
        ),
        (
            "an id",
            json!([{"name": "AWS_ACCESS_KEY_ID", "value": KEY_ID}]),
        ),
        (
            "another password",
            json!([{"name": "PASSWORD", "value": "something-else-9"}]),
        ),
        ("an empty one", json!([{"name": "PASSWORD", "value": ""}])),
        ("none", json!([])),
    ];
    for (what, environment) in nothing {
        let t = task(json!({"name": "c", "environment": environment}));
        for caller in [inside(), viewer()] {
            let out = import(vec![vec![t.clone(), run()], logins(), caller]);
            assert!(!out.may("IamRoleAtk", "read", DB), "{what}\n{}", out.out);
            assert!(!out.holds("IamRoleAtk", OPS), "{what}\n{}", out.out);
        }
    }
    // Beside the address, another password may be one of a user that is in no state. No name of a variable
    // decides, so a note says it, and a URL that has both is the only proof.
    for name in ["DB_PASSWORD", "X"] {
        let t = task(json!({"name": "c", "environment": [
            {"name": "DB_HOST", "value": address}, {"name": name, "value": "something-else-9"}]}));
        let out = import(vec![vec![t, run()], logins(), viewer()]);
        assert!(!out.may("IamRoleAtk", "read", DB), "{}", out.out);
        assert!(
            out.out
                .contains("and no password of it that the state gives"),
            "{}",
            out.out
        );
        let url = format!("postgres://app:something-else-9@{address}/x");
        let t = task(json!({"name": "c", "environment": [{"name": name, "value": url}]}));
        let out = import(vec![vec![t, run()], logins(), viewer()]);
        assert!(out.may("IamRoleAtk", "read", DB), "{}", out.out);
    }
}

/// The state may not hold the password of a database. Beside its address any text may be it.
#[test]
fn a_password_that_the_state_does_not_give_may_be_beside_the_address() {
    let address = "db.abc.ap-northeast-1.rds.amazonaws.com";
    let of = |environment: Value| {
        let t = task(json!({"name": "c", "environment": environment}));
        let db = vec![database(json!(null))];
        import(vec![vec![t, run()], db, viewer()])
    };
    for name in ["DB_PASSWORD", "HOST", "port"] {
        let host = json!({"name": "A", "value": address});
        let beside = of(json!([host, {"name": name, "value": "something-else-9"}]));
        assert!(
            beside.may("IamRoleAtk", "read", DB),
            "{name}\n{}",
            beside.out
        );
        let alone = of(json!([{"name": name, "value": "something-else-9"}]));
        assert!(
            !alone.may("IamRoleAtk", "read", DB),
            "{name}\n{}",
            alone.out
        );
        assert!(
            alone
                .out
                .contains("so what it is given cannot be compared with it"),
            "{name}"
        );
        let line = format!("mysql -h {address} -psomething-else-9");
        assert!(of(json!([{"name": name, "value": line}])).may("IamRoleAtk", "read", DB));
        let host = of(json!([{"name": name, "value": address}]));
        assert!(!host.may("IamRoleAtk", "read", DB), "{name}\n{}", host.out);
    }
}

/// A value of the environment that the state withholds may be any login whose place it does not show.
#[test]
fn a_value_that_cannot_be_read_never_gives_nothing() {
    let unread: Vec<(&str, Value)> = vec![
        ("no value", json!([{"environment": [{"name": "X"}]}])),
        (
            "a null",
            json!([{"environment": [{"name": "X", "value": null}]}]),
        ),
        (
            "a mask",
            json!([{"environment": [{"name": "X", "value": "****"}]}]),
        ),
        ("a null entry", json!([{"environment": [null]}])),
        (
            "a compressed text",
            json!([{"environment": [{"name": "X", "value": "H4sIAAAAAAAAA0tMBAAAAAAA"}]}]),
        ),
        ("a null container", json!([null])),
    ];
    for (what, containers) in unread {
        let mut t = task(json!({}));
        t["values"]["container_definitions"] = json!(containers.to_string());
        for caller in [inside(), viewer()] {
            let out = import(vec![vec![t.clone(), run()], logins(), caller]);
            assert!(out.may("IamRoleAtk", "read", DB), "{what}\n{}", out.out);
            assert!(out.holds("IamRoleAtk", OPS), "{what}\n{}", out.out);
            assert!(out.out.contains("what it is given is not proved"), "{what}");
            out.is_followed();
        }
    }
}

/// Each place of a value, with the action that shows it: `(resource with the value, declaration, action)`.
fn places(text: &str) -> Vec<(&'static str, Value, &'static str)> {
    let variables = json!({"X": text});
    let named = json!([{"name": "X", "value": text}]);
    let instance = |more: Value| {
        with(
            res(
                "aws_instance.x",
                json!({"id": "i-1", "arn": arn("ec2", "instance/i-1"), "region": R,
                       "availability_zone": "ap-northeast-1a", "user_data": null, "user_data_base64": null,
                       "vpc_security_group_ids": [], "subnet_id": null, "instance_state": "running"}),
            ),
            more,
        )
    };
    let batch = |more: Value| {
        with(
            res(
                "aws_batch_job_definition.x",
                json!({"name": "x", "region": R, "type": "container", "revision": 1,
                       "platform_capabilities": ["FARGATE"], "container_properties": "{}", "parameters": {},
                       "arn": arn("batch", "job-definition/x:1")}),
            ),
            more,
        )
    };
    let build = |more: Value| {
        with(
            res(
                "aws_codebuild_project.x",
                json!({"name": "x", "region": R, "service_role": role_arn("run"),
                       "arn": arn("codebuild", "project/x"), "environment": [], "source": [],
                       "secondary_sources": []}),
            ),
            more,
        )
    };
    let spec = format!("env:\n  variables:\n    X: \"{text}\"\n");
    let script = format!("#!/bin/bash\nexport X='{text}'\nrun\n");
    let stack = |more: Value| {
        with(
            res(
                "aws_cloudformation_stack.x",
                json!({"name": "x", "id": arn("cloudformation", "stack/x/1"), "iam_role_arn": role_arn("run"),
                       "parameters": {}, "outputs": {}, "template_body": "{}"}),
            ),
            more,
        )
    };
    let job = |more: Value| {
        with(
            res(
                "aws_glue_job.x",
                json!({"name": "x", "region": R, "role_arn": role_arn("run"), "arn": arn("glue", "job/x"),
                       "default_arguments": {}, "non_overridable_arguments": {}, "connections": []}),
            ),
            more,
        )
    };
    vec![
        (
            "LambdaFunctionX",
            res(
                "aws_lambda_function.x",
                json!({"function_name": "x", "region": R, "arn": arn("lambda", "function:x"),
                       "role": role_arn("run"), "environment": [{"variables": variables}],
                       "image_config": []}),
            ),
            "lambda:GetFunctionConfiguration",
        ),
        (
            "LambdaFunctionX",
            res(
                "aws_lambda_function.x",
                json!({"function_name": "x", "region": R, "arn": arn("lambda", "function:x"),
                       "role": role_arn("run"), "environment": [],
                       "image_config": [{"command": ["run", text], "entry_point": []}]}),
            ),
            "lambda:GetFunctionConfiguration",
        ),
        (
            "InstanceX",
            instance(json!({"user_data": script})),
            "ec2:DescribeInstanceAttribute",
        ),
        (
            "InstanceX",
            instance(json!({"user_data_base64": coded(&script)})),
            "ec2:DescribeInstanceAttribute",
        ),
        (
            "EcsTaskDefinitionX",
            task(json!({"environment": named, "name": "c"})),
            "ecs:DescribeTaskDefinition",
        ),
        (
            "EcsTaskDefinitionX",
            task(json!({"command": ["run", format!("--key={text}")], "name": "c"})),
            "ecs:DescribeTaskDefinition",
        ),
        (
            "EcsTaskDefinitionX",
            with(
                task(json!({"name": "c"})),
                json!({"volume": [{"name": "v", "docker_volume_configuration": [
                    {"driver_opts": {"o": format!("addr=nas,password={text}")}}]}]}),
            ),
            "ecs:DescribeTaskDefinition",
        ),
        (
            "EcsTaskDefinitionX",
            with(
                task(json!({"name": "c"})),
                json!({"proxy_configuration": [{"container_name": "c", "properties": variables}]}),
            ),
            "ecs:DescribeTaskDefinition",
        ),
        (
            "EcsExpressGatewayServiceX",
            res(
                "aws_ecs_express_gateway_service.x",
                json!({"service_name": "x", "cluster": "c", "region": R,
                       "service_arn": arn("ecs", "service/c/x"), "task_role_arn": role_arn("run"),
                       "primary_container": [{"environment": named, "secret": []}]}),
            ),
            "ecs:DescribeExpressGatewayService",
        ),
        (
            "BatchJobDefinitionX",
            batch(json!({"container_properties": json!({"environment": named}).to_string()})),
            "batch:DescribeJobDefinitions",
        ),
        (
            "BatchJobDefinitionX",
            batch(json!({"parameters": variables})),
            "batch:DescribeJobDefinitions",
        ),
        (
            "BatchJobDefinitionX",
            batch(json!({"container_properties": null,
                         "eks_properties": [{"pod_properties": [{"containers": [{"env": named}]}]}]})),
            "batch:DescribeJobDefinitions",
        ),
        (
            "CodebuildProjectX",
            build(json!({"environment": [{"environment_variable": [
                {"name": "X", "value": text, "type": "PLAINTEXT"}]}]})),
            "codebuild:BatchGetProjects",
        ),
        (
            "CodebuildProjectX",
            build(json!({"secondary_sources": [{"type": "S3", "buildspec": spec}]})),
            "codebuild:BatchGetProjects",
        ),
        (
            "GlueJobX",
            job(json!({"default_arguments": variables})),
            "glue:GetJob",
        ),
        (
            "GlueJobX",
            job(json!({"non_overridable_arguments": variables})),
            "glue:GetJob",
        ),
        (
            "CloudformationStackX",
            stack(json!({"parameters": variables})),
            "cloudformation:DescribeStacks",
        ),
        (
            "CloudformationStackX",
            stack(json!({"outputs": variables})),
            "cloudformation:DescribeStacks",
        ),
        (
            "CloudformationStackX",
            stack(json!({"template_body": spec})),
            "cloudformation:GetTemplate",
        ),
        (
            "SfnStateMachineX",
            res(
                "aws_sfn_state_machine.x",
                json!({"name": "x", "region": R, "role_arn": role_arn("run"),
                       "arn": arn("states", "stateMachine:x"),
                       "definition": json!({"States": {"A": {"Parameters": variables}}}).to_string()}),
            ),
            "states:DescribeStateMachine",
        ),
    ]
}

#[test]
fn each_place_of_a_value_is_read() {
    for (i, (name, r, action)) in places(PASSWORD).into_iter().enumerate() {
        let ty = r["type"].as_str().unwrap().to_string();
        let caller = atk(json!([allow(json!(action), "*")]));
        let out = import(vec![vec![r, run()], logins(), caller]);
        assert!(out.may("IamRoleAtk", "read", name), "{i} {ty}\n{}", out.out);
        assert!(out.may("IamRoleAtk", "read", DB), "{i} {ty}\n{}", out.out);
        assert!(!out.out.contains(PASSWORD), "{i} {ty}");
        out.is_followed();
    }
    for (i, (_, r, action)) in places("nothing-of-note").into_iter().enumerate() {
        let caller = atk(json!([allow(json!(action), "*")]));
        let out = import(vec![vec![r, run()], logins(), caller]);
        assert!(!out.may("IamRoleAtk", "read", DB), "{i}\n{}", out.out);
    }
}

/// The user data of an older provider is a hash of it, and what is compressed is no text.
#[test]
fn user_data_that_is_no_text_is_not_read_as_none() {
    let hash = "0123456789abcdef0123456789abcdef01234567";
    for (more, unread) in [
        (json!({"user_data": hash}), true),
        (
            json!({"user_data_base64": "H4sIAAAAAAAAA0tMBAAAAAAA"}),
            true,
        ),
        (json!({"user_data_base64": "not base64!"}), true),
        (json!({"user_data": ""}), false),
        (json!({}), false),
    ] {
        let mut all = places("x").into_iter();
        let (_, r, action) = all.find(|(name, ..)| *name == "InstanceX").unwrap();
        let r = with(with(r, json!({"user_data": null})), more.clone());
        let caller = atk(json!([allow(json!(action), "*")]));
        let out = import(vec![vec![r, run()], logins(), caller]);
        assert_eq!(
            out.may("IamRoleAtk", "read", DB),
            unread,
            "{more}\n{}",
            out.out
        );
        // A null says less than an empty text, and a note says so.
        let null = more == json!({});
        assert_eq!(
            out.out
                .contains("as the provider also writes what is not set"),
            null,
            "{more}"
        );
    }
}

/// A password that a parameter gives is for who is inside alone.
#[test]
fn a_parameter_is_read_by_who_is_inside() {
    let parameter = |name: &str, value: Value| {
        res(
            "aws_ssm_parameter.p",
            json!({"name": name, "arn": arn("ssm", &format!("parameter/{}", name.trim_start_matches('/'))),
                   "region": R, "type": "SecureString", "value": value}),
        )
    };
    let of = |from: &str, p: Value, caller: Vec<Value>| {
        let t = task(json!({"name": "c", "secrets": [{"name": "X", "valueFrom": from}]}));
        import(vec![vec![t, run(), p], logins(), caller])
    };
    for (name, from) in [
        ("plain", "plain".to_string()),
        ("/a/b", "/a/b".to_string()),
        ("/a/b", arn("ssm", "parameter/a/b")),
    ] {
        let held = || parameter(name, json!(PASSWORD));
        assert!(
            of(&from, held(), inside()).may("IamRoleAtk", "read", DB),
            "{from}"
        );
        assert!(
            !of(&from, held(), viewer()).may("IamRoleAtk", "read", DB),
            "{from}"
        );
        let null = || parameter(name, json!(null));
        assert!(
            of(&from, null(), inside()).may("IamRoleAtk", "read", DB),
            "{from}"
        );
        assert!(
            !of(&from, null(), viewer()).may("IamRoleAtk", "read", DB),
            "{from}"
        );
    }
    let out = of("other", parameter("plain", json!(PASSWORD)), inside());
    assert!(!out.may("IamRoleAtk", "read", DB));
    assert!(
        out.out
            .contains("the parameter other, which is not in the state"),
        "{}",
        out.out
    );
}

/// The secret that RDS makes for a master password is no resource, and a task is given it all the same. Its
/// reader needs the key, and whoever is inside does not.
#[test]
fn a_secret_that_rds_makes_is_injected_too() {
    let key = arn("kms", "key/k");
    let secret = arn("secretsmanager", "secret:rds!db-1234-AbCdEf");
    let db = with(
        database(json!(null)),
        json!({"master_user_secret": [{"secret_arn": secret, "kms_key_id": key, "secret_status": "active"}],
               "manage_master_user_password": true}),
    );
    let other = json!([{"Effect": "Allow", "Action": "kms:*", "Resource": "*",
                        "Principal": {"AWS": role_arn("other")}}]);
    let kms = res(
        "aws_kms_key.k",
        json!({"arn": key, "key_id": "k", "region": R, "policy": document(other)}),
    );
    let t = task(
        json!({"name": "c", "secrets": [{"name": "X", "valueFrom": format!("{secret}:password::")}]}),
    );
    let of = |caller: Vec<Value>| {
        let others = role("other", "ec2.amazonaws.com");
        import(vec![
            vec![db.clone(), kms.clone(), t.clone(), run(), others],
            caller,
        ])
    };
    let out = of(inside());
    assert!(out.may("IamRoleAtk", "read", DB), "{}", out.out);
    out.is_followed();
    let direct = of(atk(json!([allow(
        json!("secretsmanager:GetSecretValue"),
        "*"
    )])));
    assert!(!direct.may("IamRoleAtk", "read", DB), "{}", direct.out);
}

/// A file of credentials in a script or a command line, of a key that is in no state.
#[test]
fn a_file_of_credentials_is_found_in_a_longer_text() {
    let file = json!({"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----\nabc\n-----END",
                      "client_email": format!("ops@{P}.iam.gserviceaccount.com")});
    let file = serde_json::to_string_pretty(&file).unwrap();
    for text in [
        format!("--credentials={file}"),
        format!("cat > k <<E\n{file}\nE\nrun\n"),
    ] {
        let (service, ..) = google_kinds().remove(0);
        let service = with(
            service,
            json!({"template": [{"containers": [{"args": ["run", text]}]}]}),
        );
        let ops = res(
            "google_service_account.ops",
            json!({"account_id": "ops", "project": P, "email": format!("ops@{P}.iam.gserviceaccount.com")}),
        );
        let out = import(vec![vec![service, ops], holds(&["run.services.get"])]);
        assert!(
            out.holds("ServiceAccountAtk", "ServiceAccountOps"),
            "{}",
            out.out
        );
        assert!(!out.out.contains("BEGIN"));
    }
}

/// The secret is in the container already: no deny on everyone, no key and no other project keeps it.
#[test]
fn nothing_keeps_an_injected_secret_of_google_from_who_is_inside() {
    let (service, ..) = google_kinds().remove(0);
    let key = format!("projects/{P}/locations/asia-northeast1/keyRings/r/cryptoKeys/k");
    let of = |project: &str, permissions: &[&str], denied: bool| {
        let id = format!("projects/{project}/secrets/db");
        let template = json!({"containers": [{"env": [{"name": "DB", "value": null, "value_source": [
            {"secret_key_ref": [{"secret": id, "version": "1"}]}]}]}]});
        let mut all = vec![
            with(service.clone(), json!({"template": [template]})),
            with(
                google_secret("db", project),
                json!({"replication": [{"user_managed": [{"replicas": [
                    {"location": "asia-northeast1", "customer_managed_encryption": [{"kms_key_name": key}]}]}]}]}),
            ),
            res(
                "google_kms_crypto_key.k",
                json!({"id": key, "name": "k", "key_ring": key.rsplit_once("/cryptoKeys").unwrap().0}),
            ),
        ];
        if denied {
            all.push(res(
                "google_iam_deny_policy.d",
                json!({"name": "d", "parent": format!("cloudresourcemanager.googleapis.com%2Fprojects%2F{P}"),
                       "rules": [{"description": "", "deny_rule": [{
                           "denied_principals": ["principalSet://goog/public:all"],
                           "denied_permissions": [
                               "secretmanager.googleapis.com/versions.access",
"secretmanager.googleapis.com/backups.restore",
                               "secretmanager.googleapis.com/secrets.backup",
                               "cloudkms.googleapis.com/cryptoKeyVersions.useToDecrypt"],
                           "exception_principals": [], "exception_permissions": [], "denial_condition": []}]}]}),
            ));
        }
        let project = res(
            "google_project.p",
            json!({"project_id": P, "number": "123456789012"}),
        );
        import(vec![all, holds(permissions), vec![project]])
    };
    let secret = "SecretManagerSecretDb";
    let inside = ["run.services.update", "iam.serviceAccounts.actAs"];
    let direct = [
        "secretmanager.versions.access",
        "cloudkms.cryptoKeyVersions.useToDecrypt",
    ];
    for project in [P, "elsewhere"] {
        for denied in [false, true] {
            let out = of(project, &inside, denied);
            assert!(
                out.may("ServiceAccountAtk", "read", secret),
                "{project} {denied}\n{}",
                out.out
            );
            out.is_followed();
        }
    }
    let read = |denied| of(P, &direct, denied).may("ServiceAccountAtk", "read", secret);
    assert!(read(false));
    let out = of(P, &direct, true);
    assert!(!read(true), "{}", out.out);
}

// ---- groups, clusters and what is beside ---------------------------------------------------------------

fn script() -> String {
    format!("#!/bin/bash\nexport X='{PASSWORD}'\nrun\n")
}

fn group(version: &str, latest: i64, user_data: Value) -> Vec<Value> {
    vec![
        res(
            "aws_launch_template.t",
            json!({"id": "lt-1", "name": "t", "default_version": 1, "latest_version": latest, "region": R,
                   "arn": arn("ec2", "launch-template/lt-1"), "iam_instance_profile": [],
                   "user_data": user_data}),
        ),
        res(
            "aws_autoscaling_group.x",
            json!({"name": "x", "min_size": 1, "region": R,
                   "launch_template": [{"id": "lt-1", "version": version}],
                   "arn": arn("autoscaling", "autoScalingGroup:1:autoScalingGroupName/x")}),
        ),
    ]
}

/// The state holds the latest version of a template only.
#[test]
fn the_user_data_of_a_group_is_that_of_the_version_it_launches() {
    let reader = || {
        atk(json!([allow(
            json!("ec2:DescribeLaunchTemplateVersions"),
            "*"
        )]))
    };
    let of = |version: &str, latest: i64, user_data: Value| {
        import(vec![group(version, latest, user_data), logins(), reader()]).may(
            "IamRoleAtk",
            "read",
            DB,
        )
    };
    let (with, without) = (json!(coded(&script())), json!(coded("#!/bin/sh\nrun\n")));
    assert!(of("$Latest", 2, with.clone()));
    assert!(!of("$Latest", 2, without.clone()));
    assert!(of("$Default", 1, with));
    // Another version than the one the state holds.
    assert!(of("$Default", 2, without.clone()) && of("1", 2, without));
    assert!(of("$Latest", 2, json!("not base64!")));
    assert!(!of("$Latest", 2, json!(null)));
}

/// A container on a machine reads its user data, and whoever is on the machine what each container has.
#[test]
fn a_host_and_its_tasks_have_what_the_other_is_given() {
    let of = |on_host: bool, action: &str, login: &str| {
        let user_data = if on_host {
            coded(&script())
        } else {
            String::new()
        };
        let environment = match on_host {
            true => json!([]),
            false => json!([{"name": "X", "value": PASSWORD}]),
        };
        let mut t = task(json!({"name": "c", "environment": environment}));
        t["values"]["requires_compatibilities"] = json!(["EC2"]);
        let mut hosts = group("$Latest", 1, json!(user_data));
        hosts[0]["values"]["iam_instance_profile"] = json!([{"name": "host"}]);
        let profile = res(
            "aws_iam_instance_profile.host",
            json!({"name": "host", "role": "host",
                   "arn": format!("arn:aws:iam::{A}:instance-profile/host")}),
        );
        import(vec![
            hosts,
            vec![t, run(), profile, role("host", "ec2.amazonaws.com")],
            logins(),
            atk(json!([allow(json!(action), "*")])),
        ])
        .may("IamRoleAtk", "read", login)
    };
    assert!(of(true, "ecs:ExecuteCommand", DB));
    assert!(of(false, "ssm:SendCommand", DB));
    // Whoever may only describe one reads what that one is given.
    assert!(!of(true, "ecs:DescribeTaskDefinition", DB));
    assert!(!of(false, "ec2:DescribeLaunchTemplateVersions", DB));
}

fn eks() -> Vec<Value> {
    vec![
        role("node", "ec2.amazonaws.com"),
        res(
            "aws_eks_cluster.c",
            json!({"name": "c", "arn": arn("eks", "cluster/c"), "region": R, "compute_config": [],
                   "access_config": [{"authentication_mode": "API",
                                      "bootstrap_cluster_creator_admin_permissions": false}],
                   "identity": []}),
        ),
        res(
            "aws_eks_node_group.n",
            json!({"cluster_name": "c", "node_group_name": "n", "region": R, "launch_template": [],
                   "node_role_arn": role_arn("node"), "arn": arn("eks", "nodegroup/c/n/1")}),
        ),
    ]
}

#[test]
fn what_a_cluster_holds_is_for_who_is_in_it() {
    let held: Vec<(Value, bool)> = vec![
        (
            res(
                "kubernetes_secret_v1.s",
                json!({"data": {"x": PASSWORD}, "binary_data": null}),
            ),
            false,
        ),
        (
            res(
                "kubernetes_config_map.s",
                json!({"data": {"x": script()}, "binary_data": {}}),
            ),
            false,
        ),
        (
            res(
                "kubernetes_deployment_v1.s",
                json!({"spec": [{"template": [{"spec": [{"container": [
                    {"env": [{"name": "X", "value": PASSWORD, "value_from": []}]}]}]}]}]}),
            ),
            false,
        ),
        (
            res(
                "kubernetes_manifest.s",
                json!({"manifest": {"kind": "Secret", "data": {"x": coded(PASSWORD)}}}),
            ),
            false,
        ),
        (
            res(
                "aws_eks_addon.s",
                json!({"cluster_name": "c", "addon_name": "a", "region": R,
                       "arn": arn("eks", "addon/c/a/1"),
                       "configuration_values": json!({"env": {"X": PASSWORD}}).to_string()}),
            ),
            true,
        ),
    ];
    for (r, shown) in held {
        let what = r["type"].clone();
        let of = |action: &str| {
            let caller = atk(json!([allow(json!(action), "*")]));
            import(vec![eks(), vec![r.clone()], logins(), caller])
        };
        let inside = of("eks:AssociateAccessPolicy");
        assert!(
            inside.may("IamRoleAtk", "read", DB),
            "{what}\n{}",
            inside.out
        );
        inside.is_followed();
        assert!(
            of("ssm:SendCommand").may("IamRoleAtk", "read", DB),
            "{what}"
        );
        assert_eq!(
            of("eks:DescribeAddon").may("IamRoleAtk", "read", DB),
            shown,
            "{what}"
        );
    }
}

fn cloud_sql() -> Vec<Value> {
    vec![
        res(
            "google_sql_database_instance.db",
            json!({"name": "db", "project": P, "region": "asia-northeast1", "database_version": "MYSQL_8_0",
                   "connection_name": format!("{P}:asia-northeast1:db"), "first_ip_address": "10.0.0.5",
                   "root_password": null,
                   "settings": [{"availability_type": "ZONAL", "tier": "x", "location_preference": [],
                                 "ip_configuration": [], "backup_configuration": []}]}),
        ),
        res(
            "google_sql_user.u",
            json!({"name": "u", "instance": "db", "project": P, "password": PASSWORD, "type": ""}),
        ),
    ]
}

const SQL: &str = "SqlDatabaseInstanceDb";

/// The template of a group.
const LINK: &str = "https://www.googleapis.com/compute/v1/projects/patterns-synthetic/regions/asia-northeast1/instanceTemplates/t";

/// Each place of a value on Google Cloud, with the permission that shows it.
fn google_places(text: &str) -> Vec<(Vec<Value>, &'static str)> {
    let kinds: Vec<Value> = google_kinds().into_iter().map(|(r, ..)| r).collect();
    let env = json!([{"name": "X", "value": text, "value_source": []}]);
    let map = json!({"X": text});
    let one = |i: usize, more: Value| vec![with(kinds[i].clone(), more)];
    let containers = json!({"containers": [{"env": env}]});
    let template = |more: Value| {
        let of = json!({"name": "t", "project": P, "self_link": LINK, "service_account": [],
                        "metadata": {}, "metadata_startup_script": null});
        with(res("google_compute_region_instance_template.t", of), more)
    };
    let project = |r: Value| vec![with(kinds[3].clone(), json!({"metadata": {}})), r];
    vec![
        (
            one(0, json!({"template": [containers]})),
            "run.services.get",
        ),
        (
            one(
                0,
                json!({"template": [{"containers": [{"args": [format!("--x={text}")]}]}]}),
            ),
            "run.revisions.get",
        ),
        (
            one(
                0,
                json!({"template": [{"containers": []}], "build_config": [{"environment_variables": map}]}),
            ),
            "run.services.get",
        ),
        (
            one(
                1,
                json!({"service_config": [{"environment_variables": map, "secret_environment_variables": [], "secret_volumes": []}]}),
            ),
            "cloudfunctions.functions.get",
        ),
        (
            one(
                1,
                json!({"service_config": [{"environment_variables": {}, "secret_environment_variables": [], "secret_volumes": []}],
                          "build_config": [{"environment_variables": map}]}),
            ),
            "cloudfunctions.functions.get",
        ),
        (
            one(2, json!({"template": [{"template": [containers]}]})),
            "run.jobs.get",
        ),
        (
            one(3, json!({"metadata": {"x": text}})),
            "compute.instances.get",
        ),
        (
            one(
                3,
                json!({"metadata": {}, "metadata_startup_script": format!("#!/bin/sh\nx {text}\n")}),
            ),
            "compute.instances.get",
        ),
        (
            [one(4, json!({})), vec![template(json!({"metadata": map}))]].concat(),
            "compute.instanceTemplates.get",
        ),
        (
            [
                one(4, json!({"all_instances_config": [{"metadata": map}]})),
                vec![template(json!({}))],
            ]
            .concat(),
            "compute.instances.get",
        ),
        (
            one(
                5,
                json!({"config": [{"software_config": [
                {"env_variables": map, "airflow_config_overrides": {}}]}]}),
            ),
            "composer.environments.get",
        ),
        (
            one(
                5,
                json!({"config": [{"software_config": [
                {"env_variables": {}, "airflow_config_overrides": map}]}]}),
            ),
            "composer.environments.get",
        ),
        (
            one(
                6,
                json!({"node_config": [{"metadata": map, "service_account": "a@b"}],
                          "cluster_autoscaling": [], "node_pool": []}),
            ),
            "container.clusters.get",
        ),
        (
            project(res(
                "google_compute_project_metadata.m",
                json!({"project": P, "metadata": map}),
            )),
            "compute.projects.get",
        ),
        (
            project(res(
                "google_compute_project_metadata_item.m",
                json!({"project": P, "key": "k", "value": text}),
            )),
            "compute.projects.get",
        ),
        (
            [
                one(
                    6,
                    json!({"node_config": [], "cluster_autoscaling": [], "node_pool": []}),
                ),
                vec![res(
                    "kubernetes_secret.s",
                    json!({"data": map, "binary_data": null}),
                )],
            ]
            .concat(),
            "container.secrets.get",
        ),
        (
            [
                one(
                    6,
                    json!({"node_config": [], "cluster_autoscaling": [], "node_pool": []}),
                ),
                vec![res(
                    "kubernetes_config_map_v1.s",
                    json!({"data": map, "binary_data": null}),
                )],
            ]
            .concat(),
            "container.configMaps.get",
        ),
    ]
}

#[test]
fn each_place_of_a_value_on_google_is_read() {
    for (i, (resources, permission)) in google_places(PASSWORD).into_iter().enumerate() {
        let out = import(vec![resources, cloud_sql(), holds(&[permission])]);
        assert!(
            out.may("ServiceAccountAtk", "read", SQL),
            "{i} {permission}\n{}",
            out.out
        );
        assert!(!out.out.contains(PASSWORD), "{i} {permission}");
        out.is_followed();
    }
    for (i, (resources, permission)) in google_places("nothing-of-note").into_iter().enumerate() {
        let out = import(vec![resources, cloud_sql(), holds(&[permission])]);
        assert!(
            !out.may("ServiceAccountAtk", "read", SQL),
            "{i} {permission}\n{}",
            out.out
        );
    }
}

/// A viewer of clusters reads none where nothing that it is shown is in the state.
#[test]
fn whoever_lists_the_clusters_of_a_project_does_not_read_them() {
    let (cluster, name, _) = google_kinds().remove(6);
    let quiet =
        json!({"node_config": [{"metadata": {}}], "cluster_autoscaling": [], "node_pool": []});
    for permission in [
        "container.clusters.get",
        "container.configMaps.get",
        "container.pods.list",
    ] {
        let out = import(vec![
            vec![with(cluster.clone(), quiet.clone())],
            holds(&[permission]),
        ]);
        assert!(!out.may("ServiceAccountAtk", "read", name), "{permission}");
    }
    // The pools may have metadata that the state does not show.
    let mut bare = with(cluster, quiet);
    bare["values"].as_object_mut().unwrap().remove("node_pool");
    let out = import(vec![vec![bare], holds(&["container.clusters.get"])]);
    assert!(out.may("ServiceAccountAtk", "read", name), "{}", out.out);
}

/// A login that the state does not prove may be left out by hand, and one that it proves may not.
#[test]
fn drift_lets_an_override_take_out_what_is_not_proved() {
    let lambda = |environment: Value| {
        let (_, r, action) = places("x").remove(0);
        let caller = atk(json!([allow(json!(action), "*")]));
        let function = with(r, json!({"environment": environment}));
        import(vec![
            vec![function, run()],
            vec![logins().remove(0)],
            caller,
        ])
    };
    let narrow = [("runsAs", "IamRoleRun"), ("unlocks", "")];
    let unknown = lambda(json!([{"variables": null}]));
    assert!(unknown.may("IamRoleAtk", "read", DB));
    let run = unknown.drift("LambdaFunctionX", &narrow);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    let known = lambda(json!([{"variables": {"X": PASSWORD}}]));
    let said = known.drift("LambdaFunctionX", &narrow).stdout;
    assert!(
        said.contains("runsAs: model") && said.contains("unlocks: model"),
        "{said}"
    );
    let said = unknown.drift("LambdaFunctionX", &[("runsAs", "")]).stdout;
    assert!(said.contains("runsAs: model"), "{said}");
}

/// Where the state does not hold what the compute starts from, that may give it any login.
#[test]
fn what_starts_the_compute_and_is_not_shown_never_gives_nothing() {
    let group = |launch: Value| {
        let g = res(
            "aws_autoscaling_group.x",
            json!({"name": "x", "min_size": 1, "region": R,
                   "arn": arn("autoscaling", "autoScalingGroup:1:autoScalingGroupName/x")}),
        );
        vec![with(g, launch)]
    };
    let service = res(
        "aws_ecs_service.x",
        json!({"name": "x", "region": R, "arn": arn("ecs", "service/c/x"), "cluster": arn("ecs", "cluster/c"),
               "launch_type": "FARGATE", "service_connect_configuration": [],
               "task_definition": arn("ecs", "task-definition/gone:1")}),
    );
    let mut nodes = eks();
    nodes[2]["values"]["launch_template"] = json!([{"id": "lt-gone", "version": "1"}]);
    let job = |connections: Value| {
        let job = json!({"name": "x", "region": R, "role_arn": role_arn("run"), "arn": arn("glue", "job/x"),
                         "default_arguments": {}, "non_overridable_arguments": {}});
        vec![with(res("aws_glue_job.x", job), connections), run()]
    };
    let cases = [
        (
            group(json!({"launch_template": [{"id": "lt-gone", "version": "1"}]})),
            "ssm:SendCommand",
            "the state does not show the launch template lt-gone",
        ),
        (
            group(json!({"launch_configuration": "gone"})),
            "ssm:SendCommand",
            "the state does not show the launch configuration gone",
        ),
        (
            group(json!({})),
            "ssm:SendCommand",
            "the state does not say what it launches",
        ),
        (
            vec![with(service.clone(), json!({"task_definition": null}))],
            "ecs:ExecuteCommand",
            "the state does not give its task definition",
        ),
        (
            vec![service],
            "ecs:ExecuteCommand",
            "the state does not show its task definition",
        ),
        (
            nodes,
            "ssm:SendCommand",
            "the state does not show the launch template lt-gone",
        ),
        (
            job(json!({"connections": ["gone"]})),
            "glue:UpdateJob",
            "the state does not show its connection gone",
        ),
        (
            job(json!({})),
            "glue:UpdateJob",
            "the state does not say which connections it uses",
        ),
    ];
    for (resources, action, lack) in cases {
        let caller = atk(json!([allow(json!(action), "*")]));
        let out = import(vec![resources, logins(), caller]);
        assert!(out.may("IamRoleAtk", "read", DB), "{lack}\n{}", out.out);
        let said = |l: &str| l.contains(lack) && l.contains("what it is given is not proved");
        assert!(out.out.lines().any(said), "{lack}\n{}", out.out);
    }
}

/// An add-on that the state shows to have no settings tells whoever describes it nothing.
#[test]
fn an_add_on_without_settings_shows_nothing() {
    let of = |settings: Value| {
        let addon = res(
            "aws_eks_addon.s",
            json!({"cluster_name": "c", "addon_name": "a", "region": R, "arn": arn("eks", "addon/c/a/1"),
                   "configuration_values": settings}),
        );
        let caller = atk(json!([allow(json!("eks:DescribeAddon"), "*")]));
        import(vec![eks(), vec![addon], caller]).may("IamRoleAtk", "read", "EksClusterC")
    };
    assert!(of(json!("{}")));
    assert!(!of(json!(null)) && !of(json!("")));
}

/// The metadata of a project is for the machines of that project.
#[test]
fn the_metadata_of_another_project_is_not_read() {
    let of = |project: &str| {
        let vm = res(
            "google_compute_instance.x",
            json!({"name": "x", "project": P, "zone": "asia-northeast1-a", "service_account": [],
                   "metadata": {}, "metadata_startup_script": null}),
        );
        let all = res(
            "google_compute_project_metadata.all",
            json!({"id": project, "project": project, "metadata": {"x": PASSWORD}}),
        );
        let caller = holds(&["compute.instances.get", "compute.projects.get"]);
        import(vec![vec![vm, all], cloud_sql(), caller]).may("ServiceAccountAtk", "read", SQL)
    };
    assert!(of(P));
    assert!(!of("another-project"));
}

/// A pod starts on a node, and whoever is on a node has what its pods have.
#[test]
fn a_cluster_and_its_nodes_have_what_the_other_is_given() {
    let of = |user_data: bool, more: Vec<Value>, action: &str| {
        let mut all = eks();
        // The role of the nodes would lead from one to the other.
        all.remove(0);
        all[1]["values"]["launch_template"] = json!([{"id": "lt-1", "version": "1"}]);
        let text = if user_data { script() } else { String::new() };
        let template = group("1", 1, json!(coded(&text))).remove(0);
        let caller = atk(json!([allow(json!(action), "*")]));
        let out = import(vec![all, vec![template], more, logins(), caller]);
        let front = "const EksClusterC: ";
        let cluster = out.out.lines().find(|l| l.starts_with(front)).unwrap();
        // The cluster has it too, not only the node group that its writer also writes.
        let runs = cluster.contains("runsAs: [DbInstanceDbLogin");
        let may = out.may("IamRoleAtk", "read", DB);
        assert_eq!(runs, may, "{}", out.out);
        may
    };
    let admitted = vec![
        res(
            "aws_eks_access_entry.a",
            json!({"cluster_name": "c", "principal_arn": role_arn("atk"), "type": "STANDARD", "region": R,
                   "kubernetes_groups": [], "access_entry_arn": arn("eks", "access-entry/c/role/1/atk/1")}),
        ),
        res(
            "aws_eks_access_policy_association.a",
            json!({"cluster_name": "c", "principal_arn": role_arn("atk"), "region": R,
                   "policy_arn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
                   "access_scope": [{"type": "cluster", "namespaces": []}]}),
        ),
    ];
    assert!(of(true, admitted.clone(), "eks:ListClusters"));
    assert!(!of(false, admitted, "eks:ListClusters"));
    let secret = res(
        "kubernetes_secret_v1.s",
        json!({"data": {"x": PASSWORD}, "binary_data": null}),
    );
    assert!(of(false, vec![secret], "ssm:SendCommand"));
    assert!(!of(false, Vec::new(), "ssm:SendCommand"));
}

/// A job has the arguments of the triggers that start it, and of no other.
#[test]
fn a_trigger_gives_its_arguments_to_the_job_it_starts() {
    let of = |started: &str| {
        let job = res(
            "aws_glue_job.x",
            json!({"name": "x", "region": R, "role_arn": role_arn("run"), "arn": arn("glue", "job/x"),
                   "default_arguments": {}, "non_overridable_arguments": {}, "connections": []}),
        );
        let trigger = res(
            "aws_glue_trigger.t",
            json!({"name": "t", "region": R, "arn": arn("glue", "trigger/t"),
                   "actions": [{"job_name": started, "arguments": {"--x": PASSWORD}}]}),
        );
        let caller = atk(json!([allow(json!("glue:UpdateJob"), "*")]));
        import(vec![vec![job, trigger, run()], logins(), caller]).may("IamRoleAtk", "read", DB)
    };
    assert!(of("x"));
    assert!(!of("y"));
}

/// Where every credential has a place of its own, what cannot be read gives none, and a note says that it is there.
#[test]
fn what_cannot_be_read_has_a_note_where_it_gives_nothing() {
    let secret = with(
        secret_in(A, "db"),
        json!({"id": secret_arn("db"), "arn": secret_arn("db")}),
    );
    let version = res(
        "aws_secretsmanager_secret_version.db",
        json!({"secret_id": secret_arn("db"), "secret_string": PASSWORD}),
    );
    let packed = "H4sIAAAAAAAAA0vOzy0oSi0uTk1RKC4pysxLVyjJSFVIzs8tKEotLk5NAQDrU1eTIAAAAA==";
    for (value, lack) in [
        (json!(packed), "a part of it is compressed"),
        (
            json!(null),
            "the state does not give the value of a variable in its containers",
        ),
    ] {
        let t = task(json!({"name": "c", "environment": [{"name": "X", "value": value}]}));
        let out = import(vec![
            vec![
                t,
                run(),
                database(json!(PASSWORD)),
                secret.clone(),
                version.clone(),
            ],
            viewer(),
        ]);
        assert!(!out.may("IamRoleAtk", "read", DB), "{}", out.out);
        let said = |l: &str| l.contains("what it is given is not all read: ") && l.contains(lack);
        assert!(out.out.lines().any(said), "{lack}\n{}", out.out);
    }
}

/// Values that stand in none of the attributes are named by a note.
#[test]
fn what_gives_values_from_elsewhere_has_a_note() {
    let stack = |parameters: Value, template: &str| {
        res(
            "aws_cloudformation_stack.x",
            json!({"name": "x", "id": arn("cloudformation", "stack/x/1"), "parameters": parameters,
                   "outputs": {}, "template_body": template, "iam_role_arn": role_arn("run")}),
        )
    };
    let reference = "{{resolve:secretsmanager:db:SecretString:password}}";
    let build = res(
        "aws_codebuild_project.x",
        json!({"name": "x", "region": R, "service_role": role_arn("run"), "arn": arn("codebuild", "project/x"),
               "source": [{"type": "GITHUB", "buildspec": "ci/build.yml"}], "secondary_sources": [],
               "environment": [{"environment_variable": []}]}),
    );
    let cases = [
        (stack(json!({"P": reference}), "{}"), "`{{resolve:...}}`"),
        (stack(json!({}), reference), "`{{resolve:...}}`"),
        (
            task(
                json!({"name": "c", "environmentFiles": [{"value": "arn:aws:s3:::b/x.env", "type": "s3"}]}),
            ),
            "the variables that arn:aws:s3:::b/x.env gives are not read",
        ),
        (
            with(
                build.clone(),
                json!({"environment": [{"environment_variable": [], "registry_credential": [
                       {"credential": secret_arn("registry"), "credential_provider": "SECRETS_MANAGER"}]}]}),
            ),
            "credentials of its image registry",
        ),
        (build, "its build specification is a file of its source"),
        (
            task(
                json!({"name": "c", "repositoryCredentials": {"credentialsParameter": secret_arn("registry")}}),
            ),
            "credentials of its image registry",
        ),
        (
            res(
                "aws_ecs_service.x",
                json!({"name": "x", "region": R, "arn": arn("ecs", "service/c/x"), "cluster": "c",
                       "launch_type": "FARGATE", "service_connect_configuration": [],
                       "task_definition": arn("ecs", "task-definition/x:1"),
                       "deployment_configuration": [{"lifecycle_hook": [{"hook_details": "{}"}]}]}),
            ),
            "what its deployment tells a hook is not read",
        ),
        (
            res(
                "aws_glue_job.x",
                json!({"name": "x", "region": R, "role_arn": role_arn("run"), "arn": arn("glue", "job/x"),
                       "default_arguments": {}, "non_overridable_arguments": {}, "connections": [],
                       "source_control_details": [{"auth_token": "t"}]}),
            ),
            "the token of its repository is not read",
        ),
    ];
    for (r, note) in cases {
        let out = import(vec![vec![r, run()]]);
        let said = |l: &str| l.starts_with("// note: ") && l.contains(note);
        assert!(out.out.lines().any(said), "{note}\n{}", out.out);
    }
    let out = import(vec![vec![stack(json!({}), "{}"), run()]]);
    assert!(!out.out.contains("resolve:"), "{}", out.out);
}

/// A password of Cloud SQL may have any length: beside the address a short word may be one.
#[test]
fn a_short_password_of_google_is_read() {
    const SHORT: &str = "q7$Z";
    let of = |password: Value, text: String| {
        let service = with(
            google_kinds().remove(0).0,
            json!({"template": [{"containers": [{"args": [text]}]}]}),
        );
        let mut db = cloud_sql();
        db[1]["values"]["password"] = password;
        let out = import(vec![vec![service], db, holds(&["run.services.get"])]);
        assert!(!out.out.contains(SHORT));
        out.may("ServiceAccountAtk", "read", SQL)
    };
    let known = || json!(SHORT);
    assert!(of(known(), format!("--db=10.0.0.5 --key={SHORT}")));
    assert!(of(known(), format!("--db=10.0.0.5 --key={}", coded(SHORT))));
    assert!(!of(known(), "--db=10.0.0.5 --key=other".to_string()));
    // The state does not give the password.
    assert!(of(json!(null), "10.0.0.5 q7$Z".to_string()));
    assert!(!of(json!(null), "10.0.0.5".to_string()));
}

/// A word that has the address in it may have the password too: a DSN has no scheme.
#[test]
fn a_password_in_the_word_of_the_address_is_read() {
    let host = "db.abc.ap-northeast-1.rds.amazonaws.com";
    let of = |text: String| {
        let t = task(json!({"name": "c", "environment": [{"name": "X", "value": text}]}));
        let out = import(vec![vec![t, run(), database(json!(null))], viewer()]);
        out.may("IamRoleAtk", "read", DB)
    };
    assert!(of(format!("app:unknown-one@{host}:3306/x")));
    assert!(of(format!("{host}:5432:x:app:one;two;3")));
    assert!(!of(format!("{host}:3306/x")));
}

/// The metadata of one instance is for the group that has the instance.
#[test]
fn the_metadata_of_one_instance_is_for_its_group() {
    let of = |manager: &str| {
        let (group, name, _) = google_kinds()
            .into_iter()
            .find(|k| k.1 == "RegionInstanceGroupManagerX")
            .unwrap();
        let template = res(
            "google_compute_region_instance_template.t",
            json!({"name": "t", "project": P, "region": "asia-northeast1", "self_link": LINK,
                   "metadata": {}, "metadata_startup_script": null, "service_account": []}),
        );
        let one = res(
            "google_compute_region_per_instance_config.i",
            json!({"name": "i", "project": P, "region": "asia-northeast1",
                   "region_instance_group_manager": manager,
                   "preserved_state": [{"metadata": {"x": PASSWORD}}]}),
        );
        let reader = holds(&["compute.instances.get"]);
        let out = import(vec![vec![group, template, one], cloud_sql(), reader]);
        assert!(out.may("ServiceAccountAtk", "read", name), "{}", out.out);
        out.may("ServiceAccountAtk", "read", SQL)
    };
    assert!(of("x"));
    assert!(!of("y"));
}

/// Each permission that shows a part of a cluster reads it where the state has that part.
#[test]
fn each_permission_on_a_cluster_reads_it_where_there_is_something_to_read() {
    let nodes = |metadata: Value| {
        let (cluster, ..) = google_kinds().remove(6);
        let bare = json!({"cluster_autoscaling": [], "node_pool": [], "remove_default_node_pool": true,
                          "node_config": [{"metadata": metadata}]});
        let pool = res(
            "google_container_node_pool.p",
            json!({"name": "p", "cluster": "x", "project": P, "location": "asia-northeast1",
                   "node_config": [{"metadata": metadata}]}),
        );
        vec![with(cluster, bare), pool]
    };
    let quiet = || nodes(json!({}));
    let and = |more: Value| [quiet(), vec![more]].concat();
    let pod = res(
        "kubernetes_pod_v1.p",
        json!({"spec": [{"container": [{"env": [{"name": "X", "value": "y", "value_from": []}]}]}]}),
    );
    let map = res(
        "kubernetes_config_map_v1.m",
        json!({"data": {"x": "y"}, "binary_data": {}}),
    );
    let project = res(
        "google_compute_project_metadata.all",
        json!({"id": P, "project": P, "metadata": {"x": "y"}}),
    );
    let (cluster, pool) = ("ContainerClusterX", "ContainerNodePoolP");
    let both = vec![cluster, pool];
    let metadata = || nodes(json!({"x": "y"}));
    let cases = [
        ("container.clusters.get", metadata(), both.clone()),
        ("container.clusters.list", metadata(), both.clone()),
        ("compute.instances.get", metadata(), both.clone()),
        ("compute.instances.list", metadata(), both.clone()),
        ("compute.instanceTemplates.get", metadata(), both.clone()),
        ("compute.instanceTemplates.list", metadata(), both.clone()),
        ("container.pods.get", and(pod.clone()), vec![cluster]),
        ("container.pods.list", and(pod), vec![cluster]),
        ("container.configMaps.get", and(map.clone()), vec![cluster]),
        ("container.configMaps.list", and(map), vec![cluster]),
        ("compute.projects.get", and(project), both),
    ];
    for (permission, resources, read) in cases {
        let out = import(vec![resources, holds(&[permission])]);
        for name in read {
            assert!(
                out.may("ServiceAccountAtk", "read", name),
                "{permission} {name}\n{}",
                out.out
            );
        }
        let out = import(vec![quiet(), holds(&[permission])]);
        for name in [cluster, pool] {
            assert!(
                !out.may("ServiceAccountAtk", "read", name),
                "{permission} {name}\n{}",
                out.out
            );
        }
    }
}

/// A file in Base64 is written in lines of one width, and what a shell, a message or a language puts around
/// them is no part of it.
#[test]
fn base64_in_lines_is_read_whatever_is_around_it() {
    let of = |user_data: String| {
        let vm = res(
            "aws_instance.x",
            json!({"region": R, "availability_zone": "ap-northeast-1a", "arn": arn("ec2", "instance/i-1"),
                   "user_data": user_data, "user_data_base64": null}),
        );
        let reader = atk(json!([allow(json!("ec2:DescribeInstanceAttribute"), "*")]));
        import(vec![vec![vm], logins(), reader]).may("IamRoleAtk", "read", DB)
    };
    let lines = |text: &str, width: usize, between: &str| {
        let code = coded(text);
        let lines: Vec<&str> = code
            .as_bytes()
            .chunks(width)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        lines.join(between)
    };
    // The password is across the end of a line, and the last line is of each length, also a whole one.
    for fill in 0..5 {
        for width in [64, 76] {
            let file = |secret: &str| {
                let text = format!("{}password={secret}\n", "a".repeat(44));
                let line = width / 4 * 3;
                let fill = match fill {
                    4 => line - text.len() % line,
                    n => n,
                };
                text + &"#".repeat(fill)
            };
            for secret in [PASSWORD, "nothing-of-note"] {
                let plain = lines(&file(secret), width, "\n");
                let shapes = [
                    format!("#!/bin/sh\nbase64 -d >f <<EOF\n{plain}\nEOF\nrun\n"),
                    format!("Content-Transfer-Encoding: base64\n\n{plain}\n--MIMEBOUNDARY--\n"),
                    format!("Content-Transfer-Encoding: base64\n\n{plain}\n--//--\n"),
                    format!("echo '{plain}' | base64 -d >f\n"),
                    format!("X=\"{plain}\"\nrun\n"),
                    format!("echo {} | base64 -d\n", lines(&file(secret), width, "\\\n")),
                    format!("printf \"{}\" >f\n", lines(&file(secret), width, "\\n")),
                    format!("a: |\n  {}\nb: 1\n", lines(&file(secret), width, "\n  ")),
                    format!("done\r\n{}\r\nend\r\n", lines(&file(secret), width, "\r\n")),
                ];
                for shape in shapes {
                    let read = of(shape.clone());
                    assert_eq!(read, secret == PASSWORD, "{width} {fill}\n{shape}");
                }
            }
        }
    }
}

fn batch_job(on: &str) -> Value {
    res(
        "aws_batch_job_definition.x",
        json!({"name": "x", "region": R, "revision": 1, "arn": arn("batch", "job-definition/x:1"),
               "platform_capabilities": [on], "eks_properties": [], "parameters": {},
               "container_properties": json!({"image": "i", "environment": [], "command": [], "secrets": [],
                                              "jobRoleArn": role_arn("run")}).to_string()}),
    )
}

fn batch_hosts(kind: &str, template: Value) -> Vec<Value> {
    vec![
        role("host", "ec2.amazonaws.com"),
        res(
            "aws_iam_instance_profile.host",
            json!({"name": "host", "role": "host",
                   "arn": format!("arn:aws:iam::{A}:instance-profile/host")}),
        ),
        res(
            "aws_batch_compute_environment.x",
            json!({"name": "x", "region": R, "type": kind, "arn": arn("batch", "compute-environment/x"),
                   "compute_resources": [{"type": "EC2", "launch_template": template,
                                          "instance_role": format!("arn:aws:iam::{A}:instance-profile/host")}]}),
        ),
    ]
}

/// A job on EC2 reads the user data of its host, which the launch template of the compute environment gives.
#[test]
fn a_job_on_ec2_has_what_its_host_is_given() {
    let submit = || atk(json!([allow(json!("batch:SubmitJob"), "*")]));
    let of = |parts: Vec<Value>, on: &str, caller: Vec<Value>| {
        import(vec![parts, vec![batch_job(on), run()], logins(), caller])
    };
    let template = |text: &str, latest: i64| group("1", latest, json!(coded(text))).remove(0);
    let by = |version: Value| json!([{"launch_template_id": "lt-1", "launch_template_name": "", "version": version}]);
    let hosts = |text: &str, latest: i64, version: Value| {
        let mut out = batch_hosts("MANAGED", by(version));
        out.push(template(text, latest));
        out
    };
    let clean = "#!/bin/sh\nrun\n";
    let held = of(hosts(&script(), 1, json!("$Latest")), "EC2", submit());
    assert!(held.may("IamRoleAtk", "read", DB), "{}", held.out);
    held.is_followed();
    // The version is the default one where none is named, and the state holds the latest.
    for version in [json!(null), json!(""), json!("$Default"), json!("1")] {
        assert!(of(hosts(&script(), 1, version), "EC2", submit()).may("IamRoleAtk", "read", DB));
    }
    let not = of(hosts(clean, 1, json!("$Latest")), "EC2", submit());
    assert!(!not.may("IamRoleAtk", "read", DB), "{}", not.out);
    let none = of(batch_hosts("MANAGED", json!([])), "EC2", submit());
    assert!(!none.may("IamRoleAtk", "read", DB), "{}", none.out);
    let fargate = of(hosts(&script(), 1, json!("$Latest")), "FARGATE", submit());
    assert!(!fargate.may("IamRoleAtk", "read", DB), "{}", fargate.out);
    // An environment on Fargate has no template, and one on EC2 that does not say gives something.
    for (on, may) in [("FARGATE", false), ("EC2", true)] {
        let mut parts = batch_hosts("MANAGED", json!([]));
        let another = json!([{"type": on}]);
        let more =
            json!({"compute_resources": another, "arn": arn("batch", "compute-environment/y")});
        let mut environment = with(parts[2].clone(), more);
        environment["address"] = json!("aws_batch_compute_environment.y");
        environment["name"] = json!("y");
        parts.push(environment);
        let out = of(parts, "EC2", submit());
        assert_eq!(out.may("IamRoleAtk", "read", DB), may, "{on}\n{}", out.out);
    }
    // Whoever may only describe the job does not read its host.
    let viewer = atk(json!([allow(json!("batch:DescribeJobDefinitions"), "*")]));
    let viewer = of(hosts(&script(), 1, json!("$Latest")), "EC2", viewer);
    assert!(!viewer.may("IamRoleAtk", "read", DB), "{}", viewer.out);
    // What the state does not show is not nothing.
    let open = [
        (
            hosts(clean, 3, json!("2")),
            "the state holds the latest one only",
        ),
        (
            batch_hosts("MANAGED", by(json!("1"))),
            "the state does not show the launch template lt-1",
        ),
        (
            batch_hosts("UNMANAGED", json!([])),
            "the state does not show every host its jobs run on",
        ),
        (vec![], "the state does not show every host its jobs run on"),
    ];
    for (parts, lack) in open {
        let out = of(parts, "EC2", submit());
        assert!(out.may("IamRoleAtk", "read", DB), "{lack}\n{}", out.out);
        let said = |l: &str| l.contains(lack) && l.contains("what it is given is not proved");
        assert!(out.out.lines().any(said), "{lack}\n{}", out.out);
    }
}

/// The hosts of tasks that the state ties to none may be others than it shows, with user data of their own.
#[test]
fn a_task_on_hosts_that_the_state_does_not_show_may_be_given_more() {
    let of = |on: &str, caller: Vec<Value>| {
        let mut t = task(json!({"name": "c", "environment": []}));
        t["values"]["requires_compatibilities"] = json!([on]);
        import(vec![vec![t, run()], logins(), caller])
    };
    let out = of("EC2", inside());
    assert!(out.may("IamRoleAtk", "read", DB), "{}", out.out);
    let said = |l: &str| l.contains("does not show every host") && l.contains("is not proved");
    assert!(out.out.lines().any(said), "{}", out.out);
    assert!(!of("FARGATE", inside()).may("IamRoleAtk", "read", DB));
    assert!(!of("EC2", viewer()).may("IamRoleAtk", "read", DB));
}

/// A secret whose value looks like JSON and is not is read word by word, as an environment is. The place of the
/// login is known by the other secret, so nothing else gives it to who reads this one.
#[test]
fn base64_in_a_secret_that_is_cut_is_read() {
    let version = |name: &str, value: String| {
        res(
            &format!("aws_secretsmanager_secret_version.{name}"),
            json!({"secret_id": secret_arn(name), "secret_string": value, "region": R}),
        )
    };
    let of = |inner: &str| {
        let reader = json!([allow(
            json!("secretsmanager:GetSecretValue"),
            &format!("{}*", secret_arn("cut"))
        )]);
        import(vec![
            vec![
                secret_in(A, "cut"),
                version("cut", format!("{{\"x\": \"{}", coded(inner))),
                secret_in(A, "db"),
                version("db", PASSWORD.to_string()),
            ],
            logins(),
            atk(reader),
        ])
        .may("IamRoleAtk", "read", DB)
    };
    assert!(of(&json!({"password": PASSWORD}).to_string()));
    assert!(!of(&json!({"password": "nothing-of-note"}).to_string()));
}
