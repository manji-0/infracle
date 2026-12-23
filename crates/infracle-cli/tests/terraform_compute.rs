//! What `infracle import terraform` says of compute it does not read (docs/compute-roles.md,
//! Implemented (P51a)): a note on each resource that names a role or a service account of the state,
//! and one on the actions on compute a set holds. No declaration comes of either.

mod common;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";

fn res(address: &str, values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name,
           "schema_version": 0, "values": values})
}

fn role_in(account: &str, address: &str, name: &str, service: &str) -> Value {
    let trust = json!({"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                      "Principal": {"Service": service}}]});
    res(
        address,
        json!({"name": name, "id": name, "arn": format!("arn:aws:iam::{account}:role/{name}"),
               "assume_role_policy": trust.to_string()}),
    )
}

fn role(name: &str, service: &str) -> Value {
    role_in(A, &format!("aws_iam_role.{name}"), name, service)
}

fn role_arn(name: &str) -> String {
    format!("arn:aws:iam::{A}:role/{name}")
}

fn profile_in(account: &str, address: &str, name: &str, role: &str) -> Value {
    res(
        address,
        json!({"name": name, "id": name, "role": role,
               "arn": format!("arn:aws:iam::{account}:instance-profile/{name}")}),
    )
}

fn account(name: &str) -> Value {
    let email = format!("{name}@p-1.iam.gserviceaccount.com");
    res(
        &format!("google_service_account.{name}"),
        json!({"account_id": name, "email": email, "project": "p-1", "unique_id": "1234567890",
               "id": format!("projects/p-1/serviceAccounts/{email}"),
               "name": format!("projects/p-1/serviceAccounts/{email}")}),
    )
}

fn import_of(resources: Vec<Value>) -> String {
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                       "values": {"root_module": {"resources": resources}}});
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    std::fs::write(&path, state.to_string()).unwrap();
    let run = infracle(&["import", "terraform", &path.display().to_string()]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    run.stdout
}

/// The notes of `owner`, without their front.
fn notes<'o>(out: &'o str, owner: &str) -> Vec<&'o str> {
    let front = format!("// note: {owner}: ");
    out.lines().filter_map(|l| l.strip_prefix(&front)).collect()
}

const ONE: &str = "; whoever may change it may act as that role, and who may is not read";

#[test]
fn a_resource_that_names_a_role_gets_a_note_and_no_declaration() {
    let out = import_of(vec![
        role("admin", "sagemaker.amazonaws.com"),
        res(
            "aws_sagemaker_notebook_instance.nb",
            json!({"name": "nb", "role_arn": role_arn("admin")}),
        ),
    ]);
    assert_eq!(
        notes(&out, "aws_sagemaker_notebook_instance.nb"),
        [format!("it names aws_iam_role.admin (role_arn){ONE}")]
    );
    assert!(out.contains("// not modeled: aws_sagemaker_notebook_instance.nb"));
    assert!(!out.contains("const SagemakerNotebook"), "{out}");
}

#[test]
fn a_group_leads_to_the_role_by_its_template_and_the_instance_profile() {
    let by = "by way of aws_launch_template.app and aws_iam_instance_profile.app";
    let base = |group: Value| {
        vec![
            role("admin", "ec2.amazonaws.com"),
            profile_in(A, "aws_iam_instance_profile.app", "app", "admin"),
            res(
                "aws_launch_template.app",
                json!({"id": "lt-1", "name": "web", "arn": format!("arn:aws:ec2:r:{A}:launch-template/lt-1"),
                       "iam_instance_profile": [{"name": "app", "arn": ""}]}),
            ),
            res("aws_autoscaling_group.app", group),
        ]
    };
    let arn = format!("arn:aws:autoscaling:r:{A}:autoScalingGroup:x:autoScalingGroupName/g");
    let mixed = |spec: Value, over: Value| {
        json!({"arn": arn, "mixed_instances_policy": [{"launch_template": [{
            "launch_template_specification": [spec],
            "override": [{"launch_template_specification": [over]}]}]}]})
    };
    for (group, attribute) in [
        (
            json!({"arn": arn, "launch_template": [{"id": "lt-1"}]}),
            "launch_template",
        ),
        (
            json!({"arn": arn, "launch_template": [{"name": "web"}]}),
            "launch_template",
        ),
        (
            mixed(json!({"launch_template_id": "lt-1"}), json!({})),
            "mixed_instances_policy",
        ),
        (
            mixed(json!({}), json!({"launch_template_name": "web"})),
            "mixed_instances_policy",
        ),
    ] {
        let out = import_of(base(group));
        assert_eq!(
            notes(&out, "aws_autoscaling_group.app"),
            [format!(
                "it names aws_iam_role.admin {by} ({attribute}){ONE}"
            )],
            "{out}"
        );
    }
    // A group that names another template, or one by a name that is no template's.
    let out = import_of(base(
        json!({"arn": arn, "name": "web", "launch_template": [{"id": "lt-2"}]}),
    ));
    assert!(notes(&out, "aws_autoscaling_group.app").is_empty(), "{out}");
}

#[test]
fn a_launch_configuration_leads_there_by_its_name() {
    let out = import_of(vec![
        role("admin", "ec2.amazonaws.com"),
        profile_in(A, "aws_iam_instance_profile.app", "app", "admin"),
        res(
            "aws_launch_configuration.old",
            json!({"id": "old-1", "name": "old-1", "iam_instance_profile": "app"}),
        ),
        res(
            "aws_autoscaling_group.app",
            json!({"launch_configuration": "old-1"}),
        ),
    ]);
    assert_eq!(
        notes(&out, "aws_autoscaling_group.app"),
        [format!(
            "it names aws_iam_role.admin by way of aws_launch_configuration.old and \
             aws_iam_instance_profile.app (launch_configuration){ONE}"
        )]
    );
}

#[test]
fn a_name_means_the_role_of_its_own_account() {
    let b = "222222222222";
    let template = |account: &str| {
        res(
            "aws_launch_template.app",
            json!({"id": "lt-1", "name": "web", "iam_instance_profile": [{"name": "app"}],
                   "arn": format!("arn:aws:ec2:r:{account}:launch-template/lt-1")}),
        )
    };
    let state = |t: Value| {
        vec![
            role_in(A, "aws_iam_role.one", "app", "ec2.amazonaws.com"),
            profile_in(A, "aws_iam_instance_profile.one", "app", "app"),
            role_in(b, "aws_iam_role.two", "app", "ec2.amazonaws.com"),
            profile_in(b, "aws_iam_instance_profile.two", "app", "app"),
            t,
        ]
    };
    let out = import_of(state(template(b)));
    let n = notes(&out, "aws_launch_template.app").join("\n");
    assert!(
        n.contains("aws_iam_role.two") && !n.contains("aws_iam_role.one"),
        "{n}"
    );
    // With no account it may be of either.
    let mut nowhere = template(b);
    nowhere["values"].as_object_mut().unwrap().remove("arn");
    let out = import_of(state(nowhere));
    let n = notes(&out, "aws_launch_template.app").join("\n");
    assert!(
        n.contains("aws_iam_role.two") && n.contains("aws_iam_role.one"),
        "{n}"
    );
    assert!(n.contains("may act as those roles"), "{n}");
}

#[test]
fn what_only_lets_a_role_in_or_mentions_it_gets_no_note() {
    let arn = role_arn("admin");
    let policy = json!({"Statement": [{"Effect": "Allow", "Principal": {"AWS": arn},
                                       "Action": "*", "Resource": [arn]}]})
    .to_string();
    for (address, values) in [
        ("aws_ecr_repository_policy.p", json!({"policy": policy})),
        ("aws_vpc_endpoint.p", json!({"policy": policy})),
        ("aws_eks_access_entry.p", json!({"principal_arn": arn})),
        (
            "aws_lakeformation_permissions.p",
            json!({"principal": arn, "id": arn}),
        ),
        (
            "aws_vpc_endpoint_service_allowed_principal.p",
            json!({"principal_arn": arn}),
        ),
        (
            "aws_ssm_parameter.p",
            json!({"value": "x", "tags": {"r": arn}}),
        ),
        (
            "aws_apprunner_service.p",
            json!({"environment_variables": {"ROLE": arn}}),
        ),
        // Text that merely contains an ARN, and a role by a name no attribute says is one.
        (
            "aws_ssm_document.p",
            json!({"content": format!("role: {arn}")}),
        ),
        (
            "aws_sagemaker_notebook_instance.p",
            json!({"name": "admin"}),
        ),
        (
            "aws_iam_role_policies_exclusive.p",
            json!({"role_name": "admin", "x": arn}),
        ),
    ] {
        let out = import_of(vec![
            role("admin", "ec2.amazonaws.com"),
            res(address, values),
        ]);
        assert!(notes(&out, address).is_empty(), "{out}");
    }
}

#[test]
fn json_in_a_value_is_read_and_its_secrets_are_not_written() {
    let containers = json!([{"name": "app", "environment": [
        {"name": "ROLE", "value": role_arn("admin")}, {"name": "PASSWORD", "value": "hunter2"}]}]);
    let job = json!({"image": "x", "jobRoleArn": role_arn("admin"),
                     "executionRoleArn": role_arn("pull"),
                     "environment": [{"name": "PASSWORD", "value": "hunter2"}]});
    let out = import_of(vec![
        role("admin", "ecs-tasks.amazonaws.com"),
        role("pull", "ecs-tasks.amazonaws.com"),
        res(
            "aws_ecs_task_definition.app",
            json!({"family": "app", "container_definitions": containers.to_string()}),
        ),
        res(
            "aws_batch_job_definition.job",
            json!({"container_properties": job.to_string()}),
        ),
    ]);
    // An environment value only tells the code which role to ask for.
    assert!(
        notes(&out, "aws_ecs_task_definition.app").is_empty(),
        "{out}"
    );
    assert_eq!(
        notes(&out, "aws_batch_job_definition.job"),
        [
            format!("it names aws_iam_role.admin (container_properties){ONE}"),
            "its containers are started with aws_iam_role.pull (container_properties), which they \
             do not get themselves; the secrets it may give them are not read"
                .to_string()
        ]
    );
    assert!(!out.contains("hunter2"), "{out}");
}

#[test]
fn a_service_names_the_role_of_its_task_definition() {
    let task = format!("arn:aws:ecs:r:{A}:task-definition/app:3");
    for name in [task.as_str(), "app:3", "app"] {
        let out = import_of(vec![
            role("admin", "ecs-tasks.amazonaws.com"),
            res(
                "aws_ecs_task_definition.app",
                json!({"family": "app", "revision": 3, "arn": task, "task_role_arn": role_arn("admin")}),
            ),
            res("aws_ecs_service.app", json!({"task_definition": name})),
        ]);
        assert_eq!(
            notes(&out, "aws_ecs_service.app"),
            [format!(
                "it names aws_iam_role.admin by way of aws_ecs_task_definition.app \
                 (task_definition){ONE}"
            )],
            "{name}\n{out}"
        );
    }
}

#[test]
fn the_attributes_that_hold_a_name_are_read_by_name() {
    let setting = |name: &str, value: &str| json!({"setting": [{"namespace": "x", "name": name, "value": value}]});
    for (address, values) in [
        ("aws_emr_cluster.x", json!({"service_role": "admin"})),
        (
            "aws_emr_cluster.x",
            json!({"ec2_attributes": [{"instance_profile": "app"}]}),
        ),
        ("aws_glue_crawler.x", json!({"role": "admin"})),
        ("aws_ssm_activation.x", json!({"iam_role": "admin"})),
        (
            "aws_elastic_beanstalk_environment.x",
            setting("IamInstanceProfile", "app"),
        ),
        (
            "aws_elastic_beanstalk_environment.x",
            setting("ServiceRole", "admin"),
        ),
    ] {
        let out = import_of(vec![
            role("admin", "ec2.amazonaws.com"),
            profile_in(A, "aws_iam_instance_profile.app", "app", "admin"),
            res(address, values),
        ]);
        let n = notes(&out, address);
        assert_eq!(n.len(), 1, "{out}");
        assert!(n[0].starts_with("it names aws_iam_role.admin"), "{n:?}");
    }
}

#[test]
fn a_null_role_a_role_outside_the_state_and_a_state_with_no_iam_give_no_note() {
    let nb = |v: Value| res("aws_sagemaker_notebook_instance.nb", v);
    for state in [
        vec![
            role("admin", "ec2.amazonaws.com"),
            nb(json!({"role_arn": null})),
        ],
        vec![
            role("admin", "ec2.amazonaws.com"),
            nb(json!({"role_arn": "arn:aws:iam::222222222222:role/admin"})),
        ],
        vec![nb(json!({"role_arn": role_arn("admin")}))],
    ] {
        let out = import_of(state);
        assert!(!out.contains("it names"), "{out}");
    }
}

#[test]
fn an_arn_leads_to_a_role_whose_own_arn_the_state_does_not_give() {
    let mut nameless = role("admin", "ec2.amazonaws.com");
    nameless["values"].as_object_mut().unwrap().remove("arn");
    for (name, some) in [("admin", true), ("x-admin", false)] {
        let out = import_of(vec![
            nameless.clone(),
            res(
                "aws_sagemaker_notebook_instance.nb",
                json!({"role_arn": role_arn(name)}),
            ),
        ]);
        assert_eq!(
            notes(&out, "aws_sagemaker_notebook_instance.nb").len(),
            usize::from(some),
            "{out}"
        );
    }
}

#[test]
fn a_template_of_cloudformation_is_read_and_a_list_of_resources_is_not() {
    let template = |resource: Value| json!({"template_body": json!({"Resources": {"X": resource}}).to_string()});
    let arn = role_arn("admin");
    for (values, count) in [
        (
            template(json!({"Type": "AWS::Lambda::Function", "Properties": {"Role": arn}})),
            1,
        ),
        (
            template(
                json!({"Type": "AWS::S3::BucketPolicy", "Properties": {"PolicyDocument":
                {"Statement": [{"Principal": {"AWS": arn}}]}}}),
            ),
            0,
        ),
        (json!({"resources": [arn]}), 0),
    ] {
        let out = import_of(vec![
            role("admin", "ec2.amazonaws.com"),
            res("aws_cloudformation_stack.x", values),
        ]);
        assert_eq!(
            notes(&out, "aws_cloudformation_stack.x").len(),
            count,
            "{out}"
        );
    }
}

#[test]
fn an_action_the_policy_names_is_listed_beside_a_star() {
    let n = unread(
        batch(json!([allow(json!(["*", "ecs:ExecuteCommand"]), "*")])),
        vec![service_in(A, "app")],
    );
    assert_eq!(n.len(), 2, "{n:?}");
    assert!(
        n.iter().any(|n| n.contains("ecs:ExecuteCommand may run")),
        "{n:?}"
    );
}

#[test]
fn a_managed_group_leads_to_the_service_account_of_its_template() {
    let url = "https://www.googleapis.com/compute/v1/projects/p-1/global/instanceTemplates/web";
    let email = "admin@p-1.iam.gserviceaccount.com";
    let out = import_of(vec![
        account("admin"),
        res(
            "google_compute_instance_template.web",
            json!({"id": "projects/p-1/global/instanceTemplates/web", "self_link": url,
                   "service_account": [{"email": email, "scopes": []}]}),
        ),
        res(
            "google_compute_instance_group_manager.web",
            json!({"version": [{"instance_template": format!("{url}?uniqueId=42")}]}),
        ),
        res(
            "google_cloud_run_v2_job.job",
            json!({"creator": email, "template": [{"template": [{"service_account": email}]}]}),
        ),
        res(
            "google_cloud_run_v2_job.other",
            json!({"creator": email, "last_modifier": email}),
        ),
        res(
            "google_bigquery_dataset.d",
            json!({"access": [{"user_by_email": email}]}),
        ),
        res(
            "google_cloud_run_v2_job_iam_member.m",
            json!({"member": format!("serviceAccount:{email}"), "x": email}),
        ),
    ]);
    let end = "; whoever may change it may act as that account, and who may is not read";
    assert_eq!(
        notes(&out, "google_compute_instance_group_manager.web"),
        [format!(
            "it names google_service_account.admin by way of \
             google_compute_instance_template.web (version){end}"
        )]
    );
    assert_eq!(
        notes(&out, "google_cloud_run_v2_job.job"),
        [format!(
            "it names google_service_account.admin (template){end}"
        )]
    );
    for quiet in [
        "google_cloud_run_v2_job.other",
        "google_bigquery_dataset.d",
        "google_cloud_run_v2_job_iam_member.m",
    ] {
        assert!(notes(&out, quiet).is_empty(), "{quiet}\n{out}");
    }
}

// ---- the actions a set holds -------------------------------------------------------------------

/// `aws_iam_role.batch`, which runs on compute the state does not hold, with these statements.
fn batch(statements: Value) -> Vec<Value> {
    let policy = json!({"Version": "2012-10-17", "Statement": statements}).to_string();
    vec![
        role("batch", "events.amazonaws.com"),
        res(
            "aws_iam_role_policy.batch",
            json!({"name": "p", "role": "batch", "policy": policy}),
        ),
    ]
}

fn allow(action: Value, resource: &str) -> Value {
    json!({"Effect": "Allow", "Action": action, "Resource": resource})
}

fn service_in(account: &str, name: &str) -> Value {
    res(
        &format!("aws_ecs_service.{name}"),
        json!({"name": name, "arn": format!("arn:aws:ecs:r:{account}:service/c/{name}"),
               "launch_type": "FARGATE"}),
    )
}

/// What the note of `aws_iam_role.batch` says of its actions, or nothing.
fn unread(mut state: Vec<Value>, more: Vec<Value>) -> Vec<String> {
    state.extend(more);
    notes(&import_of(state), "aws_iam_role.batch")
        .into_iter()
        .filter(|n| n.contains("not read"))
        .map(String::from)
        .collect()
}

#[test]
fn a_set_s_actions_on_a_kind_of_the_state_are_one_note_for_each_service() {
    let set = batch(json!([allow(
        json!([
            "ecs:UpdateService",
            "ecs:DeleteService",
            "ecs:ExecuteCommand",
            "glue:StartJobRun"
        ]),
        "*"
    )]));
    let on = "aws_ecs_service.app";
    assert_eq!(
        unread(set, vec![service_in(A, "app")]),
        [format!(
            "not read of its ecs actions: on an ECS service or task ({on}), ecs:ExecuteCommand may run \
             code in it as its role; ecs:UpdateService and \
             ecs:DeleteService may stop or delete it"
        )]
    );
}

#[test]
fn an_action_on_a_kind_the_state_shows_nothing_of_has_no_note() {
    let set = || batch(json!([allow(json!("ecs:ExecuteCommand"), "*")]));
    assert!(unread(set(), vec![]).is_empty());
    // One of another account is not the set's.
    assert!(unread(set(), vec![service_in("222222222222", "app")]).is_empty());
    // A role that tasks take and nothing in the state names runs on something outside it.
    let tasks = role("task", "ecs-tasks.amazonaws.com");
    assert_eq!(
        unread(set(), vec![tasks.clone()]),
        [
            "not read of its ecs actions: on an ECS service or task (none in the state, which names \
             aws_iam_role.task nowhere, and its trust names ecs-tasks.amazonaws.com), \
             ecs:ExecuteCommand may run code in it as its role"
        ]
    );
    // One that a resource of the state names is accounted for.
    let nb = res(
        "aws_sagemaker_notebook_instance.nb",
        json!({"role_arn": role_arn("task")}),
    );
    assert!(unread(set(), vec![tasks, nb]).is_empty());
}

#[test]
fn a_note_names_only_what_the_statements_reach() {
    let app = format!("arn:aws:ecs:r:{A}:service/c/app");
    let both = || vec![service_in(A, "app"), service_in(A, "web")];
    let update = json!("ecs:UpdateService");
    let n = unread(batch(json!([allow(update.clone(), &app)])), both());
    assert!(n[0].contains("(aws_ecs_service.app)"), "{n:?}");
    let denied = json!([allow(update.clone(), "*"),
                        {"Effect": "Deny", "Action": "ecs:*", "Resource": app}]);
    let n = unread(batch(denied), both());
    assert!(n[0].contains("(aws_ecs_service.web)"), "{n:?}");
    let all = json!([allow(update.clone(), "*"),
                     {"Effect": "Deny", "Action": "ecs:*", "Resource": "*"}]);
    assert!(unread(batch(all), both()).is_empty());
    // A Deny under a condition does not always hold.
    let some = json!([allow(update.clone(), "*"),
        {"Effect": "Deny", "Action": "ecs:*", "Resource": "*",
         "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}}}]);
    assert_eq!(unread(batch(some), both()).len(), 1);
    // A condition on iam:PassedToService leaves iam:PassRole alone.
    let pass = json!([{"Effect": "Allow", "Action": ["iam:PassRole", "ecs:UpdateService"],
        "Resource": "*", "Condition": {"StringEquals": {"iam:PassedToService": "ecs.amazonaws.com"}}}]);
    assert!(unread(batch(pass), both()).is_empty());
}

#[test]
fn a_permissions_boundary_takes_out_what_it_does_not_allow() {
    let boundary = |action: &str| {
        let arn = format!("arn:aws:iam::{A}:policy/edge");
        let policy = json!({"Statement": [allow(json!(action), "*")]}).to_string();
        let mut state = batch(json!([allow(json!("ecs:UpdateService"), "*")]));
        state[0]["values"]["permissions_boundary"] = json!(arn);
        state.push(res(
            "aws_iam_policy.edge",
            json!({"name": "edge", "arn": arn, "policy": policy}),
        ));
        unread(state, vec![service_in(A, "app")])
    };
    assert!(boundary("s3:*").is_empty());
    assert_eq!(boundary("ecs:*").len(), 1);
}

#[test]
fn a_pattern_is_counted_and_a_star_is_one_note() {
    let cluster = || {
        vec![res(
            "aws_eks_cluster.main",
            json!({"name": "main", "arn": format!("arn:aws:eks:r:{A}:cluster/main")}),
        )]
    };
    let n = unread(batch(json!([allow(json!("eks:*"), "*")])), cluster());
    assert_eq!(n.len(), 1, "{n:?}");
    assert!(n[0].contains(" more by eks:*"), "{n:?}");
    assert!(n[0].len() < 700, "{n:?}");
    // What the policy names is listed, and never only counted.
    let n = unread(
        batch(json!([allow(
            json!(["eks:*", "eks:MutateViaKubernetesApi"]),
            "*"
        )])),
        cluster(),
    );
    assert!(n[0].contains("eks:MutateViaKubernetesApi may"), "{n:?}");
    for statement in [
        allow(json!("*"), "*"),
        json!({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}),
    ] {
        let n = unread(batch(json!([statement])), cluster());
        assert_eq!(n.len(), 1, "{n:?}");
        assert!(
            n[0].contains("actions that are not read, on an EKS cluster"),
            "{n:?}"
        );
        assert!(n[0].len() < 300, "{n:?}");
    }
}

#[test]
fn a_host_of_tasks_is_one_only_with_capacity_of_the_account() {
    let run = || batch(json!([allow(json!("ecs:RunTask"), "*")]));
    let service = |values: Value| {
        let mut r = service_in(A, "app");
        for (k, v) in values.as_object().unwrap() {
            r["values"][k] = v.clone();
        }
        unread(run(), vec![r]).join("")
    };
    let host = "a host of ECS tasks (aws_ecs_service.app)";
    assert!(!service(json!({})).contains(host));
    // "Defaults to `EC2`" (the provider).
    assert!(service(json!({"launch_type": null})).contains(host));
    let strategy = |p: &str| json!({"launch_type": "", "capacity_provider_strategy": [{"capacity_provider": p}]});
    assert!(!service(strategy("FARGATE_SPOT")).contains(host));
    assert!(service(strategy("mine")).contains(host));
}

#[test]
fn a_grant_of_google_cloud_is_read_by_its_role_and_its_project() {
    let grant = |role: &str, project: &str| {
        res(
            "google_project_iam_member.g",
            json!({"project": project, "role": role, "condition": [],
                   "member": "serviceAccount:ci@p-1.iam.gserviceaccount.com"}),
        )
    };
    let job = || {
        res(
            "google_cloud_run_v2_job.job",
            json!({"project": "p-1", "name": "job"}),
        )
    };
    let of = |state: Vec<Value>| -> Vec<String> {
        notes(&import_of(state), "google_service_account.ci")
            .into_iter()
            .filter(|n| n.contains("not read"))
            .map(String::from)
            .collect()
    };
    let n = of(vec![
        account("ci"),
        job(),
        grant("roles/run.developer", "p-1"),
    ]);
    assert_eq!(n.len(), 1, "{n:?}");
    assert!(
        n[0].starts_with(
            "not read of its run actions: on a Cloud Run job (google_cloud_run_v2_job.job), "
        ) && n[0].contains("may run code in it as its service account"),
        "{n:?}"
    );
    assert!(of(vec![
        account("ci"),
        job(),
        grant("roles/run.developer", "p-2")
    ])
    .is_empty());
    assert!(of(vec![account("ci"), grant("roles/run.developer", "p-1")]).is_empty());
    let n = of(vec![account("ci"), job(), grant("roles/editor", "p-1")]);
    assert!(n[0].starts_with("roles/editor also holds "), "{n:?}");
    // A cluster outside the state that a workload identity of the state is of.
    let pool = res(
        "google_service_account_iam_member.wi",
        json!({"role": "roles/iam.workloadIdentityUser", "condition": [],
               "service_account_id": "projects/p-1/serviceAccounts/ci@p-1.iam.gserviceaccount.com",
               "member": "serviceAccount:p-1.svc.id.goog[web/app]"}),
    );
    let n = of(vec![
        account("ci"),
        pool,
        grant("roles/container.developer", "p-1"),
    ]);
    assert!(
        n[0].contains("a GKE cluster (none in the state, which names the workload identity"),
        "{n:?}"
    );
}
