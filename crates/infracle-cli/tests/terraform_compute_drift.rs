//! What `drift` says of the `runsAs` of the compute that runs as a role (docs/compute-roles.md, Implemented
//! (P51f)): a set that the state names for the component itself has to be there, one that is only read toward
//! reachable may be left out by the `override` that the notes recommend, and one that the state does not give
//! is a difference.

mod common;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";
const R: &str = "ap-northeast-1";
const P: &str = "patterns-synthetic";
const TASKS: &str = "ecs-tasks.amazonaws.com";
const EC2: &str = "ec2.amazonaws.com";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    let v = values.as_object_mut().unwrap();
    v.entry("id").or_insert(json!(name));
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

fn role(name: &str, service: &str) -> Value {
    let trust = json!({"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
        "Action": "sts:AssumeRole", "Principal": {"Service": service}}]});
    res(
        &format!("aws_iam_role.{name}"),
        json!({"name": name, "arn": role_arn(name), "assume_role_policy": trust.to_string()}),
    )
}

/// Of a kind: its declaration, the state, the sets that it proves and those that it does not.
struct Kind {
    name: &'static str,
    state: Vec<Value>,
    proved: Vec<&'static str>,
    assumed: Vec<&'static str>,
}

/// A group whose instances run as `host`, and the capacity provider `cp` of the cluster `shop` on it.
fn hosts() -> Vec<Value> {
    let group = "autoScalingGroup:x:autoScalingGroupName/web";
    vec![
        role("host", EC2),
        res(
            "aws_iam_instance_profile.host",
            json!({"name": "host", "role": "host",
                   "arn": format!("arn:aws:iam::{A}:instance-profile/host")}),
        ),
        res(
            "aws_launch_template.web",
            json!({"id": "lt-1", "name": "web", "default_version": 1, "latest_version": 1, "region": R,
                   "arn": arn("ec2", "launch-template/lt-1"),
                   "iam_instance_profile": [{"name": "host"}]}),
        ),
        res(
            "aws_autoscaling_group.web",
            json!({"name": "web", "min_size": 1, "region": R, "arn": arn("autoscaling", group),
                   "launch_template": [{"id": "lt-1", "version": "$Latest"}]}),
        ),
        res(
            "aws_ecs_capacity_provider.cp",
            json!({"name": "cp", "region": R, "arn": arn("ecs", "capacity-provider/cp"),
                   "auto_scaling_group_provider": [{"auto_scaling_group_arn": arn("autoscaling", group)}]}),
        ),
        res(
            "aws_ecs_cluster_capacity_providers.shop",
            json!({"cluster_name": "shop", "capacity_providers": ["cp"], "region": R}),
        ),
    ]
}

fn definition(on: &str) -> Value {
    res(
        "aws_ecs_task_definition.app",
        json!({"family": "app", "revision": 3, "region": R, "container_definitions": "[]",
               "arn": arn("ecs", "task-definition/app:3"), "requires_compatibilities": [on],
               "task_role_arn": role_arn("run")}),
    )
}

fn service(more: Value) -> Value {
    let service = json!({"name": "web", "cluster": "shop", "region": R, "task_definition": "app:3",
                         "arn": arn("ecs", "service/shop/web")});
    with(res("aws_ecs_service.app", service), more)
}

fn on_hosts() -> Vec<Value> {
    let strategy = json!({"capacity_provider_strategy": [{"capacity_provider": "cp"}]});
    let mut out = vec![role("run", TASKS), definition("EC2"), service(strategy)];
    out.extend(hosts());
    out
}

fn eks() -> Vec<Value> {
    let cluster = json!({"name": "c", "region": R, "arn": arn("eks", "cluster/c"),
                         "access_config": [], "compute_config": [], "identity": [{"oidc": [{"issuer":
                             format!("https://oidc.eks.{R}.amazonaws.com/id/AA")}]}]});
    let nodes = json!({"cluster_name": "c", "node_group_name": "n", "region": R, "launch_template": [],
                       "arn": arn("eks", "nodegroup/c/n/1"), "node_role_arn": role_arn("node")});
    let pod = json!({"cluster_name": "c", "namespace": "n", "service_account": "s", "region": R,
                     "association_arn": arn("eks", "podidentityassociation/c/a-1"),
                     "role_arn": role_arn("pod")});
    vec![
        role("node", EC2),
        role("pod", "pods.eks.amazonaws.com"),
        res("aws_eks_cluster.c", cluster),
        res("aws_eks_node_group.n", nodes),
        res("aws_eks_pod_identity_association.p", pod),
    ]
}

fn of_aws() -> Vec<Kind> {
    let job = |on: &str| {
        let container = json!({"image": "x", "jobRoleArn": role_arn("run")});
        res(
            "aws_batch_job_definition.x",
            json!({"name": "x", "region": R, "type": "container", "revision": 4,
                   "platform_capabilities": [on], "container_properties": container.to_string(),
                   "arn": arn("batch", "job-definition/x:4")}),
        )
    };
    let simple = |address: &str, key: &str, arn: String, service: &str, name: &'static str| {
        let mut values = json!({"name": "x", "region": R, "id": arn, "arn": arn});
        values[key] = json!(role_arn("run"));
        let known = Kind {
            name,
            state: vec![role("run", service), res(address, values.clone())],
            proved: vec!["IamRoleRun"],
            assumed: vec![],
        };
        // Without the attribute, each role that trusts the service only may be the one.
        values[key] = Value::Null;
        let unknown = Kind {
            name,
            state: vec![role("run", service), res(address, values)],
            proved: vec![],
            assumed: vec!["IamRoleRun"],
        };
        [known, unknown]
    };
    let mut out = vec![
        Kind {
            name: "EcsServiceApp",
            state: vec![
                role("run", TASKS),
                definition("FARGATE"),
                service(json!({"launch_type": "FARGATE"})),
            ],
            proved: vec!["IamRoleRun"],
            assumed: vec![],
        },
        // The state does not hold the task definition.
        Kind {
            name: "EcsServiceApp",
            state: vec![
                role("run", TASKS),
                service(json!({"launch_type": "FARGATE"})),
            ],
            proved: vec![],
            assumed: vec!["IamRoleRun"],
        },
        Kind {
            name: "EcsServiceApp",
            state: on_hosts(),
            proved: vec!["IamRoleRun"],
            assumed: vec!["IamRoleHost"],
        },
        Kind {
            name: "AutoscalingGroupWeb",
            state: on_hosts(),
            proved: vec!["IamRoleHost"],
            assumed: vec!["IamRoleRun"],
        },
        Kind {
            name: "EcsExpressGatewayServiceX",
            state: vec![
                role("run", TASKS),
                res(
                    "aws_ecs_express_gateway_service.x",
                    json!({"service_name": "x", "cluster": "c", "region": R, "primary_container": [],
                           "service_arn": arn("ecs", "service/c/x"), "task_role_arn": role_arn("run")}),
                ),
            ],
            proved: vec!["IamRoleRun"],
            assumed: vec![],
        },
        Kind {
            name: "EcsTaskDefinitionApp",
            state: [vec![role("run", TASKS), definition("EC2")], hosts()].concat(),
            proved: vec!["IamRoleRun"],
            assumed: vec!["IamRoleHost"],
        },
        // An instance that only may be a host of the tasks.
        Kind {
            name: "InstanceI",
            state: [
                vec![role("run", TASKS), definition("EC2")],
                hosts().into_iter().take(2).collect(),
                vec![res(
                    "aws_instance.i",
                    json!({"availability_zone": "ap-northeast-1a", "region": R,
                           "arn": arn("ec2", "instance/i-1"), "iam_instance_profile": "host"}),
                )],
            ]
            .concat(),
            proved: vec!["IamRoleHost"],
            assumed: vec!["IamRoleRun"],
        },
        Kind {
            name: "BatchJobDefinitionX",
            state: vec![role("run", TASKS), job("FARGATE")],
            proved: vec!["IamRoleRun"],
            assumed: vec![],
        },
        Kind {
            name: "BatchJobDefinitionX",
            state: [vec![role("run", TASKS), job("EC2")], hosts()].concat(),
            proved: vec!["IamRoleRun"],
            assumed: vec!["IamRoleHost"],
        },
        Kind {
            name: "EksClusterC",
            state: eks(),
            proved: vec!["IamRolePod"],
            assumed: vec!["IamRoleNode"],
        },
        Kind {
            name: "EksNodeGroupN",
            state: eks(),
            proved: vec!["IamRoleNode"],
            assumed: vec!["IamRolePod"],
        },
    ];
    for (address, key, arn, service, name) in [
        (
            "aws_codebuild_project.x",
            "service_role",
            arn("codebuild", "project/x"),
            "codebuild.amazonaws.com",
            "CodebuildProjectX",
        ),
        (
            "aws_glue_job.x",
            "role_arn",
            arn("glue", "job/x"),
            "glue.amazonaws.com",
            "GlueJobX",
        ),
        (
            "aws_sfn_state_machine.x",
            "role_arn",
            arn("states", "stateMachine:x"),
            "states.amazonaws.com",
            "SfnStateMachineX",
        ),
    ] {
        out.extend(simple(address, key, arn, service, name));
    }
    let [stack, _] = simple(
        "aws_cloudformation_stack.x",
        "iam_role_arn",
        arn("cloudformation", "stack/x/1"),
        "cloudformation.amazonaws.com",
        "CloudformationStackX",
    );
    out.push(stack);
    out
}

fn of_google() -> Vec<Kind> {
    let email = |name: &str| format!("{name}@{P}.iam.gserviceaccount.com");
    let account = |name: &str| {
        res(
            &format!("google_service_account.{name}"),
            json!({"account_id": name, "project": P, "email": email(name),
                   "id": format!("projects/{P}/serviceAccounts/{}", email(name))}),
        )
    };
    let two = || vec![account("run"), account("other")];
    let block = |name: &str| json!([{"service_account": email(name)}]);
    let link = format!("projects/{P}/global/instanceTemplates/web");
    let template = res(
        "google_compute_instance_template.web",
        json!({"name": "web", "project": P, "id": link, "self_link": link, "metadata": {},
               "service_account": [{"email": email("run")}]}),
    );
    let group = res(
        "google_compute_region_instance_group_manager.web",
        json!({"name": "web", "project": P, "region": "asia-northeast1",
               "version": [{"instance_template": link}]}),
    );
    let job = |template: Value| {
        res(
            "google_cloud_run_v2_job.x",
            json!({"name": "x", "project": P, "location": "asia-northeast1", "template": template}),
        )
    };
    let air = |config: Value| {
        res(
            "google_composer_environment.x",
            json!({"name": "x", "project": P, "region": "asia-northeast1", "config": config}),
        )
    };
    let cluster = res(
        "google_container_cluster.c",
        json!({"name": "c", "project": P, "location": "asia-northeast1", "cluster_autoscaling": [],
               "workload_identity_config": [], "id": format!("projects/{P}/locations/asia-northeast1/clusters/c"),
               "node_pool": [{"node_config": block("run")}]}),
    );
    let pool = res(
        "google_container_node_pool.n",
        json!({"name": "n", "project": P, "location": "asia-northeast1", "cluster": "c",
               "node_config": block("other")}),
    );
    let gke = || [two(), vec![cluster.clone(), pool.clone()]].concat();
    let run = || vec!["ServiceAccountRun"];
    let other = || vec!["ServiceAccountOther"];
    let both = || vec!["ServiceAccountRun", "ServiceAccountOther"];
    let mut out = vec![
        Kind {
            name: "RegionInstanceGroupManagerWeb",
            state: [two(), vec![template, group.clone()]].concat(),
            proved: run(),
            assumed: vec![],
        },
        Kind {
            name: "RegionInstanceGroupManagerWeb",
            state: [two(), vec![group]].concat(),
            proved: vec![],
            assumed: both(),
        },
        Kind {
            name: "ContainerClusterC",
            state: gke(),
            proved: run(),
            assumed: other(),
        },
        Kind {
            name: "ContainerNodePoolN",
            state: gke(),
            proved: other(),
            assumed: run(),
        },
    ];
    for (name, known, unknown) in [
        (
            "CloudRunV2JobX",
            job(json!([{"template": [{"service_account": email("run")}]}])),
            job(json!([])),
        ),
        (
            "ComposerEnvironmentX",
            air(json!([{"node_config": [{"service_account": email("run")}]}])),
            air(json!([])),
        ),
    ] {
        for (r, proved, assumed) in [(known, run(), vec![]), (unknown, vec![], both())] {
            out.push(Kind {
                name,
                state: [two(), vec![r]].concat(),
                proved,
                assumed,
            });
        }
    }
    out
}

/// The import of a state, in a file that a model extends.
struct Import {
    dir: tempfile::TempDir,
    out: String,
    state: String,
}

fn import(resources: Vec<Value>) -> Import {
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                       "values": {"root_module": {"resources": resources}}});
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json").display().to_string();
    std::fs::write(&path, state.to_string()).unwrap();
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    std::fs::write(dir.path().join("generated.infra"), &run.stdout).unwrap();
    Import {
        dir,
        out: run.stdout,
        state: path,
    }
}

impl Import {
    fn runs_as(&self, name: &str) -> Vec<String> {
        let front = format!("const {name}: ");
        let line = self.out.lines().find(|l| l.starts_with(&front));
        let line = line.unwrap_or_else(|| panic!("no {name} in {}", self.out));
        let sets = line
            .split_once("runsAs: [")
            .map_or("", |(_, r)| r.split(']').next().unwrap());
        let sets = sets.split(", ").filter(|s| !s.is_empty());
        sets.map(str::to_string).collect()
    }

    /// What `drift` says where an `override` gives `name` these sets.
    fn overridden(&self, name: &str, sets: &[String]) -> Run {
        let any = "const Extra: PermissionSet = { label: \"by hand\", allow: [] }";
        let text = format!(
            "extends \"./generated.infra\"\n{any}\noverride {name} {{ runsAs: [{}] }}\n\
             cannot(Extra, \"write\", {name})\n",
            sets.join(", ")
        );
        let path = self.dir.path().join("intent.infra");
        std::fs::write(&path, text).unwrap();
        let run = infracle(&["drift", &path.display().to_string(), &self.state]);
        let said = run.code == 1 && run.stdout.contains("runsAs: model");
        assert!(run.code == 0 || said, "{}{}", run.stdout, run.stderr);
        run
    }
}

#[test]
fn an_override_may_leave_out_what_is_assumed_and_nothing_that_is_proved() {
    for kind in of_aws().into_iter().chain(of_google()) {
        let name = kind.name;
        let out = import(kind.state);
        let all = out.runs_as(name);
        let mut named: Vec<&str> = [kind.proved.clone(), kind.assumed.clone()].concat();
        for x in &named {
            assert!(all.iter().any(|a| a == x), "{x} on {name}: {all:?}");
        }
        let without = |gone: &[&str]| -> Vec<String> {
            all.iter()
                .filter(|a| !gone.contains(&a.as_str()))
                .cloned()
                .collect()
        };
        // Its own import is no difference, nor is one without any of the assumed.
        for sets in [without(&[]), without(&kind.assumed)] {
            let run = out.overridden(name, &sets);
            assert_eq!(run.code, 0, "{name} {sets:?}: {}", run.stdout);
        }
        for gone in &kind.proved {
            let run = out.overridden(name, &without(&[gone]));
            assert_eq!(run.code, 1, "{name} without {gone}: {}", run.stdout);
        }
        // A set that the state does not give.
        named.push("Extra");
        let more: Vec<String> = named.iter().map(|s| s.to_string()).collect();
        let run = out.overridden(name, &more);
        assert_eq!(run.code, 1, "{name} with another: {}", run.stdout);
    }
}

/// Every kind of compute of the table is compared, so the first line leaves nothing out.
#[test]
fn the_bounds_name_no_compute_that_is_not_compared() {
    let out = import(of_aws().remove(0).state);
    let run = out.overridden("EcsServiceApp", &out.runs_as("EcsServiceApp"));
    let bounds = run.stdout.lines().next().unwrap();
    assert!(bounds.ends_with("; no figure is read"), "{bounds}");
}

/// What is given to the tasks beside a task on the same host is assumed on it.
#[test]
fn the_environment_of_a_neighbour_is_assumed() {
    let given = |family: &str, name: &str| {
        let containers = json!([{"name": "c", "secrets": [{"name": "X", "valueFrom": arn("secretsmanager", &format!("secret:{name}"))}]}]);
        res(
            &format!("aws_ecs_task_definition.{family}"),
            json!({"family": family, "revision": 1, "region": R, "requires_compatibilities": ["EC2"],
                   "arn": arn("ecs", &format!("task-definition/{family}:1")),
                   "task_role_arn": role_arn("run"), "container_definitions": containers.to_string()}),
        )
    };
    let secret = |name: &str| {
        let own = arn("secretsmanager", &format!("secret:{name}"));
        res(
            &format!("aws_secretsmanager_secret.{name}"),
            json!({"name": name, "region": R, "id": own, "arn": own}),
        )
    };
    let out = import(vec![
        role("run", TASKS),
        given("one", "mine"),
        given("two", "theirs"),
        secret("mine"),
        secret("theirs"),
    ]);
    let name = "EcsTaskDefinitionOne";
    let all = out.runs_as(name);
    let own = "EcsTaskDefinitionOneEnvironment";
    let beside = "EcsTaskDefinitionTwoEnvironment";
    assert!(
        [own, beside].iter().all(|e| all.iter().any(|a| a == e)),
        "{all:?}"
    );
    for (gone, code) in [(own, 1), (beside, 0)] {
        let sets: Vec<String> = all.iter().filter(|a| *a != gone).cloned().collect();
        let run = out.overridden(name, &sets);
        assert_eq!(run.code, code, "without {gone}: {}", run.stdout);
    }
}
