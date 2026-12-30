//! The `runsAs` of the compute that runs as a role and the queues and topics that it may send to
//! (docs/compute-roles.md, Implemented (P51f)), and what `drift` says of both: a set that the state names for the component itself has to be there, one that is only read toward
//! reachable may be left out by the `override` that the notes recommend, and one that the state does not give
//! is a difference.

mod common;
use common::unmarked::unmarked;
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

/// What is named, and only may be the thing of the state that has the name.
fn of_aws_by_a_name() -> Vec<Kind> {
    let nobodys = |r: Value| with(r, json!({"arn": null}));
    let twin = |name: &str| {
        let r = with(role(name, "glue.amazonaws.com"), json!({"name": "run"}));
        nobodys(r)
    };
    let job =
        json!({"name": "x", "region": R, "arn": arn("glue", "job/x"), "role_arn": role_arn("run")});
    let revision = json!({"launch_type": "FARGATE", "task_definition": "app:2"});
    let mut named = hosts();
    for r in &mut named {
        if r["type"] == "aws_launch_template" {
            *r = with(r.clone(), json!({"arn": null, "region": null}));
        }
        if r["type"] == "aws_autoscaling_group" {
            *r = with(
                r.clone(),
                json!({"launch_template": [{"name": "web", "version": "$Latest"}]}),
            );
        }
    }
    let mut pods = eks();
    pods[2] = with(pods[2].clone(), json!({"identity": null}));
    let issuer = format!("oidc.eks.{R}.amazonaws.com/id/AA");
    let provider = format!("arn:aws:iam::{A}:oidc-provider/{issuer}");
    let trust = json!({"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
        "Principal": {"Federated": provider},
        "Condition": {"StringEquals": {format!("{issuer}:sub"): "system:serviceaccount:n:s"}}}]});
    let irsa = role("irsa", EC2);
    pods.push(with(irsa, json!({"assume_role_policy": trust.to_string()})));
    vec![
        Kind {
            name: "GlueJobX",
            state: vec![twin("one"), twin("two"), res("aws_glue_job.x", job)],
            proved: vec![],
            assumed: vec!["IamRoleOne", "IamRoleTwo"],
        },
        Kind {
            name: "EcsServiceApp",
            state: vec![role("run", TASKS), definition("FARGATE"), service(revision)],
            proved: vec![],
            assumed: vec!["IamRoleRun"],
        },
        Kind {
            name: "AutoscalingGroupWeb",
            state: named,
            proved: vec![],
            assumed: vec!["IamRoleHost"],
        },
        Kind {
            name: "EksClusterC",
            state: pods,
            proved: vec!["IamRolePod"],
            assumed: vec!["IamRoleNode", "IdentityOidcOidcEksApNortheast1Amazonaws"],
        },
    ]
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
    /// Without the marks.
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
        out: unmarked(&path, &run.stdout),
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
    let named = of_aws().into_iter().chain(of_aws_by_a_name());
    for kind in named.chain(of_google()) {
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

// ---- senders ------------------------------------------------------------------------------------------

const QUEUE: &str = "SqsQueueJobs";
const TOPIC: &str = "PubsubTopicNews";

fn document(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn queue() -> Value {
    let own = arn("sqs", "jobs");
    res(
        "aws_sqs_queue.jobs",
        json!({"id": "jobs", "name": "jobs", "region": R, "arn": own, "policy": ""}),
    )
}

/// The role or the user of a declaration of the import may do `action` on every queue.
fn may(set: &str, action: &str) -> Value {
    let (kind, name) = match set.strip_prefix("IamRole") {
        Some(name) => ("role", name),
        None => ("user", set.strip_prefix("IamUser").unwrap()),
    };
    let allow = json!([{"Effect": "Allow", "Action": action, "Resource": "*"}]);
    let mut values = json!({"name": "send", "policy": document(allow)});
    values[kind] = json!(name.to_lowercase());
    res(&format!("aws_iam_{kind}_policy.send"), values)
}

/// The member publishes, and no default account has Editor, by which it would as well.
fn publishes(member: &str) -> Vec<Value> {
    vec![
        res(
            "google_project_iam_binding.editors",
            json!({"project": P, "role": "roles/editor", "members": [], "condition": []}),
        ),
        res(
            "google_pubsub_topic.news",
            json!({"name": "news", "project": P}),
        ),
        res(
            "google_pubsub_topic_iam_member.m",
            json!({"topic": "news", "project": P, "role": "roles/pubsub.publisher", "member": member,
                   "condition": []}),
        ),
    ]
}

impl Import {
    fn senders(&self, channel: &str) -> Vec<String> {
        let front = format!("const {channel}: ");
        let line = self.out.lines().find(|l| l.starts_with(&front)).unwrap();
        let senders = line.split_once("senders: [").unwrap().1;
        let senders = senders.split(']').next().unwrap().split(", ");
        senders
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Whether `drift` finds a difference where an `override` takes `part` out of the senders, and `gone` out
    /// of its `runsAs`.
    fn differs_without(&self, channel: &str, part: &str, gone: &[&str]) -> bool {
        let keep = |all: Vec<String>, gone: &[&str]| {
            let all = all.into_iter().filter(|s| !gone.contains(&s.as_str()));
            all.collect::<Vec<_>>().join(", ")
        };
        let text = format!(
            "extends \"./generated.infra\"\nconst Far: Network = {{ label: \"far\" }}\noverride {channel} {{ senders: [{}] }}\n\
             override {part} {{ runsAs: [{}] }}\nresistsCompromise({channel}, 1).from(Far)\n",
            keep(self.senders(channel), &[part]),
            keep(self.runs_as(part), gone),
        );
        let path = self.dir.path().join("senders.infra");
        std::fs::write(&path, text).unwrap();
        let run = infracle(&["drift", &path.display().to_string(), &self.state]);
        let said = run.code == 1 && run.stdout.contains("senders: model");
        assert!(run.code == 0 || said, "{}{}", run.stdout, run.stderr);
        said
    }

    fn noted(&self, owner: &str, text: &str) {
        let front = format!("// note: {owner}: ");
        let mut notes = self.out.lines().filter(|l| l.starts_with(&front));
        assert!(notes.any(|n| n.contains(text)), "{text}\n{}", self.out);
    }
}

#[test]
fn whatever_runs_as_a_role_that_may_send_is_a_sender() {
    let google = of_google().into_iter().map(|k| (k, TOPIC));
    for (kind, channel) in of_aws().into_iter().map(|k| (k, QUEUE)).chain(google) {
        let name = kind.name;
        let sets = kind.proved.iter().map(|s| (*s, true));
        for (set, proved) in sets.chain(kind.assumed.iter().map(|s| (*s, false))) {
            let mut state = kind.state.clone();
            if channel == QUEUE {
                state.extend([queue(), may(set, "sqs:SendMessage")]);
            } else {
                let who = set.strip_prefix("ServiceAccount").unwrap().to_lowercase();
                state.extend(publishes(&format!(
                    "serviceAccount:{who}@{P}.iam.gserviceaccount.com"
                )));
            }
            let out = import(state);
            assert!(
                out.senders(channel).iter().any(|s| s == name),
                "{name} by {set}: {}",
                out.out
            );
            assert!(
                !out.out.contains("no part of the state takes the role"),
                "{name} by {set}"
            );
            // It stays while its `runsAs` holds the set, and goes with an assumed one alone.
            assert!(out.differs_without(channel, name, &[]), "{name} by {set}");
            assert_eq!(
                out.differs_without(channel, name, &[set]),
                proved,
                "{name} by {set}: {}",
                out.out
            );
        }
    }
}

#[test]
fn a_cluster_sends_as_the_role_that_trusts_its_issuer() {
    let issuer = format!("oidc.eks.{R}.amazonaws.com/id/AA");
    let provider = format!("arn:aws:iam::{A}:oidc-provider/{issuer}");
    let trust = json!([{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                        "Principal": {"Federated": provider}}]);
    let irsa = with(
        role("irsa", "x.amazonaws.com"),
        json!({"assume_role_policy": document(trust)}),
    );
    let out = import(
        [
            eks(),
            vec![irsa, queue(), may("IamRoleIrsa", "sqs:SendMessage")],
        ]
        .concat(),
    );
    assert_eq!(out.senders(QUEUE), ["EksClusterC", "EksNodeGroupN"]);
    let own = out.runs_as("EksClusterC");
    let issuer = own.iter().find(|s| s.starts_with("Identity")).unwrap();
    assert!(out.differs_without(QUEUE, "EksClusterC", &[issuer]));
    assert!(!out.differs_without(QUEUE, "EksNodeGroupN", &[issuer]));
}

/// A pod acts as the account that a grant lets its workload identity act as.
#[test]
fn a_gke_cluster_sends_as_the_account_of_its_pods() {
    let pool = format!("{P}.svc.id.goog");
    let email = format!("app@{P}.iam.gserviceaccount.com");
    let state = |member: &str| {
        let mut out = vec![
            res(
                "google_service_account.app",
                json!({"account_id": "app", "project": P, "email": email}),
            ),
            res(
                "google_service_account_iam_member.pod",
                json!({"service_account_id": format!("projects/{P}/serviceAccounts/{email}"),
                       "role": "roles/iam.workloadIdentityUser", "member": member, "condition": []}),
            ),
            res(
                "google_container_cluster.c",
                json!({"name": "c", "project": P, "location": "asia-northeast1", "node_pool": [],
                       "cluster_autoscaling": [], "node_config": [{"service_account": "n@x.com"}],
                       "workload_identity_config": [{"workload_pool": pool}]}),
            ),
        ];
        out.extend(publishes(&format!("serviceAccount:{email}")));
        out
    };
    let out = import(state(&format!("serviceAccount:{pool}[shop/app]")));
    assert_eq!(out.senders(TOPIC), ["ContainerClusterC"]);
    // A grant on the project is one on each account of it.
    let mut on_project = state(&format!("serviceAccount:{pool}[shop/app]"));
    let member = json!({"project": P, "service_account_id": null});
    on_project[1] = with(on_project[1].clone(), member);
    on_project[1]["type"] = json!("google_project_iam_member");
    on_project[1]["address"] = json!("google_project_iam_member.pod");
    let out = import(on_project);
    assert_eq!(out.senders(TOPIC), ["ContainerClusterC"]);
    let out = import(state("serviceAccount:q.svc.id.goog[shop/app]"));
    assert!(out.senders(TOPIC).is_empty(), "{}", out.out);
}

/// Whoever is in a component has the access key that it is given, in plain text or by a secret.
#[test]
fn a_component_sends_as_the_user_whose_key_it_is_given() {
    let id = "AKIAIOSFODNN7EXAMPLE";
    let key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let secret = arn("secretsmanager", "secret:key");
    let of = |container: Value| {
        let containers = json!([container]).to_string();
        import(vec![
            role("run", TASKS),
            with(
                definition("FARGATE"),
                json!({"container_definitions": containers}),
            ),
            res(
                "aws_iam_user.ops",
                json!({"name": "ops", "arn": format!("arn:aws:iam::{A}:user/ops")}),
            ),
            res(
                "aws_iam_access_key.ops",
                json!({"id": id, "user": "ops", "secret": key}),
            ),
            res(
                "aws_secretsmanager_secret.key",
                json!({"name": "key", "region": R, "id": secret, "arn": secret}),
            ),
            res(
                "aws_secretsmanager_secret_version.key",
                json!({"secret_id": secret, "secret_string": key, "region": R}),
            ),
            queue(),
            may("IamUserOps", "sqs:SendMessage"),
        ])
    };
    let name = "EcsTaskDefinitionApp";
    for (container, by) in [
        (
            json!({"name": "c", "environment": [{"name": "X", "value": key}]}),
            "IamUserOps",
        ),
        (
            json!({"name": "c", "secrets": [{"name": "X", "valueFrom": secret}]}),
            "EcsTaskDefinitionAppEnvironment",
        ),
    ] {
        let out = of(container);
        assert_eq!(out.senders(QUEUE), [name], "{}", out.out);
        assert!(out.differs_without(QUEUE, name, &[by]), "{by}");
    }
    let out = of(json!({"name": "c"}));
    assert!(out.senders(QUEUE).is_empty(), "{}", out.out);
}

#[test]
fn a_reader_that_fulfils_no_role_is_a_note() {
    let out = import(vec![
        role("run", TASKS),
        definition("FARGATE"),
        queue(),
        may("IamRoleRun", "sqs:ReceiveMessage"),
    ]);
    out.noted(
        "aws_sqs_queue.jobs",
        "aws_ecs_task_definition.app may take messages out of it, and fulfils no role",
    );
    assert!(out.senders(QUEUE).is_empty());
    let mut state = of_google().remove(0).state;
    let member = format!("serviceAccount:run@{P}.iam.gserviceaccount.com");
    state.extend(publishes("user:a@example.com"));
    state.push(res(
        "google_pubsub_subscription.s",
        json!({"name": "s", "topic": "news", "project": P, "push_config": []}),
    ));
    state.push(res(
        "google_pubsub_subscription_iam_member.s",
        json!({"subscription": "s", "project": P, "role": "roles/pubsub.subscriber", "member": member,
               "condition": []}),
    ));
    import(state).noted(
        "google_pubsub_subscription.s",
        "google_compute_region_instance_group_manager.web may pull it, and fulfils no role",
    );
}

/// A set that the state proves decides, whichever comes first: it sends by that one too.
#[test]
fn a_sender_by_a_proved_role_and_an_assumed_one_may_not_go_with_the_assumed_one() {
    for (own, other) in [("IamRoleRun", "IamRoleHost"), ("IamRoleHost", "IamRoleRun")] {
        let name = match own {
            "IamRoleRun" => "EcsServiceApp",
            _ => "AutoscalingGroupWeb",
        };
        let mut state = on_hosts();
        state.push(queue());
        for (n, set) in [own, other].into_iter().enumerate() {
            let mut policy = may(set, "sqs:SendMessage");
            policy["address"] = json!(format!("aws_iam_role_policy.send{n}"));
            policy["values"]["id"] = json!(format!("send{n}"));
            state.push(policy);
        }
        let out = import(state);
        assert!(out.differs_without(QUEUE, name, &[other]), "{}", out.out);
    }
}

#[test]
fn a_trust_that_denies_the_issuer_makes_no_sender_of_its_cluster() {
    let provider = format!("arn:aws:iam::{A}:oidc-provider/oidc.eks.{R}.amazonaws.com/id/AA");
    let trust = json!([{"Effect": "Deny", "Action": "sts:AssumeRoleWithWebIdentity",
                        "Principal": {"Federated": provider}}]);
    let irsa = with(
        role("irsa", "x.amazonaws.com"),
        json!({"assume_role_policy": document(trust)}),
    );
    // Another role whose trust lets it in, which may send nothing.
    let trust = json!([{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
                        "Principal": {"Federated": provider}}]);
    let other = with(
        role("other", "x.amazonaws.com"),
        json!({"assume_role_policy": document(trust)}),
    );
    let send = may("IamRoleIrsa", "sqs:SendMessage");
    let out = import([eks(), vec![irsa, other, queue(), send]].concat());
    assert!(out.senders(QUEUE).is_empty(), "{}", out.out);
}

/// The key of a user is in the task beside it, on the same hosts, and a group gives the user the right to send.
#[test]
fn a_task_sends_as_the_user_whose_key_its_neighbour_has() {
    let key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let secret = arn("secretsmanager", "secret:key");
    let task = |family: &str, given: Value| {
        let containers = json!([given]).to_string();
        res(
            &format!("aws_ecs_task_definition.{family}"),
            json!({"family": family, "revision": 1, "region": R, "requires_compatibilities": ["EC2"],
                   "arn": arn("ecs", &format!("task-definition/{family}:1")),
                   "task_role_arn": role_arn("run"), "container_definitions": containers}),
        )
    };
    let allow = json!([{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": "*"}]);
    let state = vec![
        role("run", TASKS),
        task("one", json!({"name": "c"})),
        res(
            "aws_iam_user.ops",
            json!({"name": "ops", "arn": format!("arn:aws:iam::{A}:user/ops")}),
        ),
        res(
            "aws_iam_access_key.ops",
            json!({"id": "AKIAIOSFODNN7EXAMPLE", "user": "ops", "secret": key}),
        ),
        res(
            "aws_iam_group.all",
            json!({"name": "all", "arn": format!("arn:aws:iam::{A}:group/all")}),
        ),
        res(
            "aws_iam_group_membership.all",
            json!({"name": "all", "group": "all", "users": ["ops"]}),
        ),
        res(
            "aws_iam_group_policy.send",
            json!({"name": "send", "group": "all", "policy": document(allow)}),
        ),
        res(
            "aws_secretsmanager_secret.key",
            json!({"name": "key", "region": R, "id": secret, "arn": secret}),
        ),
        res(
            "aws_secretsmanager_secret_version.key",
            json!({"secret_id": secret, "secret_string": key, "region": R}),
        ),
        queue(),
    ];
    let with_two = |given: Value| import([state.clone(), vec![task("two", given)]].concat());
    let out = with_two(json!({"name": "c", "environment": [{"name": "X", "value": key}]}));
    let (one, two) = ("EcsTaskDefinitionOne", "EcsTaskDefinitionTwo");
    assert_eq!(out.senders(QUEUE), [one, two], "{}", out.out);
    assert!(!out.differs_without(QUEUE, one, &["IamUserOps"]));
    assert!(out.differs_without(QUEUE, two, &["IamUserOps"]));
    // By a secret it has it in the set of the environment of the other, which a model has to leave out too.
    let out = with_two(json!({"name": "c", "secrets": [{"name": "X", "valueFrom": secret}]}));
    let environment = "EcsTaskDefinitionTwoEnvironment";
    assert!(out.runs_as(one).iter().any(|s| s == environment));
    assert!(out.differs_without(QUEUE, one, &["IamUserOps"]));
    assert!(!out.differs_without(QUEUE, one, &["IamUserOps", environment]));
}

#[test]
fn a_job_without_an_account_sends_as_the_default_one_of_its_project() {
    let state = |number: &str| {
        let template = json!([{"template": [{"service_account": null}]}]);
        let mut out = vec![
            res(
                "google_project.own",
                json!({"project_id": P, "number": "111", "id": format!("projects/{P}")}),
            ),
            res(
                "google_cloud_run_v2_job.x",
                json!({"name": "x", "project": P, "location": "asia-northeast1", "template": template}),
            ),
        ];
        let email = format!("{number}-compute@developer.gserviceaccount.com");
        out.extend(publishes(&format!("serviceAccount:{email}")));
        import(out)
    };
    assert_eq!(state("111").senders(TOPIC), ["CloudRunV2JobX"]);
    let out = state("222");
    let own = out.senders(TOPIC).iter().any(|s| s == "CloudRunV2JobX");
    assert!(!own, "{}", out.out);
}

/// A template of another project that names no account: the state does not show whose default account it gives.
#[test]
fn the_default_account_of_a_template_of_another_project_is_assumed() {
    let project = |id: &str, number: &str| {
        res(
            &format!("google_project.{id}"),
            json!({"project_id": id, "number": number, "id": format!("projects/{id}")}),
        )
    };
    let link = "projects/far/global/instanceTemplates/web";
    let out = import(vec![
        project(P, "111"),
        project("far", "222"),
        res(
            "google_compute_instance_template.web",
            json!({"id": link, "self_link": link, "name": "web", "project": "far",
                   "service_account": [{"email": null, "scopes": ["cloud-platform"]}]}),
        ),
        res(
            "google_compute_region_instance_group_manager.web",
            json!({"name": "web", "project": P, "region": "asia-northeast1",
                   "update_policy": [{"type": "PROACTIVE"}], "version": [{"instance_template": link}]}),
        ),
    ]);
    let name = "RegionInstanceGroupManagerWeb";
    let all = out.runs_as(name);
    assert_eq!(all.len(), 2, "{}", out.out);
    for gone in &all {
        let rest: Vec<String> = all.iter().filter(|s| *s != gone).cloned().collect();
        let run = out.overridden(name, &rest);
        assert_eq!(run.code, 0, "without {gone}: {}", run.stdout);
    }
}

#[test]
fn a_sender_by_an_assumed_role_has_a_note() {
    let out = import(
        [
            on_hosts(),
            vec![queue(), may("IamRoleHost", "sqs:SendMessage")],
        ]
        .concat(),
    );
    out.noted(
        "aws_ecs_service.app",
        "the state does not prove that it acts as aws_iam_role.host; it is read as a sender of aws_sqs_queue.jobs",
    );
}
