//! What compute takes its code from (docs/compute-roles.md, Decision 7 and Implemented (P51g)): the attribute
//! that names a bucket or an image gives `codeFrom`, and what the state does not settle is assumed with a note.
//! `prototype/permissions/compute/code_from.py` checks the same over random states.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";
const R: &str = "ap-northeast-1";
const P: &str = "patterns-synthetic";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    let map = values.as_object_mut().unwrap();
    map.entry("id").or_insert(json!(name));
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

fn role(name: &str, service: &str) -> Value {
    let trust = json!({"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
        "Action": "sts:AssumeRole", "Principal": {"Service": service}}]});
    res(
        &format!("aws_iam_role.{name}"),
        json!({"name": name, "arn": format!("arn:aws:iam::{A}:role/{name}"),
               "assume_role_policy": trust.to_string()}),
    )
}

fn bucket(name: &str) -> Value {
    res(
        &format!("aws_s3_bucket.{name}"),
        json!({"bucket": format!("{name}-bucket"), "id": format!("{name}-bucket"),
               "arn": format!("arn:aws:s3:::{name}-bucket"), "region": R, "policy": ""}),
    )
}

fn storage(name: &str) -> Value {
    res(
        &format!("google_storage_bucket.{name}"),
        json!({"name": format!("{name}-bucket"), "location": "ASIA-NORTHEAST1", "project": P}),
    )
}

struct Import {
    /// Without the marks.
    out: String,
    dir: tempfile::TempDir,
}

fn import(resources: Vec<Value>) -> Import {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state.json");
    let all = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                     "values": {"root_module": {"resources": resources}}});
    std::fs::write(&state, all.to_string()).unwrap();
    let run = infracle(&["import", "terraform", state.to_str().unwrap()]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    Import {
        out: unmarked(state.to_str().unwrap(), &run.stdout),
        dir,
    }
}

impl Import {
    /// The `codeFrom` of the component of `address`.
    fn code(&self, address: &str) -> &str {
        let end = format!("terraform: \"{address}\" }}");
        let line = self.out.lines().find(|l| l.ends_with(&end));
        let line = line.unwrap_or_else(|| panic!("no {address} in {}", self.out));
        let rest = line.split_once("codeFrom: [").map(|(_, r)| r);
        rest.map_or("", |r| r.split(']').next().unwrap())
    }

    fn notes(&self, address: &str) -> String {
        let front = format!("// note: {address}: ");
        let notes = self.out.lines().filter_map(|l| l.strip_prefix(&front));
        notes.collect::<Vec<_>>().join("\n")
    }

    /// What `drift` says of the model with one text in place of another.
    fn drift(&self, from: &str, to: &str) -> Run {
        assert!(self.out.contains(from), "{from}\n{}", self.out);
        let model = self.dir.path().join("model.infra");
        // `drift` compares what `cannot` reads in a model that has one.
        let check = "\ncannot(IamRoleRun, \"read\", S3BucketCode)\n";
        std::fs::write(&model, self.out.replace(from, to) + check).unwrap();
        let state = self.dir.path().join("state.json");
        infracle(&["drift", model.to_str().unwrap(), state.to_str().unwrap()])
    }
}

const BUILD: &str = "aws_codebuild_project.build";

fn build(more: Value) -> Value {
    let own = json!({"name": "build", "arn": arn("codebuild", "project/build"),
        "service_role": format!("arn:aws:iam::{A}:role/run"), "vpc_config": [], "source_version": "",
        "secondary_sources": [], "secondary_source_version": [], "cache": [], "file_system_locations": [],
        "source": [{"type": "NO_SOURCE", "location": "", "buildspec": "version: 0.2"}],
        "environment": [{"type": "LINUX_CONTAINER", "image": "aws/codebuild/standard:7.0",
                         "environment_variable": []}]});
    with(res(BUILD, own), more)
}

fn aws(compute: Vec<Value>) -> Import {
    let mut all = vec![
        role("run", "codebuild.amazonaws.com"),
        bucket("code"),
        bucket("other"),
    ];
    all.extend(compute);
    import(all)
}

fn google(compute: Vec<Value>) -> Import {
    let run = res(
        "google_service_account.run",
        json!({"account_id": "run", "email": format!("run@{P}.iam.gserviceaccount.com"), "project": P}),
    );
    let mut all = vec![run, storage("code"), storage("other")];
    all.extend(compute);
    import(all)
}

const CODE: &str = "S3BucketCode";
const BOTH: &str = "S3BucketCode, S3BucketOther";

#[test]
fn the_source_of_a_build_is_read_by_its_type_in_each_form() {
    let s3 = |location: Value| json!({"source": [{"type": "S3", "location": location, "buildspec": ""}]});
    for (more, code, note) in [
        (s3(json!("code-bucket/a/b.zip")), CODE, ""),
        (s3(json!("arn:aws:s3:::code-bucket/a/")), CODE, ""),
        (
            s3(json!("elsewhere/a.zip")),
            "",
            "the bucket elsewhere, which is not in the state",
        ),
        (s3(Value::Null), BOTH, "the state does not give"),
        (s3(json!("")), BOTH, "the state does not give"),
        (json!({"source": []}), BOTH, "the state does not give"),
        (
            json!({"source": Value::Null}),
            BOTH,
            "the state does not give",
        ),
        (
            json!({"source": [{"type": Value::Null, "location": "code-bucket/x"}]}),
            BOTH,
            "the state does not give",
        ),
        // "The version ID of the object": no new object of the key has it.
        (
            json!({"source_version": "v1", "source": [{"type": "S3", "location": "code-bucket/x", "buildspec": ""}]}),
            "",
            "",
        ),
        (
            json!({"source": [{"type": "GITHUB", "location": "https://github.com/o/r.git", "buildspec": ""}]}),
            "",
            "the repository https://github.com/o/r.git (GITHUB)",
        ),
        // A branch is no commit.
        (
            json!({"source_version": "main",
                   "source": [{"type": "GITHUB", "location": "https://github.com/o/r.git", "buildspec": ""}]}),
            "",
            "the repository https://github.com/o/r.git (GITHUB)",
        ),
        (
            json!({"secondary_sources": [{"type": "S3", "location": "code-bucket/x", "source_identifier": "s", "buildspec": ""}]}),
            CODE,
            "",
        ),
        (
            json!({"secondary_sources": [{"type": "S3", "location": "code-bucket/x", "source_identifier": "s", "buildspec": ""}],
                   "secondary_source_version": [{"source_identifier": "s", "source_version": "v1"}]}),
            "",
            "",
        ),
        (
            json!({"secondary_sources": [{"type": "S3", "location": "code-bucket/x", "source_identifier": "s", "buildspec": ""}],
                   "secondary_source_version": [{"source_identifier": "t", "source_version": "v1"}]}),
            CODE,
            "",
        ),
        (
            json!({"source": [{"type": "NO_SOURCE", "location": "", "buildspec": "arn:aws:s3:::code-bucket/b.yml"}]}),
            CODE,
            "",
        ),
        (
            json!({"source": [{"type": "NO_SOURCE", "location": "",
                               "buildspec": "version: 0.2\nphases:\n  - aws s3 cp s3://code-bucket/x .\n"}]}),
            CODE,
            "may take code from",
        ),
        (
            json!({"cache": [{"type": "S3", "location": "code-bucket/cache"}]}),
            CODE,
            "may take code from",
        ),
        (
            json!({"source": [{"type": "CODEPIPELINE", "location": "", "buildspec": ""}]}),
            BOTH,
            "the pipeline that it takes its source from",
        ),
        (json!({}), "", ""),
    ] {
        let out = aws(vec![build(more.clone())]);
        assert_eq!(out.code(BUILD), code, "{more}\n{}", out.out);
        assert!(out.notes(BUILD).contains(note), "{more}\n{}", out.out);
        let same = out.drift("terraform", "terraform");
        assert_eq!(same.code, 0, "{more}\n{}", same.stdout);
    }
    let commit = json!({"source_version": "0123456789abcdef0123456789abcdef01234567",
        "source": [{"type": "GITHUB", "location": "https://github.com/o/r.git", "buildspec": ""}]});
    let out = aws(vec![build(commit)]);
    assert!(!out.notes(BUILD).contains("github.com"), "{}", out.out);
}

#[test]
fn a_pipeline_hands_a_build_what_its_buckets_hold() {
    let source = json!({"source": [{"type": "CODEPIPELINE", "location": "", "buildspec": ""}]});
    let pipeline = |origin: Value, project: &str| {
        res(
            "aws_codepipeline.pipe",
            json!({"name": "pipe", "arn": arn("codepipeline", "pipe"),
                   "artifact_store": [{"location": "code-bucket", "type": "S3", "region": ""}],
                   "stage": [
                       {"name": "s", "action": [origin]},
                       {"name": "b", "action": [{"category": "Build", "provider": "CodeBuild",
                                                 "configuration": {"ProjectName": project}}]}]}),
        )
    };
    let s3 = json!({"category": "Source", "provider": "S3",
                    "configuration": {"S3Bucket": "other-bucket", "S3ObjectKey": "x.zip"}});
    let git = json!({"category": "Source", "provider": "CodeStarSourceConnection",
                     "configuration": {"FullRepositoryId": "o/r", "BranchName": "main"}});
    let out = aws(vec![build(source.clone()), pipeline(s3, "build")]);
    assert_eq!(out.code(BUILD), BOTH, "{}", out.out);
    assert!(!out.notes(BUILD).contains("may take code"), "{}", out.out);
    let out = aws(vec![build(source.clone()), pipeline(git.clone(), "build")]);
    assert_eq!(out.code(BUILD), CODE, "{}", out.out);
    assert!(
        out.notes(BUILD).contains("the repository o/r"),
        "{}",
        out.out
    );
    // One that runs another project says nothing of this one.
    let out = aws(vec![build(source), pipeline(git, "another")]);
    assert_eq!(out.code(BUILD), BOTH, "{}", out.out);
    assert!(
        out.notes(BUILD).contains("the pipeline that"),
        "{}",
        out.out
    );
}

#[test]
fn a_start_may_put_other_code_in_place_of_its_own() {
    let input = json!({"SourceTypeOverride": "S3", "SourceLocationOverride": "code-bucket/x.zip"});
    let target = |input: Value| {
        res(
            "aws_cloudwatch_event_target.t",
            json!({"arn": arn("codebuild", "project/build"), "rule": "r", "region": R, "input": input.to_string(),
                   "ecs_target": []}),
        )
    };
    let out = aws(vec![build(json!({})), target(input)]);
    assert_eq!(out.code(BUILD), CODE, "{}", out.out);
    let machine = |project: &str| {
        let state = json!({"Type": "Task", "Resource": "arn:aws:states:::codebuild:startBuild",
            "Parameters": {"ProjectName": project, "BuildspecOverride": "arn:aws:s3:::code-bucket/b.yml"}});
        res(
            "aws_sfn_state_machine.m",
            json!({"name": "m", "arn": arn("states", "stateMachine:m"), "role_arn": format!("arn:aws:iam::{A}:role/run"),
                   "definition": json!({"StartAt": "S", "States": {"S": state}}).to_string()}),
        )
    };
    assert_eq!(
        aws(vec![build(json!({})), machine("build")]).code(BUILD),
        CODE
    );
    let other = aws(vec![build(json!({})), machine("another")]);
    assert_eq!(other.code(BUILD), "", "{}", other.out);
    // A state machine starts the code of others, and has none of its own.
    assert_eq!(other.code("aws_sfn_state_machine.m"), "");
    // A task has its definition beside the input.
    let env = json!({"containerOverrides": [{"name": "c", "environmentFiles": [
        {"type": "s3", "value": "arn:aws:s3:::code-bucket/x.env"}]}]});
    let rule = res(
        "aws_cloudwatch_event_target.t",
        json!({"arn": arn("ecs", "cluster/c"), "rule": "r", "region": R, "input": env.to_string(),
               "ecs_target": [{"task_definition_arn": arn("ecs", "task-definition/web:3")}]}),
    );
    let out = aws(vec![
        task(json!([{"name": "c", "image": "x@sha256:0"}])),
        rule,
    ]);
    assert_eq!(out.code(TASK), CODE, "{}", out.out);
}

const TASK: &str = "aws_ecs_task_definition.web";

fn task(containers: Value) -> Value {
    res(
        TASK,
        json!({"family": "web", "revision": 3, "arn": arn("ecs", "task-definition/web:3"),
               "arn_without_revision": arn("ecs", "task-definition/web"),
               "task_role_arn": format!("arn:aws:iam::{A}:role/run"), "execution_role_arn": "",
               "requires_compatibilities": ["FARGATE"], "network_mode": "awsvpc", "volume": [],
               "container_definitions": containers.to_string()}),
    )
}

#[test]
fn a_task_a_job_and_a_stack_name_their_files() {
    let digest = "x@sha256:0";
    let file = json!([{"name": "c", "image": digest, "environmentFiles": [
        {"type": "s3", "value": "arn:aws:s3:::code-bucket/x.env"}]}]);
    let out = aws(vec![task(file)]);
    assert_eq!(out.code(TASK), CODE, "{}", out.out);
    assert!(
        out.notes(TASK).contains("may take code from"),
        "{}",
        out.out
    );
    let command = json!([{"name": "c", "image": digest, "command": ["sh", "-c", "aws s3 cp s3://code-bucket/x ."]}]);
    assert_eq!(aws(vec![task(command)]).code(TASK), CODE);
    let router = json!([{"name": "c", "image": digest, "firelensConfiguration": {"type": "fluentbit",
        "options": {"config-file-type": "s3", "config-file-value": "arn:aws:s3:::code-bucket/f.conf"}}}]);
    assert_eq!(aws(vec![task(router)]).code(TASK), CODE);
    let volume = json!([{"name": "v", "efs_volume_configuration": [{"file_system_id": "fs-1"}],
                         "docker_volume_configuration": []}]);
    let plain = json!([{"name": "c", "image": digest}]);
    let out = aws(vec![with(task(plain), json!({"volume": volume}))]);
    assert!(
        out.notes(TASK).contains("the file system fs-1"),
        "{}",
        out.out
    );

    let job = |more: Value| {
        let own = json!({"name": "etl", "arn": arn("glue", "job/etl"), "role_arn": format!("arn:aws:iam::{A}:role/run"),
            "command": [{"name": "glueetl", "script_location": "s3://other-bucket/etl.py"}], "connections": [],
            "default_arguments": {}, "non_overridable_arguments": {}});
        with(res("aws_glue_job.etl", own), more)
    };
    let at = "aws_glue_job.etl";
    for (more, code, note) in [
        (json!({}), "S3BucketOther", ""),
        (
            json!({"command": [{"name": "glueetl", "script_location": Value::Null}]}),
            BOTH,
            "the state does not give",
        ),
        (
            json!({"default_arguments": {"--extra-py-files": "s3://code-bucket/a.zip,s3://code-bucket/b.whl"}}),
            BOTH,
            "",
        ),
        (
            json!({"default_arguments": {"--extra-jars": "s3://code-bucket/a.jar"}}),
            BOTH,
            "",
        ),
        (
            json!({"non_overridable_arguments": {"--extra-files": "s3://code-bucket/a"}}),
            BOTH,
            "",
        ),
        (
            json!({"default_arguments": {"--additional-python-modules": "requests==2.32, s3://code-bucket/w.whl"}}),
            BOTH,
            "installs requests==2.32",
        ),
        (
            json!({"default_arguments": {"--python-virtual-env": "s3://code-bucket/v.tar.gz"}}),
            BOTH,
            "",
        ),
        // Where a job writes is no code.
        (
            json!({"default_arguments": {"--TempDir": "s3://code-bucket/tmp"}}),
            "S3BucketOther",
            "",
        ),
    ] {
        let out = aws(vec![job(more.clone())]);
        assert_eq!(out.code(at), code, "{more}\n{}", out.out);
        assert!(out.notes(at).contains(note), "{more}\n{}", out.out);
    }

    let stack = |more: Value| {
        let own = json!({"name": "s", "id": arn("cloudformation", "stack/s/1"), "iam_role_arn": format!("arn:aws:iam::{A}:role/run"),
            "parameters": {}, "outputs": {}, "template_body": "Resources: {}", "template_url": Value::Null});
        with(res("aws_cloudformation_stack.s", own), more)
    };
    for (url, code) in [
        ("https://code-bucket.s3.amazonaws.com/t.yml", CODE),
        (
            "https://s3.ap-northeast-1.amazonaws.com/code-bucket/t.yml",
            CODE,
        ),
        ("https://code-bucket.s3.amazonaws.com/t.yml?versionId=1", ""),
    ] {
        let out = aws(vec![stack(json!({"template_url": url}))]);
        assert_eq!(
            out.code("aws_cloudformation_stack.s"),
            code,
            "{url}\n{}",
            out.out
        );
    }
}

#[test]
fn a_function_takes_its_code_when_it_is_updated() {
    let function = res(
        "aws_lambda_function.f",
        json!({"function_name": "f", "arn": arn("lambda", "function:f"), "role": format!("arn:aws:iam::{A}:role/run"),
               "s3_bucket": "code-bucket", "s3_key": "f.zip", "environment": [], "vpc_config": [],
               "image_config": [{"command": ["app.handler", "s3://code-bucket/x"], "entry_point": []}]}),
    );
    let out = aws(vec![function]);
    assert_eq!(out.code("aws_lambda_function.f"), "", "{}", out.out);
}

#[test]
fn a_machine_image_that_something_replaces_has_a_note() {
    let template = |image: &str| {
        aws(vec![
            res(
                "aws_launch_template.t",
                json!({"name": "t", "id": "lt-1", "image_id": image, "latest_version": 1, "default_version": 1,
                       "user_data": "", "arn": arn("ec2", "launch-template/lt-1")}),
            ),
            res(
                "aws_autoscaling_group.g",
                json!({"name": "g", "arn": arn("autoscaling", "autoScalingGroup:x:autoScalingGroupName/g"),
                       "launch_template": [{"id": "lt-1", "name": "t", "version": "$Latest"}]}),
            ),
        ])
        .notes("aws_autoscaling_group.g")
    };
    let by_parameter = template("resolve:ssm:/images/web");
    let note = "its machines start from the image resolve:ssm:/images/web";
    assert!(by_parameter.contains(note), "{by_parameter}");
    let fixed = template("ami-0123456789abcdef0");
    assert!(!fixed.contains("start from the image"), "{fixed}");
}

#[test]
fn a_bucket_behind_an_access_point_or_with_a_name_not_given_is_found() {
    let point = res(
        "aws_s3_access_point.p",
        json!({"name": "team", "account_id": A, "alias": "team-abc-s3alias", "bucket": "code-bucket",
               "arn": arn("s3", "accesspoint/team")}),
    );
    let source = |location: &str| {
        build(json!({"source": [{"type": "NO_SOURCE", "location": "", "buildspec": location}]}))
    };
    for name in [
        arn("s3", "accesspoint/team/object/b.yml"),
        "arn:aws:s3:::team-abc-s3alias/b.yml".into(),
    ] {
        let out = aws(vec![source(&name), point.clone()]);
        assert_eq!(out.code(BUILD), CODE, "{name}\n{}", out.out);
        assert_eq!(aws(vec![source(&name)]).code(BUILD), BOTH, "{name}");
    }
    // A bucket whose name the state does not give may be the one, and no override of it is drift.
    let unnamed = with(
        bucket("new"),
        json!({"bucket": null, "id": null, "arn": null, "bucket_prefix": "els"}),
    );
    let out = aws(vec![source("arn:aws:s3:::elsewhere/b.yml"), unnamed]);
    assert_eq!(out.code(BUILD), "S3BucketNew", "{}", out.out);
    let out = aws(vec![source(&arn("s3", "accesspoint/team"))]);
    assert_eq!(
        out.drift(", codeFrom: [S3BucketCode, S3BucketOther]", "")
            .code,
        0
    );
    // A proven one is.
    let out = aws(vec![source("arn:aws:s3:::code-bucket/b.yml")]);
    let run = out.drift(", codeFrom: [S3BucketCode]", "");
    assert_ne!(run.code, 0, "{}", run.stdout);
    assert!(run.stdout.contains("codeFrom: model"), "{}", run.stdout);
    let run = out.drift(
        "codeFrom: [S3BucketCode]",
        "codeFrom: [S3BucketCode, S3BucketOther]",
    );
    assert_ne!(run.code, 0, "{}", run.stdout);
    // One that somebody wrote by hand is the model's own.
    let own = "const Repo: Component = { label: \"a repository of code\", in: ApNortheast1 }\nconst S3BucketCode: ";
    let by_hand = out
        .out
        .replace("codeFrom: [S3BucketCode]", "codeFrom: [S3BucketCode, Repo]");
    let by_hand = Import {
        out: by_hand,
        dir: out.dir,
    };
    let run = by_hand.drift("const S3BucketCode: ", own);
    assert_eq!(run.code, 0, "{}", run.stdout);
}

#[test]
fn compute_of_google_names_its_files() {
    let code = "StorageBucketCode";
    let account = format!("run@{P}.iam.gserviceaccount.com");
    let group = |metadata: Value| {
        let template = res(
            "google_compute_instance_template.t",
            json!({"name": "t", "self_link": format!("https://www.googleapis.com/compute/v1/projects/{P}/global/instanceTemplates/t"),
                   "project": P, "metadata": metadata, "metadata_startup_script": Value::Null,
                   "disk": [{"source_image": "https://www.googleapis.com/compute/v1/projects/debian-cloud/global/images/family/debian-12"}],
                   "service_account": [{"email": account, "scopes": ["cloud-platform"]}], "network_interface": []}),
        );
        let group = res(
            "google_compute_instance_group_manager.g",
            json!({"name": "g", "zone": "asia-northeast1-a", "project": P, "all_instances_config": [],
                   "version": [{"instance_template": format!("https://www.googleapis.com/compute/v1/projects/{P}/global/instanceTemplates/t")}]}),
        );
        google(vec![template, group])
    };
    let at = "google_compute_instance_group_manager.g";
    let family = group(json!({})).notes(at);
    let note = "its machines start from the image debian-cloud/global/images/family/debian-12";
    assert!(family.contains(note), "{family}");
    for (metadata, want) in [
        (json!({"startup-script-url": "gs://code-bucket/s.sh"}), code),
        (
            json!({"startup-script-url": "https://storage.googleapis.com/code-bucket/s.sh"}),
            code,
        ),
        (
            json!({"startup-script-url": "gs://code-bucket/s.sh#17"}),
            "",
        ),
        (
            json!({"startup-script": "gsutil cp gs://code-bucket/s.sh . && sh s.sh"}),
            code,
        ),
        (
            json!({"windows-startup-script-url": "gs://code-bucket/s.ps1"}),
            code,
        ),
        (json!({"greeting": "code-bucket"}), ""),
        (json!({}), ""),
    ] {
        let out = group(metadata.clone());
        assert_eq!(out.code(at), want, "{metadata}\n{}", out.out);
        assert!(
            out.notes(at)
                .contains("the image debian-cloud/global/images/family/debian-12"),
            "{}",
            out.out
        );
    }

    let service = |more: Value, build: Value| {
        res(
            "google_cloud_run_v2_service.s",
            json!({"name": "s", "location": "asia-northeast1", "project": P, "build_config": build,
                   "template": [with(json!({"values": {"service_account": account, "volumes": [], "containers": [
                       {"name": "c", "image": "x@sha256:0", "env": [], "command": [], "args": []}]}}), more)["values"]]}),
        )
    };
    let at = "google_cloud_run_v2_service.s";
    for (more, build, want) in [
        (json!({}), json!([]), ""),
        (
            json!({}),
            json!([{"source_location": "gs://code-bucket/s.zip", "environment_variables": {}}]),
            code,
        ),
        (
            json!({}),
            json!([{"source_location": "gs://code-bucket/s.zip#17", "environment_variables": {}}]),
            "",
        ),
        (
            json!({"volumes": [{"name": "v", "gcs": [{"bucket": "code-bucket"}]}]}),
            json!([]),
            code,
        ),
    ] {
        let out = google(vec![service(more.clone(), build.clone())]);
        assert_eq!(out.code(at), want, "{more} {build}\n{}", out.out);
    }

    let composer = |more: Value| {
        let own = json!({"name": "a", "region": "asia-northeast1", "project": P, "storage_config": [],
            "config": [{"dag_gcs_prefix": "gs://code-bucket/dags", "node_config": [{"service_account": account}],
                        "software_config": [{"env_variables": {}, "airflow_config_overrides": {}}]}]});
        google(vec![with(res("google_composer_environment.a", own), more)])
    };
    let at = "google_composer_environment.a";
    assert_eq!(composer(json!({})).code(at), code);
    let software = json!([{"env_variables": {}, "airflow_config_overrides": {}}]);
    let config =
        json!([{"node_config": [{"service_account": account}], "software_config": software}]);
    let by_storage =
        composer(json!({"config": config, "storage_config": [{"bucket": "code-bucket"}]}));
    assert_eq!(by_storage.code(at), code, "{}", by_storage.out);
    let neither = composer(json!({"config": config}));
    assert_eq!(
        neither.code(at),
        "StorageBucketCode, StorageBucketOther",
        "{}",
        neither.out
    );
    let software = json!([{"env_variables": {}, "airflow_config_overrides": {}, "pypi_packages": {"numpy": "", "x": "==1"}}]);
    let packages =
        json!([{"dag_gcs_prefix": "gs://code-bucket/dags", "software_config": software}]);
    let packages = composer(json!({"config": packages}));
    let note = "it installs numpy and x from an index of packages outside the state";
    assert!(packages.out.contains(note), "{}", packages.out);
}

// ---- images -----------------------------------------------------------------------------------------------

const HOST: &str = "111111111111.dkr.ecr.ap-northeast-1.amazonaws.com";
const TOKYO: &str = "asia-northeast1";

fn ecr_in(resource: &str, account: &str, region: &str, name: &str, more: Value) -> Value {
    let own = json!({"name": name, "id": name, "registry_id": account, "region": region,
        "arn": format!("arn:aws:ecr:{region}:{account}:repository/{name}"),
        "repository_url": format!("{account}.dkr.ecr.{region}.amazonaws.com/{name}"),
        "image_tag_mutability": "MUTABLE", "image_tag_mutability_exclusion_filter": []});
    with(res(&format!("aws_ecr_repository.{resource}"), own), more)
}

fn ecr(name: &str, more: Value) -> Value {
    ecr_in(name, A, R, name, more)
}

fn runs(image: &str) -> Value {
    task(json!([{"name": "c", "image": image}]))
}

/// `aws_iam_role.atk` with a policy of one statement for each action.
fn atk(actions: &[&str], on: &str) -> Vec<Value> {
    let st: Vec<Value> = actions
        .iter()
        .map(|a| json!({"Effect": "Allow", "Action": a, "Resource": on}))
        .collect();
    let doc = json!({"Version": "2012-10-17", "Statement": st}).to_string();
    vec![
        role("atk", "events.amazonaws.com"),
        res(
            "aws_iam_role_policy.atk",
            json!({"name": "p", "role": "atk", "policy": doc}),
        ),
    ]
}

impl Import {
    /// Whether `cannot` is `met` in the import.
    fn met(&self, who: &str, deed: &str, what: &str) -> bool {
        let model = self.dir.path().join("asked.infra");
        let check = format!("\ncannot({who}, \"{deed}\", {what})\n");
        std::fs::write(&model, self.out.clone() + &check).unwrap();
        let run = infracle(&["verify", model.to_str().unwrap()]);
        assert!(
            run.code == 0 || run.code == 1,
            "{}{}\n{}",
            run.stdout,
            run.stderr,
            self.out
        );
        assert_ne!(
            run.stdout.contains("unmet"),
            run.code == 0,
            "{}",
            run.stdout
        );
        run.code == 0
    }
}

#[test]
fn an_image_is_in_the_repository_that_its_reference_names() {
    let other = ecr("other", json!({}));
    for (image, code, note) in [
        (format!("{HOST}/web:v1"), "EcrRepositoryWeb", ""),
        (format!("{HOST}/web"), "EcrRepositoryWeb", ""),
        (
            "111111111111.dkr-ecr.ap-northeast-1.on.aws/web:v1".into(),
            "EcrRepositoryWeb",
            "",
        ),
        (format!("{HOST}/web@sha256:00ff"), "", ""),
        (format!("{HOST}/web:v1@sha256:00ff"), "", ""),
        (
            format!("{HOST}/gone:v1"),
            "",
            "of 111111111111.dkr.ecr.ap-northeast-1.amazonaws.com/gone",
        ),
        (
            "222222222222.dkr.ecr.ap-northeast-1.amazonaws.com/web:v1".into(),
            "",
            "of 222222222222.dkr",
        ),
        (
            "111111111111.dkr.ecr.eu-west-1.amazonaws.com/web:v1".into(),
            "",
            "of 111111111111.dkr.ecr.eu-west-1",
        ),
        (
            "nginx:1.27".into(),
            "",
            "images from outside the state, of nginx:",
        ),
        (
            "public.ecr.aws/nginx/nginx:1".into(),
            "",
            "of public.ecr.aws/nginx/nginx:",
        ),
        ("ghcr.io/o/r:1".into(), "", "of ghcr.io/o/r:"),
        (
            "$IMAGE".into(),
            "EcrRepositoryOther, EcrRepositoryWeb",
            "the state does not give the image",
        ),
    ] {
        let out = aws(vec![ecr("web", json!({})), other.clone(), runs(&image)]);
        assert_eq!(out.code(TASK), code, "{image}\n{}", out.out);
        assert!(out.notes(TASK).contains(note), "{image}\n{}", out.out);
        assert!(
            !note.is_empty() || !out.notes(TASK).contains("image"),
            "{image}\n{}",
            out.out
        );
    }
    // A repository whose Region the state does not give may be the one.
    let unplaced = json!({"region": null, "arn": null, "repository_url": null});
    let out = aws(vec![ecr("web", unplaced), runs(&format!("{HOST}/web:v1"))]);
    assert_eq!(out.code(TASK), "EcrRepositoryWeb", "{}", out.out);
    assert!(
        out.notes(TASK).contains("may take code from"),
        "{}",
        out.out
    );
    assert_eq!(out.drift(", codeFrom: [EcrRepositoryWeb]", "").code, 0);
    // A container that names none, and texts that cannot be read.
    for containers in [
        json!([{"name": "c"}]),
        json!([{"name": "c", "image": null}]),
        json!("x"),
        json!([1]),
    ] {
        let out = aws(vec![ecr("web", json!({})), task(containers.clone())]);
        assert!(
            out.code(TASK).contains("EcrRepositoryWeb"),
            "{containers}\n{}",
            out.out
        );
    }
    // A repository changes nothing that `check` says, and nothing requires it.
    let (_dir, path) = fixture(&aws(vec![ecr("web", json!({}))]).out);
    let run = infracle(&["check", &path]);
    assert!(!run.stdout.contains("OrphanComponent"), "{}", run.stdout);
}

#[test]
fn a_tag_is_moved_by_a_push_or_freed_first() {
    let on = "*";
    let fixed = json!({"image_tag_mutability": "IMMUTABLE"});
    let but = |setting: &str, filter: &str| {
        json!({"image_tag_mutability": setting,
               "image_tag_mutability_exclusion_filter": [{"filter": filter, "filter_type": "WILDCARD"}]})
    };
    let push = "ecr:PutImage";
    for (setting, actions, met) in [
        (json!({}), vec![push], false),
        (json!({"image_tag_mutability": null}), vec![push], false),
        (json!({}), vec!["ecr:BatchDeleteImage"], true),
        (
            json!({}),
            vec!["ecr:UploadLayerPart", "ecr:CompleteLayerUpload"],
            true,
        ),
        (json!({}), vec!["ecr:SetRepositoryPolicy"], false),
        (json!({}), vec!["ecr:PutRegistryPolicy"], false),
        (json!({}), vec!["ecr:CreatePullThroughCacheRule"], false),
        (fixed.clone(), vec![push], true),
        (fixed.clone(), vec![push, "ecr:BatchDeleteImage"], false),
        (
            fixed.clone(),
            vec![push, "ecr:PutImageTagMutability"],
            false,
        ),
        (fixed.clone(), vec![push, "ecr:PutLifecyclePolicy"], false),
        (fixed.clone(), vec![push, "ecr:DeleteRepository"], true),
        (
            fixed.clone(),
            vec![push, "ecr:DeleteRepository", "ecr:CreateRepository"],
            false,
        ),
        (
            fixed.clone(),
            vec!["ecr:BatchDeleteImage", "ecr:PutImageTagMutability"],
            true,
        ),
        (but("IMMUTABLE_WITH_EXCLUSION", "v*"), vec![push], false),
        (but("IMMUTABLE_WITH_EXCLUSION", "dev-*"), vec![push], true),
        (but("MUTABLE_WITH_EXCLUSION", "v*"), vec![push], true),
        (but("MUTABLE_WITH_EXCLUSION", "dev-*"), vec![push], false),
    ] {
        let mut all = vec![ecr("web", setting.clone()), runs(&format!("{HOST}/web:v1"))];
        all.extend(atk(&actions, on));
        let out = aws(all);
        let got = out.met("IamRoleAtk", "write", "EcsTaskDefinitionWeb");
        assert_eq!(got, met, "{setting} {actions:?}\n{}", out.out);
        assert_eq!(
            out.met("IamRoleAtk", "hold", "IamRoleRun"),
            met,
            "{setting} {actions:?}"
        );
    }
}

/// The two halves of a push onto a tag that is taken may be in a policy of the caller and in that of the repository.
#[test]
fn a_repository_policy_gives_what_its_registry_and_it_say() {
    let atk_arn = format!("arn:aws:iam::{A}:role/atk");
    let policy = |ty: &str, action: Value| {
        let on = if ty == "aws_ecr_registry_policy" {
            json!({"Effect": "Allow", "Action": action, "Principal": {"AWS": atk_arn},
                   "Resource": format!("arn:aws:ecr:{R}:{A}:repository/*")})
        } else {
            json!({"Effect": "Allow", "Action": action, "Principal": {"AWS": atk_arn}})
        };
        let doc = json!({"Version": "2012-10-17", "Statement": [on]}).to_string();
        res(
            &format!("{ty}.p"),
            json!({"repository": "web", "registry_id": A, "region": R, "policy": doc}),
        )
    };
    let fixed = json!({"image_tag_mutability": "IMMUTABLE"});
    let ask = |own: &[&str], given: Vec<Value>| {
        let mut all = vec![ecr("web", fixed.clone()), runs(&format!("{HOST}/web:v1"))];
        all.extend(atk(own, "*"));
        all.extend(given);
        let out = aws(all);
        out.met("IamRoleAtk", "write", "EcsTaskDefinitionWeb")
    };
    let (of_repository, of_registry) = ("aws_ecr_repository_policy", "aws_ecr_registry_policy");
    let both = json!(["ecr:PutImage", "ecr:BatchDeleteImage"]);
    assert!(!ask(
        &["ecr:ListImages"],
        vec![policy(of_repository, both.clone())]
    ));
    assert!(!ask(&["ecr:ListImages"], vec![policy(of_registry, both)]));
    assert!(!ask(
        &["ecr:PutImage"],
        vec![policy(of_repository, json!("ecr:BatchDeleteImage"))]
    ));
    assert!(!ask(
        &["ecr:BatchDeleteImage"],
        vec![policy(of_repository, json!("ecr:PutImage"))]
    ));
    assert!(ask(
        &["ecr:ListImages"],
        vec![policy(of_repository, json!("ecr:PutImage"))]
    ));
    assert!(ask(
        &["ecr:PutImage"],
        vec![policy(of_repository, json!("ecr:DescribeImages"))]
    ));
}

#[test]
fn a_push_elsewhere_reaches_a_replica_and_a_cache() {
    let far = "eu-west-1";
    let source = ecr_in("source", A, far, "web", json!({}));
    let rule = |filter: Value| json!([{"rule": [{"destination": [{"region": R, "registry_id": A}], "repository_filter": filter}]}]);
    let replication = |filter: Value| {
        res(
            "aws_ecr_replication_configuration.r",
            json!({"registry_id": A, "region": far, "replication_configuration": rule(filter)}),
        )
    };
    let run = runs(&format!("{HOST}/web:v1"));
    let both = "EcrRepositorySource, EcrRepositoryWeb";
    let some = json!([{"filter": "we", "filter_type": "PREFIX_MATCH"}]);
    let none = json!([{"filter": "api", "filter_type": "PREFIX_MATCH"}]);
    for (filter, code) in [(json!([]), both), (some, both), (none, "EcrRepositoryWeb")] {
        let out = aws(vec![
            ecr("web", json!({})),
            source.clone(),
            replication(filter),
            run.clone(),
        ]);
        assert_eq!(out.code(TASK), code, "{}", out.out);
        assert!(!out.notes(TASK).contains("may take code"), "{}", out.out);
    }
    // An image that is replicated onto a tag that is taken does not get it, unless deletes are replicated too.
    let fixed = ecr("web", json!({"image_tag_mutability": "IMMUTABLE"}));
    let out = aws(vec![fixed, source.clone(), replication(json!([])), run]);
    assert_eq!(out.code(TASK), both, "{}", out.out);
    assert!(
        out.notes(TASK)
            .contains("may take code from aws_ecr_repository.source"),
        "{}",
        out.out
    );

    let cache = |upstream: &str| {
        res(
            "aws_ecr_pull_through_cache_rule.c",
            json!({"registry_id": A, "region": R, "ecr_repository_prefix": "mirror", "upstream_registry_url": upstream,
                   "upstream_repository_prefix": "ROOT"}),
        )
    };
    let run = runs(&format!("{HOST}/mirror/web:v1"));
    let up = format!("{A}.dkr.ecr.{far}.amazonaws.com");
    let out = aws(vec![source.clone(), cache(&up), run.clone()]);
    assert_eq!(out.code(TASK), "EcrRepositorySource", "{}", out.out);
    // The rule is for the names below its prefix.
    let elsewhere = runs(&format!("{HOST}/other/web:v1"));
    let out = aws(vec![source.clone(), cache(&up), elsewhere]);
    assert_eq!(out.code(TASK), "", "{}", out.out);
    let out = aws(vec![source, cache("quay.io"), run]);
    assert_eq!(out.code(TASK), "", "{}", out.out);
    assert!(out.notes(TASK).contains("quay.io/web"), "{}", out.out);
}

#[test]
fn a_public_repository_is_read_by_anyone_and_has_no_immutable_tag() {
    let public = res(
        "aws_ecrpublic_repository.web",
        json!({"repository_name": "web", "id": "web", "registry_id": A, "region": "us-east-1",
               "arn": format!("arn:aws:ecr-public::{A}:repository/web"),
               "repository_uri": "public.ecr.aws/x1y2/web"}),
    );
    let mut all = vec![public, runs("public.ecr.aws/x1y2/web:v1")];
    all.extend(atk(&["ecr-public:PutImage"], "*"));
    let out = aws(all.clone());
    assert_eq!(out.code(TASK), "EcrpublicRepositoryWeb", "{}", out.out);
    assert!(!out.met("IamRoleAtk", "write", "EcsTaskDefinitionWeb"));
    assert!(!out.met("IdentityAnyone", "read", "EcrpublicRepositoryWeb"));
    // The actions of a private registry do nothing on it.
    all.truncate(2);
    all.extend(atk(&["ecr:PutImage", "ecr:SetRepositoryPolicy"], "*"));
    let out = aws(all);
    assert!(
        out.met("IamRoleAtk", "write", "EcsTaskDefinitionWeb"),
        "{}",
        out.out
    );
}

#[test]
fn each_place_of_an_image_is_read() {
    let image = format!("{HOST}/web:v1");
    let run = format!("arn:aws:iam::{A}:role/run");
    let batch = |key: &str, text: Value| {
        let own = json!({"name": "j", "arn": arn("batch", "job-definition/j:1"), "type": "container",
            "platform_capabilities": ["FARGATE"], "parameters": {}, "eks_properties": []});
        let more = json!({key: text.to_string()});
        with(res("aws_batch_job_definition.j", own), more)
    };
    let cluster = res(
        "aws_eks_cluster.k",
        json!({"name": "k", "arn": arn("eks", "cluster/k"), "role_arn": run,
        "vpc_config": [], "compute_config": [], "access_config": []}),
    );
    let start = json!({"ProjectName": "build", "ImageOverride": image});
    let machine = res(
        "aws_sfn_state_machine.m",
        json!({"name": "m", "arn": arn("states", "stateMachine:m"),
        "role_arn": run, "definition": json!({"States": {"S": {"Parameters": start}}}).to_string()}),
    );
    let release = res(
        "helm_release.h",
        json!({"name": "h", "chart": "app",
        "values": [format!("image:\n  repository: {HOST}/web\n  tag: v1\n")], "set": []}),
    );
    for (address, all) in [
        (
            "aws_batch_job_definition.j",
            vec![batch(
                "container_properties",
                json!({"image": image, "jobRoleArn": run}),
            )],
        ),
        (
            "aws_batch_job_definition.j",
            vec![batch(
                "ecs_properties",
                json!({"taskProperties": [{"taskRoleArn": run, "containers": [{"name": "c", "image": image}]}]}),
            )],
        ),
        (
            "aws_batch_job_definition.j",
            vec![batch(
                "node_properties",
                json!({"nodeRangeProperties": [{"targetNodes": "0:", "container": {"image": image, "jobRoleArn": run}}]}),
            )],
        ),
        (
            BUILD,
            vec![build(
                json!({"environment": [{"type": "LINUX_CONTAINER", "image": image,
                                                    "environment_variable": []}]}),
            )],
        ),
        (BUILD, vec![build(json!({})), machine]),
        ("aws_eks_cluster.k", vec![cluster.clone()]),
        ("aws_eks_cluster.k", vec![cluster.clone(), release]),
    ] {
        let mut all = all;
        all.push(ecr("web", json!({})));
        let out = aws(all);
        assert_eq!(
            out.code(address),
            "EcrRepositoryWeb",
            "{address}\n{}",
            out.out
        );
    }
    // Its workloads may be in no state, and their images with them.
    let alone = aws(vec![cluster]);
    let note = "its pods may run images of repositories that the state does not hold";
    assert!(
        alone.notes("aws_eks_cluster.k").contains(note),
        "{}",
        alone.out
    );
    // The images that CodeBuild keeps are no repository of anybody's.
    let out = aws(vec![build(json!({})), ecr("web", json!({}))]);
    assert_eq!(out.code(BUILD), "", "{}", out.out);
    assert!(!out.notes(BUILD).contains("image"), "{}", out.out);
}

fn docker(name: &str, more: Value) -> Value {
    let id = format!("projects/{P}/locations/{TOKYO}/repositories/{name}");
    let own = json!({"id": id, "name": name, "repository_id": name, "location": TOKYO, "project": P,
        "format": "DOCKER", "mode": "STANDARD_REPOSITORY", "docker_config": [], "virtual_repository_config": [],
        "remote_repository_config": []});
    with(
        res(&format!("google_artifact_registry_repository.{name}"), own),
        more,
    )
}

fn cloud_run(image: &str) -> Value {
    res(
        "google_cloud_run_v2_service.s",
        json!({"name": "s", "location": TOKYO, "project": P, "build_config": [],
               "template": [{"service_account": format!("run@{P}.iam.gserviceaccount.com"), "volumes": [],
                             "containers": [{"name": "c", "image": image, "env": [], "command": [], "args": []}]}]}),
    )
}

#[test]
fn a_repository_of_google_is_found_by_each_name_of_an_image() {
    let at = "google_cloud_run_v2_service.s";
    let own = format!("{TOKYO}-docker.pkg.dev/{P}/web/app");
    let up = |name: &str| format!("projects/{P}/locations/{TOKYO}/repositories/{name}");
    let facade = docker(
        "web",
        json!({"mode": "VIRTUAL_REPOSITORY", "virtual_repository_config": [
        {"upstream_policies": [{"id": "a", "priority": 1, "repository": up("real")}]}]}),
    );
    let remote = |uri: String| {
        docker(
            "web",
            json!({"mode": "REMOTE_REPOSITORY", "remote_repository_config": [
        {"common_repository": [{"uri": uri}], "docker_repository": []}]}),
        )
    };
    let hub = docker(
        "web",
        json!({"mode": "REMOTE_REPOSITORY", "remote_repository_config": [
        {"common_repository": [], "docker_repository": [{"public_repository": "DOCKER_HUB", "custom_repository": []}]}]}),
    );
    let web = "ArtifactRegistryRepositoryWeb";
    let both = "ArtifactRegistryRepositoryReal, ArtifactRegistryRepositoryWeb";
    let old = res(
        "google_artifact_registry_repository.old",
        json!({"repository_id": "eu.gcr.io", "location": "europe", "mode": "STANDARD_REPOSITORY",
        "project": P, "format": "DOCKER"}),
    );
    let real = docker("real", json!({}));
    for (image, all, code, note) in [
        (format!("{own}:v1"), vec![docker("web", json!({}))], web, ""),
        (own.clone(), vec![docker("web", json!({}))], web, ""),
        (
            format!("{own}@sha256:00ff"),
            vec![docker("web", json!({}))],
            "",
            "",
        ),
        (
            format!("{own}:v1"),
            vec![docker("web", json!({"format": "NPM"}))],
            "",
            "from outside the state",
        ),
        (
            format!("{own}:v1"),
            vec![docker("api", json!({}))],
            "",
            "from outside the state",
        ),
        (format!("{own}:v1"), vec![facade, real.clone()], both, ""),
        (
            format!("{own}:v1"),
            vec![
                docker(
                    "web",
                    json!({"mode": "VIRTUAL_REPOSITORY", "virtual_repository_config": [{}]}),
                ),
                real.clone(),
            ],
            both,
            "the state does not give the image of",
        ),
        (
            format!("{own}:v1"),
            vec![remote(up("real")), real.clone()],
            both,
            "",
        ),
        (
            format!("{own}:v1"),
            vec![
                remote(format!("https://{TOKYO}-docker.pkg.dev/{P}/real")),
                real,
            ],
            both,
            "",
        ),
        (format!("{own}:v1"), vec![hub], web, "of DOCKER_HUB"),
        (
            format!("eu.gcr.io/{P}/app:v1"),
            vec![old.clone()],
            "ArtifactRegistryRepositoryOld",
            "",
        ),
        (
            format!("gcr.io/{P}/app:v1"),
            vec![old],
            "",
            "from outside the state",
        ),
        (
            "nginx".to_string(),
            vec![docker("web", json!({}))],
            "",
            "of nginx",
        ),
    ] {
        let mut all = all;
        all.push(cloud_run(&image));
        let out = google(all);
        assert_eq!(out.code(at), code, "{image}\n{}", out.out);
        assert!(out.notes(at).contains(note), "{image} {note}\n{}", out.out);
    }
    // One that the state does not call standard may serve what another holds.
    let mut unsaid = docker("web", json!({}));
    for key in ["mode", "virtual_repository_config"] {
        unsaid["values"].as_object_mut().unwrap().remove(key);
    }
    let real = docker("real", json!({}));
    let out = google(vec![unsaid, real, cloud_run(&format!("{own}:v1"))]);
    assert_eq!(out.code(at), both, "{}", out.out);
}

fn holds(permissions: &[&str]) -> Vec<Value> {
    vec![
        res(
            "google_service_account.atk",
            json!({"account_id": "atk", "project": P,
            "email": format!("atk@{P}.iam.gserviceaccount.com")}),
        ),
        res(
            "google_project_iam_custom_role.r",
            json!({"role_id": "r", "project": P, "stage": "GA", "deleted": false,
            "id": format!("projects/{P}/roles/r"), "name": format!("projects/{P}/roles/r"), "permissions": permissions}),
        ),
        res(
            "google_artifact_registry_repository_iam_member.m",
            json!({"repository": "web", "location": TOKYO,
            "project": P, "role": format!("projects/{P}/roles/r"), "condition": [],
            "member": format!("serviceAccount:atk@{P}.iam.gserviceaccount.com")}),
        ),
    ]
}

#[test]
fn a_tag_of_google_is_moved_by_a_push_unless_it_is_immutable() {
    let push = "artifactregistry.repositories.uploadArtifacts";
    let update = "artifactregistry.repositories.update";
    let fixed = json!({"docker_config": [{"immutable_tags": true}]});
    let facade = json!({"mode": "VIRTUAL_REPOSITORY", "virtual_repository_config": [{"upstream_policies": []}]});
    for (setting, permissions, met) in [
        (json!({}), vec![push], false),
        (json!({}), vec!["artifactregistry.tags.update"], false),
        (json!({}), vec!["artifactregistry.tags.create"], true),
        (
            json!({}),
            vec![
                "artifactregistry.tags.create",
                "artifactregistry.tags.delete",
            ],
            false,
        ),
        (
            json!({}),
            vec!["artifactregistry.repositories.setIamPolicy"],
            false,
        ),
        (
            json!({}),
            vec!["artifactregistry.repositories.downloadArtifacts", update],
            true,
        ),
        (
            json!({"docker_config": [{"immutable_tags": null}]}),
            vec![push],
            false,
        ),
        (
            fixed.clone(),
            vec![
                push,
                "artifactregistry.tags.update",
                "artifactregistry.versions.delete",
            ],
            true,
        ),
        (fixed.clone(), vec![push, update], false),
        (
            fixed.clone(),
            vec![push, "artifactregistry.repositories.delete"],
            false,
        ),
        (facade.clone(), vec![push], true),
        (facade, vec![update], false),
    ] {
        let mut all = vec![docker("web", setting.clone())];
        all.push(cloud_run(&format!("{TOKYO}-docker.pkg.dev/{P}/web/app:v1")));
        all.extend(holds(&permissions));
        let out = google(all);
        let got = out.met("ServiceAccountAtk", "hold", "ServiceAccountRun");
        assert_eq!(got, met, "{setting} {permissions:?}\n{}", out.out);
    }
}

// ---- end to end -------------------------------------------------------------------------------------------

/// Whoever writes the bucket of the source of a build, whose role pushes to a repository, gets the role of the service
/// that runs an image of it by its tag.
#[test]
fn a_write_of_a_source_reaches_the_role_of_the_service_on_aws() {
    let pusher = json!({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "ecr:PutImage",
        "Resource": format!("arn:aws:ecr:{R}:{A}:repository/web")}]});
    let ask = |image: &str, put: &str, version: &str| {
        let mut all = vec![
            role("ship", "codebuild.amazonaws.com"),
            res(
                "aws_iam_role_policy.ship",
                json!({"name": "p", "role": "ship", "policy": pusher.to_string()}),
            ),
            build(
                json!({"service_role": format!("arn:aws:iam::{A}:role/ship"), "source_version": version,
                "source": [{"type": "S3", "location": "code-bucket/app.zip", "buildspec": ""}]}),
            ),
            ecr("web", json!({})),
            runs(image),
        ];
        all.extend(atk(&["s3:PutObject"], put));
        let out = aws(all);
        (
            out.met("IamRoleAtk", "hold", "IamRoleRun"),
            out.met("IamRoleAtk", "hold", "IamRoleShip"),
        )
    };
    let (tag, digest) = (format!("{HOST}/web:v1"), format!("{HOST}/web@sha256:00ff"));
    let (code, other) = ("arn:aws:s3:::code-bucket/*", "arn:aws:s3:::other-bucket/*");
    assert_eq!(ask(&tag, code, ""), (false, false));
    assert_eq!(ask(&digest, code, ""), (true, false));
    assert_eq!(ask(&tag, other, ""), (true, true));
    assert_eq!(ask(&tag, code, "version-1"), (true, true));
}

#[test]
fn a_write_of_a_source_reaches_the_account_of_the_service_on_google() {
    let ask = |image: &str, on: &str| {
        let ship = format!("ship@{P}.iam.gserviceaccount.com");
        let grant = |ty: &str, more: Value| {
            with(
                res(&format!("{ty}.g"), json!({"project": P, "condition": []})),
                more,
            )
        };
        let atk = format!("atk@{P}.iam.gserviceaccount.com");
        // The DAGs of an environment build the image and push it.
        let all = vec![
            res(
                "google_service_account.ship",
                json!({"account_id": "ship", "email": ship, "project": P}),
            ),
            res(
                "google_service_account.atk",
                json!({"account_id": "atk", "email": atk, "project": P}),
            ),
            res(
                "google_composer_environment.a",
                json!({"name": "a", "region": TOKYO, "project": P,
                "storage_config": [], "config": [{"dag_gcs_prefix": "gs://code-bucket/dags",
                "node_config": [{"service_account": ship}],
                "software_config": [{"env_variables": {}, "airflow_config_overrides": {}}]}]}),
            ),
            docker("web", json!({})),
            cloud_run(image),
            grant(
                "google_artifact_registry_repository_iam_member",
                json!({"repository": "web", "location": TOKYO,
                "role": "roles/artifactregistry.writer", "member": format!("serviceAccount:{ship}")}),
            ),
            grant(
                "google_storage_bucket_iam_member",
                json!({"bucket": on, "role": "roles/storage.objectAdmin",
                "member": format!("serviceAccount:{atk}")}),
            ),
        ];
        google(all).met("ServiceAccountAtk", "hold", "ServiceAccountRun")
    };
    let image = format!("{TOKYO}-docker.pkg.dev/{P}/web/app");
    assert!(!ask(&format!("{image}:v1"), "code-bucket"));
    assert!(ask(&format!("{image}@sha256:00ff"), "code-bucket"));
    assert!(ask(&format!("{image}:v1"), "other-bucket"));
}

/// Forms that `code_from.py` found: what the state leaves out stays reachable, and what it says of another is not this.
#[test]
fn what_the_state_leaves_out_of_a_repository_stays_reachable() {
    let run = runs(&format!("{HOST}/mirror/web:v1"));
    let up = ecr_in("source", A, "eu-west-1", "web", json!({}));
    let rule = json!({"registry_id": A, "region": R, "ecr_repository_prefix": null,
        "upstream_registry_url": format!("{A}.dkr.ecr.eu-west-1.amazonaws.com"), "upstream_repository_prefix": "ROOT"});
    let out = aws(vec![
        up.clone(),
        res("aws_ecr_pull_through_cache_rule.c", rule),
        run,
    ]);
    assert_eq!(out.code(TASK), "EcrRepositorySource", "{}", out.out);

    let run = runs(&format!("{HOST}/web:v1"));
    let config = json!({"registry_id": A, "region": "eu-west-1", "replication_configuration": [{"rule": null}]});
    let replication = res("aws_ecr_replication_configuration.r", config);
    let out = aws(vec![up, ecr("web", json!({})), replication, run.clone()]);
    assert_eq!(
        out.code(TASK),
        "EcrRepositorySource, EcrRepositoryWeb",
        "{}",
        out.out
    );
    assert!(
        out.notes(TASK)
            .contains("may take code from aws_ecr_repository.source"),
        "{}",
        out.out
    );

    let mut all = vec![ecr("web", json!({"arn": null})), run];
    all.extend(atk(
        &["ecr:PutImage"],
        &format!("arn:aws:ecr:{R}:{A}:repository/web"),
    ));
    let out = aws(all);
    assert!(
        !out.met("IamRoleAtk", "write", "EcsTaskDefinitionWeb"),
        "{}",
        out.out
    );
}

/// The input of a target that starts a build says nothing of a task definition of the same name.
#[test]
fn a_start_is_of_the_service_that_its_arn_names() {
    let target = json!({"rule": "r", "arn": arn("codebuild", "project/web"), "role_arn": null,
        "input": json!({"sourceLocationOverride": "code-bucket/app.zip"}).to_string()});
    let out = aws(vec![
        bucket("code"),
        task(json!([{"name": "c", "image": "x@sha256:00"}])),
        res("aws_cloudwatch_event_target.t", target),
    ]);
    assert_eq!(out.code(TASK), "", "{}", out.out);
}

/// Each action does its deed on a repository of images, and no other.
#[test]
fn each_action_on_a_repository_gives_its_deed() {
    let deeds = ["read", "write", "delete"];
    for (action, deed) in [
        ("ecr:PutImage", "write"),
        ("ecr:ReplicateImage", "write"),
        ("ecr:CreatePullThroughCacheRule", "write"),
        ("ecr:UpdatePullThroughCacheRule", "write"),
        ("ecr:GetDownloadUrlForLayer", "read"),
        ("ecr:PutReplicationConfiguration", "read"),
        ("ecr:BatchDeleteImage", "delete"),
        ("ecr:DeleteRepository", "delete"),
        ("ecr:PutLifecyclePolicy", "delete"),
        ("ecr:ReplicateImageDelete", "delete"),
        ("ecr:SetRepositoryPolicy", "grant"),
        ("ecr:PutRegistryPolicy", "grant"),
        ("ecr:DescribeImages", "none"),
    ] {
        let mut all = vec![ecr("web", json!({}))];
        all.extend(atk(&[action], "*"));
        let out = aws(all);
        for d in deeds {
            let got = !out.met("IamRoleAtk", d, "EcrRepositoryWeb");
            // Whoever sets the policy lets anyone in.
            assert_eq!(
                got,
                d == deed || deed == "grant",
                "{action} {d}\n{}",
                out.out
            );
        }
    }
    let ar = "artifactregistry";
    for (permission, deed) in [
        ("repositories.uploadArtifacts", "write"),
        ("tags.update", "write"),
        ("repositories.downloadArtifacts", "read"),
        ("repositories.exportArtifacts", "read"),
        ("files.download", "read"),
        ("repositories.delete", "delete"),
        ("repositories.deleteArtifacts", "delete"),
        ("packages.delete", "delete"),
        ("versions.delete", "delete"),
        ("tags.delete", "delete"),
        ("repositories.update", "delete"),
        ("repositories.setIamPolicy", "grant"),
        ("repositories.get", "none"),
    ] {
        let mut all = vec![docker("web", json!({}))];
        all.extend(holds(&[&format!("{ar}.{permission}")]));
        let out = google(all);
        for d in deeds {
            let got = !out.met("ServiceAccountAtk", d, "ArtifactRegistryRepositoryWeb");
            assert_eq!(
                got,
                d == deed || deed == "grant",
                "{permission} {d}\n{}",
                out.out
            );
        }
    }
    for (action, deed) in [
        ("PutImage", "write"),
        ("BatchDeleteImage", "delete"),
        ("DeleteRepository", "delete"),
        ("SetRepositoryPolicy", "write"),
    ] {
        let own = json!({"repository_name": "web", "id": "web", "registry_id": A, "region": "us-east-1",
            "arn": format!("arn:aws:ecr-public::{A}:repository/web"), "repository_uri": "public.ecr.aws/x1y2/web"});
        let mut all = vec![res("aws_ecrpublic_repository.web", own)];
        all.extend(atk(&[&format!("ecr-public:{action}")], "*"));
        assert!(
            !aws(all).met("IamRoleAtk", deed, "EcrpublicRepositoryWeb"),
            "{action}"
        );
    }
}

/// Whoever may take a policy away may take away what it denies.
#[test]
fn a_deny_of_a_repository_holds_until_someone_removes_it() {
    let deny = json!({"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Principal": "*",
        "Action": ["ecr:PutImage", "ecr:ReplicateImage", "ecr:CreatePullThroughCacheRule", "ecr:UpdatePullThroughCacheRule"]}]});
    for (more, met) in [
        ("ecr:DescribeImages", true),
        ("ecr:DeleteRepositoryPolicy", false),
        ("ecr:SetRepositoryPolicy", false),
        // The policy of the registry and that of the repository are read as one.
        ("ecr:DeleteRegistryPolicy", false),
        ("ecr:PutRegistryPolicy", false),
    ] {
        let mut all = vec![
            ecr("web", json!({})),
            res(
                "aws_ecr_repository_policy.p",
                json!({"repository": "web", "registry_id": A, "region": R,
                "policy": deny.to_string()}),
            ),
        ];
        all.extend(atk(
            &["ecr:PutImage", more],
            &match more {
                // It names no repository.
                "ecr:PutRegistryPolicy" => "*".to_string(),
                _ => format!("arn:aws:ecr:{R}:{A}:repository/web"),
            },
        ));
        let out = aws(all);
        assert_eq!(
            out.met("IamRoleAtk", "write", "EcrRepositoryWeb"),
            met,
            "{more}\n{}",
            out.out
        );
    }
    let deny = json!({"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Principal": "*",
        "Action": "ecr-public:PutImage"}]});
    for (more, met) in [
        ("ecr-public:DescribeImages", true),
        ("ecr-public:DeleteRepositoryPolicy", false),
        ("ecr-public:SetRepositoryPolicy", false),
    ] {
        let arn = format!("arn:aws:ecr-public::{A}:repository/web");
        let mut all = vec![
            res(
                "aws_ecrpublic_repository.web",
                json!({"repository_name": "web", "id": "web", "registry_id": A, "region": "us-east-1",
                    "arn": arn, "repository_uri": "public.ecr.aws/x1y2/web"}),
            ),
            res(
                "aws_ecrpublic_repository_policy.p",
                json!({"repository_name": "web", "registry_id": A, "region": "us-east-1", "policy": deny.to_string()}),
            ),
        ];
        all.extend(atk(&["ecr-public:PutImage", more], &arn));
        let out = aws(all);
        let got = out.met("IamRoleAtk", "write", "EcrpublicRepositoryWeb");
        assert_eq!(got, met, "{more}\n{}", out.out);
    }
}

// ---- what reaches a source by another way ------------------------------------------------------------------

/// "Specify an action type. The supported values are expire (to delete images) and transition": a rule that deletes
/// images frees an immutable tag by itself, and whoever may only push gives it to another image.
#[test]
fn a_lifecycle_policy_that_deletes_tagged_images_frees_an_immutable_tag() {
    let policy = |status: &str, action: &str| {
        json!({"rules": [{"rulePriority": 1, "action": {"type": action},
            "selection": {"tagStatus": status, "countType": "imageCountMoreThan", "countNumber": 3}}]})
        .to_string()
    };
    let on = |name: &str, policy: Value| {
        res(
            "aws_ecr_lifecycle_policy.l",
            json!({"repository": name, "registry_id": A, "region": R, "policy": policy}),
        )
    };
    let ask = |life: Option<Value>| {
        let mut all = vec![
            ecr("web", json!({"image_tag_mutability": "IMMUTABLE"})),
            runs(&format!("{HOST}/web:v1")),
        ];
        all.extend(life);
        all.extend(atk(&["ecr:PutImage"], "*"));
        aws(all).met("IamRoleAtk", "hold", "IamRoleRun")
    };
    assert!(ask(None));
    for (life, met) in [
        (on("web", json!(policy("any", "expire"))), false),
        (on("web", json!(policy("tagged", "expire"))), false),
        (on("web", json!(policy("untagged", "expire"))), true),
        (on("web", json!(policy("any", "transition"))), true),
        (on("api", json!(policy("any", "expire"))), true),
        // What the state does not give may delete any.
        (on("web", Value::Null), false),
        (
            on("web", json!("{\"rules\": [{\"rulePriority\": 1}]}")),
            false,
        ),
        (on("web", json!("cut {")), false),
    ] {
        assert_eq!(ask(Some(life.clone())), met, "{life}");
    }
}

/// What is written to a bucket that is replicated is copied into the other one, whose code runs.
#[test]
fn a_bucket_takes_its_content_from_the_one_that_is_replicated_into_it() {
    let source = build(
        json!({"source": [{"type": "S3", "location": "code-bucket/app.zip", "buildspec": ""}]}),
    );
    let rule = |status: Value, to: Value| json!([{"id": "r", "status": status, "destination": [{"bucket": to}]}]);
    let code = json!("arn:aws:s3:::code-bucket");
    let apart = |from: Value, rule: Value| {
        res(
            "aws_s3_bucket_replication_configuration.r",
            json!({"bucket": from, "region": R, "rule": rule}),
        )
    };
    let ask = |more: Value| {
        let mut all = vec![source.clone(), more];
        all.extend(atk(&["s3:PutObject"], "arn:aws:s3:::other-bucket/*"));
        let out = aws(all);
        (
            out.code("aws_s3_bucket.code").to_string(),
            out.met("IamRoleAtk", "hold", "IamRoleRun"),
            out,
        )
    };
    let other = json!("other-bucket");
    for (more, from, met) in [
        (
            apart(other.clone(), rule(json!("Enabled"), code.clone())),
            "S3BucketOther",
            false,
        ),
        (
            apart(other.clone(), rule(json!("Disabled"), code.clone())),
            "",
            true,
        ),
        (
            apart(
                other.clone(),
                rule(json!("Enabled"), json!("arn:aws:s3:::far")),
            ),
            "",
            true,
        ),
        // What the state leaves out may be the rule.
        (
            apart(other.clone(), rule(Value::Null, code.clone())),
            "S3BucketOther",
            false,
        ),
        (
            apart(other.clone(), rule(json!("Enabled"), Value::Null)),
            "S3BucketOther",
            false,
        ),
        (apart(other.clone(), Value::Null), "S3BucketOther", false),
        (
            apart(json!("elsewhere"), rule(json!("Enabled"), code.clone())),
            "",
            true,
        ),
    ] {
        let (got, is_met, out) = ask(more.clone());
        assert_eq!((got.as_str(), is_met), (from, met), "{more}\n{}", out.out);
    }
    let (_, _, out) = ask(apart(
        json!("elsewhere"),
        rule(json!("Enabled"), code.clone()),
    ));
    assert!(
        out.notes("aws_s3_bucket.code").contains("elsewhere"),
        "{}",
        out.out
    );
    // The older block of the bucket itself.
    let own = json!([{"role": "x", "rules": [{"id": "r", "status": "Enabled", "destination": [{"bucket": code}]}]}]);
    let mut all = vec![
        source,
        with(bucket("third"), json!({"replication_configuration": own})),
    ];
    all.extend(atk(&["s3:PutObject"], "arn:aws:s3:::third-bucket/*"));
    let out = aws(all);
    assert_eq!(out.code("aws_s3_bucket.code"), "S3BucketThird");
    assert!(!out.met("IamRoleAtk", "hold", "IamRoleRun"));
    // The state proves it, so a model cannot leave it out.
    let gone = out.drift("codeFrom: [S3BucketThird], ", "");
    assert_eq!(gone.code, 1, "{}", gone.stdout);
    // What else fills a bucket the state does not say, and a model may: a build that writes it.
    let more = out.drift(
        "codeFrom: [S3BucketThird], ",
        "codeFrom: [S3BucketThird, CodebuildProjectBuild], ",
    );
    assert_eq!(more.code, 0, "{}{}", more.stdout, more.stderr);
}

/// A script that names a thing by a variable names what it gives the variable, or, where it does not say that, anything.
#[test]
fn a_variable_of_a_script_is_what_the_script_gives_it() {
    let machine = |script: &str| {
        let profile = json!({"name": "run", "role": "run", "arn": format!("arn:aws:iam::{A}:instance-profile/run")});
        vec![
            res("aws_iam_instance_profile.run", profile),
            ecr("web", json!({})),
            ecr("api", json!({})),
            res(
                "aws_instance.vm",
                json!({"arn": arn("ec2", "instance/i-1"), "id": "i-1", "ami": "ami-1", "instance_type": "t3.micro",
                "region": R, "availability_zone": format!("{R}a"), "iam_instance_profile": "run",
                "user_data": format!("#!/bin/bash\n{script}\n"), "launch_template": [],
                "vpc_security_group_ids": [], "subnet_id": null}),
            ),
        ]
    };
    const EACH: &str = "EcrRepositoryApi, EcrRepositoryWeb";
    for (script, from) in [
        ("B=code-bucket\naws s3 cp s3://$B/app .", CODE.to_string()),
        ("export B=\"code-bucket\"; aws s3 cp \"s3://${B}/app\" .", CODE.to_string()),
        ("A=code\nB=$A-bucket\naws s3 cp s3://$B/app .", CODE.to_string()),
        // Another bucket beside it does not say which one it is.
        ("LOG=other-bucket\naws s3 cp s3://${B}/app .", BOTH.to_string()),
        ("B=other-bucket\nif x; then B=$1; fi\naws s3 cp s3://$B/app .", BOTH.to_string()),
        ("B=$(cat /b)\naws s3 cp s3://$B/app . # other-bucket", BOTH.to_string()),
        ("B=`cat /b`\naws s3 cp s3://$B/app .", BOTH.to_string()),
        ("REG=`cat /r`\ndocker run $REG/web:v1", EACH.to_string()),
        (&format!("REG={HOST}\ndocker login $REG\ndocker run -d -p 80:80 $REG/web:v1"), "EcrRepositoryWeb".to_string()),
        (&format!("IMG={HOST}/web:v1\nsudo docker pull $IMG"), "EcrRepositoryWeb".to_string()),
        ("ID=$(aws sts get-caller-identity --query Account --output text)\nREG=$ID.dkr.ecr.ap-northeast-1.amazonaws.com\ndocker run --rm -e A=b $REG/web:v1", "EcrRepositoryWeb".to_string()),
        ("docker run -v /a:/b --name web \\\n  \"$IMAGE\" serve $PORT", EACH.to_string()),
        // None of these gives the variable its value, or not always.
        ("docker run -e B=other-bucket x\naws s3 cp s3://$B/app .", BOTH.to_string()),
        ("echo \"B=other-bucket\" > /f\naws s3 cp s3://$B/app .", BOTH.to_string()),
        ("if [ -z \"$B\" ]; then\n  B=other-bucket\nfi\naws s3 cp s3://$B/app .", BOTH.to_string()),
        ("[ -n \"$B\" ] || B=other-bucket\naws s3 cp s3://$B/app .", BOTH.to_string()),
        ("$B = \"code-bucket\"\nRead-S3Object s3://$B/app", CODE.to_string()),
        ("docker network create $NET", String::new()),
        ("docker run -d nginx $ARG", String::new()),
    ] {
        let out = aws(machine(script));
        assert_eq!(out.code("aws_instance.vm"), from, "{script}\n{}", out.out);
    }
    let out = aws(machine("docker run -d nginx"));
    assert!(
        out.notes("aws_instance.vm").contains("nginx"),
        "{}",
        out.out
    );
}

// ---- a bucket that is deleted, and whose name somebody takes ---------------------------------------------------

/// A caller with these actions on the bucket of the code, and with those on its objects.
fn cleaner(on_bucket: &[&str], on_objects: &[&str], name: &str) -> Vec<Value> {
    let mut st = Vec::new();
    if !on_bucket.is_empty() {
        st.push(json!({"Effect": "Allow", "Action": on_bucket, "Resource": format!("arn:aws:s3:::{name}")}));
    }
    if !on_objects.is_empty() {
        st.push(json!({"Effect": "Allow", "Action": on_objects, "Resource": format!("arn:aws:s3:::{name}/*")}));
    }
    let doc = json!({"Version": "2012-10-17", "Statement": st}).to_string();
    vec![
        role("atk", "events.amazonaws.com"),
        res(
            "aws_iam_role_policy.atk",
            json!({"name": "p", "role": "atk", "policy": doc}),
        ),
    ]
}

fn from_s3(name: &str) -> Value {
    build(
        json!({"source": [{"type": "S3", "location": format!("{name}/app.zip"), "buildspec": ""}]}),
    )
}

const DROP: &str = "s3:DeleteBucket";

/// "After a bucket is deleted, the name becomes available for reuse", also to another account, so whoever empties and
/// deletes the bucket of the code puts other code there. Both halves are one caller's.
#[test]
fn a_bucket_of_code_is_written_by_who_empties_and_deletes_it() {
    let versions = |status: Value| {
        res(
            "aws_s3_bucket_versioning.v",
            json!({"bucket": "code-bucket", "region": R, "versioning_configuration": [{"status": status}]}),
        )
    };
    let life = |more: Value| {
        let mut rule = json!({"id": "r", "status": "Enabled", "filter": [{"prefix": ""}], "expiration": [],
            "noncurrent_version_expiration": []});
        for (k, v) in more.as_object().unwrap() {
            rule[k] = v.clone();
        }
        res(
            "aws_s3_bucket_lifecycle_configuration.l",
            json!({"bucket": "code-bucket", "region": R, "rule": [rule]}),
        )
    };
    let days =
        json!({"expiration": [{"days": 30, "date": null, "expired_object_delete_marker": false}]});
    let marker =
        json!({"expiration": [{"days": 0, "date": null, "expired_object_delete_marker": true}]});
    let old = json!({"noncurrent_version_expiration": [{"noncurrent_days": 30}]});
    let off = |mut v: Value| {
        v["status"] = json!("Disabled");
        v
    };
    let with_old = |mut v: Value| {
        v["noncurrent_version_expiration"] = old["noncurrent_version_expiration"].clone();
        v
    };
    let (one, version) = ("s3:DeleteObject", "s3:DeleteObjectVersion");
    let on = || versions(json!("Enabled"));
    for (more, bucket, objects, met) in [
        (vec![], vec![DROP], vec![one], false),
        (vec![], vec![DROP], vec![version], false),
        (
            vec![],
            vec![DROP, "s3:PutLifecycleConfiguration"],
            vec![],
            false,
        ),
        (vec![], vec![DROP], vec![], true),
        (vec![], vec![], vec![one, version], true),
        (vec![], vec![DROP], vec!["s3:GetObject"], true),
        // "a simple DELETE cannot permanently delete an object" of a bucket with versions.
        (vec![on()], vec![DROP], vec![one], true),
        (vec![on()], vec![DROP], vec![version], false),
        (
            vec![versions(json!("Suspended"))],
            vec![DROP],
            vec![one],
            false,
        ),
        (vec![versions(Value::Null)], vec![DROP], vec![one], false),
        // A rule of the state removes what the caller cannot.
        (vec![on(), life(old.clone())], vec![DROP], vec![one], false),
        (
            vec![on(), life(off(old.clone()))],
            vec![DROP],
            vec![one],
            true,
        ),
        (vec![life(days.clone())], vec![DROP], vec![], false),
        (vec![on(), life(days.clone())], vec![DROP], vec![one], true),
        (
            vec![on(), life(with_old(days.clone()))],
            vec![DROP],
            vec![],
            false,
        ),
        (vec![life(off(days))], vec![DROP], vec![], true),
        (vec![life(marker)], vec![DROP], vec![], true),
        (vec![life(old)], vec![DROP], vec![], true),
        (vec![life(json!({}))], vec![DROP], vec![], true),
        // Rules that the state does not give may delete the objects.
        (
            vec![with(life(json!({})), json!({"rule": null}))],
            vec![DROP],
            vec![],
            false,
        ),
    ] {
        let mut all = vec![from_s3("code-bucket")];
        all.extend(more.clone());
        all.extend(cleaner(&bucket, &objects, "code-bucket"));
        let out = aws(all);
        for (deed, what) in [("hold", "IamRoleRun"), ("write", "S3BucketCode")] {
            assert_eq!(
                out.met("IamRoleAtk", deed, what),
                met,
                "{deed} {more:?} {bucket:?} {objects:?}\n{}",
                out.out
            );
        }
    }
    // One half has a note.
    let mut all = vec![from_s3("code-bucket")];
    all.extend(cleaner(&[DROP], &[], "code-bucket"));
    let out = aws(all);
    assert!(
        out.out
            .contains("s3:DeleteBucket on aws_s3_bucket.code needs"),
        "{}",
        out.out
    );
    // A bucket that holds no code stays as P50 reads it.
    let mut all = vec![from_s3("code-bucket")];
    all.extend(cleaner(&[DROP], &[one], "other-bucket"));
    let out = aws(all);
    assert!(out.met("IamRoleAtk", "write", "S3BucketOther"));
    assert!(out.met("IamRoleAtk", "hold", "IamRoleRun"));
}

/// A Deny of the upload alone leaves the way by the deletion, also to who may give itself that later: the note names what
/// the Deny lacks.
#[test]
fn a_deny_of_writes_to_a_bucket_of_code_has_to_cover_its_deletion() {
    let policy = |actions: Value| {
        let on = ["arn:aws:s3:::code-bucket", "arn:aws:s3:::code-bucket/*"];
        let deny = json!({"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Principal": "*",
            "Action": actions, "Resource": on}]});
        res(
            "aws_s3_bucket_policy.p",
            json!({"bucket": "code-bucket", "policy": deny.to_string()}),
        )
    };
    for (actions, met) in [
        (json!(["s3:PutObject", "s3:DeleteBucket"]), true),
        (
            json!([
                "s3:PutObject",
                "s3:DeleteObject*",
                "s3:PutLifecycleConfiguration"
            ]),
            true,
        ),
        (json!(["s3:PutObject", "s3:DeleteObject*"]), false),
        (json!(["s3:PutObject"]), false),
    ] {
        let mut all = vec![from_s3("code-bucket"), policy(actions.clone())];
        all.extend(cleaner(&[], &["s3:PutObject"], "code-bucket"));
        let out = aws(all);
        assert_eq!(
            out.met("IamRoleAtk", "hold", "IamRoleRun"),
            met,
            "{actions}\n{}",
            out.out
        );
        let note = out.notes("aws_s3_bucket_policy.p");
        assert_eq!(
            note.contains("s3:DeleteBucket also give it"),
            !met,
            "{actions}\n{note}"
        );
    }
}

/// "New general purpose buckets created in your account regional namespace are unique to your account and can never be
/// re-created by another account": who may make it again is of the account, and then needs a write of its own.
#[test]
fn the_name_of_a_bucket_of_an_account_regional_namespace_is_not_free() {
    let own = format!("code-{A}-{R}-an");
    for (name, more, met) in [
        (own.as_str(), json!({}), true),
        ("code-an", json!({}), false),
        // The number is no account.
        ("code-42-ap-northeast-1-an", json!({}), false),
        (
            "code-an",
            json!({"bucket_namespace": "account-regional"}),
            true,
        ),
        ("code-an", json!({"bucket_namespace": "global"}), false),
        ("code-an", json!({"bucket_namespace": null}), false),
    ] {
        let mut all = vec![from_s3(name)];
        let named = json!({"bucket": name, "id": name, "arn": format!("arn:aws:s3:::{name}")});
        all.push(with(with(bucket("third"), named), more.clone()));
        all.extend(cleaner(&[DROP], &["s3:DeleteObject"], name));
        let out = aws(all);
        assert_eq!(
            out.met("IamRoleAtk", "hold", "IamRoleRun"),
            met,
            "{name} {more}\n{}",
            out.out
        );
    }
}

#[test]
fn a_bucket_of_google_is_written_by_who_empties_and_deletes_it() {
    let (drop, one, update) = (
        "storage.buckets.delete",
        "storage.objects.delete",
        "storage.buckets.update",
    );
    let life = |action: &str| json!({"lifecycle_rule": [{"action": [{"type": action, "storage_class": null}], "condition": [{"age": 30}]}]});
    let ask = |name: &str, more: Value, permissions: &[&str], on: &str| {
        let mut code = with(storage("third"), json!({"name": name, "id": name}));
        code = with(code, more);
        let mount = json!({"template": [{"service_account": format!("run@{P}.iam.gserviceaccount.com"),
            "containers": [{"image": "nginx@sha256:00ff", "args": [], "command": [], "env": []}],
            "volumes": [{"name": "v", "gcs": [{"bucket": name}]}]}]});
        let mut all = vec![
            code,
            with(cloud_run("nginx@sha256:00ff"), mount),
            storage("spare"),
        ];
        let mut grants = holds(permissions);
        grants.pop();
        grants.push(res(
            "google_storage_bucket_iam_member.m",
            json!({"bucket": on, "role": format!("projects/{P}/roles/r"), "condition": [],
                "member": format!("serviceAccount:atk@{P}.iam.gserviceaccount.com")}),
        ));
        all.extend(grants);
        google(all)
    };
    for (name, more, permissions, met) in [
        ("app-code", json!({}), vec![drop, one], false),
        ("app-code", json!({}), vec![drop, update], false),
        ("app-code", json!({}), vec![drop], true),
        ("app-code", json!({}), vec![one, update], true),
        ("app-code", life("Delete"), vec![drop], false),
        ("app-code", life("SetStorageClass"), vec![drop], true),
        // Whoever makes a bucket with a dot in its name has to prove that the domain is theirs.
        ("code.example.com", json!({}), vec![drop, one], true),
    ] {
        let out = ask(name, more.clone(), &permissions, name);
        assert_eq!(
            out.met("ServiceAccountAtk", "hold", "ServiceAccountRun"),
            met,
            "{name} {more} {permissions:?}\n{}",
            out.out
        );
    }
    let out = ask(
        "code.example.com",
        json!({}),
        &[drop, one],
        "code.example.com",
    );
    assert!(
        out.notes("google_storage_bucket.third").contains("domain"),
        "{}",
        out.out
    );
    let out = ask("app-code", json!({}), &[drop, one], "spare-bucket");
    assert!(
        out.met("ServiceAccountAtk", "write", "StorageBucketSpare"),
        "{}",
        out.out
    );
}

// ---- a service that copies into a bucket -----------------------------------------------------------------------

fn location(name: &str) -> String {
    arn("datasync", &format!("location/loc-{name}"))
}

/// A location of DataSync in S3.
fn place(name: &str, bucket_arn: Value) -> Value {
    res(
        &format!("aws_datasync_location_s3.{name}"),
        json!({"arn": location(name), "s3_bucket_arn": bucket_arn, "subdirectory": "/", "region": R}),
    )
}

fn sync(from: Value, to: Value, more: Value) -> Value {
    let own = json!({"arn": arn("datasync", "task/task-1"), "source_location_arn": from,
        "destination_location_arn": to, "region": R, "schedule": [], "options": [{"overwrite_mode": "ALWAYS"}]});
    with(res("aws_datasync_task.t", own), more)
}

fn writer(name: &str) -> Vec<Value> {
    atk(&["s3:PutObject"], &format!("arn:aws:s3:::{name}/*"))
}

#[test]
fn a_task_of_datasync_fills_its_destination_from_its_source() {
    let (from, to) = (json!(location("from")), json!(location("to")));
    let there = || place("to", json!("arn:aws:s3:::code-bucket"));
    let here = || place("from", json!("arn:aws:s3:::other-bucket"));
    let store = |host: Value, name: &str| {
        res(
            "aws_datasync_location_object_storage.from",
            json!({"arn": location("from"), "server_hostname": host, "bucket_name": name, "region": R}),
        )
    };
    let point = |name: &str| {
        let point = json!({"name": "pt", "account_id": A, "bucket": name, "alias": "pt-x-s3alias",
            "arn": arn("s3", "accesspoint/pt")});
        res("aws_s3_access_point.p", point)
    };
    let task = |more: Value| sync(from.clone(), to.clone(), more);
    for (more, code, met, note) in [
        (
            vec![here(), there(), task(json!({}))],
            "S3BucketOther",
            false,
            "",
        ),
        // Whoever starts the task runs it, whatever its schedule, and what is new at the source is copied.
        (
            vec![
                here(),
                there(),
                task(
                    json!({"schedule": [{"schedule_expression": "rate(1 day)", "status": "DISABLED"}],
                    "options": [{"overwrite_mode": "NEVER"}]}),
                ),
            ],
            "S3BucketOther",
            false,
            "",
        ),
        // The other way round it reads the code.
        (
            vec![here(), there(), sync(to.clone(), from.clone(), json!({}))],
            "",
            true,
            "",
        ),
        (
            vec![
                place("from", json!(arn("s3", "accesspoint/pt"))),
                point("other-bucket"),
                there(),
                task(json!({})),
            ],
            "S3BucketOther",
            false,
            "",
        ),
        (
            vec![
                here(),
                place("to", json!(arn("s3", "accesspoint/pt"))),
                point("code-bucket"),
                task(json!({})),
            ],
            "S3BucketOther",
            false,
            "",
        ),
        // An access point that the state does not hold may be of any bucket.
        (
            vec![
                place("from", json!(arn("s3", "accesspoint/pt"))),
                there(),
                task(json!({})),
            ],
            "S3BucketOther",
            false,
            "does not settle",
        ),
        (
            vec![
                store(json!("s3.ap-northeast-1.amazonaws.com"), "other-bucket"),
                there(),
                task(json!({})),
            ],
            "S3BucketOther",
            false,
            "",
        ),
        (
            vec![
                store(json!("minio.example.com"), "other-bucket"),
                there(),
                task(json!({})),
            ],
            "",
            true,
            "minio.example.com",
        ),
        // Another kind of place, and a bucket outside the state.
        (
            vec![
                res(
                    "aws_datasync_location_nfs.from",
                    json!({"arn": location("from"), "server_hostname": "nas.example.com"}),
                ),
                there(),
                task(json!({})),
            ],
            "",
            true,
            "aws_datasync_location_nfs.from",
        ),
        (
            vec![
                place("from", json!("arn:aws:s3:::far")),
                there(),
                task(json!({})),
            ],
            "",
            true,
            "far",
        ),
        // What the state does not hold or give may be any bucket.
        (
            vec![there(), task(json!({}))],
            "S3BucketOther",
            false,
            "does not settle",
        ),
        (
            vec![here(), task(json!({}))],
            "S3BucketOther",
            false,
            "does not settle",
        ),
        (
            vec![here(), there(), sync(Value::Null, to.clone(), json!({}))],
            "S3BucketOther",
            false,
            "does not settle",
        ),
        (
            vec![here(), there(), sync(from.clone(), Value::Null, json!({}))],
            "S3BucketOther",
            false,
            "does not settle",
        ),
        (
            vec![place("from", Value::Null), there(), task(json!({}))],
            "S3BucketOther",
            false,
            "does not settle",
        ),
        (vec![here(), there()], "", true, ""),
    ] {
        let mut all = vec![from_s3("code-bucket")];
        all.extend(more.clone());
        all.extend(writer("other-bucket"));
        let out = aws(all);
        assert_eq!(
            out.code("aws_s3_bucket.code"),
            code,
            "{more:?}\n{}",
            out.out
        );
        assert_eq!(
            out.met("IamRoleAtk", "hold", "IamRoleRun"),
            met,
            "{more:?}\n{}",
            out.out
        );
        let notes = out.notes("aws_s3_bucket.code");
        assert!(notes.contains(note), "{note}: {more:?}\n{notes}");
        assert!(
            !out.out.contains("not modeled: aws_datasync"),
            "{}",
            out.out
        );
    }
    // Who may change the task is not read, and the destination says so.
    let mut all = vec![from_s3("code-bucket"), here(), there(), task(json!({}))];
    all.extend(writer("other-bucket"));
    let out = aws(all);
    let who = "aws_datasync_task.t copies into it: who may change that";
    assert!(out.notes("aws_s3_bucket.code").contains(who), "{}", out.out);
    assert!(
        !out.notes("aws_s3_bucket.other").contains(who),
        "{}",
        out.out
    );
    // Whoever takes the name of the bucket that it copies from fills the code, too.
    let mut all = vec![from_s3("code-bucket"), here(), there(), task(json!({}))];
    all.extend(cleaner(&[DROP], &["s3:DeleteObject"], "other-bucket"));
    let out = aws(all);
    assert!(!out.met("IamRoleAtk", "hold", "IamRoleRun"), "{}", out.out);
    // A rule that replicates a bucket is lost with it.
    let rule = json!([{"id": "r", "status": "Enabled", "destination": [{"bucket": "arn:aws:s3:::code-bucket"}]}]);
    let apart = json!({"bucket": "other-bucket", "region": R, "rule": rule});
    let mut all = vec![
        from_s3("code-bucket"),
        res("aws_s3_bucket_replication_configuration.r", apart),
    ];
    all.extend(cleaner(&[DROP], &["s3:DeleteObject"], "other-bucket"));
    let out = aws(all);
    assert!(out.met("IamRoleAtk", "hold", "IamRoleRun"), "{}", out.out);
}

#[test]
fn a_job_of_storage_transfer_fills_its_sink_from_its_source() {
    let job = |spec: Value, more: Value| {
        let own = json!({"name": "transferJobs/1", "project": P, "status": "ENABLED", "transfer_spec": [spec],
            "replication_spec": [], "schedule": []});
        with(res("google_storage_transfer_job.j", own), more)
    };
    let gcs = |name: Value| json!([{"bucket_name": name, "path": ""}]);
    let to_code = |more: Value| {
        let mut spec = json!({"gcs_data_sink": gcs(json!("code-bucket"))});
        for (k, v) in more.as_object().unwrap() {
            spec[k] = v.clone();
        }
        spec
    };
    let other = || to_code(json!({"gcs_data_source": gcs(json!("other-bucket"))}));
    let s3 = |name: &str| json!([{"bucket_name": name, "path": ""}]);
    let one = "StorageBucketOther";
    for (more, code, note) in [
        (job(other(), json!({})), one, ""),
        (
            job(other(), json!({"status": Value::Null})),
            one,
            "does not settle",
        ),
        (job(other(), json!({"status": "DISABLED"})), "", ""),
        (job(other(), json!({"status": "DELETED"})), "", ""),
        (
            job(
                json!({}),
                json!({"transfer_spec": [], "replication_spec": [other()]}),
            ),
            one,
            "",
        ),
        (
            job(
                json!({"gcs_data_source": gcs(json!("code-bucket")), "gcs_data_sink": gcs(json!("other-bucket"))}),
                json!({}),
            ),
            "",
            "",
        ),
        (
            job(
                to_code(json!({"gcs_data_source": gcs(Value::Null)})),
                json!({}),
            ),
            one,
            "does not settle",
        ),
        (
            job(
                json!({"gcs_data_source": gcs(json!("other-bucket")), "gcs_data_sink": gcs(Value::Null)}),
                json!({}),
            ),
            one,
            "does not settle",
        ),
        (
            job(json!({}), json!({"transfer_spec": Value::Null})),
            one,
            "does not settle",
        ),
        // A sink of another kind is no bucket.
        (
            job(
                json!({"gcs_data_source": gcs(json!("other-bucket")), "posix_data_sink": [{"root_directory": "/x"}]}),
                json!({}),
            ),
            "",
            "",
        ),
        // The sources that are not in Cloud Storage.
        (
            job(
                to_code(json!({"aws_s3_data_source": s3("team-artifacts")})),
                json!({}),
            ),
            "S3BucketTeam",
            "",
        ),
        (
            job(to_code(json!({"aws_s3_data_source": s3("far")})), json!({})),
            "",
            "far",
        ),
        (
            job(
                to_code(
                    json!({"aws_s3_compatible_data_source": [{"bucket_name": "x", "endpoint": "minio.example.com"}]}),
                ),
                json!({}),
            ),
            "",
            "minio.example.com",
        ),
        (
            job(
                to_code(
                    json!({"http_data_source": [{"list_url": "https://storage.googleapis.com/other-bucket/list.tsv"}]}),
                ),
                json!({}),
            ),
            one,
            "list",
        ),
        (
            job(
                to_code(
                    json!({"http_data_source": [{"list_url": "https://u:hunter2@files.example.com/list.tsv?sig=hunter2"}]}),
                ),
                json!({}),
            ),
            "",
            "files.example.com",
        ),
        (
            job(
                to_code(
                    json!({"azure_blob_storage_data_source": [{"storage_account": "acc", "container": "c"}]}),
                ),
                json!({}),
            ),
            "",
            "azure",
        ),
        (
            job(
                to_code(json!({"posix_data_source": [{"root_directory": "/x"}]})),
                json!({}),
            ),
            "",
            "posix",
        ),
        (
            job(
                to_code(json!({"hdfs_data_source": [{"path": "/x"}]})),
                json!({}),
            ),
            "",
            "hdfs",
        ),
        (job(to_code(json!({})), json!({})), one, "does not settle"),
    ] {
        let team = with(
            bucket("team"),
            json!({"bucket": "team-artifacts", "id": "team-artifacts", "arn": "arn:aws:s3:::team-artifacts"}),
        );
        let out = google(vec![team, more.clone()]);
        assert_eq!(
            out.code("google_storage_bucket.code"),
            code,
            "{more}\n{}",
            out.out
        );
        // Notes on a bucket come with a grant.
        let mut all = holds(&["storage.objects.create", "storage.objects.delete"]);
        all.pop();
        all.push(res(
            "google_storage_bucket_iam_member.m",
            json!({"bucket": "other-bucket", "role": format!("projects/{P}/roles/r"), "condition": [],
                "member": format!("serviceAccount:atk@{P}.iam.gserviceaccount.com")}),
        ));
        all.push(more.clone());
        let out = google(all);
        let notes = out.notes("google_storage_bucket.code");
        assert!(notes.contains(note), "{note}: {more}\n{notes}");
        assert!(!out.out.contains("hunter2"), "{}", out.out);
        assert!(
            !out.out.contains("not modeled: google_storage_transfer"),
            "{}",
            out.out
        );
        assert_eq!(
            out.met("ServiceAccountAtk", "write", "StorageBucketCode"),
            code != one,
            "{more}\n{}",
            out.out
        );
        if code == one && note.is_empty() {
            // A model may say what else fills the bucket, and does not leave out what the state proves.
            let front = format!("codeFrom: [{one}], ");
            let check = |to: &str| {
                let model = out.dir.path().join("model.infra");
                let ask = "\ncannot(ServiceAccountAtk, \"read\", StorageBucketCode)\n";
                std::fs::write(&model, out.out.replace(&front, to) + ask).unwrap();
                let state = out.dir.path().join("state.json");
                infracle(&["drift", model.to_str().unwrap(), state.to_str().unwrap()]).code
            };
            assert_eq!(check(&front), 0);
            assert_eq!(check(""), 1);
        }
    }
}
