//! What compute takes its code from (docs/compute-roles.md, Decision 7 and Implemented (P51g)): the attribute
//! that names a bucket or an image gives `codeFrom`, and what the state does not settle is assumed with a note.
//! `prototype/permissions/compute/code.py` checks the same over random states.

mod common;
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
        out: run.stdout,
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
               "s3_bucket": "code-bucket", "s3_key": "f.zip", "environment": [], "vpc_config": []}),
    );
    let out = aws(vec![function]);
    assert_eq!(out.code("aws_lambda_function.f"), "", "{}", out.out);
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
}
