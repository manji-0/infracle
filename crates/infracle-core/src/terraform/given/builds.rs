//! Where the code of a build, a job or a stack of AWS is (docs/compute-roles.md, Implemented (P51g)): the sources of
//! CodeBuild and Glue, the pipelines that hand a component what it runs, and what a target or a state machine
//! puts in place of them.

use super::*;
use crate::terraform::code::shown;
use crate::terraform::compute_aws::{name_is_near, own_arn, Near};

const PROJECT: &str = "aws_codebuild_project";
const JOB: &str = "aws_glue_job";

/// Whether a reference to a commit names it by its hash, which no push changes. "Full commit SHA" stands in the
/// braces after a branch, a tag or a pull request.
fn is_commit(version: &str) -> bool {
    let inner = version
        .rsplit_once("^{")
        .map(|(_, v)| v.trim_end_matches('}'));
    let hash = inner.unwrap_or(version).trim();
    [40, 64].contains(&hash.len()) && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The sources, the build specification and the cache of a project.
pub(super) fn project(to: &mut Reading<'_>, r: &Resource) {
    let versions = r.attrs.blocks("secondary_source_version");
    for (key, name) in [
        ("source", "source"),
        ("secondary_sources", "secondary source"),
    ] {
        let what = to.call(name, r);
        // Every project has a source.
        if !is_whole_list(&r.attrs, key) || (key == "source" && r.attrs.blocks(key).is_empty()) {
            to.lack_code(&what);
        }
        for s in r.attrs.blocks(key) {
            let version = match key {
                "source" => r.attrs.text("source_version"),
                _ => {
                    let id = s.text("source_identifier");
                    let mut mine = versions
                        .iter()
                        .filter(|v| v.text("source_identifier") == id);
                    mine.find_map(|v| v.text("source_version"))
                }
            };
            source(to, s, version.filter(|v| !v.is_empty()), &what);
            specification_at(to, s, &to.call("build specification", r));
        }
    }
    // Every project names an image; the reading of its environment finds it (given.rs).
    let environments = r.attrs.blocks("environment");
    let named = |e: &&Attrs| {
        e.text("image")
            .is_some_and(|i| !i.is_empty() && !is_masked(i))
    };
    let whole = is_whole_list(&r.attrs, "environment") && !environments.is_empty();
    if !whole || !environments.iter().all(named) {
        to.lack_image(&to.call("image", r));
    }
    let what = to.call("cache", r);
    to.code_form(&r.attrs, "cache", &what);
    for c in r.attrs.blocks("cache") {
        // What a build takes from its cache another build may run.
        if c.text("type").is_none_or(|t| t == "S3") {
            match c.text("location").filter(|l| !l.is_empty()) {
                Some(l) if object_like(l) => to.object(Some(l), &what, false),
                Some(l) => to.bucket(Some(l), &what, false),
                None if c.text("type").is_none() && c.is_null("type") => {}
                None => to.lack_code(&what),
            }
        }
    }
    for f in r.attrs.blocks("file_system_locations") {
        file_system(to, f.text("location"), "it");
    }
}

fn object_like(text: &str) -> bool {
    text.contains("://") || text.starts_with("arn:")
}

/// One source of a project. The version of an object of S3 is its id there, and that of a repository a branch, a
/// tag or a commit (CodeBuild, Source version sample).
fn source(to: &mut Reading<'_>, s: &Attrs, version: Option<&str>, what: &str) {
    let location = s
        .text("location")
        .filter(|l| !l.is_empty() && !is_masked(l));
    match s.text("type") {
        Some("NO_SOURCE") => {}
        // The pipelines of the state say it ([`pipelines`]).
        Some("CODEPIPELINE") => {}
        Some("S3") if version.is_some() => {}
        // "The path to the ZIP file that contains the source code (for example,
        // <bucket-name>/<path>/<object-name>.zip)".
        Some("S3") => match location {
            Some(l) if object_like(l) => to.object(Some(l), what, true),
            l => to.bucket(l, what, true),
        },
        Some(kind) if version.is_some_and(is_commit) => {
            let _ = kind;
        }
        Some(kind) => {
            let at = location.map_or("that the state does not name".to_string(), shown);
            git(to, what, &format!("{at} ({kind})"));
        }
        None => to.lack_code(what),
    }
}

/// A repository of code is no component of the state.
pub(super) fn git(to: &mut Reading<'_>, what: &str, at: &str) {
    if to.runs {
        to.code.note(format!(
            "{what} is the repository {}, outside the state: whoever may push there runs code in it, and who may is \
             not read",
            shown(at)
        ));
    }
}

/// The build specification: "an inline buildspec definition, the path to an alternate buildspec file relative to the
/// value of the built-in CODEBUILD_SRC_DIR environment variable, or the path to an S3 bucket … using its ARN"
/// (ProjectSource).
fn specification_at(to: &mut Reading<'_>, s: &Attrs, what: &str) {
    match form(s, "buildspec") {
        Form::Is(Attr::Text(t)) if is_masked(t) => to.lack_code(what),
        Form::Is(Attr::Text(t)) if t.contains('\n') || t.trim_start().starts_with('{') => {
            to.script(t, what);
        }
        Form::Is(Attr::Text(t)) if object_like(t.trim()) || t.starts_with("${") => {
            to.object(Some(t), what, true);
        }
        Form::Partial | Form::Absent => to.lack_code(what),
        Form::Null => to.null(what, true),
        _ => {}
    }
}

/// A file system that a container mounts is no component either.
pub(super) fn file_system(to: &mut Reading<'_>, named: Option<&str>, who: &str) {
    if to.runs {
        to.code.note(format!(
            "{who} mounts the file system {}: whoever may write its files may change what runs in it, and who may is \
             not read",
            named.unwrap_or("that the state does not name")
        ));
    }
}

/// The arguments of a Glue job that name files of code (AWS Glue, Using job parameters in AWS Glue jobs; for Ray jobs
/// `--s3-py-modules` and `--working-dir`): each is a list of paths with commas.
const FILES: [&str; 9] = [
    "--extra-py-files",
    "--extra-jars",
    "--extra-files",
    "--additional-python-modules",
    "--python-virtual-env",
    "--python-virtual-env-storage-prefix",
    "--scriptlocation",
    "--s3-py-modules",
    "--working-dir",
];

/// Each argument of [`FILES`] in a map of arguments, whose keys a run may write without their dashes.
fn arguments(to: &mut Reading<'_>, map: &Map<String, Value>, what: &str) {
    for (key, value) in map {
        let key = key.to_ascii_lowercase();
        let Some(name) = FILES
            .iter()
            .find(|f| **f == key || f.trim_start_matches('-') == key)
        else {
            continue;
        };
        let what = format!("{} in {what}", name.trim_start_matches('-'));
        let Some(text) = value.as_str().filter(|t| !is_masked(t)) else {
            to.lack_code(&what);
            continue;
        };
        for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            // One that a run fills in may name any object.
            if object_like(part) || part.contains(['$', '{', '%']) {
                to.object(Some(part), &what, true);
            } else if *name == "--additional-python-modules" {
                to.code.note(format!(
                    "{what} installs {} from an index of packages outside the state: whoever may publish it runs \
                     code in it, and who may is not read",
                    shown(part)
                ));
            }
        }
    }
}

pub(super) fn glue_arguments(to: &mut Reading<'_>, attrs: &Attrs, key: &str, what: &str) {
    match to.map_of(attrs, key, what, false) {
        Said::Is(Attr::Block(map)) => {
            if let Value::Object(map) = json(map) {
                arguments(to, &map, what);
            }
        }
        Said::Unknown => to.lack_code(what),
        _ => to.code_form(attrs, key, what),
    }
}

/// "The Amazon S3 path to a script that runs a job" (JobCommand).
pub(super) fn script(to: &mut Reading<'_>, r: &Resource) {
    let what = to.call("script", r);
    let commands = r.attrs.blocks("command");
    if commands.is_empty() {
        to.lack_code(&what);
    }
    for c in commands {
        to.object(c.text("script_location"), &what, true);
    }
}

/// The driver or the connector of a connection is a file that the job loads.
pub(super) fn connection(to: &mut Reading<'_>, properties: Option<&Attrs>, what: &str) {
    for key in ["JDBC_DRIVER_JAR_URI", "CONNECTOR_URL"] {
        let Some(text) = properties.and_then(|p| p.text(key)) else {
            continue;
        };
        for part in text
            .split(',')
            .map(str::trim)
            .filter(|p| object_like(p) || p.contains(['$', '{', '%']))
        {
            to.object(Some(part), &format!("{key} in {what}"), true);
        }
    }
}

// ---- the pipelines ----------------------------------------------------------------------------------------

/// What the pipelines of the state hand to `this`: a build that an action runs, and the service, the stack or the
/// function that one deploys, take the artifacts of the pipeline from its bucket (CodePipeline, action reference of
/// CodeBuild, Amazon ECS and CloudFormation).
pub(super) fn pipelines(to: &mut Reading<'_>, ids: &Ids<'_>, this: &Resource) {
    let (key, attr) = match this.tf_type.as_str() {
        PROJECT => ("ProjectName", "name"),
        "aws_ecs_service" | "aws_ecs_express_gateway_service" => ("ServiceName", "name"),
        "aws_cloudformation_stack" => ("StackName", "name"),
        _ => return,
    };
    let mut fed = false;
    for p in ids
        .of_type("aws_codepipeline")
        .iter()
        .copied()
        .filter(|p| !p.is_data())
    {
        let near = name_is_near(this, p);
        if near == Near::No {
            continue;
        }
        let actions: Vec<&Attrs> = p
            .attrs
            .blocks("stage")
            .iter()
            .flat_map(|s| s.blocks("action"))
            .collect();
        let named = |a: &&&Attrs| match a.get("configuration") {
            Some(Attr::Block(c)) => {
                let named = c.text(key);
                named.is_some() && named == this.attrs.text(attr)
            }
            _ => false,
        };
        if !actions.iter().any(|a| named(&a)) {
            continue;
        }
        fed = true;
        // Only a build is known to run what it is handed.
        to.sure = near == Near::Yes && this.tf_type == PROJECT;
        let what = format!("an artifact of {}", p.address);
        let stores = p.attrs.blocks("artifact_store");
        if stores.is_empty() {
            to.lack_code(&what);
        }
        for s in stores {
            to.bucket(s.text("location"), &what, true);
        }
        for a in &actions {
            pipeline_source(to, p, a);
        }
        to.sure = true;
    }
    let sources = this.attrs.blocks("source").into_iter();
    let mut sources = sources.chain(this.attrs.blocks("secondary_sources"));
    if !fed && sources.any(|s| s.text("type") == Some("CODEPIPELINE")) {
        to.lack_code("the pipeline that it takes its source from");
    }
}

/// Where a source action of a pipeline takes what it hands on.
fn pipeline_source(to: &mut Reading<'_>, p: &Resource, action: &Attrs) {
    if action.text("category").is_some_and(|c| c != "Source") {
        return;
    }
    let what = format!("a source of {}", p.address);
    let Some(Attr::Block(c)) = action.get("configuration") else {
        return to.lack_code(&what);
    };
    if c.has("S3Bucket") || action.text("provider") == Some("S3") {
        return to.bucket(c.text("S3Bucket"), &what, true);
    }
    if action.text("provider") == Some("ECR") {
        // The registry of the pipeline.
        let mut at = p.arn().unwrap_or_default().split(':').skip(3);
        let (region, account) = (at.next().unwrap_or("$R"), at.next().unwrap_or("$A"));
        let name = c.text("RepositoryName").unwrap_or("$NAME");
        let tag = c.text("ImageTag").unwrap_or("latest");
        let image = format!("{account}.dkr.ecr.{region}.amazonaws.com/{name}:{tag}");
        return to.image(Some(&image), &what);
    }
    let owned = c
        .text("Owner")
        .zip(c.text("Repo"))
        .map(|(o, r)| format!("{o}/{r}"));
    let named = c.text("FullRepositoryId").or(c.text("RepositoryName"));
    let named = named.map(str::to_string).or(owned);
    let provider = action
        .text("provider")
        .unwrap_or("a provider that the state does not name");
    git(
        to,
        &what,
        &format!(
            "{} ({provider})",
            named.as_deref().unwrap_or("that the state does not name")
        ),
    );
}

// ---- what a start puts in place of the code ------------------------------------------------------------------

/// What starts something and may say what it runs, with the attributes that hold the JSON of the start.
const STARTS: [&str; 4] = [
    "aws_cloudwatch_event_target",
    "aws_scheduler_schedule",
    "aws_pipes_pipe",
    "aws_sfn_state_machine",
];

/// The members of a start that name the code of a build in place of its own.
const OF_BUILDS: [&str; 2] = ["SourceLocationOverride", "BuildspecOverride"];

/// The code that a target of a rule, a schedule, a pipe or a state machine of the state names for `this` as it
/// starts it: another source or build specification of a project, the arguments of a job, a file of variables of a
/// container. Whether it starts it the name says; one that the state does not settle may be this.
pub(super) fn overrides(to: &mut Reading<'_>, ids: &Ids<'_>, this: &Resource) {
    let kind = match this.tf_type.as_str() {
        PROJECT => ("ProjectName", ":codebuild:"),
        JOB => ("JobName", ":glue:"),
        "aws_ecs_service" | "aws_ecs_task_definition" => ("TaskDefinition", ":task-definition/"),
        _ => return,
    };
    let names: Vec<String> = own_names(this);
    for r in ids.of_types(&STARTS).into_iter().filter(|r| !r.is_data()) {
        if name_is_near(this, r) == Near::No {
            continue;
        }
        let value = in_json(&json(&r.attrs));
        let mut found = Vec::new();
        starts(&value, kind, None, &names, &mut found);
        let what = format!("what {} starts it with", r.address);
        to.sure = false;
        for map in found {
            override_of(to, map, &what);
        }
        to.sure = true;
    }
}

/// What a start may call `this`: its ARN, its name, and for tasks the family and the ARN of a definition.
fn own_names(this: &Resource) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let texts = [
        own_arn(this),
        this.attrs.text("name"),
        this.attrs.text("family"),
        this.attrs.text("task_definition"),
    ];
    for t in texts.into_iter().flatten().filter(|t| !t.is_empty()) {
        out.push(last_of(t).to_string());
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// The name at the end of an ARN, without a revision.
fn last_of(text: &str) -> &str {
    let name = text.rsplit('/').next().unwrap_or(text);
    name.split(':').next().unwrap_or(name)
}

/// The value with each JSON text in it as what it holds.
fn in_json(value: &Value) -> Value {
    match value {
        Value::String(t) if t.trim_start().starts_with(['{', '[']) => {
            serde_json::from_str::<Value>(t).map_or_else(|_| value.clone(), |v| in_json(&v))
        }
        Value::Array(l) => Value::Array(l.iter().map(in_json).collect()),
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), in_json(v))).collect()),
        v => v.clone(),
    }
}

/// The objects that say how one of `names` is started: each that has the member `key`, or the target of a rule or a
/// schedule whose `arn` is its, one of `service`. A name that a run fills in (`$.project`) is each.
fn starts<'v>(
    value: &'v Value,
    (key, service): (&str, &str),
    on: Option<bool>,
    names: &[String],
    out: &mut Vec<&'v Map<String, Value>>,
) {
    match value {
        Value::Array(l) => l
            .iter()
            .for_each(|v| starts(v, (key, service), on, names, out)),
        Value::Object(map) => {
            let bare = |k: &str| {
                same_key(k.trim_end_matches(".$"), key) || is_any(k, &["task_definition_arn"])
            };
            // The target of a rule and that of a schedule have the task definition in a block beside their input.
            let inner = ["ecs_target", "ecs_parameters"];
            let inner = inner.iter().filter_map(|k| map.get(*k)?.as_array());
            let inner = inner.flatten().filter_map(Value::as_object).flatten();
            let own = map
                .iter()
                .chain(inner)
                .find(|(k, _)| bare(k))
                .and_then(|(k, v)| {
                    let text = v.as_str()?;
                    Some(k.ends_with(".$") || text.starts_with("{%") || is_named(text, names))
                });
            let by_arn = || {
                let arn = ["arn", "target"]
                    .iter()
                    .find_map(|k| map.get(*k)?.as_str())?;
                arn.contains(service).then(|| is_named(arn, names))
            };
            let on = own.or_else(by_arn).or(on);
            if on == Some(true) {
                out.push(map);
            }
            map.values()
                .for_each(|v| starts(v, (key, service), on, names, out));
        }
        _ => {}
    }
}

fn is_named(text: &str, names: &[String]) -> bool {
    names.iter().any(|n| n == last_of(text))
}

fn override_of(to: &mut Reading<'_>, map: &Map<String, Value>, what: &str) {
    for (k, v) in map {
        let dynamic = k.ends_with(".$");
        let key = k.trim_end_matches(".$");
        if is_any(key, &OF_BUILDS) {
            let text = v.as_str().filter(|_| !dynamic);
            let mut place = text.map(str::trim).filter(|t| !t.is_empty());
            if same_key(key, OF_BUILDS[1]) {
                // One in the state, or a path in the source.
                if let Some(t) = place.filter(|t| t.contains('\n') || t.starts_with(['{', 'v'])) {
                    to.script(t, what);
                    continue;
                }
                if place.is_some_and(|t| !object_like(t)) {
                    continue;
                }
            }
            let host = |t: &str| t.contains("git") || t.contains("bitbucket");
            if let Some(t) = place.filter(|t| t.starts_with("http") && host(t)) {
                git(to, what, t);
                continue;
            }
            if let Some(t) = place.take_if(|t| !object_like(t)) {
                to.bucket(Some(t), what, false);
                continue;
            }
            to.object(place, what, false);
        } else if same_key(key, "Arguments") {
            match v {
                Value::Object(m) if !dynamic => arguments(to, m, what),
                _ => to.lack_code(&format!("the arguments of {what}")),
            }
        } else if same_key(key, "ImageOverride") {
            to.image(v.as_str().filter(|_| !dynamic), what);
        } else if is_any(key, &["environmentFiles", "environment_file"]) {
            to.files(v, what);
        }
    }
}
