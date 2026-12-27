//! The components of AWS.

use super::*;
use crate::terraform::compute_aws::{name_is_near, Near};
use crate::terraform::iam::{Match, Template};

const FUNCTION: &str = "aws_lambda_function";
const SECRET: &str = "aws_secretsmanager_secret";
const PARAMETER: &str = "aws_ssm_parameter";

/// A name of a parameter that stands for a secret of Secrets Manager.
const BY_PARAMETER: &str = "/aws/reference/secretsmanager/";

pub(super) fn all<'a>(ids: &'a Ids<'a>, compute: &compute_aws::Computes<'a>) -> Vec<Given<'a>> {
    let mut of: ByAddress<'a> = compute.given.iter().map(|(a, s)| (*a, s.clone())).collect();
    for r in ids.of_types(&[FUNCTION, "aws_instance"]) {
        of.entry(&r.address).or_default().add_from(r);
    }
    let one = |(address, sources): (&'a Address, Sources<'a>)| {
        let mut reading = Reading::new(address, false);
        // A function takes its code when it is updated, and a state machine starts the code of others
        // (docs/compute-roles.md, Decision 7).
        reading.runs = ![FUNCTION, "aws_sfn_state_machine"].contains(&address.tf_type());
        for lack in &sources.lacks {
            reading.lacks_of_analysis(lack);
            // The user data of a machine injects nothing.
            match address.tf_type().starts_with("aws_ecs_") {
                true => reading.lack_all(lack.clone()),
                false => reading.lack(lack.clone()),
            }
        }
        for r in &sources.from {
            reading.sure = sources.is_sure(r);
            read(&mut reading, r);
        }
        reading.inside = true;
        reading.sure = false;
        for lack in &sources.lacks_hosts {
            reading.lacks_of_analysis(lack);
            reading.lack(lack.clone());
        }
        for r in &sources.hosts {
            read(&mut reading, r);
        }
        reading.inside = false;
        reading.sure = true;
        if ["aws_eks_cluster", "aws_eks_node_group"].contains(&address.tf_type()) {
            reading.code.any_image();
        }
        let this = ids.resources().iter().find(|r| &r.address == address);
        if let Some(this) = this {
            builds::pipelines(&mut reading, ids, this);
            builds::overrides(&mut reading, ids, this);
        }
        find(ids, reading, this, &sources)
    };
    of.into_iter().map(one).collect()
}

fn read(to: &mut Reading<'_>, r: &Resource) {
    let own = to.of;
    let what = |part: &str| call(own, part, r);
    let a = &r.attrs;
    match r.tf_type.as_str() {
        FUNCTION => {
            let environment = what("environment");
            for b in to.blocks(a, "environment", &environment) {
                to.map_of(b, "variables", &environment, true);
            }
            // The command of a container image, in place of its own.
            let command = what("command");
            to.texts_of(a, "image_config", &command);
            to.expect_in(
                a,
                "image_config",
                &[&["command"], &["entry_point"]],
                &command,
            );
        }
        "aws_instance" => {
            to.user_data(a, "user_data", "user_data_base64", &what("user data"));
        }
        "aws_launch_template" => {
            to.user_data(a, "", "user_data", &what("user data"));
            // An image has an id of its own, which no other gets. A parameter that names one is read at each launch.
            if let Some(image) = a.text("image_id").filter(|i| i.starts_with("resolve:")) {
                to.machine_image(image);
            }
        }
        "aws_launch_configuration" => {
            to.user_data(a, "user_data", "user_data_base64", &what("user data"));
        }
        "aws_ecs_task_definition" => {
            to.json_in(a, "container_definitions", &what("containers"));
            to.images_of(a, "container_definitions", true, &what("containers"));
            let proxy = what("proxy");
            for p in to.blocks(a, "proxy_configuration", &proxy) {
                to.map_of(p, "properties", &proxy, false);
            }
            // The options of a driver may hold the login of a file server.
            let volumes = what("volumes");
            for v in to.blocks(a, "volume", &volumes) {
                for d in to.blocks(v, "docker_volume_configuration", &volumes) {
                    to.map_of(d, "driver_opts", &volumes, false);
                }
                for (kind, key) in FILE_SYSTEMS {
                    for f in v.blocks(kind) {
                        builds::file_system(to, f.text(key), &r.address.to_string());
                    }
                }
            }
        }
        "aws_ecs_express_gateway_service" => {
            let container = what("container");
            to.blocks_of(a, "primary_container", &container);
            let parts: [&[&str]; 3] = [&["environment"], &["secret"], &["command"]];
            to.expect_in(a, "primary_container", &parts, &container);
            to.images_of(a, "primary_container", true, &container);
        }
        // Its task definitions are sources of their own.
        "aws_ecs_service" => {
            to.blocks_of(a, "service_connect_configuration", &what("Service Connect"));
            let hooks = a.blocks("deployment_configuration").into_iter();
            let mut hooks = hooks.flat_map(|d| d.blocks("lifecycle_hook"));
            if hooks.any(|h| h.is_set("hook_details") || h.is_partial("hook_details")) {
                let details = "what its deployment tells a hook is not read, and whoever may describe it reads that";
                to.notes.insert(details.to_string());
            }
        }
        "aws_batch_job_definition" => batch(to, r),
        "aws_codebuild_project" => build(to, r),
        "aws_cloudformation_stack" => {
            to.map_of(a, "parameters", &what("parameters"), false);
            to.map_of(a, "outputs", &what("outputs"), false);
            to.script_of(a, "template_body", &what("template"), true);
            // Whoever updates the stack with the same URL reads the file again.
            match form(a, "template_url") {
                Form::Is(Attr::Text(t)) => to.object(Some(t), &what("template"), true),
                Form::Null => to.null(&what("template"), true),
                Form::Is(_) => {}
                _ => to.lack_code(&what("template")),
            }
            let resolves = |p: &Piece| p.value.to_string().contains("{{resolve:");
            if to.pieces.iter().any(resolves) {
                to.notes.insert(
                    "it takes values from other services (`{{resolve:...}}`), which are not read"
                        .to_string(),
                );
            }
        }
        "aws_glue_job" => {
            builds::script(to, r);
            builds::glue_arguments(to, a, "default_arguments", &what("arguments"));
            let fixed = what("arguments that no run changes");
            builds::glue_arguments(to, a, "non_overridable_arguments", &fixed);
            let mut sources = a.blocks("source_control_details").into_iter();
            if sources.any(|s| s.is_set("auth_token") || s.is_partial("auth_token")) {
                let token = "the token of its repository is not read, and whoever may describe it may read that";
                to.notes.insert(token.to_string());
            }
        }
        "aws_glue_trigger" => {
            to.inside = true;
            to.code_form(a, "actions", &what("arguments"));
            for action in to.blocks(a, "actions", &what("actions")) {
                builds::glue_arguments(to, action, "arguments", &what("arguments"));
            }
            to.inside = false;
        }
        "aws_glue_connection" => {
            to.inside = true;
            let properties = what("properties");
            to.map_of(a, "connection_properties", &properties, false);
            to.map_of(
                a,
                "athena_properties",
                &what("properties for Athena"),
                false,
            );
            let login = what("way to log in");
            to.blocks_of(a, "authentication_configuration", &login);
            to.expect_in(
                a,
                "authentication_configuration",
                &[&["secret_arn"]],
                &login,
            );
            let secret = |of: Option<&Attrs>, name: &str| of?.text(name).map(str::to_string);
            let properties = match a.get("connection_properties") {
                Some(Attr::Block(b)) => Some(b),
                _ => None,
            };
            to.code_form(a, "connection_properties", &what("properties"));
            builds::connection(to, properties, &what("properties"));
            let logins = a.blocks("authentication_configuration");
            let secrets = logins.iter().map(|b| secret(Some(b), "secret_arn"));
            let secrets = secrets.chain([secret(properties, "SECRET_ID")]);
            for from in secrets.flatten().filter(|s| !s.is_empty()) {
                to.named
                    .push((login.clone(), Named::AwsSecret(from), to.sure));
            }
            to.inside = false;
        }
        "aws_sfn_state_machine" => to.json_in(a, "definition", &what("definition")),
        "aws_eks_addon" => {
            let settings = what("settings");
            to.script_of(a, "configuration_values", &settings, false);
        }
        // No action of IAM reads what is in the cluster.
        _ => {
            to.inside = true;
            to.cluster(r);
            to.inside = false;
        }
    }
}

/// The volumes of a task definition that are file systems, with the attribute that names each.
const FILE_SYSTEMS: [(&str, &str); 3] = [
    ("efs_volume_configuration", "file_system_id"),
    (
        "fsx_windows_file_server_volume_configuration",
        "file_system_id",
    ),
    ("s3files_volume_configuration", "file_system_arn"),
];

/// A job definition has one of four properties, by what runs it.
fn batch(to: &mut Reading<'_>, r: &Resource) {
    let what = to.call("containers", r);
    let mut some = false;
    for key in ["container_properties", "ecs_properties", "node_properties"] {
        if r.attrs.is_set(key) || r.attrs.is_partial(key) {
            some = true;
            to.json_in(&r.attrs, key, &what);
            to.images_of(&r.attrs, key, key == "container_properties", &what);
        }
    }
    if r.attrs.is_set("eks_properties") {
        some = true;
        to.kubernetes = true;
        to.blocks_of(&r.attrs, "eks_properties", &what);
        to.images_of(&r.attrs, "eks_properties", false, &what);
        for name in ["env", "args", "command"] {
            for kind in ["containers", "init_containers"] {
                let path: &[&str] = &["pod_properties", kind, name];
                to.expect_in(&r.attrs, "eks_properties", &[path], &what);
            }
        }
        to.kubernetes = false;
    }
    if !some {
        to.lack_code(&what);
        to.lack_all(format!("the state does not give {what}"));
    }
    let parameters = to.call("parameters", r);
    to.map_of(&r.attrs, "parameters", &parameters, false);
}

/// The variables of a build project, and those of a build specification that the state holds.
fn build(to: &mut Reading<'_>, r: &Resource) {
    let what = to.call("environment", r);
    to.blocks_of(&r.attrs, "environment", &what);
    to.expect_in(&r.attrs, "environment", &[&["environment_variable"]], &what);
    let environments = r.attrs.blocks("environment").into_iter();
    let mut registries = environments.flat_map(|e| e.blocks("registry_credential"));
    if registries.next().is_some() {
        to.notes.insert(OF_THE_REGISTRY.to_string());
    }
    builds::project(to, r);
    let mut elsewhere = false;
    let what = to.call("build specification", r);
    for key in ["source", "secondary_sources"] {
        to.expect_in(&r.attrs, key, &[&["buildspec"]], &what);
        for s in r.attrs.blocks(key) {
            match s.text("buildspec") {
                Some(t) if t.contains('\n') || t.trim_start().starts_with('{') => {
                    specification(to, t, &what);
                }
                Some(t) if is_masked(t) => to.lack_all(format!("{what} is masked")),
                Some(t) => {
                    elsewhere = true;
                    to.push(Value::String(t.to_string()));
                }
                None => elsewhere |= s.text("type") != Some("NO_SOURCE"),
            }
        }
        if !is_whole_list(&r.attrs, key) {
            to.lack_all(format!("the state does not give {what}"));
        }
    }
    if elsewhere {
        to.notes.insert(
            "its build specification is a file of its source, which is not in the state: what variables \
             and secrets that gives it are not read"
                .to_string(),
        );
    }
}

/// The parts `env/secrets-manager` and `env/parameter-store` of a build specification, in JSON or in YAML,
/// name what a build is given. The whole of it is a text like any other.
fn specification(to: &mut Reading<'_>, text: &str, what: &str) {
    if let Ok(v @ Value::Object(_)) = serde_json::from_str::<Value>(text) {
        let env = v.get("env");
        for (key, make) in KINDS {
            let named = env.and_then(|e| e.get(key)).and_then(Value::as_object);
            for (name, from) in named.into_iter().flatten() {
                if let Some(from) = from.as_str() {
                    to.named
                        .push((name.clone(), make(from.to_string()), to.sure));
                }
            }
        }
        return to.settings(&v, what);
    }
    to.push(Value::String(text.to_string()));
    let depth = |l: &str| l.len() - l.trim_start().len();
    let mut within: Option<(usize, Make)> = None;
    for line in text.lines() {
        let bare = line.trim();
        if bare.is_empty() || bare.starts_with('#') {
            continue;
        }
        if within.is_some_and(|(at, _)| depth(line) <= at) {
            within = None;
        }
        let Some((key, value)) = bare.split_once(':') else {
            continue;
        };
        let value = value.split(" #").next().unwrap_or_default().trim();
        let value = value.trim_matches(['"', '\'']);
        if let Some((_, make)) = within {
            let name = key.trim_matches(['"', '\'']).to_string();
            to.named.push((name, make(value.to_string()), to.sure));
        } else if let Some((_, make)) = KINDS.iter().find(|(k, _)| *k == key) {
            within = Some((depth(line), *make));
            if !value.is_empty() {
                to.any_secret = true;
                let lack = format!("the secrets of {what} are written in a form that is not read");
                to.lacks_inside.insert(lack);
            }
        }
    }
}

type Make = fn(String) -> Named;

const KINDS: [(&str, Make); 2] = [
    ("secrets-manager", Named::AwsSecret),
    ("parameter-store", Named::AwsParameter),
];

// ---- the secrets and the parameters ---------------------------------------------------------------------

/// Finds the secrets and the parameters that something of `this` names, in the account and the Region of
/// it where the name says none.
fn find<'a>(
    ids: &'a Ids<'a>,
    mut reading: Reading<'a>,
    this: Option<&'a Resource>,
    sources: &Sources<'a>,
) -> Given<'a> {
    let mut secrets: BTreeMap<&'a Address, bool> = BTreeMap::new();
    let mut parameters = Map::new();
    let mut notes: Vec<String> = Vec::new();
    let near = |r: &Resource| this.map_or(Near::Maybe, |t| name_is_near(t, r));
    for (name, named, own) in std::mem::take(&mut reading.named) {
        let (is_secret, text) = match &named {
            Named::Aws(t) if t.starts_with("arn:") => (t.contains(":secretsmanager:"), t.as_str()),
            Named::Aws(t) | Named::AwsParameter(t) => match t.split_once(BY_PARAMETER) {
                Some((_, secret)) => (true, secret),
                None => (false, t.as_str()),
            },
            Named::AwsSecret(t) => (true, t.as_str()),
            Named::Google { .. } => continue,
        };
        let text = text.trim();
        // An ARN that names neither service is none of the forms of ECS and Batch.
        let odd = text.starts_with("arn:") && !(is_secret || text.contains(":ssm:"));
        if text.is_empty() || odd {
            reading.any_secret = true;
            let lack = format!("the state does not say where {name} comes from");
            reading.lacks_inside.insert(lack);
            continue;
        }
        let ty = if is_secret { SECRET } else { PARAMETER };
        // A key of its JSON is a part of it, and a version may be an old one.
        let all_of_it = !is_secret || whole(text) == text;
        let text = if is_secret { whole(text) } else { text };
        let mut sure = false;
        let mut found: Vec<(&'a Resource, bool)> = Vec::new();
        for r in ids.of_type(ty).iter().copied() {
            let is = match text.starts_with("arn:") {
                true => by_arn(r, text, is_secret),
                false if by_name(r, text) => near(r),
                false => Near::No,
            };
            sure |= is == Near::Yes;
            if is != Near::No {
                found.push((r, own && all_of_it && is == Near::Yes));
            }
        }
        if !sure {
            let kind = if is_secret { "secret" } else { "parameter" };
            let maybe: Vec<String> = found.iter().map(|(r, _)| r.address.to_string()).collect();
            notes.push(match maybe.is_empty() {
                true => format!(
                    "it is given the {kind} {text}, which is not in the state; what that holds is not read"
                ),
                false => format!(
                    "it is given the {kind} {text}, which may be {}, and may be one that the state does not \
                     hold; it is read as each of the state",
                    maybe.join(" or ")
                ),
            });
        }
        for (r, proven) in found {
            if is_secret {
                *secrets.entry(&r.address).or_default() |= proven;
                continue;
            }
            let value = ["value", "insecure_value"];
            match value.iter().find_map(|k| r.attrs.text(k)) {
                Some(v) if !is_masked(v) => {
                    let mut key = name.clone();
                    while parameters.contains_key(&key) {
                        key.push('_');
                    }
                    parameters.insert(key, Value::String(v.to_string()));
                }
                _ => {
                    let lack = format!("the state does not give the value of {}", r.address);
                    reading.lacks_inside.insert(lack);
                }
            }
        }
    }
    if reading.any_secret {
        let all = ids.of_type(SECRET).iter().copied();
        let all: Vec<&'a Resource> = all.filter(|r| near(r) != Near::No).collect();
        for r in &all {
            secrets.entry(&r.address).or_default();
        }
        notes.push(match all.is_empty() {
            true => NO_SECRET.to_string(),
            false => EVERY_SECRET.to_string(),
        });
    }
    reading.done(sources, secrets, parameters, notes)
}

/// The name or the ARN of a secret, without the key of its JSON, the stage and the id of its version.
fn whole(text: &str) -> &str {
    let parts = if text.starts_with("arn:") { 7 } else { 1 };
    match text.match_indices(':').nth(parts - 1) {
        Some((at, _)) => &text[..at],
        None => text,
    }
}

/// Whether `r` is what the ARN names. "Secrets Manager automatically adds a hyphen and six random characters
/// after the secret name at the end of the ARN", which a reference may leave out.
fn by_arn(r: &Resource, arn: &str, is_secret: bool) -> Near {
    let is_whole = |a: &&str| a.starts_with("arn:") && !a.contains(['*', '?']);
    let shown = r.arn().filter(is_whole).or(r.id().filter(is_whole));
    let Some(own) = shown.or(r.arn()) else {
        let name = arn.rsplit(':').next().unwrap_or_default();
        let name = name.strip_prefix("parameter").unwrap_or(name);
        let short = name.rsplit_once('-').map(|(front, _)| front);
        return match by_name(r, name) || (is_secret && short.is_some_and(|n| by_name(r, n))) {
            true => Near::Maybe,
            false => Near::No,
        };
    };
    if own.contains(['*', '?']) {
        let whole = match is_secret {
            true => vec![arn.to_string(), format!("{arn}-??????")],
            false => vec![arn.to_string()],
        };
        let some = Match::Is(whole).covers_some(&Template(own), true);
        return if some { Near::Maybe } else { Near::No };
    }
    let short = own.rsplit_once('-').filter(|(_, end)| end.len() == 6);
    let is = own == arn || (is_secret && short.is_some_and(|(front, _)| front == arn));
    if is {
        Near::Yes
    } else {
        Near::No
    }
}

/// Whether `r` has this name. The name of a parameter in an ARN has one slash before it.
fn by_name(r: &Resource, name: &str) -> bool {
    let bare = |t: &str| t.trim_start_matches('/').to_string();
    match r.attrs.text("name") {
        Some(own) if r.tf_type == PARAMETER => bare(own) == bare(name),
        Some(own) => own == name,
        // The provider gives the name of a secret that it makes up.
        None => r.arn().is_none_or(|a| a.contains(['*', '?'])),
    }
}

pub(super) const NO_SECRET: &str =
    "the state does not show every secret it is given, and holds none that it may be; none is read";

pub(super) const EVERY_SECRET: &str =
    "the state does not show every secret it is given; it is read as \
     given each secret of its account that the state holds; an override of its runsAs narrows it";
