//! What compute is given (docs/compute-roles.md, Decision 6, P51e): the values in plain text in an
//! environment, in arguments, in user data and in instance metadata, and the secrets injected beside them.
//! This file finds them by the attributes of the providers, for the components of both clouds.
//! [`secrets`](super::secrets) compares the values, and no value leaves the two. The same attributes say where the
//! code of a component is: [`code`](super::code) gets what they name.
//!
//! A value is known, or it is not. One that is not is said to be so by [`Given::lacks`], and never reads as
//! none: a null inside something that is there, an attribute that is missing, a hash, a text that does not
//! decode. The null of an attribute that the provider also writes for "not set" is in [`Given::unsaid`].

mod aws;
mod builds;
mod google;

use super::build::Ids;
use super::code::{Cloud, Refs};
use super::state::{Address, Attr, Attrs, Resource};
use super::{compute_aws, compute_gcp, gcp_names};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The resources that hold what a component is given, as the analysis of its cloud finds them.
#[derive(Clone, Default)]
pub(super) struct Sources<'a> {
    pub from: Vec<&'a Resource>,
    /// Those of them that only may be of it.
    pub maybe: Vec<&'a Address>,
    /// What of them the state does not show.
    pub lacks: Vec<String>,
    /// The components whose machines or containers whoever is in this one gets to.
    pub beside: Vec<&'a Address>,
    /// What gives values to the machines it runs on, where these are no component, and what of that the
    /// state does not show. Nobody who may describe it reads those.
    pub hosts: Vec<&'a Resource>,
    pub lacks_hosts: Vec<String>,
}

impl<'a> Sources<'a> {
    pub(super) fn of(from: Vec<&'a Resource>) -> Self {
        Sources {
            from,
            ..Sources::default()
        }
    }

    pub(super) fn add_from(&mut self, more: &'a Resource) {
        if !self.from.iter().any(|r| r.address == more.address) {
            self.from.push(more);
        }
    }

    /// Adds one that surely is of it, or only may be.
    pub(super) fn add_if(&mut self, more: &'a Resource, sure: bool) {
        self.add_from(more);
        if !sure {
            self.maybe.push(&more.address);
        }
    }

    /// Whether what `r` says is surely of it. No resource in a cluster names its cluster.
    fn is_sure(&self, r: &Resource) -> bool {
        !self.maybe.contains(&&r.address) && !is_in_cluster(&r.tf_type)
    }

    pub(super) fn add_beside(&mut self, more: &'a Address) {
        if !self.beside.contains(&more) {
            self.beside.push(more);
        }
    }
}

/// Values that stand together: the environment of a container, the user data of a machine.
pub(super) struct Piece {
    pub value: Value,
    /// Whoever may describe the component reads it. The others are only for who is inside.
    pub shown: bool,
}

/// What one component is given.
pub(super) struct Given<'a> {
    pub of: &'a Address,
    pub google: bool,
    pub pieces: Vec<Piece>,
    /// What of it cannot be read, for who may describe it and for who is inside.
    pub lacks: BTreeSet<String>,
    pub lacks_inside: BTreeSet<String>,
    /// The attributes that are null, which is also what the provider writes for one that is not set, each with
    /// whether it could name code.
    pub unsaid: BTreeMap<String, bool>,
    /// The secrets injected into it, each with whether the state proves that the whole of its value is.
    pub secrets: BTreeMap<&'a Address, bool>,
    pub beside: Vec<&'a Address>,
    pub notes: Vec<String>,
    /// What its attributes name as its code.
    pub code: Refs,
}

/// What every component of the state is given.
pub(super) fn all<'a>(
    ids: &'a Ids<'a>,
    aws: &compute_aws::Computes<'a>,
    google: &compute_gcp::Computes<'a>,
) -> Vec<Given<'a>> {
    let mut out = aws::all(ids, aws);
    out.extend(google::all(ids, google));
    out
}

/// Whether the import reads what a component of this type is given.
pub(super) fn is_given(tf_type: &str) -> bool {
    super::is_compute_type(tf_type)
        || [
            "aws_instance",
            "aws_lambda_function",
            gcp_names::INSTANCE,
            gcp_names::SERVICE,
            gcp_names::FUNCTION,
        ]
        .contains(&tf_type)
}

/// A secret that something injected names.
enum Named {
    /// By `valueFrom` of AWS, or the value of a variable of CodeBuild that has a type.
    Aws(String),
    AwsSecret(String),
    AwsParameter(String),
    Google {
        secret: String,
        project: Option<String>,
    },
}

/// What pulls the image has them, and no container.
const OF_THE_REGISTRY: &str =
    "it names credentials of its image registry, which are for what pulls the image; who else holds them is not read";

/// A reader of the attributes that hold what one component is given.
struct Reading<'a> {
    of: &'a Address,
    google: bool,
    pieces: Vec<Piece>,
    lacks: BTreeSet<String>,
    lacks_inside: BTreeSet<String>,
    unsaid: BTreeMap<String, bool>,
    notes: BTreeSet<String>,
    /// The secrets it names, each with the name of its variable and whether they are surely of the component.
    named: Vec<(String, Named, bool)>,
    /// What it may inject is not known.
    any_secret: bool,
    /// What it reads is for who is inside only.
    inside: bool,
    /// What it reads is of a cluster, whose secrets are its own.
    kubernetes: bool,
    code: Refs,
    /// The component runs what it reads: not a state machine, which starts what others run, nor a function, which
    /// takes its code when it is updated (docs/compute-roles.md, Decision 7).
    runs: bool,
    /// What it reads is surely of the component.
    sure: bool,
}

/// What an attribute says to who asks for its code.
enum Said<'b> {
    Nothing,
    Unknown,
    Is(&'b Attr),
}

/// What an attribute gives.
enum Form<'a> {
    Absent,
    Null,
    /// It is there, and a part of it is null or of no kind that is read.
    Partial,
    Is(&'a Attr),
}

fn form<'a>(attrs: &'a Attrs, name: &str) -> Form<'a> {
    match attrs.get(name) {
        _ if attrs.is_partial(name) => Form::Partial,
        Some(a) => Form::Is(a),
        None if attrs.is_null(name) => Form::Null,
        None => Form::Absent,
    }
}

/// What stands for a null that the state marks as a sensitive value.
const WITHHELD: &str = "(sensitive value)";

/// The attributes as JSON, a null as null, and a null in place of what is left out of a list.
fn json(attrs: &Attrs) -> Value {
    let mut out: Map<String, Value> = Map::new();
    for (k, v) in attrs.iter() {
        let mut v = json_of(v);
        if let (Value::Array(l), true) = (&mut v, attrs.is_partial(k)) {
            l.push(Value::Null);
        }
        out.insert(k.to_string(), v);
    }
    for k in attrs.nulls() {
        out.insert(k.to_string(), Value::Null);
    }
    for k in attrs.partial().filter(|k| !attrs.has(k)) {
        out.insert(k.to_string(), WITHHELD.into());
    }
    Value::Object(out)
}

fn json_of(a: &Attr) -> Value {
    match a {
        Attr::Text(t) => Value::String(t.clone()),
        Attr::Flag(b) => Value::Bool(*b),
        Attr::Int(n) => Value::from(*n),
        Attr::List(l) => Value::Array(l.iter().map(json_of).collect()),
        Attr::Block(b) => json(b),
    }
}

/// The member `name` of an object, whatever its case and with or without its underscores.
fn member<'v>(map: &'v Map<String, Value>, name: &str) -> Option<&'v Value> {
    map.iter().find(|(k, _)| same_key(k, name)).map(|(_, v)| v)
}

fn same_key(k: &str, name: &str) -> bool {
    let bare = |t: &str| -> String {
        let t = t.chars().filter(|c| !matches!(c, '_' | '-'));
        t.collect::<String>().to_ascii_lowercase()
    };
    bare(k) == bare(name)
}

fn is_any(k: &str, names: &[&str]) -> bool {
    names.iter().any(|n| same_key(k, n))
}

/// The text another tool or an API writes in place of a value: the asterisks of a CloudFormation parameter
/// with `NoEcho`, and the words of `terraform show`. A line may have the asterisks as one word of it.
fn is_masked(text: &str) -> bool {
    let bare = text.trim();
    let is_stars = |t: &str| t.len() >= 3 && t.bytes().all(|b| b == b'*');
    let mut words = bare.split([' ', '=', ':', '"', '\'']);
    let stars = !bare.contains('\n') && words.any(is_stars);
    stars || [WITHHELD, "(sensitive)", "(known after apply)"].contains(&bare)
}

/// The lists of variables, each entry a name with a value or a place it comes from.
const VARIABLES: [&str; 4] = [
    "env",
    "environment",
    "environment_variable",
    "environment_variables",
];

/// The lists of secrets, each entry a name with the place it comes from.
const INJECTED: [&str; 4] = ["secrets", "secret", "secret_options", "secret_option"];

impl<'a> Reading<'a> {
    fn new(of: &'a Address, google: bool) -> Self {
        Reading {
            of,
            google,
            pieces: Vec::new(),
            lacks: BTreeSet::new(),
            lacks_inside: BTreeSet::new(),
            unsaid: BTreeMap::new(),
            notes: BTreeSet::new(),
            named: Vec::new(),
            any_secret: false,
            inside: false,
            kubernetes: false,
            code: Refs::default(),
            runs: true,
            sure: true,
        }
    }

    fn cloud(&self) -> Cloud {
        match self.google {
            true => Cloud::Google,
            false => Cloud::Aws,
        }
    }

    /// A text that runs in the component.
    fn script(&mut self, text: &str, what: &str) {
        if self.runs {
            self.code.script(what, text);
        }
    }

    /// The attribute may name the code of the component, and the state does not give it.
    fn lack_code(&mut self, what: &str) {
        self.lack_image(what);
        if self.runs {
            self.code.lack(what);
        }
    }

    fn lack_image(&mut self, what: &str) {
        if self.runs {
            self.code.lack_image(what);
        }
    }

    /// The image of a container, which it takes at its next start or deployment.
    fn image(&mut self, text: Option<&str>, what: &str) {
        match text.filter(|t| !t.trim().is_empty() && !is_masked(t)) {
            Some(t) if self.runs => self.code.image(what, t, self.sure),
            Some(_) => {}
            None => self.lack_image(what),
        }
    }

    /// The text of an object that the component runs. `sure`: the pages say that it does.
    fn object(&mut self, text: Option<&str>, what: &str, sure: bool) {
        match text.filter(|t| !t.trim().is_empty() && !is_masked(t)) {
            Some(t) if self.runs => self.code.object(what, t, sure && self.sure),
            Some(_) => {}
            None => self.lack_code(what),
        }
    }

    /// What of the resources that hold what it is given the state does not show, as the analysis says it.
    fn lacks_of_analysis(&mut self, lack: &str) {
        let fronts = ["show ", "give ", "settle ", "say "];
        let bare = lack.strip_prefix("the state does not ");
        let bare = bare.and_then(|l| fronts.iter().find_map(|f| l.strip_prefix(f)));
        self.lack_code(&bare.map_or_else(|| format!("all it runs ({lack})"), str::to_string));
    }

    /// A machine image that something else may take the place of. None is a component.
    fn machine_image(&mut self, image: &str) {
        if self.runs && !image.is_empty() {
            self.code.note(format!(
                "its machines start from the image {image}: whoever may put another in its place runs code in it, and who \
                 may is not read"
            ));
        }
    }

    fn call(&self, part: &str, r: &Resource) -> String {
        call(self.of, part, r)
    }

    fn lack(&mut self, what: impl Into<String>) {
        let what = what.into();
        if !self.inside {
            self.lacks.insert(what.clone());
        }
        self.lacks_inside.insert(what);
    }

    /// Something that may inject secrets, and cannot be read.
    fn lack_all(&mut self, what: impl Into<String>) {
        self.any_secret = true;
        self.lack(what);
    }

    fn push(&mut self, value: Value) {
        let shown = !self.inside;
        self.pieces.push(Piece { value, shown });
    }

    /// Reads `value`, the settings of a container or anything else that may hold variables: what it gives in
    /// plain text is one piece.
    fn settings(&mut self, value: &Value, what: &str) {
        let value = self.plain(value, what);
        self.push(value);
    }

    /// `value` with each list of variables as one object, and without the secrets it names.
    fn plain(&mut self, value: &Value, what: &str) -> Value {
        match value {
            Value::Array(l) => {
                if l.contains(&Value::Null) {
                    self.lack_all(format!("the state does not give a part of {what}"));
                }
                Value::Array(l.iter().map(|v| self.plain(v, what)).collect())
            }
            Value::Object(map) => {
                let mut out = Map::new();
                for (k, v) in map {
                    let v = match v {
                        Value::Array(l) if is_any(k, &VARIABLES) && is_list_of_names(l) => {
                            self.variables(l, what)
                        }
                        Value::Array(l) if is_any(k, &INJECTED) && is_list_of_names(l) => {
                            self.variables(l, what)
                        }
                        Value::Array(l)
                            if is_any(k, &VARIABLES) && l.iter().any(|x| !x.is_object()) =>
                        {
                            self.lack_all(format!(
                                "a part of the environment in {what} is no name and value"
                            ));
                            self.plain(v, what)
                        }
                        Value::Object(vars) if is_any(k, &VARIABLES) => self.map(vars, what),
                        Value::Null if is_any(k, &VARIABLES) => Value::Null,
                        v => self.plain(v, what),
                    };
                    if same_key(k, "repository_credentials") && v.is_object() {
                        self.notes.insert(OF_THE_REGISTRY.to_string());
                    }
                    if is_any(k, &["environment_files", "environment_file"]) {
                        self.files(&v, what);
                    }
                    self.code_at(k, &v, what);
                    // A volume of Cloud Run.
                    if same_key(k, "secret") {
                        self.volume(map, &v);
                    }
                    if same_key(k, "gcp_secret_manager_secret_uri") {
                        if let Value::String(uri) = &v {
                            self.google_secret("a file of its nodes", uri, None);
                        }
                    }
                    out.insert(k.clone(), v);
                }
                Value::Object(out)
            }
            Value::String(t) if is_masked(t) => {
                self.lack(format!("a value in {what} is masked"));
                Value::Null
            }
            v => v.clone(),
        }
    }

    fn files(&mut self, files: &Value, what: &str) {
        for f in files.as_array().into_iter().flatten() {
            let of = f.as_object().and_then(|f| member(f, "value")?.as_str());
            self.notes.insert(format!(
                "{what}: the variables that {} gives are not read",
                of.unwrap_or("a file that the state does not name")
            ));
            // No page says that a variable is code, and a program may take its code by one (`LD_PRELOAD`).
            self.object(
                of,
                &format!("a file of environment variables of {what}"),
                false,
            );
        }
    }

    /// What the member `k` of the settings of a container, or of what holds containers, says of its code.
    fn code_at(&mut self, k: &str, v: &Value, what: &str) {
        if is_any(k, &["image", "base_image_uri"]) {
            match v {
                Value::String(t) => self.image(Some(t), what),
                // A volume of Kubernetes, and the values of a chart.
                Value::Object(m) => {
                    let part = |name: &str| {
                        member(m, name)
                            .and_then(Value::as_str)
                            .filter(|t| !t.is_empty())
                    };
                    if let Some(name) = part("reference").or_else(|| part("repository")) {
                        let host = part("registry")
                            .map(|h| format!("{h}/"))
                            .unwrap_or_default();
                        let tag = match (part("digest"), part("tag")) {
                            _ if part("reference").is_some() => String::new(),
                            (Some(d), _) => format!("@{d}"),
                            (None, t) => format!(":{}", t.unwrap_or("$TAG")),
                        };
                        self.image(Some(&format!("{host}{name}{tag}")), what);
                    }
                }
                _ => {}
            }
            return;
        }
        let texts = |v: &Value| -> Vec<String> {
            let all = v.as_array().into_iter().flatten().filter_map(Value::as_str);
            all.map(str::to_string).collect()
        };
        if is_any(k, &["command", "args", "entry_point"]) {
            let words = match v {
                Value::String(t) => t.clone(),
                v => texts(v).join(" "),
            };
            if !words.is_empty() {
                self.script(&words, &format!("a command of {what}"));
            }
            return;
        }
        // "the full ARN of the Amazon S3 bucket and file" (FireLens). A file in the image is a path.
        if same_key(k, "config-file-value") {
            if !v.as_str().is_some_and(|t| t.starts_with('/')) {
                self.object(
                    v.as_str(),
                    &format!("the log configuration of {what}"),
                    false,
                );
            }
            return;
        }
        let blocks = v
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_object);
        // A volume of Cloud Run. What a program runs of the files in it no page says.
        if self.google && same_key(k, "gcs") {
            for b in blocks {
                let bucket = b.get("bucket").and_then(Value::as_str);
                self.bucket(bucket, &format!("a volume of {what}"), false);
            }
            return;
        }
        if self.google && same_key(k, "cloud_storage_source") {
            for b in blocks {
                // "If 0 or not set, the latest" is what an empty one means.
                let set = |v: &Value| !matches!(v.to_string().trim_matches('"'), "" | "0" | "null");
                if b.get("generation").is_some_and(set) {
                    continue;
                }
                let bucket = b.get("bucket").and_then(Value::as_str);
                self.bucket(bucket, &format!("the source of {what}"), true);
            }
            return;
        }
        let file_system = match k {
            _ if same_key(k, "efs_volume_configuration") => Some("fileSystemId"),
            _ if self.google && same_key(k, "nfs") => Some("server"),
            _ => None,
        };
        if let Some(name) = file_system {
            for m in v.as_object().into_iter().chain(blocks) {
                let named = member(m, name).and_then(Value::as_str);
                builds::file_system(self, named, what);
            }
            return;
        }
        // The Cloud Storage driver of GKE.
        if self.kubernetes && same_key(k, "bucketName") {
            self.bucket(v.as_str(), &format!("a volume of {what}"), false);
        }
    }

    fn bucket(&mut self, name: Option<&str>, what: &str, sure: bool) {
        let cloud = self.cloud();
        match name.filter(|t| !t.trim().is_empty() && !is_masked(t)) {
            Some(t) if self.runs => self.code.bucket(what, cloud, t, sure && self.sure),
            Some(_) => {}
            None => self.lack_code(what),
        }
    }

    /// The volumes `secret` of Cloud Run: `secret` names it.
    fn volume(&mut self, of: &Map<String, Value>, blocks: &Value) {
        if !self.google || self.kubernetes {
            return;
        }
        for b in blocks.as_array().into_iter().flatten() {
            let Some(b) = b.as_object().filter(|b| b.contains_key("secret")) else {
                continue;
            };
            let name = member(of, "name").and_then(Value::as_str);
            let what = format!("the volume {}", name.unwrap_or("of a secret"));
            match b.get("secret").and_then(Value::as_str) {
                Some(s) if !s.is_empty() => self.google_secret(&what, s, None),
                _ => self.unnamed(&what),
            }
        }
    }

    fn google_secret(&mut self, what: &str, secret: &str, project: Option<&str>) {
        let named = Named::Google {
            secret: secret.to_string(),
            project: project.map(str::to_string),
        };
        self.named.push((what.to_string(), named, self.sure));
    }

    fn unnamed(&mut self, what: &str) {
        self.any_secret = true;
        self.lacks_inside
            .insert(format!("the state does not say which secret {what} is"));
    }

    /// A list of variables as one object, a name that comes twice with each of its values.
    fn variables(&mut self, list: &[Value], what: &str) -> Value {
        let mut out: Map<String, Value> = Map::new();
        for entry in list {
            let Some(e) = entry.as_object() else {
                self.lack_all(format!("a part of the environment in {what} is null"));
                continue;
            };
            let name = member(e, "name").and_then(Value::as_str);
            let name = name.unwrap_or_default().to_string();
            let Some(value) = self.variable(e, &name, what) else {
                continue;
            };
            match out.get_mut(&name) {
                Some(Value::Array(l)) => l.push(value),
                Some(one) => *one = Value::Array(vec![one.take(), value]),
                None => {
                    out.insert(name, value);
                }
            }
        }
        Value::Object(out)
    }

    /// The value of one variable, or `None` where it comes from elsewhere.
    fn variable(&mut self, e: &Map<String, Value>, name: &str, what: &str) -> Option<Value> {
        let from = ["value_from", "value_source"];
        let from = from.iter().find_map(|k| member(e, k));
        let set = |v: &Value| match v {
            Value::Null => false,
            Value::Array(l) => !l.is_empty(),
            Value::String(t) => !t.is_empty(),
            _ => true,
        };
        if let Some(from) = from.filter(|f| set(f)) {
            self.source(from, name);
            return None;
        }
        let kind = member(e, "type").and_then(Value::as_str);
        match member(e, "value") {
            Some(Value::String(v)) if kind == Some("SECRETS_MANAGER") => {
                self.named
                    .push((name.to_string(), Named::AwsSecret(v.clone()), self.sure));
                None
            }
            Some(Value::String(v)) if kind == Some("PARAMETER_STORE") => {
                self.named
                    .push((name.to_string(), Named::AwsParameter(v.clone()), self.sure));
                None
            }
            Some(Value::Null) | None => {
                self.lack_all(format!(
                    "the state does not give the value of a variable in {what}"
                ));
                None
            }
            Some(v) => Some(self.plain(v, what)),
        }
    }

    /// Where a variable comes from: the text of AWS, or a block of Cloud Run or of Kubernetes.
    fn source(&mut self, from: &Value, name: &str) {
        if let Value::String(text) = from {
            self.named
                .push((name.to_string(), Named::Aws(text.clone()), self.sure));
            return;
        }
        // A secret or a config map of a cluster is read where the state holds it.
        if self.kubernetes {
            return;
        }
        let mut found = false;
        let blocks = from.as_array().into_iter().flatten();
        for b in blocks.filter_map(Value::as_object) {
            for key in b
                .get("secret_key_ref")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(s) = key
                    .get("secret")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    self.google_secret(name, s, None);
                    found = true;
                }
            }
        }
        if !found {
            self.unnamed(name);
        }
    }

    /// A map of free keys, each a value in plain text. A null in it is a value that the state does not give.
    fn map(&mut self, map: &Map<String, Value>, what: &str) -> Value {
        let mut out = Map::new();
        for (k, v) in map {
            match v {
                Value::Null => self.lack(format!("the state does not give a value in {what}")),
                v => {
                    // A script under a key is a text of its own, too.
                    if v.as_str().is_some_and(|t| t.contains('\n')) {
                        self.push(v.clone());
                    }
                    out.insert(k.clone(), self.plain(v, what));
                }
            }
        }
        Value::Object(out)
    }

    /// The map `name` of `attrs`, called `what`. `needed`: something always is there, so that a null is a
    /// value that the state does not give.
    fn map_of<'b>(&mut self, attrs: &'b Attrs, name: &str, what: &str, needed: bool) -> Said<'b> {
        match form(attrs, name) {
            Form::Is(a @ Attr::Block(b)) => {
                if let Value::Object(map) = json(b) {
                    let value = self.map(&map, what);
                    self.push(value);
                }
                return Said::Is(a);
            }
            Form::Is(a) if is_empty(a) => return Said::Nothing,
            Form::Null if !needed => {
                self.null(what, false);
                return Said::Nothing;
            }
            _ => self.lack(format!("the state does not give {what}")),
        }
        Said::Unknown
    }

    /// The text `name` of `attrs`, as it stands.
    fn text_of<'b>(&mut self, attrs: &'b Attrs, name: &str, what: &str, needed: bool) -> Said<'b> {
        match form(attrs, name) {
            Form::Is(Attr::Text(t)) if is_masked(t) => self.lack(format!("{what} is masked")),
            Form::Is(a @ Attr::Text(t)) => {
                self.push(Value::String(t.clone()));
                return Said::Is(a);
            }
            Form::Is(a) if is_empty(a) => return Said::Nothing,
            Form::Null if !needed => {
                self.null(what, false);
                return Said::Nothing;
            }
            _ => self.lack(format!("the state does not give {what}")),
        }
        Said::Unknown
    }

    /// The same for a text that runs in the component.
    fn script_of(&mut self, attrs: &Attrs, name: &str, what: &str, needed: bool) {
        match self.text_of(attrs, name, what, needed) {
            Said::Is(Attr::Text(t)) => self.script(t, what),
            Said::Unknown => self.lack_code(what),
            _ => self.code_form(attrs, name, what),
        }
    }

    /// Something is null, which is what the provider writes where it is not set.
    fn null(&mut self, what: &str, names_code: bool) {
        *self.unsaid.entry(what.to_string()).or_default() |= names_code && self.runs;
    }

    /// What the attribute `name`, one of those that name code, says where it holds nothing: a null is what is not set,
    /// and one that is left out is not known.
    fn code_form(&mut self, attrs: &Attrs, name: &str, what: &str) {
        match form(attrs, name) {
            Form::Null => self.null(what, true),
            Form::Absent | Form::Partial => self.lack_code(what),
            Form::Is(_) => {}
        }
    }

    /// The JSON in the text `name` of `attrs`, read as [`Self::settings`]. The lists it holds are pieces of
    /// their own: the containers of a task definition do not share an environment.
    fn json_in(&mut self, attrs: &Attrs, name: &str, what: &str) {
        match form(attrs, name) {
            Form::Is(Attr::Text(t)) if !t.trim().is_empty() => {
                match serde_json::from_str::<Value>(t) {
                    Ok(Value::Array(l)) => {
                        for v in &l {
                            self.settings(v, what);
                        }
                        if l.iter().any(|v| !v.is_object()) {
                            self.lack_code(&format!("a part of {what}"));
                            self.lack_all(format!("a part of {what} is no object"));
                        }
                    }
                    Ok(v @ Value::Object(_)) => self.settings(&v, what),
                    _ => {
                        self.push(Value::String(t.clone()));
                        self.lack_code(what);
                        self.lack_all(format!("{what} is no JSON"));
                    }
                }
            }
            _ => {
                self.lack_code(what);
                self.lack_all(format!("the state does not give {what}"));
            }
        }
    }

    /// Each container of `value` names the image it runs. `is_container`: `value` is one, or a list of them.
    fn need_images(&mut self, value: &Value, is_container: bool, what: &str) {
        match value {
            Value::Array(l) => l
                .iter()
                .for_each(|v| self.need_images(v, is_container, what)),
            Value::Object(map) => {
                let named = member(map, "image").and_then(Value::as_str);
                if is_container && named.is_none_or(|t| t.trim().is_empty() || is_masked(t)) {
                    self.lack_image(&format!("the image of a container in {what}"));
                }
                for (k, v) in map {
                    self.need_images(v, is_any(k, &OF_CONTAINERS), what);
                }
            }
            _ => {}
        }
    }

    /// The same of the attribute `name`, blocks or a JSON text. That the state does not give it is said elsewhere.
    fn images_of(&mut self, attrs: &Attrs, name: &str, is_container: bool, what: &str) {
        match attrs.get(name) {
            Some(Attr::Text(t)) => {
                if let Ok(v) = serde_json::from_str::<Value>(t) {
                    self.need_images(&v, is_container, what);
                }
            }
            Some(a) => self.need_images(&json_of(a), is_container, what),
            None => {}
        }
    }

    /// Each part of `value` at the end of `path` has to be there. The lists on the way hold any number, and
    /// the providers write each attribute of a block that they have, as null where it is not set.
    fn expect(&mut self, value: &Value, path: &[&str], what: &str) {
        let Some((name, rest)) = path.split_first() else {
            return;
        };
        match value {
            Value::Array(l) => l.iter().for_each(|v| self.expect(v, path, what)),
            Value::Object(map) => match map.get(*name) {
                Some(Value::String(t)) if t == WITHHELD => {
                    self.lack_all(format!("the state withholds {name} in {what}"));
                    if is_any(name, &CODE) {
                        self.lack_code(&format!("{name} in {what}"));
                    }
                }
                // A command injects nothing.
                None if ["args", "command", "entry_point"].contains(name) => {
                    self.lack_code(&format!("{name} in {what}"));
                    self.lack(format!("the state does not give {name} in {what}"));
                }
                None => {
                    if is_any(name, &CODE) {
                        self.lack_code(&format!("{name} in {what}"));
                    }
                    self.lack_all(format!("the state does not give {name} in {what}"));
                }
                Some(Value::Null) => {
                    self.null(&format!("{name} in {what}"), is_any(name, &CODE));
                }
                Some(v) => self.expect(v, rest, what),
            },
            _ => {}
        }
    }

    /// [`Self::expect`] of the blocks `name` of `attrs`, for each of `paths`.
    fn expect_in(&mut self, attrs: &Attrs, name: &str, paths: &[&[&str]], what: &str) {
        if let Some(blocks) = attrs.get(name).map(json_of) {
            for path in paths {
                self.expect(&blocks, path, what);
            }
        }
    }

    /// The blocks `name` of `attrs`, read as [`Self::settings`].
    fn blocks_of(&mut self, attrs: &Attrs, name: &str, what: &str) {
        if let Some(Attr::List(l)) = attrs.get(name) {
            for v in l {
                self.settings(&json_of(v), what);
            }
        }
        if !is_whole_list(attrs, name) {
            self.lack_code(what);
            self.lack_all(format!("the state does not give {what}"));
        }
    }

    /// The same for blocks that inject nothing.
    fn texts_of(&mut self, attrs: &Attrs, name: &str, what: &str) {
        for b in self.blocks(attrs, name, what) {
            self.settings(&json(b), what);
        }
    }

    /// The blocks `name` of `attrs`. The providers write a list with none as an empty one.
    fn blocks<'b>(&mut self, attrs: &'b Attrs, name: &str, what: &str) -> Vec<&'b Attrs> {
        if !is_whole_list(attrs, name) {
            self.lack(format!("the state does not give {what}"));
        }
        attrs.blocks(name)
    }

    /// The user data of a machine, which the provider writes in one of two attributes: as a text, or in
    /// Base64.
    fn user_data(&mut self, attrs: &Attrs, text: &str, coded: &str, what: &str) {
        let mut said = false;
        let mut null = false;
        let mut missing = false;
        for (name, is_coded) in [(text, false), (coded, true)] {
            if name.is_empty() {
                continue;
            }
            match form(attrs, name) {
                // One of the two is not null. What the state leaves out may be that one.
                Form::Absent => missing |= !is_coded,
                Form::Null => null = true,
                Form::Is(Attr::Text(t)) => {
                    said = true;
                    self.user_text(t, is_coded, what);
                }
                _ => {
                    said = true;
                    self.lack_code(what);
                    self.lack(format!("{what} is no text"));
                }
            }
        }
        match (said, null && !missing) {
            (true, _) => {}
            (false, true) => self.null(what, true),
            (false, false) => {
                self.lack_code(what);
                self.lack(format!("the state does not give {what}"));
            }
        }
    }

    fn user_text(&mut self, text: &str, coded: bool, what: &str) {
        let bare = text.trim();
        if bare.is_empty() {
            return;
        }
        let is_hash = bare.len() == 40 && bare.bytes().all(|b| b.is_ascii_hexdigit());
        if is_hash && !coded {
            self.lack_code(what);
            return self.lack(format!("{what} is a hash of it"));
        }
        if is_masked(bare) {
            self.lack_code(what);
            return self.lack(format!("{what} is masked"));
        }
        if !coded {
            self.script(text, what);
            return self.push(Value::String(text.to_string()));
        }
        match super::secrets::base64_bytes(bare).map(String::from_utf8) {
            Some(Ok(t)) => {
                self.script(&t, what);
                self.push(Value::String(t));
            }
            Some(Err(_)) => {
                self.lack_code(what);
                self.lack(format!("{what} is compressed, or no text"));
            }
            None => {
                self.script(text, what);
                self.lack_code(what);
                self.push(Value::String(text.to_string()));
                self.lack(format!("{what} is no Base64"));
            }
        }
    }

    /// What it read, with the secrets that `find` finds by their names.
    fn done(
        self,
        sources: &Sources<'a>,
        secrets: BTreeMap<&'a Address, bool>,
        parameters: Map<String, Value>,
        notes: Vec<String>,
    ) -> Given<'a> {
        let mut pieces = self.pieces;
        if !parameters.is_empty() {
            // A password from a parameter may be for an address beside it.
            let shown = pieces.iter().map(|p| p.value.clone()).collect();
            pieces.push(Piece {
                value: Value::Array(vec![Value::Object(parameters), Value::Array(shown)]),
                shown: false,
            });
        }
        let mut all: Vec<String> = self.notes.into_iter().collect();
        all.extend(notes);
        Given {
            of: self.of,
            google: self.google,
            pieces,
            lacks: self.lacks,
            lacks_inside: self.lacks_inside,
            unsaid: self.unsaid,
            secrets,
            beside: sources.beside.clone(),
            notes: all,
            code: self.code,
        }
    }
}

/// How a note on the component `of` calls the `part` of `r`.
fn call(of: &Address, part: &str, r: &Resource) -> String {
    match &r.address == of {
        true => format!("its {part}"),
        false => format!("the {part} of {}", r.address),
    }
}

fn is_whole_list(attrs: &Attrs, name: &str) -> bool {
    matches!(form(attrs, name), Form::Is(Attr::List(_)))
}

pub(super) fn is_empty(a: &Attr) -> bool {
    match a {
        Attr::Text(t) => t.trim().is_empty(),
        Attr::List(l) => l.is_empty(),
        Attr::Block(b) => b.is_empty() && b.nulls().next().is_none(),
        _ => false,
    }
}

/// The members of a container that may name what it runs, which its provider always writes.
const CODE: [&str; 4] = ["args", "command", "entry_point", "volumes"];

/// The members that hold containers, a list or one.
const OF_CONTAINERS: [&str; 4] = [
    "containers",
    "init_containers",
    "container",
    "ephemeral_containers",
];

/// Whether some entry of a list has a name with a value or a source.
fn is_list_of_names(list: &[Value]) -> bool {
    let named = |e: &Value| {
        e.as_object()
            .is_some_and(|e| member(e, "name").is_some() && !e.contains_key("secret"))
    };
    list.iter().any(named)
}

/// The resources of the Kubernetes and Helm providers. None names its cluster.
pub(super) fn in_clusters<'a>(ids: &Ids<'a>) -> Vec<&'a Resource> {
    let of = |r: &&'a Resource| !r.is_data() && is_in_cluster(&r.tf_type);
    ids.resources().iter().filter(of).collect()
}

fn is_in_cluster(tf_type: &str) -> bool {
    tf_type.starts_with("kubernetes_") || ["helm_release", "kubectl_manifest"].contains(&tf_type)
}

/// The kinds of workload of the Kubernetes provider, whose pods have an environment.
const WORKLOADS: [&str; 8] = [
    "kubernetes_pod",
    "kubernetes_deployment",
    "kubernetes_stateful_set",
    "kubernetes_daemon_set",
    "kubernetes_daemonset",
    "kubernetes_job",
    "kubernetes_cron_job",
    "kubernetes_replication_controller",
];

pub(super) fn is_workload(tf_type: &str) -> bool {
    let bare = tf_type.strip_suffix("_v1").unwrap_or(tf_type);
    WORKLOADS.contains(&bare)
}

pub(super) fn is_config_map(tf_type: &str) -> bool {
    tf_type.starts_with("kubernetes_config_map")
}

impl Reading<'_> {
    /// What each container of a workload is given, as deep as its kind has them.
    fn containers_of(&mut self, value: &Value, what: &str) {
        match value {
            Value::Array(l) => l.iter().for_each(|v| self.containers_of(v, what)),
            Value::Object(map) => {
                for (k, v) in map {
                    match ["container", "init_container"].contains(&k.as_str()) {
                        true => {
                            ["env", "args", "command"]
                                .iter()
                                .for_each(|name| self.expect(v, &[name], what));
                            self.need_images(v, true, what);
                        }
                        false => self.containers_of(v, what),
                    }
                }
            }
            _ => {}
        }
    }

    /// Each text of a value, which may be a manifest, the values of a chart, or one of them.
    fn scripts_in(&mut self, value: &Value, what: &str) {
        match value {
            Value::String(t) => self.script(t, what),
            Value::Array(l) => l.iter().for_each(|v| self.scripts_in(v, what)),
            Value::Object(m) => m.values().for_each(|v| self.scripts_in(v, what)),
            _ => {}
        }
    }

    /// What the Kubernetes provider puts in a cluster.
    fn cluster(&mut self, r: &Resource) {
        let t = r.tf_type.as_str();
        let what = r.address.to_string();
        self.kubernetes = true;
        if t.starts_with("kubernetes_secret") || is_config_map(t) {
            self.map_of(&r.attrs, "data", &what, !is_config_map(t));
            self.map_of(
                &r.attrs,
                "binary_data",
                &format!("the binary data of {what}"),
                false,
            );
        } else if is_workload(t) {
            self.blocks_of(&r.attrs, "spec", &what);
            let spec = r.attrs.get("spec").map(json_of).unwrap_or(Value::Null);
            self.containers_of(&spec, &what);
        } else if ["kubernetes_manifest", "helm_release", "kubectl_manifest"].contains(&t) {
            let value = json(&r.attrs);
            self.settings(&value, &what);
            self.scripts_in(&value, &what);
            if let ("kubernetes_manifest", Some(m)) = (t, value.get("manifest")) {
                self.need_images(m, false, &what);
            }
            let text = match t {
                "kubernetes_manifest" => "manifest",
                "helm_release" => "values",
                _ => "yaml_body",
            };
            self.expect(&value, &[text], &what);
            for name in ["data", "stringData", "binaryData"] {
                if let Some(Value::Object(data)) = value.get(text).and_then(|m| m.get(name)) {
                    let data = self.map(data, &what);
                    self.push(data);
                }
            }
            self.notes.insert(format!(
                "what {what} makes in it is read as far as the state holds the text of it"
            ));
        }
    }
}

/// The components of a map, each once, in the order of their addresses.
type ByAddress<'a> = BTreeMap<&'a Address, Sources<'a>>;
