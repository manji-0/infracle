//! What a component takes its code from (docs/compute-roles.md, Decision 7, Implemented (P51g)): the buckets of
//! the state whose objects it runs or is set up with, and the repositories of its images ([`images`]). [`given`](super::given) reads the attributes, once for the
//! values and for the code, and collects here what they name; [`resolve`] finds the component that each name
//! means. Whoever writes that one writes the compute: `codeFrom`.
//!
//! A bucket stands for each of its objects. What the state does not settle is read as each thing of the state
//! that it may be, with a note, and `drift` lets a model leave that out. A reference that no new object can
//! change, one to a version, is no source.

use super::bucket_names;
use super::build::Ids;
use super::given::Given;
use super::iam_names::joined;
use super::images::{self, Tags};
use super::state::{Address, Attrs, Resource};
use std::collections::{BTreeMap, BTreeSet};

/// The components that hold the code of one, each with whether the state proves it, and the notes on the rest.
#[derive(Default)]
pub(super) struct Code {
    pub from: BTreeMap<Address, bool>,
    pub notes: Vec<String>,
}

/// One thing that an attribute names. `what` is how a note calls the attribute.
struct Ref {
    what: String,
    sure: bool,
    named: Named,
}

enum Named {
    /// An object or a bucket, in any form that [`object`] reads.
    Object(String),
    /// A bucket by its name alone, with or without a key after a slash.
    Bucket(Cloud, String),
    /// A text that runs: each object and each bucket of the state that it names.
    Script(String),
    /// A reference to an image.
    Image(String),
}

/// What the attributes of one component name.
#[derive(Default)]
pub(super) struct Refs {
    list: Vec<Ref>,
    /// The attributes that may name an object and that the state does not give.
    lacks: BTreeSet<String>,
    /// Those that may name an image.
    lacks_images: BTreeSet<String>,
    /// The state never holds every image it runs: a cluster.
    any_image: bool,
    notes: BTreeSet<String>,
}

impl Refs {
    fn push(&mut self, what: &str, sure: bool, named: Named) {
        self.list.push(Ref {
            what: what.to_string(),
            sure,
            named,
        });
    }

    pub(super) fn object(&mut self, what: &str, text: &str, sure: bool) {
        self.push(what, sure, Named::Object(text.trim().to_string()));
    }

    pub(super) fn bucket(&mut self, what: &str, cloud: Cloud, name: &str, sure: bool) {
        self.push(what, sure, Named::Bucket(cloud, name.trim().to_string()));
    }

    pub(super) fn script(&mut self, what: &str, text: &str) {
        self.push(what, false, Named::Script(text.to_string()));
    }

    pub(super) fn lack(&mut self, what: impl Into<String>) {
        self.lacks.insert(what.into());
    }

    pub(super) fn image(&mut self, what: &str, text: &str, sure: bool) {
        self.push(what, sure, Named::Image(text.trim().to_string()));
    }

    pub(super) fn lack_image(&mut self, what: impl Into<String>) {
        self.lacks_images.insert(what.into());
    }

    pub(super) fn any_image(&mut self) {
        self.any_image = true;
    }

    pub(super) fn note(&mut self, text: impl Into<String>) {
        self.notes.insert(text.into());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Cloud {
    Aws,
    Google,
}

impl Cloud {
    /// The type of its buckets, and the attribute that names one.
    pub(super) const fn buckets(self) -> (&'static str, &'static str) {
        match self {
            Cloud::Aws => ("aws_s3_bucket", "bucket"),
            Cloud::Google => ("google_storage_bucket", "name"),
        }
    }
}

/// How a text names an object.
#[derive(Debug, PartialEq, Eq)]
enum Object<'t> {
    Bucket {
        cloud: Cloud,
        name: &'t str,
        /// It names one version of the object, which nobody replaces.
        pinned: bool,
    },
    /// An access point of S3, by its ARN, its alias, or `NAME-ACCOUNT` of its host name.
    AccessPoint(&'t str),
}

/// A place outside the state as a note may show it: a URL without the login in it, nor what follows a `?` or a
/// `#`, where the signature of a signed URL or a token is.
pub(super) fn shown(text: &str) -> String {
    let text = text.split(['?', '#']).next().unwrap_or(text);
    match text.split_once("://") {
        None => text.to_string(),
        Some((front, rest)) => {
            let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
            let host = host.rsplit('@').next().unwrap_or(host);
            let slash = if path.is_empty() { "" } else { "/" };
            format!("{front}://{host}{slash}{path}")
        }
    }
}

/// The value of a parameter of a URL.
fn asked<'t>(url: &'t str, key: &str) -> Option<&'t str> {
    let (_, query) = url.split_once('?')?;
    let mut pairs = query.split('&').filter_map(|p| p.split_once('='));
    pairs.find(|(k, _)| *k == key).map(|(_, v)| v)
}

/// The suffixes of an alias that S3 makes of an access point (Amazon S3, Referencing access points).
const ALIASES: [&str; 2] = ["-s3alias", "--ol-s3"];

fn s3(name: &str, pinned: bool) -> Object<'_> {
    match ALIASES.iter().any(|a| name.ends_with(a)) {
        true => Object::AccessPoint(name),
        false => Object::Bucket {
            cloud: Cloud::Aws,
            name,
            pinned,
        },
    }
}

fn gcs(name: &str, pinned: bool) -> Object<'_> {
    Object::Bucket {
        cloud: Cloud::Google,
        name,
        pinned,
    }
}

/// `text` without a start, whatever its case.
fn after<'t>(text: &'t str, front: &str) -> Option<&'t str> {
    let head = text.get(..front.len())?;
    head.eq_ignore_ascii_case(front)
        .then(|| &text[front.len()..])
}

/// The object that `text` names: an ARN, `s3://`, `gs://`, or a URL in the forms of the two services.
fn object(text: &str) -> Option<Object<'_>> {
    if text.starts_with("arn:") {
        let mut parts = text.splitn(6, ':').skip(2);
        let (service, _, _, rest) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
        return match service {
            "s3" if rest.starts_with("accesspoint/") || rest.starts_with("accesspoint:") => {
                Some(Object::AccessPoint(text))
            }
            "s3" => Some(s3(rest.split('/').next().unwrap_or(rest), false)),
            "s3-object-lambda" => Some(Object::AccessPoint(text)),
            _ => None,
        };
    }
    for front in ["s3://", "s3a://", "s3n://"] {
        if let Some(rest) = after(text, front) {
            if rest.starts_with("arn:") {
                return object(rest);
            }
            let name = rest.split(['/', '?']).next().unwrap_or(rest);
            return Some(s3(
                name,
                asked(text, "versionId").is_some_and(|v| !v.is_empty()),
            ));
        }
    }
    if let Some(rest) = after(text, "gs://") {
        let generation = rest.rsplit_once('#').map(|(_, g)| g);
        let pinned =
            generation.is_some_and(|g| !g.is_empty() && g.bytes().all(|b| b.is_ascii_digit()));
        return Some(gcs(rest.split(['/', '#']).next().unwrap_or(rest), pinned));
    }
    let rest = after(text, "https://").or_else(|| after(text, "http://"))?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = host.split([':', '?']).next().unwrap_or(host);
    let path_only = path.split(['?', '#']).next().unwrap_or(path);
    google_url(text, host, path_only).or_else(|| s3_url(text, host, path_only))
}

/// The forms of Cloud Storage, Request endpoints: the bucket in the host, first in the path, or after `/b/` of the
/// JSON API.
fn google_url<'t>(text: &'t str, host: &'t str, path: &'t str) -> Option<Object<'t>> {
    let pinned = asked(text, "generation").is_some_and(|g| !g.is_empty());
    let bare = host.to_ascii_lowercase();
    if let Some(at) = bare.strip_suffix(".storage.googleapis.com") {
        return Some(gcs(&host[..at.len()], pinned));
    }
    let hosts = [
        "storage.googleapis.com",
        "storage.cloud.google.com",
        "storage.mtls.cloud.google.com",
        "content-storage.googleapis.com",
        "commondatastorage.googleapis.com",
        "www.googleapis.com",
    ];
    if !hosts.contains(&bare.as_str()) {
        return None;
    }
    let mut segments = path.split('/');
    if path.contains("storage/v1/b/") {
        segments.find(|s| *s == "b");
        return segments.next().map(|name| gcs(name, pinned));
    }
    let first = segments.next().filter(|s| !s.is_empty())?;
    (bare != "www.googleapis.com").then(|| gcs(first, pinned))
}

/// The forms of Amazon S3, Virtual hosting of buckets: `BUCKET.s3.REGION.amazonaws.com`, the older
/// `s3-REGION`, dual-stack, FIPS and accelerated hosts, and the same with the bucket first in the path.
fn s3_url<'t>(text: &'t str, host: &'t str, path: &'t str) -> Option<Object<'t>> {
    let bare = host.to_ascii_lowercase();
    let ends = [".amazonaws.com.cn", ".amazonaws.com", ".api.aws", ".on.aws"];
    let end = ends.iter().find(|e| bare.ends_with(**e))?;
    let front = &host[..host.len() - end.len()];
    let labels: Vec<&str> = front.split('.').collect();
    let is_s3 = |l: &str| l.eq_ignore_ascii_case("s3") || after(l, "s3-").is_some();
    let at = labels.iter().rposition(|l| is_s3(l))?;
    let before: usize = labels[..at].iter().map(|l| l.len() + 1).sum();
    let name = &front[..before.saturating_sub(1)];
    if after(labels[at], "s3-accesspoint").is_some()
        || after(labels[at], "s3-object-lambda").is_some()
    {
        return Some(Object::AccessPoint(name));
    }
    let pinned = asked(text, "versionId").is_some_and(|v| !v.is_empty());
    match name {
        "" => {
            let first = path.split('/').next().filter(|s| !s.is_empty())?;
            Some(s3(first, pinned))
        }
        name => Some(s3(name, pinned)),
    }
}

/// Whether the name is one that something fills in: a variable of a script or of a template.
fn is_made_up(name: &str) -> bool {
    name.is_empty() || name.contains(['$', '{', '}', '<', '*', '%', '('])
}

/// What a script calls an object, each up to the character that ends a word of it.
fn objects_in(text: &str) -> Vec<&str> {
    const STARTS: [&str; 8] = [
        "s3://",
        "s3a://",
        "s3n://",
        "gs://",
        "arn:aws:s3",
        "arn:aws-",
        "https://",
        "http://",
    ];
    let mut out = Vec::new();
    for start in STARTS {
        for (at, _) in text.match_indices(start) {
            let rest = &text[at..];
            // `${NAME}` holds none of the characters that end a word.
            let end = rest.find(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '"' | '\'' | '`' | ';' | '|' | '>' | ')' | ',' | '\\' | ']'
                    )
            });
            out.push(&rest[..end.unwrap_or(rest.len())]);
        }
    }
    out
}

fn is_part_of_a_variable(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// A script with each variable that it gives one value, and always the same, replaced by that: `B=code`, then
/// `s3://$B/app`. One that comes from elsewhere, from a command or in two ways stays, and stands for anything.
fn expanded(text: &str) -> String {
    let mut values: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    for (at, _) in text.match_indices('=') {
        // `NAME=value` of a shell, and `$name = "value"` of PowerShell.
        let front = &text[..at];
        let close = front.trim_end_matches(' ');
        let start = close
            .char_indices()
            .rfind(|(_, c)| !is_part_of_a_variable(*c))
            .map_or(0, |(i, c)| i + c.len_utf8());
        let (before, name) = close.split_at(start);
        let power = before.ends_with('$');
        let Some(gives) = gives(before) else {
            continue;
        };
        if name.is_empty()
            || name.starts_with(|c: char| c.is_ascii_digit())
            || !(power || close.len() == at)
        {
            continue;
        }
        let rest = &text[at + 1..];
        let rest = if power {
            rest.trim_start_matches(' ')
        } else {
            rest
        };
        let value = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => rest[1..].split(q).next().unwrap_or_default(),
            _ => {
                let end = |c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | ')');
                rest.split(end).next().unwrap_or_default()
            }
        };
        // What a command prints, or a value made of its own old one, is not known. `$(` stays as it is and names
        // anything, as each `$` does.
        let whole = !value.contains(['`', '\n']);
        let own = [format!("${name}"), format!("${{{name}")];
        let value =
            Some(value).filter(|v| (gives || power) && whole && !own.iter().any(|o| v.contains(o)));
        values
            .entry(name)
            .and_modify(|old| *old = old.filter(|o| Some(*o) == value))
            .or_insert(value);
    }
    // A value may hold a variable, and that another one.
    let mut out = text.to_string();
    for _ in 0..4 {
        if !out.contains('$') || out.len() > 1 << 20 {
            break;
        }
        out = replaced(&out, &values);
    }
    out
}

/// Whether a variable that is named behind `before` is given a value there, a command of its own: `Some(false)` where
/// that depends on something. An option (`-e NAME=value`) and what a command prints give it none.
fn gives(before: &str) -> Option<bool> {
    let bare = before.trim_end_matches(['"', '\'', '$']);
    let line = bare.rsplit('\n').next().unwrap_or(bare).trim();
    let all = bare.trim_end();
    let last = all.split_whitespace().next_back().unwrap_or_default();
    if all.ends_with("&&") || all.ends_with("||") || matches!(last, "then" | "else" | "do") {
        return Some(false);
    }
    let word = line.split_whitespace().next_back().unwrap_or_default();
    let starts = line.is_empty()
        || line.ends_with([';', '&', '|', '(', '{'])
        || matches!(
            word,
            "export" | "declare" | "local" | "readonly" | "-x" | "-r" | "-c" | "ENV" | "ARG"
        )
        || (word.contains('=') && !line.contains(" -"));
    starts.then_some(true)
}

/// `text` with `$NAME` and `${NAME}` as their values.
fn replaced(text: &str, values: &BTreeMap<&str, Option<&str>>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        let (front, tail) = rest.split_at(at);
        out.push_str(front);
        let inner = tail[1..].strip_prefix('{');
        let body = inner.unwrap_or(&tail[1..]);
        let end = body.find(|c: char| !is_part_of_a_variable(c));
        let (name, after) = body.split_at(end.unwrap_or(body.len()));
        let after = match inner {
            Some(_) => after.strip_prefix('}'),
            None => Some(after),
        };
        match (values.get(name).copied().flatten(), after) {
            (Some(value), Some(after)) => {
                out.push_str(value);
                rest = after;
            }
            _ => {
                out.push('$');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The options of `docker run` that take their value as the next word.
const WITH_A_VALUE: [&str; 32] = [
    "-a",
    "-c",
    "-e",
    "-h",
    "-l",
    "-m",
    "-p",
    "-u",
    "-v",
    "-w",
    "--add-host",
    "--cpus",
    "--device",
    "--dns",
    "--entrypoint",
    "--env",
    "--env-file",
    "--gpus",
    "--hostname",
    "--label",
    "--log-driver",
    "--log-opt",
    "--memory",
    "--mount",
    "--name",
    "--net",
    "--network",
    "--publish",
    "--restart",
    "--user",
    "--volume",
    "--platform",
];

/// The images that a script starts or pulls with a command of Docker or one like it: the first word that is no option.
fn started(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    // A command goes on after a backslash at the end of its line.
    let mut words: Vec<Vec<&str>> = vec![Vec::new()];
    let mut goes_on = false;
    for line in text.lines() {
        if !goes_on {
            words.push(Vec::new());
        }
        for part in line.split_inclusive([';', '|', '&']) {
            let ends = part.ends_with([';', '|', '&']);
            let own = part.trim_end_matches([';', '|', '&']).split_whitespace();
            let own = own.map(|w| w.trim_matches(['"', '\'', '`', '(', ')', ',', '[', ']']));
            if let Some(last) = words.last_mut() {
                last.extend(own.filter(|w| !w.is_empty() && *w != "\\"));
            }
            if ends {
                words.push(Vec::new());
            }
        }
        goes_on = line.trim_end().ends_with('\\');
    }
    for command in words {
        let is_docker = |w: &&str| {
            let name = w.rsplit('/').next().unwrap_or(w);
            matches!(name, "docker" | "podman" | "nerdctl" | "finch")
        };
        let Some(at) = command.iter().position(is_docker) else {
            continue;
        };
        let mut rest = command[at + 1..]
            .iter()
            .copied()
            .skip_while(|w| w.starts_with('-') || matches!(*w, "container" | "image"));
        if !matches!(rest.next(), Some("run" | "pull" | "create")) {
            continue;
        }
        while let Some(word) = rest.next() {
            if WITH_A_VALUE.contains(&word) {
                rest.next();
            } else if !word.starts_with('-') {
                out.push(word);
                break;
            }
        }
    }
    out
}

/// Whether `text` has `name` as a word of its own, with no character of a bucket's name beside it.
fn has_word(text: &str, name: &str) -> bool {
    let is_part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    !name.is_empty()
        && text.match_indices(name).any(|(at, _)| {
            let end = &text[at + name.len()..];
            // A name at the end of a sentence has a full stop behind it.
            let end = end.strip_prefix('.').unwrap_or(end);
            !text[..at].ends_with(is_part) && !end.starts_with(is_part)
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Is {
    No,
    Maybe,
    Yes,
}

/// Whether the bucket `r` has this name.
pub(super) fn is_bucket(r: &Resource, key: &str, name: &str) -> Is {
    let by_arn = r.arn().and_then(|a| a.rsplit(':').next());
    let known: Vec<&str> = [r.attrs.text(key), r.id(), by_arn]
        .into_iter()
        .flatten()
        .filter(|n| !n.is_empty() && !n.contains(['*', '?']))
        .collect();
    match known.first() {
        Some(_) if known.contains(&name) => Is::Yes,
        Some(_) => Is::No,
        None => {
            let front = r.attrs.text("bucket_prefix").unwrap_or_default();
            if name.starts_with(front) {
                Is::Maybe
            } else {
                Is::No
            }
        }
    }
}

/// What the components of the state take their code from.
#[derive(Default)]
pub(super) struct Codes {
    /// By the address of each that is given something.
    pub of: Vec<(Address, Code)>,
    /// The tags by which they name the images of each repository.
    pub used: BTreeMap<Address, Tags>,
    /// The buckets that something takes code from by their name.
    pub named: BTreeSet<Address>,
}

/// Whether the state holds something of the cloud that compute may take its code from.
pub(super) fn has_source(ids: &Ids<'_>, google: bool) -> bool {
    let cloud = if google { Cloud::Google } else { Cloud::Aws };
    let buckets = ids.of_type(cloud.buckets().0).iter();
    buckets.copied().any(|r| !r.is_data()) || !images::all(ids, google).is_empty()
}

pub(super) fn of_all(ids: &Ids<'_>, given: &mut [Given<'_>]) -> Codes {
    let mut used: BTreeMap<Address, Tags> = BTreeMap::new();
    let mut out: Vec<(Address, Code)> = given
        .iter_mut()
        .map(|g| {
            let cloud = match g.google {
                true => Cloud::Google,
                false => Cloud::Aws,
            };
            (
                g.of.clone(),
                resolve(ids, cloud, std::mem::take(&mut g.code), &mut used),
            )
        })
        .collect();
    // What runs in a cluster runs on each of its nodes.
    for g in given.iter().filter(|g| NODES.contains(&g.of.tf_type())) {
        let mut more: BTreeSet<Address> = BTreeSet::new();
        for cluster in g.beside.iter().filter(|b| CLUSTERS.contains(&b.tf_type())) {
            let theirs = out.iter().filter(|(a, _)| a == *cluster);
            more.extend(theirs.flat_map(|(_, c)| c.from.keys().cloned()));
        }
        if let Some((_, own)) = out.iter_mut().find(|(a, _)| a == g.of) {
            for source in more {
                own.from.entry(source).or_default();
            }
        }
    }
    let is_bucket = |a: &&Address| BUCKETS.contains(&a.tf_type());
    let sources = out.iter().flat_map(|(_, c)| c.from.keys());
    let named: BTreeSet<Address> = sources.filter(is_bucket).cloned().collect();
    // The rule that replicates a bucket is lost with it.
    out.extend(copies(ids));
    for (bucket, note) in bucket_names::notes(ids, &named) {
        let notes = vec![note];
        let from = BTreeMap::new();
        out.push((bucket, Code { from, notes }));
    }
    Codes {
        of: out,
        used,
        named,
    }
}

/// The buckets into which S3 replicates what is written to another one: "To automatically replicate new and updated
/// objects as they are written to the source bucket, use live replication". The prefix of a rule is read as the whole
/// bucket, as that of a grant is.
fn copies(ids: &Ids<'_>) -> Vec<(Address, Code)> {
    let (tf_type, key) = Cloud::Aws.buckets();
    let of = |t: &str| {
        let all = ids.of_type(t).iter().copied().filter(|r| !r.is_data());
        all.collect::<Vec<&Resource>>()
    };
    let buckets = of(tf_type);
    // The source by its name, and the rules; none of either where the state does not give it.
    type Rules<'r> = Option<Vec<&'r Attrs>>;
    fn rules<'r>(of: &'r Attrs, key: &str) -> Rules<'r> {
        let blocks = of.blocks(key);
        (!blocks.is_empty() && !of.is_partial(key)).then_some(blocks)
    }
    let mut all: Vec<(Option<&str>, Rules<'_>)> = Vec::new();
    for c in of("aws_s3_bucket_replication_configuration") {
        let from = c.attrs.text("bucket").or(c.id());
        all.push((from, rules(&c.attrs, "rule")));
    }
    for b in &buckets {
        // The provider writes there what the resource above says, too.
        for c in b.attrs.blocks("replication_configuration") {
            all.push((b.attrs.text(key).or(b.id()), rules(c, "rules")));
        }
    }
    let matching = |name: Option<&str>| -> Vec<(&Resource, Is)> {
        let one = |b: &&'_ Resource| name.map_or(Is::Maybe, |n| is_bucket(b, key, n));
        let found: Vec<(&Resource, Is)> = buckets.iter().map(|b| (*b, one(b))).collect();
        let best = found.iter().map(|(_, is)| *is).max().unwrap_or(Is::No);
        let kept = found.into_iter();
        kept.filter(|(_, is)| *is != Is::No && *is == best)
            .collect()
    };
    let mut out: BTreeMap<Address, Code> = BTreeMap::new();
    for (from, rules) in all {
        let from_name = from.map(|f| f.rsplit(':').next().unwrap_or(f));
        let sources = matching(from_name);
        // Where a rule copies to, and whether the state proves that it does.
        let to: Vec<(Option<&str>, bool)> = match rules {
            None => vec![(None, false)],
            Some(rules) => rules
                .into_iter()
                .filter(|r| r.text("status") != Some("Disabled"))
                .map(|r| {
                    let to = r.blocks("destination");
                    let to = to.first().and_then(|d| d.text("bucket"));
                    let to = to.map(|b| b.rsplit(':').next().unwrap_or(b));
                    (to, r.text("status") == Some("Enabled"))
                })
                .collect(),
        };
        for (to, enabled) in to {
            for (target, is) in matching(to) {
                let code = out.entry(target.address.clone()).or_default();
                for (source, was) in &sources {
                    if source.address != target.address {
                        let sure = enabled && is == Is::Yes && *was == Is::Yes;
                        *code.from.entry(source.address.clone()).or_default() |= sure;
                    }
                }
                if !sources.iter().any(|(_, was)| *was == Is::Yes) {
                    code.notes.push(format!(
                        "what is written to the bucket {}, outside the state, may be replicated into it, and who may \
                         write there is not read",
                        from_name.unwrap_or("that the state does not name")
                    ));
                }
            }
        }
    }
    for code in out.values_mut() {
        let unsure = code.from.iter().filter(|(_, sure)| !**sure);
        let unsure: Vec<String> = unsure.map(|(a, _)| a.to_string()).collect();
        if !unsure.is_empty() {
            code.notes.push(format!(
                "the state does not settle whether what is written to {} is replicated into it: it is read as being \
                 so; an override of its codeFrom narrows it",
                joined(&unsure, "and")
            ));
        }
        code.notes.sort();
        code.notes.dedup();
    }
    out.into_iter().collect()
}

const BUCKETS: [&str; 2] = [Cloud::Aws.buckets().0, Cloud::Google.buckets().0];
const CLUSTERS: [&str; 2] = ["aws_eks_cluster", "google_container_cluster"];
const NODES: [&str; 2] = ["aws_eks_node_group", "google_container_node_pool"];

struct Finder<'a, 'u> {
    ids: &'a Ids<'a>,
    cloud: Cloud,
    code: Code,
    /// What it may take from any bucket.
    open: BTreeSet<String>,
    /// What it may take from any repository of images.
    open_images: BTreeSet<String>,
    /// The images that come from outside the state.
    outside: BTreeSet<String>,
    used: &'u mut BTreeMap<Address, Tags>,
    notes: BTreeSet<String>,
    /// The sources that only may be the ones, with why.
    assumed: BTreeMap<String, BTreeSet<String>>,
}

/// Finds what the attributes of one component name, a component of `cloud`.
fn resolve<'a>(
    ids: &'a Ids<'a>,
    cloud: Cloud,
    refs: Refs,
    used: &mut BTreeMap<Address, Tags>,
) -> Code {
    let mut f = Finder {
        ids,
        cloud,
        code: Code::default(),
        open: refs.lacks,
        open_images: refs.lacks_images,
        outside: BTreeSet::new(),
        used,
        notes: refs.notes,
        assumed: BTreeMap::new(),
    };
    for r in &refs.list {
        match &r.named {
            Named::Bucket(cloud, text) => {
                let name = text.split('/').next().unwrap_or(text);
                f.bucket(*cloud, name, r);
            }
            Named::Object(text) => f.object(text, r),
            Named::Script(text) => f.script(text, r),
            Named::Image(text) => f.image(text, r.sure, &r.what),
        }
    }
    if refs.any_image {
        for r in images::all(ids, cloud == Cloud::Google) {
            f.add(&r.address, false, "what runs in it");
            f.used.entry(r.address.clone()).or_default().insert(None);
        }
        f.notes.insert(
            "its pods may run images of repositories that the state does not hold: whoever may push there runs code in \
             it, and who may is not read"
                .to_string(),
        );
    }
    f.done()
}

impl<'a> Finder<'a, '_> {
    fn add(&mut self, source: &Address, sure: bool, what: &str) {
        *self.code.from.entry(source.clone()).or_default() |= sure;
        if !sure {
            let why = self.assumed.entry(source.to_string()).or_default();
            why.insert(what.to_string());
        }
    }

    fn all(&self, cloud: Cloud) -> Vec<&'a Resource> {
        let all = self.ids.of_type(cloud.buckets().0).iter().copied();
        all.filter(|r| !r.is_data()).collect()
    }

    fn object(&mut self, text: &str, r: &Ref) {
        match object(text) {
            Some(Object::Bucket { pinned: true, .. }) => {}
            Some(Object::Bucket { cloud, name, .. }) => self.bucket(cloud, name, r),
            Some(Object::AccessPoint(name)) => self.access_point(name, r),
            None if is_made_up(text) => {
                self.open.insert(format!("the name of {}", r.what));
            }
            None => {
                self.notes.insert(format!(
                    "{} is {}, outside the state: whoever may change that runs code in it, and who may is not read",
                    r.what,
                    shown(text)
                ));
            }
        }
    }

    fn bucket(&mut self, cloud: Cloud, name: &str, r: &Ref) {
        if is_made_up(name) {
            self.open.insert(format!("the bucket of {}", r.what));
            return;
        }
        if cloud == Cloud::Aws && ALIASES.iter().any(|a| name.ends_with(a)) {
            return self.access_point(name, r);
        }
        let key = cloud.buckets().1;
        let all = self.all(cloud).into_iter();
        let found: Vec<(&Resource, Is)> = all
            .map(|b| (b, is_bucket(b, key, name)))
            .filter(|(_, is)| *is != Is::No)
            .collect();
        let sure = found.iter().any(|(_, is)| *is == Is::Yes);
        for (b, is) in &found {
            // One of the state has the name, so none whose name the state does not give has it too.
            if *is == Is::Yes || !sure {
                self.add(&b.address, *is == Is::Yes && r.sure, &r.what);
            }
        }
        if !sure {
            let rest = match found.is_empty() {
                true => "which is not in the state",
                false => "which may be one that the state does not hold",
            };
            self.notes.insert(format!(
                "{} is in the bucket {name}, {rest}: whoever may write that runs code in it, and who may is not read",
                r.what
            ));
        }
    }

    fn access_point(&mut self, name: &str, r: &Ref) {
        let points = self.ids.of_type("aws_s3_access_point").iter().copied();
        let is = |p: &&Resource| {
            let host = p.attrs.text("account_id").zip(p.attrs.text("name"));
            let host = host.map(|(account, own)| format!("{own}-{account}"));
            let arn = p.arn().is_some_and(|a| {
                let rest = name.strip_prefix(a);
                rest.is_some_and(|x| x.is_empty() || x.starts_with('/'))
            });
            arn || p.attrs.text("alias") == Some(name) || host.as_deref() == Some(name)
        };
        let on = points.filter(is).find_map(|p| p.attrs.text("bucket"));
        match on.map(|b| b.rsplit(':').next().unwrap_or(b)) {
            Some(bucket) => self.bucket(Cloud::Aws, bucket, r),
            None => {
                self.open.insert(format!(
                    "the bucket behind the access point {name} of {}",
                    r.what
                ));
            }
        }
    }

    fn image(&mut self, text: &str, sure: bool, what: &str) {
        let found = images::find(self.ids, text);
        for (r, tag, proven) in found.list {
            self.add(&r.address, sure && proven, what);
            self.used.entry(r.address.clone()).or_default().insert(tag);
        }
        self.outside.extend(found.outside);
        if found.unknown {
            self.open_images.insert(format!("the image of {what}"));
        }
    }

    fn script(&mut self, text: &str, r: &Ref) {
        let text = &expanded(text);
        let named = images::in_text(text);
        for image in started(text) {
            if !named.contains(&image) {
                self.image(image, false, &r.what);
            }
        }
        for image in named {
            // Its tag may stand beside it.
            let bare = !image
                .rsplit('/')
                .next()
                .unwrap_or(image)
                .contains([':', '@']);
            let image = if bare {
                format!("{image}:$TAG")
            } else {
                image.to_string()
            };
            self.image(&image, false, &r.what);
        }
        for cloud in [Cloud::Aws, Cloud::Google] {
            let key = cloud.buckets().1;
            for b in self.all(cloud) {
                let name = b.attrs.text(key).or(b.id());
                if name.is_some_and(|n| has_word(text, n)) {
                    self.add(&b.address, false, &r.what);
                }
            }
        }
        for word in objects_in(text) {
            match object(word) {
                Some(Object::Bucket { name, .. }) if is_made_up(name) => {
                    self.open
                        .insert(format!("the bucket that {} names", r.what));
                }
                Some(Object::Bucket { cloud, name, .. }) => {
                    let named = Ref {
                        what: format!("an object that {} names", r.what),
                        sure: false,
                        named: Named::Bucket(cloud, name.to_string()),
                    };
                    let key = cloud.buckets().1;
                    let known = self.all(cloud);
                    if !known.iter().any(|b| is_bucket(b, key, name) == Is::Yes) {
                        self.bucket(cloud, name, &named);
                    }
                }
                Some(Object::AccessPoint(name)) => self.access_point(name, r),
                None => {}
            }
        }
    }

    /// Takes each bucket and each repository of the state as a source where the state does not give which one is.
    fn any_of_the_state(&mut self) {
        let buckets = self.all(self.cloud);
        let repositories = images::all(self.ids, self.cloud == Cloud::Google);
        for r in repositories.iter().filter(|_| !self.open_images.is_empty()) {
            self.code.from.entry(r.address.clone()).or_default();
            self.used.entry(r.address.clone()).or_default().insert(None);
        }
        for b in buckets.iter().filter(|_| !self.open.is_empty()) {
            self.code.from.entry(b.address.clone()).or_default();
        }
        let both = self.open.intersection(&self.open_images).cloned().collect();
        let objects = self.open.difference(&self.open_images).cloned().collect();
        let images = self.open_images.difference(&self.open).cloned().collect();
        for (open, of_buckets, of_images) in [
            (both, true, true),
            (objects, true, false),
            (images, false, true),
        ] {
            let open: Vec<String> = open;
            if open.is_empty() {
                continue;
            }
            let mut from = Vec::new();
            if of_buckets && !buckets.is_empty() {
                from.push("each bucket".to_string());
            }
            if of_images && !repositories.is_empty() {
                from.push("each repository of images".to_string());
            }
            let what = joined(&open, "and");
            self.notes.insert(match from.is_empty() {
                true => format!("the state does not give {what}: who may change its code there is not read"),
                false => format!(
                    "the state does not give {what}: it is read as taking code from {} of the state; an override of \
                     its codeFrom narrows it",
                    joined(&from, "and")
                ),
            });
        }
    }

    fn done(mut self) -> Code {
        self.any_of_the_state();
        // Google keeps the base images of Cloud Run (Cloud Run, Configure automatic base image updates).
        let of_google = |p: &String| p.starts_with("projects/serverless-runtimes/");
        let outside: Vec<String> = self
            .outside
            .iter()
            .filter(|p| !of_google(p))
            .cloned()
            .collect();
        if !outside.is_empty() {
            self.notes.insert(format!(
                "it runs images from outside the state, of {}: whoever may push there runs code in it, and who may \
                 is not read",
                joined(&outside, "and")
            ));
        }
        let unsure = |a: &String| {
            !self
                .code
                .from
                .get(&Address::new(a))
                .copied()
                .unwrap_or_default()
        };
        let mut by_why: BTreeMap<Vec<String>, Vec<String>> = BTreeMap::new();
        for (source, why) in self.assumed.iter().filter(|(a, _)| unsure(a)) {
            let why: Vec<String> = why.iter().cloned().collect();
            by_why.entry(why).or_default().push(source.clone());
        }
        for (why, sources) in by_why {
            self.notes.insert(format!(
                "{} may take code from {}: it is read as doing so; an override of its codeFrom narrows it",
                joined(&why, "and"),
                joined(&sources, "and")
            ));
        }
        self.code.notes = self.notes.into_iter().collect();
        self.code
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_object_is_found_in_each_form_of_the_pages() {
        let s3 = |text: &str| object(text) == Some(s3("my-code", false));
        for text in [
            "arn:aws:s3:::my-code",
            "arn:aws-cn:s3:::my-code/a/b.zip",
            "s3://my-code/a/b.py",
            "S3://my-code",
            "s3a://my-code/x",
            "https://my-code.s3.amazonaws.com/x",
            "https://my-code.s3.eu-west-1.amazonaws.com/x?a=b",
            "https://my-code.s3-eu-west-1.amazonaws.com/x",
            "https://my-code.s3.dualstack.eu-west-1.amazonaws.com/x",
            "https://my-code.s3-fips.us-east-1.amazonaws.com/x",
            "https://my-code.s3-accelerate.amazonaws.com/x",
            "https://my-code.s3.cn-north-1.amazonaws.com.cn/x",
            "https://s3.eu-west-1.amazonaws.com/my-code/x",
            "https://s3-eu-west-1.amazonaws.com/my-code/x",
            "https://s3.amazonaws.com/my-code/x",
            "http://S3.amazonaws.com/my-code",
        ] {
            assert!(s3(text), "{text}: {:?}", object(text));
        }
        for text in [
            "gs://my-code/dags",
            "gs://my-code",
            "https://storage.googleapis.com/my-code/x",
            "https://my-code.storage.googleapis.com/x",
            "https://storage.cloud.google.com/my-code/x",
            "https://storage.googleapis.com/storage/v1/b/my-code/o/x",
            "https://www.googleapis.com/storage/v1/b/my-code/o/x",
            "https://storage.googleapis.com/download/storage/v1/b/my-code/o/x?alt=media",
        ] {
            assert_eq!(object(text), Some(gcs("my-code", false)), "{text}");
        }
        assert_eq!(
            object("https://a.b.s3.amazonaws.com/x"),
            Some(super::s3("a.b", false))
        );
        for text in [
            "https://example.org/my-code",
            "my-code/x",
            "arn:aws:ssm:::document/x",
        ] {
            assert_eq!(object(text), None, "{text}");
        }
    }

    #[test]
    fn a_version_of_an_object_is_pinned_and_an_access_point_is_none() {
        assert_eq!(object("gs://c/x#1700000000000000"), Some(gcs("c", true)));
        assert_eq!(object("gs://c/x#frag"), Some(gcs("c", false)));
        assert_eq!(
            object("https://c.s3.amazonaws.com/x?versionId=v1"),
            Some(s3("c", true))
        );
        for (text, name) in [
            ("s3://team-abc123-s3alias/x", "team-abc123-s3alias"),
            (
                "https://team-111122223333.s3-accesspoint.eu-west-1.amazonaws.com/x",
                "team-111122223333",
            ),
            (
                "arn:aws:s3:eu-west-1:111122223333:accesspoint/team/object/x",
                "arn:aws:s3:eu-west-1:111122223333:accesspoint/team/object/x",
            ),
        ] {
            assert_eq!(object(text), Some(Object::AccessPoint(name)), "{text}");
        }
    }

    #[test]
    fn a_note_shows_no_login_and_no_signature() {
        for (text, want) in [
            (
                "https://u:hunter2@git.example/o/r.git",
                "https://git.example/o/r.git",
            ),
            ("https://token@git.example", "https://git.example"),
            (
                "https://x.example/a?X-Amz-Signature=hunter2",
                "https://x.example/a",
            ),
            ("ssm:/a/b", "ssm:/a/b"),
        ] {
            assert_eq!(shown(text), want);
        }
    }

    #[test]
    fn a_name_is_a_word_of_a_script() {
        assert!(has_word("aws s3 cp s3://my-code/x .", "my-code"));
        assert!(has_word("BUCKET=my-code", "my-code"));
        assert!(has_word("it is in my-code.", "my-code"));
        assert!(!has_word("s3://my-code-2/x", "my-code"));
        assert!(!has_word("s3://my-code.old/x", "my-code"));
        assert_eq!(
            objects_in("curl \"https://x/y\" && aws s3 cp s3://b/k ."),
            ["s3://b/k", "https://x/y"]
        );
    }
}
