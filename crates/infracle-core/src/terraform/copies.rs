//! What a service copies from one bucket into another (docs/compute-roles.md, Implemented (P51h)): the replication of
//! S3, the tasks of DataSync and the jobs of Storage Transfer Service. Whoever writes the source writes what the
//! destination holds, so the destination takes its code from it. Each is read as one [`Copying`]; the prefix of a
//! rule, a filter and a folder are read as the whole bucket, as that of a grant is.

use super::build::Ids;
use super::code::{self, is_bucket, Cloud, Code, Is, Object};
use super::iam_names::joined;
use super::state::{Address, Attrs, Resource};
use std::collections::{BTreeMap, BTreeSet};

/// Where something is copied from, or to.
#[derive(Clone)]
enum End {
    Bucket(Cloud, String),
    /// The state does not give it: any bucket of the cloud.
    Any(Cloud),
    /// No bucket, in the words of a note.
    Outside(String),
}

struct Copying {
    from: End,
    to: End,
    /// Whether the state says that it does copy.
    on: bool,
    /// The task or the job; none for a rule of the source bucket, which is lost with it.
    by: Option<Address>,
}

/// The copies of a state, by the buckets of it that they may be between.
#[derive(Default)]
pub(super) struct Copies {
    pub code: Vec<(Address, Code)>,
    /// `(source, destination, whether the source is found by its name)`.
    edges: Vec<(Address, Address, bool)>,
}

impl Copies {
    /// Adds to `named`, the buckets that something takes code from by their name, those that are copied into one of
    /// them, however far. A bucket whose own rule copies it passes on what it is given, and its name nothing.
    pub(super) fn name(&self, named: &mut BTreeSet<Address>) {
        let mut feeds = named.clone();
        loop {
            let size = (feeds.len(), named.len());
            for (from, to, by_name) in &self.edges {
                if feeds.contains(to) {
                    feeds.insert(from.clone());
                    if *by_name {
                        named.insert(from.clone());
                    }
                }
            }
            if size == (feeds.len(), named.len()) {
                return;
            }
        }
    }
}

fn of<'a>(ids: &Ids<'a>, tf_type: &str) -> impl Iterator<Item = &'a Resource> {
    let all = ids.of_type(tf_type).to_vec();
    all.into_iter().filter(|r| !r.is_data())
}

pub(super) fn read(ids: &Ids<'_>) -> Copies {
    let mut all = replications(ids);
    all.extend(tasks(ids));
    all.extend(jobs(ids));
    resolve(ids, &all)
}

/// The buckets that an end may be, those of the state that fit best.
fn matching<'a>(ids: &Ids<'a>, end: &End) -> Vec<(&'a Resource, Is)> {
    let (cloud, name) = match end {
        End::Bucket(cloud, name) => (*cloud, Some(name.as_str())),
        End::Any(cloud) => (*cloud, None),
        End::Outside(_) => return Vec::new(),
    };
    let (tf_type, key) = cloud.buckets();
    let one = |b: &Resource| name.map_or(Is::Maybe, |n| is_bucket(b, key, n));
    let found: Vec<(&Resource, Is)> = of(ids, tf_type).map(|b| (b, one(b))).collect();
    let best = found.iter().map(|(_, is)| *is).max().unwrap_or(Is::No);
    let kept = found.into_iter();
    kept.filter(|(_, is)| *is != Is::No && *is == best)
        .collect()
}

fn resolve(ids: &Ids<'_>, all: &[Copying]) -> Copies {
    let mut out = Copies::default();
    let mut codes: BTreeMap<Address, Code> = BTreeMap::new();
    // The sources that are not proved, by a rule of the bucket alone or not.
    let mut assumed: BTreeMap<Address, bool> = BTreeMap::new();
    for c in all {
        let sources = matching(ids, &c.from);
        let word = if c.by.is_some() {
            "copied"
        } else {
            "replicated"
        };
        for (target, is) in matching(ids, &c.to) {
            let code = codes.entry(target.address.clone()).or_default();
            for (source, was) in &sources {
                if source.address == target.address {
                    continue;
                }
                let sure = c.on && is == Is::Yes && *was == Is::Yes;
                *code.from.entry(source.address.clone()).or_default() |= sure;
                if !sure {
                    *assumed.entry(target.address.clone()).or_default() |= c.by.is_some();
                }
                let (from, to) = (source.address.clone(), target.address.clone());
                out.edges.push((from, to, c.by.is_some()));
            }
            if !sources.iter().any(|(_, was)| *was == Is::Yes) {
                let from = match &c.from {
                    End::Bucket(_, name) => format!("the bucket {name}"),
                    End::Any(_) => "the bucket that the state does not name".to_string(),
                    End::Outside(what) => what.clone(),
                };
                code.notes.push(format!(
                    "what is written to {from}, outside the state, may be {word} into it, and who may write there is \
                     not read"
                ));
            }
            if let Some(by) = &c.by {
                code.notes.push(format!(
                    "{by} copies into it: who may change that, or make another one with the same access, writes it \
                     too, which is not read"
                ));
            }
        }
    }
    for (address, code) in &mut codes {
        let unsure = code.from.iter().filter(|(_, sure)| !**sure);
        let unsure: Vec<String> = unsure.map(|(a, _)| a.to_string()).collect();
        if !unsure.is_empty() {
            let by_service = assumed.get(address).copied().unwrap_or_default();
            code.notes.push(format!(
                "the state does not settle whether what is written to {} is {} into it: it is read as being so; an \
                 override of its codeFrom narrows it",
                joined(&unsure, "and"),
                if by_service { "copied" } else { "replicated" }
            ));
        }
        code.notes.sort();
        code.notes.dedup();
    }
    out.code = codes.into_iter().collect();
    out
}

/// The bucket that an ARN or a URL of S3 or of Cloud Storage names; `None` for something else.
fn bucket_of(ids: &Ids<'_>, text: &str) -> Option<End> {
    Some(match code::object(text)? {
        Object::Bucket { cloud, name, .. } => End::Bucket(cloud, name.to_string()),
        Object::AccessPoint(name) => match code::behind_access_point(ids, name) {
            Some(bucket) => End::Bucket(Cloud::Aws, bucket.to_string()),
            None => End::Any(Cloud::Aws),
        },
    })
}

/// A bucket of a service with the interface of S3, which may be S3 or Cloud Storage.
fn compatible(ids: &Ids<'_>, host: Option<&str>, bucket: Option<&str>) -> End {
    let (Some(host), Some(bucket)) = (host, bucket) else {
        return End::Any(Cloud::Aws);
    };
    let bare = host.split_once("://").map_or(host, |(_, h)| h);
    let bare = bare.trim_end_matches('/');
    bucket_of(ids, &format!("https://{bare}/{bucket}/x"))
        .unwrap_or_else(|| End::Outside(format!("the bucket {bucket} of {}", code::shown(bare))))
}

// ---- S3 -------------------------------------------------------------------------------------------------------

/// "To automatically replicate new and updated objects as they are written to the source bucket, use live
/// replication".
fn replications(ids: &Ids<'_>) -> Vec<Copying> {
    let (tf_type, key) = Cloud::Aws.buckets();
    // The source by its name, and the rules; none of either where the state does not give it.
    type Rules<'r> = Option<Vec<&'r Attrs>>;
    fn rules<'r>(of: &'r Attrs, key: &str) -> Rules<'r> {
        let blocks = of.blocks(key);
        (!blocks.is_empty() && !of.is_partial(key)).then_some(blocks)
    }
    let mut all: Vec<(Option<&str>, Rules<'_>)> = Vec::new();
    for c in of(ids, "aws_s3_bucket_replication_configuration") {
        all.push((c.attrs.text("bucket").or(c.id()), rules(&c.attrs, "rule")));
    }
    for b in of(ids, tf_type) {
        // The provider writes there what the resource above says, too.
        for c in b.attrs.blocks("replication_configuration") {
            all.push((b.attrs.text(key).or(b.id()), rules(c, "rules")));
        }
    }
    let end = |text: Option<&str>| match text {
        Some(t) => End::Bucket(Cloud::Aws, t.rsplit(':').next().unwrap_or(t).to_string()),
        None => End::Any(Cloud::Aws),
    };
    let mut out = Vec::new();
    for (from, rules) in all {
        let mut add = |to: End, on: bool| {
            let (from, by) = (end(from), None);
            out.push(Copying { from, to, on, by });
        };
        let Some(rules) = rules else {
            add(End::Any(Cloud::Aws), false);
            continue;
        };
        for r in rules {
            let to = r.blocks("destination");
            let to = to.first().and_then(|d| d.text("bucket"));
            match r.text("status") {
                Some("Disabled") => {}
                status => add(end(to), status == Some("Enabled")),
            }
        }
    }
    out
}

// ---- DataSync --------------------------------------------------------------------------------------------------

/// The tasks of DataSync. Its schedule does not matter, since somebody starts a task without one. By default it
/// "modifies data in the destination location when source data (including metadata) has changed"; with `NEVER` it
/// "doesn't overwrite data in the destination location" (DataSync, Options), and what it does with a new object no
/// page says.
fn tasks(ids: &Ids<'_>) -> Vec<Copying> {
    let one = |t: &Resource| {
        let end = |key: &str| location(ids, t.attrs.text(key));
        let options = t.attrs.blocks("options");
        let never = |o: &&Attrs| o.text("overwrite_mode") == Some("NEVER");
        Copying {
            from: end("source_location_arn"),
            to: end("destination_location_arn"),
            on: !options.iter().any(never),
            by: Some(t.address.clone()),
        }
    };
    of(ids, "aws_datasync_task").map(one).collect()
}

fn location(ids: &Ids<'_>, arn: Option<&str>) -> End {
    let is_it = |r: &&Resource| r.tf_type.starts_with("aws_datasync_location_") && r.arn() == arn;
    let found = arn.and_then(|_| ids.resources().iter().find(is_it));
    let Some(r) = found else {
        return End::Any(Cloud::Aws);
    };
    match r.tf_type.as_str() {
        "aws_datasync_location_s3" => match r.attrs.text("s3_bucket_arn") {
            Some(arn) => bucket_of(ids, arn).unwrap_or_else(|| End::Outside(arn.to_string())),
            None => End::Any(Cloud::Aws),
        },
        "aws_datasync_location_object_storage" => compatible(
            ids,
            r.attrs.text("server_hostname"),
            r.attrs.text("bucket_name"),
        ),
        _ => End::Outside(format!("the place of {}", r.address)),
    }
}

// ---- Storage Transfer Service ------------------------------------------------------------------------------------

/// The jobs of Storage Transfer Service, which overwrite what differs from the source unless they are told not to. One
/// that is disabled or deleted does not run.
fn jobs(ids: &Ids<'_>) -> Vec<Copying> {
    let mut out = Vec::new();
    for j in of(ids, "google_storage_transfer_job") {
        let status = j.attrs.text("status");
        if matches!(status, Some("DISABLED" | "DELETED")) {
            continue;
        }
        let specs = ["transfer_spec", "replication_spec"];
        let specs: Vec<&Attrs> = specs.iter().flat_map(|k| j.attrs.blocks(k)).collect();
        let mut add = |from: End, to: End, on: bool| {
            let by = Some(j.address.clone());
            out.push(Copying { from, to, on, by });
        };
        if specs.is_empty() {
            add(End::Any(Cloud::Google), End::Any(Cloud::Google), false);
        }
        for spec in specs {
            let Some(to) = sink(spec) else {
                continue;
            };
            let options = spec.blocks("transfer_options");
            let never = |o: &&Attrs| o.text("overwrite_when") == Some("NEVER");
            let on = status == Some("ENABLED") && !options.iter().any(never);
            for from in sources(ids, spec) {
                add(from, to.clone(), on);
            }
        }
    }
    out
}

fn named(cloud: Cloud, name: Option<&str>) -> End {
    name.map_or(End::Any(cloud), |n| End::Bucket(cloud, n.to_string()))
}

/// Where a job writes; `None` where that is no bucket.
fn sink(spec: &Attrs) -> Option<End> {
    let to = spec.blocks("gcs_data_sink");
    if to.is_empty() && spec.is_set("posix_data_sink") {
        return None;
    }
    let name = to.first().and_then(|s| s.text("bucket_name"));
    Some(named(Cloud::Google, name))
}

fn sources(ids: &Ids<'_>, spec: &Attrs) -> Vec<End> {
    let mut out = Vec::new();
    let name = |s: &'_ Attrs| s.text("bucket_name").map(str::to_string);
    for s in spec.blocks("gcs_data_source") {
        out.push(named(Cloud::Google, name(s).as_deref()));
    }
    for s in spec.blocks("aws_s3_data_source") {
        out.push(named(Cloud::Aws, name(s).as_deref()));
    }
    for s in spec.blocks("aws_s3_compatible_data_source") {
        out.push(compatible(ids, s.text("endpoint"), name(s).as_deref()));
    }
    for s in spec.blocks("http_data_source") {
        // Whoever writes the list names the files, and whoever writes one of those gives what is in it.
        let list = s.text("list_url");
        out.extend(list.and_then(|l| bucket_of(ids, l)));
        out.push(End::Outside(match list {
            Some(l) => format!("the files that the list {} names", code::shown(l)),
            None => "the files of its list".to_string(),
        }));
    }
    for key in [
        "azure_blob_storage_data_source",
        "posix_data_source",
        "hdfs_data_source",
    ] {
        if spec.is_set(key) {
            out.push(End::Outside(format!("its {key}")));
        }
    }
    if out.is_empty() {
        out.push(End::Any(Cloud::Google));
    }
    out
}
