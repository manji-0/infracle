//! The repositories of images (docs/compute-roles.md, Decision 7 and Implemented (P51g)): which repository of the state
//! an image is in, and what puts another image behind the tag that names it. A digest names its content, so nobody
//! replaces an image that is named by one. A tag names what was pushed last, or, in a repository whose tags are
//! immutable, what was pushed until somebody deletes it.

use super::build::Ids;
use super::compute_aws::{way_with, Ways};
use super::gcp_names::{self, Name, Same, Thing};
use super::iam_actions::Target;
use super::state::{Address, Attr, Attrs, Resource};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const ECR: &str = "aws_ecr_repository";
pub(super) const ECR_PUBLIC: &str = "aws_ecrpublic_repository";
pub(super) const DOCKER: &str = "google_artifact_registry_repository";
const REPLICATION: &str = "aws_ecr_replication_configuration";
const CACHE: &str = "aws_ecr_pull_through_cache_rule";
const LIFECYCLE: &str = "aws_ecr_lifecycle_policy";

/// The tags by which the compute of the state names images of a repository; `None` for one that the state does not
/// give.
pub(super) type Tags = BTreeSet<Option<String>>;

/// A reference to an image by a tag. The parts that something fills in are `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Image {
    at: At,
    tag: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum At {
    Ecr {
        registry: Option<String>,
        region: Option<String>,
        name: String,
    },
    /// `public.ecr.aws/ALIAS/NAME`.
    Public(String),
    /// A repository of Artifact Registry by its full name.
    Google(String),
    /// Any other registry, by the reference without its tag.
    Outside(String),
}

/// What a reference says.
#[derive(Debug, PartialEq, Eq)]
enum Read {
    /// "Digest … always pulls the same image": no push changes what it names.
    Pinned,
    Tagged(Image),
    /// The state does not give which repository it is in.
    Unknown,
}

fn is_made_up(text: &str) -> bool {
    text.is_empty() || text.contains(['$', '{', '}', '<', '>', '*', '%', '(', ' '])
}

fn given(text: &str) -> Option<String> {
    (!is_made_up(text)).then(|| text.to_string())
}

/// The location of the repository that hosts a name of Container Registry (Artifact Registry, gcr.io repositories):
/// "All gcr.io URLs are hosted on Artifact Registry".
fn location_of_gcr(host: &str) -> Option<&'static str> {
    match host {
        "gcr.io" | "us.gcr.io" => Some("us"),
        "eu.gcr.io" => Some("europe"),
        "asia.gcr.io" => Some("asia"),
        _ => None,
    }
}

/// The registry and the Region of a host of ECR: `ID.dkr.ecr.REGION.amazonaws.com`, and the dual-stack
/// `ID.dkr-ecr.REGION.on.aws`.
fn ecr_host(host: &str) -> Option<(&str, &str)> {
    let marks = [".dkr.ecr.", ".dkr.ecr-fips.", ".dkr-ecr.", ".dkr-ecr-fips."];
    let (registry, rest) = marks.iter().find_map(|m| host.split_once(m))?;
    let ends = [".amazonaws.com.cn", ".amazonaws.com", ".on.aws"];
    let region = ends.iter().find_map(|e| rest.strip_suffix(e))?;
    Some((registry, region))
}

/// Reads a reference: `[HOST/]PATH[:TAG][@DIGEST]`. One without a tag is the tag `latest`.
fn read(text: &str) -> Read {
    let text = text.trim();
    let text = text.split_once("://").map_or(text, |(_, rest)| rest);
    let (bare, digest) = text
        .split_once('@')
        .map_or((text, None), |(b, d)| (b, Some(d)));
    if let Some(d) = digest {
        // An empty one or one that a run fills in may be any.
        let hex = d.split_once(':').map_or("", |(_, hex)| hex);
        if hex.is_empty() || is_made_up(hex) {
            return Read::Unknown;
        }
        return Read::Pinned;
    }
    let (front, last) = bare.rsplit_once('/').map_or(("", bare), |(f, l)| (f, l));
    let (last, tag) = last
        .split_once(':')
        .map_or((last, "latest"), |(l, t)| (l, t));
    let path = match front {
        "" => last.to_string(),
        f => format!("{f}/{last}"),
    };
    let (host, name) = match path.split_once('/') {
        Some((h, n)) if h.contains(['.', ':', '$', '{']) || h == "localhost" => (h, n),
        _ => ("", path.as_str()),
    };
    let tagged = |at: At| {
        Read::Tagged(Image {
            at,
            tag: given(tag),
        })
    };
    let lower = host.to_ascii_lowercase();
    if let Some((registry, region)) = ecr_host(&lower) {
        return match given(name) {
            Some(name) => tagged(At::Ecr {
                registry: given(registry),
                region: given(region),
                name,
            }),
            None => Read::Unknown,
        };
    }
    // "aws/codebuild/standard:7.0": an image that CodeBuild keeps.
    if path.starts_with("aws/codebuild/") {
        return Read::Pinned;
    }
    if is_made_up(&path) {
        return Read::Unknown;
    }
    if lower == "public.ecr.aws" {
        return tagged(At::Public(name.to_string()));
    }
    let google = |location: &str, project: &str, repository: &str| {
        let full = format!("projects/{project}/locations/{location}/repositories/{repository}");
        tagged(At::Google(full))
    };
    // A project of a domain is `example.com/NAME` in a reference and `example.com:NAME` elsewhere.
    let mut segments = name.split('/');
    let mut project = segments.next().unwrap_or_default().to_string();
    if project.contains('.') {
        project = format!("{project}:{}", segments.next().unwrap_or_default());
    }
    if let Some(location) = location_of_gcr(&lower) {
        return google(location, &project, &lower);
    }
    if let Some(location) = lower.strip_suffix("-docker.pkg.dev") {
        return match segments.next() {
            Some(repository) => google(location, &project, repository),
            None => Read::Unknown,
        };
    }
    if lower.ends_with("pkg.dev") {
        return Read::Unknown;
    }
    tagged(At::Outside(path))
}

/// The images that a script or a template names in a registry of one of the two clouds, each up to the end of its
/// word. The names without a host are words like any other.
pub(super) fn in_text(text: &str) -> Vec<&str> {
    let ends = |c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | ';' | '|' | '>' | '<' | ')' | '(' | ',' | '\\' | ']' | '[' | '='
            )
    };
    let marks = [
        ".dkr.ecr",
        ".dkr-ecr",
        "-docker.pkg.dev/",
        "gcr.io/",
        "public.ecr.aws/",
    ];
    let mut out: Vec<&str> = Vec::new();
    for mark in marks {
        for (at, _) in text.match_indices(mark) {
            let start = text[..at].rfind(ends).map_or(0, |i| {
                i + text[i..].chars().next().map_or(1, char::len_utf8)
            });
            let end = text[at..].find(ends).map_or(text.len(), |e| at + e);
            let word = text[start..end].trim_end_matches(['.', ':']);
            if word.contains('/') && !out.contains(&word) {
                out.push(word);
            }
        }
    }
    out
}

/// What a reference may be, of the repositories of the state.
#[derive(Default)]
pub(super) struct Found<'a> {
    /// The repositories whose writers put an image behind it, with the tag, and whether the state proves it.
    pub list: Vec<(&'a Resource, Option<String>, bool)>,
    /// The places outside the state that it comes from.
    pub outside: BTreeSet<String>,
    /// The state does not give the repository.
    pub unknown: bool,
}

/// Finds the image `text`, which a component of the state runs.
pub(super) fn find<'a>(ids: &Ids<'a>, text: &str) -> Found<'a> {
    let mut out = Found::default();
    match read(text) {
        Read::Pinned => {}
        Read::Unknown => out.unknown = true,
        Read::Tagged(image) => out.follow(ids, &image, true, 0),
    }
    out
}

/// More steps than this from a repository to the one its images come from the state only has in a circle.
const FAR: usize = 8;

impl<'a> Found<'a> {
    fn add(&mut self, r: &'a Resource, tag: &Option<String>, sure: bool) -> bool {
        let old = self
            .list
            .iter_mut()
            .find(|(x, t, _)| x.address == r.address && t == tag);
        match old {
            Some((_, _, was)) if *was || !sure => false,
            Some((_, _, was)) => {
                *was = true;
                true
            }
            None => {
                self.list.push((r, tag.clone(), sure));
                true
            }
        }
    }

    fn follow(&mut self, ids: &Ids<'a>, image: &Image, sure: bool, far: usize) {
        if far > FAR {
            return;
        }
        match &image.at {
            At::Outside(path) => {
                self.outside.insert(path.clone());
            }
            At::Public(name) => self.public(ids, image, name, sure),
            At::Ecr {
                registry,
                region,
                name,
            } => {
                let place = (registry.as_deref(), region.as_deref());
                self.private(ids, image, place, name, sure, far);
            }
            At::Google(full) => self.google(ids, image, full, sure, far),
        }
    }

    fn public(&mut self, ids: &Ids<'a>, image: &Image, name: &str, sure: bool) {
        let mut some = Same::No;
        for r in of(ids, ECR_PUBLIC) {
            let uri = r.attrs.text("repository_uri").filter(|u| !u.is_empty());
            let is = match uri {
                Some(u) => u.trim_start_matches("public.ecr.aws/") == name,
                // The alias is not in the state, and the name is.
                None => r
                    .attrs
                    .text("repository_name")
                    .is_none_or(|n| name.split_once('/').is_some_and(|(_, own)| own == n)),
            };
            if is {
                self.add(r, &image.tag, sure && uri.is_some());
                some = some.max(if uri.is_some() {
                    Same::Yes
                } else {
                    Same::Maybe
                });
            }
        }
        if some != Same::Yes {
            self.outside.insert(format!("public.ecr.aws/{name}"));
        }
    }

    fn private(
        &mut self,
        ids: &Ids<'a>,
        image: &Image,
        (registry, region): (Option<&str>, Option<&str>),
        name: &str,
        sure: bool,
        far: usize,
    ) {
        let asked = Private {
            registry,
            region,
            name: Some(name),
        };
        let all = of(ids, ECR).map(|r| (r, asked.is(&Private::of(r))));
        let mut all: Vec<(&'a Resource, Same)> = all.filter(|(_, s)| *s != Same::No).collect();
        let held = all.iter().any(|(_, s)| *s == Same::Yes);
        if held {
            all.retain(|(_, s)| *s == Same::Yes);
        }
        for (r, same) in &all {
            self.add(r, &image.tag, sure && *same == Same::Yes);
        }
        if !held {
            let host = format!(
                "{}.dkr.ecr.{}.amazonaws.com/{name}",
                registry.unwrap_or("?"),
                region.unwrap_or("?")
            );
            self.outside.insert(host);
        }
        // "Turning on image tag immutability for repositories using a pull through cache rule will prevent Amazon ECR
        // from updating images using the same tag", and an image that is replicated onto a tag that is taken "won't
        // contain the duplicated tag".
        let fixed = held
            && all
                .iter()
                .all(|(r, _)| !is_mutable(ids, r, image.tag.as_deref()));
        if !fixed {
            self.cached(ids, image, &asked, sure, far);
        }
        self.replicated(ids, image, &asked, sure && !fixed);
    }

    /// "Amazon ECR checks the upstream registry for a new version of the image with that specific tag and attempts to
    /// update the image in your private registry at least once every 24 hours" (Sync an upstream registry).
    fn cached(
        &mut self,
        ids: &Ids<'a>,
        image: &Image,
        asked: &Private<'_>,
        sure: bool,
        far: usize,
    ) {
        let name = asked.name.unwrap_or_default();
        for rule in of(ids, CACHE) {
            let own = Private {
                name: None,
                ..Private::of(rule)
            };
            let near = asked.near(&own);
            let prefix = rule.attrs.text("ecr_repository_prefix");
            if near == Same::No {
                continue;
            }
            // A prefix that the state does not give may be any that the name starts with, or "ROOT".
            let any = name
                .match_indices('/')
                .map(|(at, _)| &name[at + 1..])
                .chain([name]);
            let rests: Vec<&str> = match prefix {
                Some("ROOT") => vec![name],
                Some(p) => {
                    let rest = name.strip_prefix(p).and_then(|r| r.strip_prefix('/'));
                    rest.into_iter().collect()
                }
                None => any.collect(),
            };
            if rests.is_empty() {
                continue;
            }
            let Some(host) = rule
                .attrs
                .text("upstream_registry_url")
                .filter(|u| !u.is_empty())
            else {
                self.unknown = true;
                continue;
            };
            let front = rule.attrs.text("upstream_repository_prefix");
            let tag = image.tag.as_deref().unwrap_or("latest");
            for rest in rests {
                let path = match front.filter(|f| !f.is_empty() && *f != "ROOT") {
                    Some(f) => format!("{f}/{rest}"),
                    None => rest.to_string(),
                };
                if let Read::Tagged(mut up) = read(&format!("{host}/{path}:{tag}")) {
                    up.tag.clone_from(&image.tag);
                    let sure = sure && near == Same::Yes && prefix.is_some();
                    self.follow(ids, &up, sure, far + 1);
                }
            }
        }
    }

    /// A push to a repository is replicated to that of the same name in each destination of its registry. "A
    /// replication action only occurs once per image push": not from there to a third.
    fn replicated(&mut self, ids: &Ids<'a>, image: &Image, asked: &Private<'_>, sure: bool) {
        let name = asked.name.unwrap_or_default();
        for c in of(ids, REPLICATION) {
            let from = Private {
                name: Some(name),
                ..Private::of(c)
            };
            let whole = |of: &Attrs, key: &str| {
                matches!(of.get(key), Some(Attr::List(_))) && !of.is_partial(key)
            };
            // Whether it replicates the image to where it is asked for, by each rule.
            let configs = c.attrs.blocks("replication_configuration");
            let mut nears: Vec<Same> = Vec::new();
            if !whole(&c.attrs, "replication_configuration")
                || configs.iter().any(|x| !whole(x, "rule"))
            {
                nears.push(Same::Maybe);
            }
            for rule in configs.into_iter().flat_map(|x| x.blocks("rule")) {
                let filters = rule.blocks("repository_filter");
                let mine = |f: &&Attrs| f.text("filter").is_none_or(|p| name.starts_with(p));
                if !filters.is_empty() && !filters.iter().any(mine) {
                    continue;
                }
                let to = rule.blocks("destination").into_iter().map(|d| {
                    let to = Private {
                        registry: d.text("registry_id"),
                        region: d.text("region"),
                        name: None,
                    };
                    asked.near(&to)
                });
                nears.push(to.max().unwrap_or(Same::Maybe));
            }
            for near in nears.into_iter().filter(|n| *n != Same::No) {
                for r in of(ids, ECR) {
                    let same = from.is(&Private::of(r));
                    let there = asked.is(&Private::of(r)) == Same::Yes;
                    if same != Same::No && !there {
                        self.add(
                            r,
                            &image.tag,
                            sure && near == Same::Yes && same == Same::Yes,
                        );
                    }
                }
            }
        }
    }

    fn google(&mut self, ids: &Ids<'a>, image: &Image, full: &str, sure: bool, far: usize) {
        let mut held = false;
        for r in of(ids, DOCKER).filter(|r| is_docker(r)) {
            let same = {
                let names = [Name::read(Thing::Repository, full)];
                gcp_names::same(ids, &names, &gcp_names::names_of(r))
            };
            if same == Same::No {
                continue;
            }
            held |= same == Same::Yes;
            let sure = sure && same == Same::Yes;
            if !self.add(r, &image.tag, sure) {
                continue;
            }
            for up in upstreams(r) {
                match up {
                    Some(up) => {
                        let up = Image {
                            at: up,
                            tag: image.tag.clone(),
                        };
                        self.follow(ids, &up, sure, far + 1);
                    }
                    None => self.unknown = true,
                }
            }
        }
        if !held {
            self.outside.insert(full.to_string());
        }
    }
}

fn of<'a>(ids: &Ids<'a>, tf_type: &str) -> impl Iterator<Item = &'a Resource> {
    let all: Vec<&'a Resource> = ids
        .of_type(tf_type)
        .iter()
        .copied()
        .filter(|r| !r.is_data())
        .collect();
    all.into_iter()
}

/// Every repository of a cloud that an image of the state may be in.
pub(super) fn all<'a>(ids: &Ids<'a>, google: bool) -> Vec<&'a Resource> {
    match google {
        true => of(ids, DOCKER).filter(|r| is_docker(r)).collect(),
        false => of(ids, ECR).chain(of(ids, ECR_PUBLIC)).collect(),
    }
}

/// A repository of ECR by its registry, its Region and its name, where the state gives them.
struct Private<'t> {
    registry: Option<&'t str>,
    region: Option<&'t str>,
    name: Option<&'t str>,
}

impl<'t> Private<'t> {
    fn of(r: &'t Resource) -> Private<'t> {
        let known = |t: &&'t str| !t.is_empty() && !t.contains(['*', '?']);
        let arn = |n: usize| r.arn().and_then(|a| a.splitn(6, ':').nth(n));
        let url = r
            .attrs
            .text("repository_url")
            .and_then(|u| u.split_once('/'));
        let host = url.and_then(|(h, _)| ecr_host(h));
        let first = |all: [Option<&'t str>; 3]| all.into_iter().flatten().find(known);
        let by_arn = arn(5).and_then(|x| x.strip_prefix("repository/"));
        Private {
            registry: first([r.attrs.text("registry_id"), arn(4), host.map(|h| h.0)]),
            region: first([r.attrs.text("region"), arn(3), host.map(|h| h.1)]),
            name: first([r.attrs.text("name"), by_arn, url.map(|u| u.1)]),
        }
    }

    /// Whether the two are of one registry in one Region.
    fn near(&self, other: &Private<'_>) -> Same {
        let part = |a: Option<&str>, b: Option<&str>| match (a, b) {
            (Some(a), Some(b)) if a == b => Same::Yes,
            (Some(_), Some(_)) => Same::No,
            _ => Same::Maybe,
        };
        part(self.registry, other.registry).min(part(self.region, other.region))
    }

    fn is(&self, other: &Private<'_>) -> Same {
        let name = match (self.name, other.name) {
            (Some(a), Some(b)) if a == b => Same::Yes,
            (Some(_), Some(_)) => Same::No,
            _ => Same::Maybe,
        };
        name.min(self.near(other))
    }
}

/// The ARNs that a repository of ECR may have whose ARN the state does not give.
pub(super) fn template(r: &Resource, partition: &str) -> String {
    let own = Private::of(r);
    let (region, account) = (own.region.unwrap_or("?*"), own.registry.unwrap_or("?*"));
    format!(
        "arn:{partition}:ecr:{region}:{account}:repository/{}",
        own.name.unwrap_or("?*")
    )
}

/// Whether `p`, the policy of a repository or of a registry, may be on `r`. Where the state does not say which one it is
/// on, it is on each.
pub(super) fn is_policy_of(p: &Resource, r: &Resource) -> bool {
    if p.tf_type == "aws_ecrpublic_repository_policy" {
        let named = p.attrs.text("repository_name").or(p.id());
        let own = [r.attrs.text("repository_name"), r.id()];
        return named.is_none() || own.contains(&named) || own == [None, None];
    }
    let named = p.attrs.text("repository").or(p.id());
    let on = Private {
        name: named.filter(|_| p.tf_type != "aws_ecr_registry_policy"),
        ..Private::of(p)
    };
    on.is(&Private::of(r)) != Same::No
}

/// Whether a repository of Artifact Registry holds images: "DOCKER", or the state does not say.
pub(super) fn is_docker(r: &Resource) -> bool {
    let format = r.attrs.text("format").filter(|f| !f.is_empty());
    format.is_none_or(|f| f.eq_ignore_ascii_case("docker"))
}

/// The blocks of a repository that say what it serves the images of.
const VIRTUAL_OR_REMOTE: [&str; 2] = ["virtual_repository_config", "remote_repository_config"];

/// What a remote or a virtual repository serves the images of: other repositories, or a registry outside. `None` for
/// one that the state does not give.
fn upstreams(r: &Resource) -> Vec<Option<At>> {
    let at = |text: Option<&str>| {
        let text = text.map(str::trim).filter(|t| !t.is_empty())?;
        if text.contains("/repositories/") {
            let from = text.find("projects/").unwrap_or(0);
            return Some(At::Google(text[from..].to_string()));
        }
        // The address of a repository, `https://LOCATION-docker.pkg.dev/PROJECT/REPOSITORY`, or of another registry.
        match read(&format!("{}/x:x", text.trim_end_matches('/'))) {
            Read::Tagged(Image {
                at: At::Outside(_), ..
            }) => Some(At::Outside(super::code::shown(text))),
            Read::Tagged(i) => Some(i.at),
            _ => None,
        }
    };
    let mode = r.attrs.text("mode").unwrap_or_default();
    let mut out = Vec::new();
    let left_out = |key: &str| !r.attrs.has(key) && !r.attrs.is_null(key);
    if mode.is_empty() && VIRTUAL_OR_REMOTE.into_iter().any(left_out) {
        out.push(None);
    }
    let virtuals = r.attrs.blocks("virtual_repository_config");
    if mode == "VIRTUAL_REPOSITORY" && virtuals.is_empty() {
        out.push(None);
    }
    for v in virtuals {
        if v.is_partial("upstream_policies") || !v.has("upstream_policies") {
            out.push(None);
        }
        out.extend(
            v.blocks("upstream_policies")
                .into_iter()
                .map(|u| at(u.text("repository"))),
        );
    }
    let remotes = r.attrs.blocks("remote_repository_config");
    if mode == "REMOTE_REPOSITORY" && remotes.is_empty() {
        out.push(None);
    }
    for c in remotes {
        let common = c.blocks("common_repository");
        let docker = c.blocks("docker_repository");
        if common.is_empty() && docker.is_empty() {
            out.push(None);
        }
        out.extend(common.into_iter().map(|x| at(x.text("uri"))));
        for d in docker {
            let custom = d.blocks("custom_repository");
            match (d.text("public_repository"), custom.is_empty()) {
                (Some(p), true) => out.push(Some(At::Outside(p.to_string()))),
                (None, true) => out.push(None),
                _ => out.extend(custom.into_iter().map(|x| at(x.text("uri")))),
            }
        }
    }
    out
}

// ---- what replaces an image ---------------------------------------------------------------------------------

/// Whether a push alone gives the tag another image in the repository of ECR `r`. "After tag immutability is turned on,
/// the ImageTagAlreadyExistsException error is returned if you push an image with a tag that is already in the
/// repository"; a filter with `*` names the tags that the setting is not for (Preventing image tags from being
/// overwritten). Whatever the state does not say is read as mutable, which is the default.
fn is_mutable(ids: &Ids<'_>, r: &Resource, tag: Option<&str>) -> bool {
    if expires(ids, r) {
        return true;
    }
    let key = "image_tag_mutability_exclusion_filter";
    let filters = r.attrs.blocks(key);
    let whole = !r.attrs.is_partial(key) && filters.iter().all(|f| f.text("filter").is_some());
    let named = || {
        filters
            .iter()
            .filter_map(|f| f.text("filter"))
            .any(|f| tag.is_some_and(|t| fits(f, t)))
    };
    match r.attrs.text("image_tag_mutability") {
        Some("IMMUTABLE") => false,
        Some("IMMUTABLE_WITH_EXCLUSION") => {
            filters.is_empty() || !whole || tag.is_none() || named()
        }
        Some("MUTABLE_WITH_EXCLUSION") => !named(),
        _ => true,
    }
}

/// Whether a lifecycle policy of the state deletes images of `r` that have a tag, which frees the tag: "images become
/// expired within 24 hours after they meet the expiration criteria" (Automate the cleanup of images). Whoever pushes
/// may bring that about, by the number of the images or by a tag that the rule selects. "expire (to delete images) and
/// transition (to move images to archive storage)": only the first one deletes. One that cannot be read may do so.
fn expires(ids: &Ids<'_>, r: &Resource) -> bool {
    let deletes = |rule: &serde_json::Value| {
        let text = |a: &str, b: &str| rule.get(a)?.get(b)?.as_str();
        text("action", "type") != Some("transition")
            && text("selection", "tagStatus") != Some("untagged")
    };
    of(ids, LIFECYCLE)
        .filter(|p| r.tf_type == ECR && is_policy_of(p, r))
        .any(|p| {
            let policy = p.attrs.text("policy");
            let policy = policy.and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok());
            let rules = policy.as_ref().and_then(|p| p.get("rules")?.as_array());
            rules.is_none_or(|l| l.iter().any(deletes))
        })
}

/// What a note says of a repository whose setting keeps some tag.
pub(super) fn note_of(ids: &Ids<'_>, r: &Resource) -> Option<&'static str> {
    if !may_be_fixed(r) {
        return None;
    }
    if expires(ids, r) {
        return Some(
            "it keeps its tags immutable, and its lifecycle policy deletes images that have a tag, which frees the \
             tag: who may push to it is read as writing it",
        );
    }
    Some(match r.tf_type == DOCKER {
        true => {
            "it keeps its tags immutable: who may push to it, and may also take a tag from its image or end that \
             setting, is read as writing it; that whoever may only push gives an image to a tag that has none yet is \
             not read"
        }
        false => {
            "it keeps its tags immutable: who may push to it, and may also take a tag from its image or end that \
             setting, is read as writing it; that whoever may only push gives an image to a tag that has none yet is \
             not read, nor is a lifecycle policy that the state does not hold, which may take a tag from its image"
        }
    })
}

/// Whether a filter names a tag: `*` is for any characters, and nothing else is special.
fn fits(filter: &str, tag: &str) -> bool {
    match filter.split_once('*') {
        None => filter == tag,
        Some((front, rest)) => tag
            .strip_prefix(front)
            .is_some_and(|t| (0..=t.len()).any(|i| t.is_char_boundary(i) && fits(rest, &t[i..]))),
    }
}

/// Whether a push alone replaces an image that something uses: by one of `tags`, or, where nothing of the state names
/// one, by some tag.
fn opens(ids: &Ids<'_>, r: &Resource, tags: Option<&Tags>) -> bool {
    match tags {
        Some(tags) => tags.iter().any(|t| is_mutable(ids, r, t.as_deref())),
        None => {
            is_mutable(ids, r, None) || r.attrs.text("image_tag_mutability") != Some("IMMUTABLE")
        }
    }
}

/// The same of a repository of Artifact Registry, whose setting is for all its tags: it "prevents all tags from being
/// modified, moved or deleted". A cleanup policy does not free one either: "If a repository has immutable tags enabled,
/// tagged artifacts can't be deleted."
pub(super) fn opens_docker(r: &Resource) -> bool {
    let mut docker = r.attrs.blocks("docker_config").into_iter();
    !docker.any(|d| d.flag("immutable_tags") == Some(true))
}

/// Whether the setting keeps some tag of it.
fn may_be_fixed(r: &Resource) -> bool {
    let setting = r.attrs.text("image_tag_mutability").unwrap_or_default();
    setting.contains("IMMUTABLE")
        || (r.tf_type == DOCKER && !opens_docker(r))
        || setting == "MUTABLE_WITH_EXCLUSION"
}

/// Whether images are pushed to it: not to a remote or a virtual repository, whose settings say what it serves.
pub(super) fn takes_pushes(r: &Resource) -> bool {
    !matches!(
        r.attrs.text("mode"),
        Some("REMOTE_REPOSITORY" | "VIRTUAL_REPOSITORY")
    )
}

/// An action with no resource type: only a `"*"` names it.
const EVERY: &str = "*";

/// The ways of the rows on each repository of ECR (`iam_actions.rs`), by its address.
pub(super) fn ways<'a>(
    ids: &Ids<'a>,
    used: &BTreeMap<Address, Tags>,
) -> BTreeMap<&'a Address, Ways> {
    let one = |r: &'a Resource| Some((&r.address, ways_of(ids, r, r.arn()?, used.get(&r.address))));
    of(ids, ECR)
        .chain(of(ids, ECR_PUBLIC))
        .filter_map(one)
        .collect()
}

fn ways_of(ids: &Ids<'_>, r: &Resource, arn: &str, used: Option<&Tags>) -> Ways {
    let mut ways = Ways::new();
    let on = |a: &str| a.to_string();
    let mut way = |action: &'static str, on: &str, also: Vec<&'static str>| {
        let also = also.into_iter().map(|a| (a, arn.to_string())).collect();
        way_with(&mut ways, action, Target::Repository, on.to_string(), also);
    };
    let arn = on(arn);
    if r.tf_type == ECR_PUBLIC {
        for action in [
            "ecr-public:PutImage",
            "ecr-public:BatchDeleteImage",
            "ecr-public:DeleteRepository",
            "ecr-public:SetRepositoryPolicy",
        ] {
            way(action, &arn, Vec::new());
        }
        return ways;
    }
    for action in [
        "ecr:GetDownloadUrlForLayer",
        "ecr:BatchDeleteImage",
        "ecr:DeleteRepository",
        "ecr:PutLifecyclePolicy",
        "ecr:ReplicateImageDelete",
        "ecr:SetRepositoryPolicy",
    ] {
        way(action, &arn, Vec::new());
    }
    way("ecr:PutReplicationConfiguration", EVERY, Vec::new());
    way("ecr:PutRegistryPolicy", EVERY, Vec::new());
    if opens(ids, r, used) {
        way("ecr:PutImage", &arn, Vec::new());
        way("ecr:ReplicateImage", &arn, Vec::new());
        way("ecr:CreatePullThroughCacheRule", EVERY, Vec::new());
        way("ecr:UpdatePullThroughCacheRule", EVERY, Vec::new());
    } else {
        // What takes the tag from its image, or the setting from the repository, before the push.
        way("ecr:PutImage", &arn, vec!["ecr:BatchDeleteImage"]);
        way("ecr:PutImage", &arn, vec!["ecr:PutImageTagMutability"]);
        way("ecr:PutImage", &arn, vec!["ecr:PutLifecyclePolicy"]);
        way(
            "ecr:PutImage",
            &arn,
            vec!["ecr:DeleteRepository", "ecr:CreateRepository"],
        );
        way("ecr:ReplicateImage", &arn, vec!["ecr:ReplicateImageDelete"]);
    }
    ways
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ecr(registry: Option<&str>, region: Option<&str>, name: &str, tag: Option<&str>) -> Read {
        Read::Tagged(Image {
            at: At::Ecr {
                registry: registry.map(str::to_string),
                region: region.map(str::to_string),
                name: name.to_string(),
            },
            tag: tag.map(str::to_string),
        })
    }

    #[test]
    fn a_reference_is_read_in_each_form() {
        let (a, r) = (Some("111122223333"), Some("eu-west-1"));
        let host = "111122223333.dkr.ecr.eu-west-1.amazonaws.com";
        for (text, want) in [
            (format!("{host}/web"), ecr(a, r, "web", Some("latest"))),
            (
                format!("{host}/team/web:v1"),
                ecr(a, r, "team/web", Some("v1")),
            ),
            (
                "111122223333.dkr-ecr.eu-west-1.on.aws/web:v1".into(),
                ecr(a, r, "web", Some("v1")),
            ),
            (
                format!("https://{host}/web:v1"),
                ecr(a, r, "web", Some("v1")),
            ),
            (format!("{host}/web:${{TAG}}"), ecr(a, r, "web", None)),
            (
                "${ID}.dkr.ecr.$REGION.amazonaws.com/web:v1".into(),
                ecr(None, None, "web", Some("v1")),
            ),
            (format!("{host}/web@sha256:00ff"), Read::Pinned),
            (format!("{host}/web:v1@sha256:00ff"), Read::Pinned),
            (format!("{host}/web@sha256:"), Read::Unknown),
            (format!("{host}/$NAME"), Read::Unknown),
            ("$IMAGE".into(), Read::Unknown),
            ("".into(), Read::Unknown),
        ] {
            assert_eq!(read(&text), want, "{text}");
        }
        for (text, want) in [
            ("nginx", "nginx"),
            ("nginx:1.27", "nginx"),
            ("docker.io/library/nginx:1", "docker.io/library/nginx"),
            ("localhost:5000/x:1", "localhost:5000/x"),
            ("registry.example:5000/x", "registry.example:5000/x"),
            ("k8s.gcr.io/pause:3", "k8s.gcr.io/pause"),
        ] {
            let Read::Tagged(i) = read(text) else {
                panic!("{text}")
            };
            assert_eq!(i.at, At::Outside(want.into()), "{text}");
        }
        for (text, want) in [
            (
                "us-west1-docker.pkg.dev/p/r/i:t",
                "projects/p/locations/us-west1/repositories/r",
            ),
            (
                "us-docker.pkg.dev/example.com/p/r/a/b",
                "projects/example.com:p/locations/us/repositories/r",
            ),
            (
                "gcr.io/p/i:t",
                "projects/p/locations/us/repositories/gcr.io",
            ),
            (
                "eu.gcr.io/p/a/i",
                "projects/p/locations/europe/repositories/eu.gcr.io",
            ),
        ] {
            let Read::Tagged(i) = read(text) else {
                panic!("{text}")
            };
            assert_eq!(i.at, At::Google(want.into()), "{text}");
        }
        assert_eq!(read("us-west1-python.pkg.dev/p/r/i"), Read::Unknown);
    }

    #[test]
    fn a_filter_names_tags_with_a_star() {
        assert!(
            fits("dev-*", "dev-1") && fits("*", "x") && fits("a*b*c", "a1b2c") && fits("v1", "v1")
        );
        assert!(!fits("dev-*", "prod-1") && !fits("v?", "v1") && !fits("a*b", "a1bc"));
    }

    #[test]
    fn the_images_of_a_text_are_its_words() {
        let text = "docker pull 1.dkr.ecr.r.amazonaws.com/a:1 && FROM \"us-docker.pkg.dev/p/r/i\"\nx=gcr.io/p/i.";
        let want = [
            "1.dkr.ecr.r.amazonaws.com/a:1",
            "us-docker.pkg.dev/p/r/i",
            "gcr.io/p/i",
        ];
        assert_eq!(in_text(text), want);
    }
}
