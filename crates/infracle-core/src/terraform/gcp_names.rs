//! How a resource of Google Cloud names a secret, a crypto key, a key ring, a Cloud Run service or job, a
//! function, an instance or an instance template (docs/data-policies.md, Implemented (P50e); docs/iam-import.md, Names and
//! accounts): `projects/P/secrets/S`, `P/L/R/K`, or a short name beside a `project`. The project may stand there by its id or by its number, and the state may not
//! say which project has a number. So two names are the same, may be the same, or are not.

use super::build::Ids;
use super::compute_gcp::gke::{CLUSTER, NODES};
use super::images::DOCKER;
use super::state::Resource;

/// What is named, by the collections of its full name after the project.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Thing {
    Secret,
    RegionalSecret,
    Ring,
    Key,
    Service,
    Function,
    Instance,
    Job,
    Template,
    RegionalTemplate,
    Cluster,
    Network,
    Subnetwork,
    Connector,
    /// Of Artifact Registry.
    Repository,
}

impl Thing {
    fn collections(self) -> &'static [&'static str] {
        match self {
            Thing::Secret => &["secrets"],
            Thing::RegionalSecret => &["locations", "secrets"],
            Thing::Ring => &["locations", "keyRings"],
            Thing::Key => &["locations", "keyRings", "cryptoKeys"],
            Thing::Service => &["locations", "services"],
            Thing::Function => &["locations", "functions"],
            Thing::Instance => &["zones", "instances"],
            Thing::Job => &["locations", "jobs"],
            Thing::Cluster => &["locations", "clusters"],
            Thing::Network => &["networks"],
            Thing::Subnetwork => &["regions", "subnetworks"],
            Thing::Connector => &["locations", "connectors"],
            Thing::Repository => &["locations", "repositories"],
            Thing::Template => &["instanceTemplates"],
            Thing::RegionalTemplate => &["regions", "instanceTemplates"],
        }
    }

    /// The attribute that gives the place in which a short name stands.
    fn place(self) -> Option<&'static str> {
        if self == Thing::Connector {
            return Some("region");
        }
        match self.collections()[0] {
            "locations" => Some("location"),
            "zones" => Some("zone"),
            "regions" => Some("region"),
            _ => None,
        }
    }

    /// The attribute by which a grant of the type `tf_type` names the thing it is on.
    pub(super) fn named_by(self, tf_type: &str) -> &'static str {
        match self {
            Thing::Service if tf_type.starts_with(SERVICE_V1_GRANTS) => "service",
            Thing::Secret | Thing::RegionalSecret => "secret_id",
            Thing::Ring => "key_ring_id",
            Thing::Key => "crypto_key_id",
            Thing::Service
            | Thing::Job
            | Thing::Template
            | Thing::RegionalTemplate
            | Thing::Network
            | Thing::Subnetwork
            | Thing::Connector => "name",
            Thing::Function => "cloud_function",
            Thing::Instance => "instance_name",
            Thing::Cluster => "cluster",
            Thing::Repository => "repository",
        }
    }

    /// The thing a resource type stands for: its own, its versions' or its grants'.
    pub(super) fn of(tf_type: &str) -> Option<Thing> {
        let is = |front: &str| tf_type.starts_with(front);
        if let Some((_, thing)) = NETWORKS.iter().find(|(ty, _)| *ty == tf_type) {
            Some(*thing)
        } else if is("google_secret_manager_secret") {
            Some(Thing::Secret)
        } else if is("google_secret_manager_regional_secret") {
            Some(Thing::RegionalSecret)
        } else if is("google_kms_crypto_key") {
            Some(Thing::Key)
        } else if is("google_kms_key_ring") {
            Some(Thing::Ring)
        } else if is(SERVICE_V1_GRANTS) {
            Some(Thing::Service)
        } else {
            // Other types start with these names: `google_compute_instance_group`.
            [
                (SERVICE, Thing::Service),
                (FUNCTION, Thing::Function),
                (INSTANCE, Thing::Instance),
                (JOB, Thing::Job),
                (CLUSTER, Thing::Cluster),
                (DOCKER, Thing::Repository),
                (NODES, Thing::Cluster),
                (INSTANCE_TEMPLATES[0], Thing::Template),
                (INSTANCE_TEMPLATES[1], Thing::RegionalTemplate),
            ]
            .into_iter()
            .find(|(ty, _)| {
                let rest = tf_type.strip_prefix(ty);
                rest.is_some_and(|r| r.is_empty() || r.starts_with("_iam_"))
            })
            .map(|(_, thing)| thing)
        }
    }
}

/// The networks and what is in them.
const NETWORKS: [(&str, Thing); 3] = [
    ("google_compute_network", Thing::Network),
    ("google_compute_subnetwork", Thing::Subnetwork),
    ("google_vpc_access_connector", Thing::Connector),
];

/// The types of the secrets the import declares.
pub(super) const SECRETS: [&str; 2] = [
    "google_secret_manager_secret",
    "google_secret_manager_regional_secret",
];
pub(super) const CRYPTO_KEY: &str = "google_kms_crypto_key";
pub(super) const SERVICE: &str = "google_cloud_run_v2_service";
/// The front of the grants on a service by the older resource of the provider, which name any service of Cloud Run.
pub(super) const SERVICE_V1_GRANTS: &str = "google_cloud_run_service_iam_";
pub(super) const FUNCTION: &str = "google_cloudfunctions2_function";
pub(super) const INSTANCE: &str = "google_compute_instance";
pub(super) const JOB: &str = "google_cloud_run_v2_job";
pub(super) const INSTANCE_TEMPLATES: [&str; 2] = [
    "google_compute_instance_template",
    "google_compute_region_instance_template",
];

/// One name of a thing. A part the state does not give is `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Name<'a> {
    project: Option<&'a str>,
    parts: Vec<Option<&'a str>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Same {
    No,
    /// The state does not say.
    Maybe,
    Yes,
}

impl<'a> Name<'a> {
    /// Reads `text`: a full name, wherever it starts in a URL and whatever follows it, or the last
    /// parts of one.
    pub(super) fn read(thing: Thing, text: &'a str) -> Name<'a> {
        let collections = thing.collections();
        let segments: Vec<&'a str> = text.split('/').filter(|s| !s.is_empty()).collect();
        let named = |c: &str| {
            let at = segments.iter().position(|s| *s == c)?;
            segments.get(at + 1).copied()
        };
        let last = collections[collections.len() - 1];
        if segments.contains(&"projects") && named(last).is_some() {
            return Name {
                project: named("projects"),
                parts: collections.iter().map(|c| named(c)).collect(),
            };
        }
        let mut back = segments.iter().rev().copied();
        let mut parts: Vec<Option<&'a str>> = collections.iter().map(|_| back.next()).collect();
        parts.reverse();
        Name {
            project: back.next(),
            parts,
        }
    }

    /// The name with the project and the location or the zone written beside it, where it gives none itself.
    fn beside(mut self, thing: Thing, r: &'a Resource) -> Name<'a> {
        self.project = self.project.or_else(|| r.attrs.text("project"));
        if let (Some(place), None) = (thing.place(), self.parts[0]) {
            self.parts[0] = r.attrs.text(place);
        }
        self
    }

    /// The name `text` that a component gives a thing: in `project`, or in its own.
    pub(super) fn given(
        thing: Thing,
        text: &'a str,
        project: Option<&'a str>,
        by: Option<&'a Resource>,
    ) -> Name<'a> {
        let mut name = Name::read(thing, text);
        let own = || by.and_then(|r| projects_written(r).first().copied());
        name.project = name.project.or(project).or_else(own);
        name
    }

    /// Puts it in `place` where its text gives none.
    pub(super) fn place_if_none(&mut self, place: Option<&'a str>) {
        if let [first @ None, _, ..] = &mut self.parts[..] {
            *first = place;
        }
    }

    /// The location of a regional secret, a ring or a key.
    pub(super) fn location(&self) -> Option<&'a str> {
        match self.parts[..] {
            [location, _, ..] => location,
            _ => None,
        }
    }

    pub(super) fn project(&self) -> Option<&'a str> {
        self.project
    }

    /// The short name of the thing itself.
    pub(super) fn last(&self) -> Option<&'a str> {
        self.parts.last().copied().flatten()
    }

    fn is_known(&self) -> bool {
        self.parts.last().is_some_and(Option::is_some)
    }
}

/// The names a grant, a version or a thing itself gives the thing it is on or is: none where the
/// state gives none.
pub(super) fn names_of(r: &Resource) -> Vec<Name<'_>> {
    let tf_type = r.tf_type.strip_prefix("data.").unwrap_or(&r.tf_type);
    let Some(thing) = Thing::of(tf_type) else {
        return Vec::new();
    };
    let is_thing = SECRETS.contains(&tf_type) || tf_type == CRYPTO_KEY;
    let full = |key: &str| {
        let text = r.attrs.text(key)?;
        text.contains("projects/").then(|| Name::read(thing, text))
    };
    let short = |key: &str| {
        let text = r.attrs.text(key)?;
        Some(Name::read(thing, text).beside(thing, r))
    };
    let mut out: Vec<Name<'_>> = Vec::new();
    if r.tf_type.contains("_iam_") {
        out.extend(short(thing.named_by(tf_type)));
    } else if [SERVICE, FUNCTION, INSTANCE, JOB].contains(&tf_type) {
        out.extend([full("id"), short("name")].into_iter().flatten());
    } else if tf_type == DOCKER {
        let all = [full("id"), short("repository_id"), short("name")];
        out.extend(all.into_iter().flatten());
    } else if tf_type == NODES {
        // By the cluster it is of.
        out.extend(short("cluster"));
    } else if INSTANCE_TEMPLATES.contains(&tf_type)
        || tf_type == CLUSTER
        || NETWORKS.iter().any(|(ty, _)| *ty == tf_type)
    {
        let all = [full("id"), full("self_link"), short("name")];
        out.extend(all.into_iter().flatten());
    } else if is_thing && thing == Thing::Key {
        out.extend(full("id"));
        let ring = r.attrs.text("key_ring").map(|t| Name::read(Thing::Ring, t));
        let ring = ring.unwrap_or(Name {
            project: None,
            parts: vec![None, None],
        });
        let mut parts = ring.parts;
        parts.push(r.attrs.text("name"));
        out.push(Name {
            project: ring.project,
            parts,
        });
    } else if is_thing {
        out.extend(
            [full("id"), full("name"), short("secret_id")]
                .into_iter()
                .flatten(),
        );
    } else {
        // A version or a rotation: its `secret`, and its own name, which starts with that of its secret.
        out.extend(
            [
                short("secret"),
                short("secret_id"),
                full("name"),
                full("id"),
            ]
            .into_iter()
            .flatten(),
        );
    }
    out.retain(Name::is_known);
    out.dedup();
    out
}

/// The Cloud Run service below a function, by what [`callees`](super::pubsub::callees) wrote of it: its name where the
/// state gives it, and else those that it may have.
pub(super) fn below<'a>(calls: &'a Resource, keys: &[&str]) -> Vec<Name<'a>> {
    let texts = keys.iter().filter_map(|k| calls.attrs.text(k));
    texts
        .map(|t| Name::read(Thing::Service, t).beside(Thing::Service, calls))
        .collect()
}

/// The name of a thing by its parts, each `None` where a text does not give it.
pub(super) fn name<'a>(project: Option<&'a str>, parts: Vec<Option<&'a str>>) -> Name<'a> {
    Name { project, parts }
}

pub(super) fn is_number(project: &str) -> bool {
    !project.is_empty() && project.bytes().all(|b| b.is_ascii_digit())
}

/// The number of a project, by a `google_project` of the state.
pub(super) fn number_of<'a>(ids: &Ids<'a>, id: &str) -> Option<&'a str> {
    let projects = ids.of_type("google_project").iter();
    projects
        .filter(|p| p.attrs.text("project_id") == Some(id))
        .find_map(|p| p.attrs.text("number"))
}

/// The id of the project `text` names by its id or its number; `None` for a number that no
/// `google_project` of the state has.
fn id_of<'a>(ids: &Ids<'a>, text: &'a str) -> Option<&'a str> {
    if !is_number(text) {
        return Some(text);
    }
    let projects = ids.of_type("google_project").iter();
    projects
        .filter(|p| p.attrs.text("number") == Some(text))
        .find_map(|p| p.attrs.text("project_id"))
}

/// The project a secret or a key lives in, by its id, where the state gives it.
pub(super) fn home<'a>(ids: &Ids<'a>, r: &'a Resource) -> Option<&'a str> {
    names_of(r)
        .into_iter()
        .filter_map(|n| n.project)
        .find_map(|p| id_of(ids, p))
        .or_else(|| id_of(ids, r.attrs.text("project")?))
}

pub(super) fn same_project<'a>(ids: &Ids<'a>, a: Option<&'a str>, those: &[&'a str]) -> Same {
    let (Some(a), false) = (a, those.is_empty()) else {
        return Same::Maybe;
    };
    let id = id_of(ids, a);
    if those.contains(&a) || (id.is_some() && those.iter().any(|t| id_of(ids, t) == id)) {
        return Same::Yes;
    }
    // Two numbers that differ, or two ids that do.
    let number = if is_number(a) {
        Some(a)
    } else {
        number_of(ids, a)
    };
    let numbers = || {
        those.iter().filter_map(|t| match is_number(t) {
            true => Some(*t),
            false => number_of(ids, t),
        })
    };
    let known = those.iter().any(|t| id_of(ids, t).is_some());
    if (id.is_some() && known) || (number.is_some() && numbers().next().is_some()) {
        Same::No
    } else {
        Same::Maybe
    }
}

/// Whether the thing that has the names `these` is the one that has `those`; each list holds names
/// of one thing.
pub(super) fn same<'a>(ids: &Ids<'a>, these: &[Name<'a>], those: &[Name<'a>]) -> Same {
    if these.is_empty() || those.is_empty() {
        return Same::Maybe;
    }
    let mut parts = Same::Maybe;
    for (a, b) in these.iter().flat_map(|a| those.iter().map(move |b| (a, b))) {
        if a.parts.len() != b.parts.len() {
            return Same::No;
        }
        let mut whole = true;
        for pair in a.parts.iter().zip(&b.parts) {
            match pair {
                (Some(x), Some(y)) if x != y => return Same::No,
                (Some(_), Some(_)) => {}
                _ => whole = false,
            }
        }
        if whole {
            parts = Same::Yes;
        }
    }
    let projects: Vec<&'a str> = those.iter().filter_map(|n| n.project).collect();
    let mut found = Same::Maybe;
    for a in these.iter().filter(|n| n.project.is_some()) {
        match same_project(ids, a.project, &projects) {
            Same::Yes => found = Same::Yes,
            Same::No if found != Same::Yes => found = Same::No,
            _ => {}
        }
    }
    parts.min(found)
}

/// The ring a key is in, as its names give it.
pub(super) fn ring_of<'a>(key: &'a Resource) -> Vec<Name<'a>> {
    names_of(key)
        .into_iter()
        .map(|mut n| {
            n.parts.pop();
            n
        })
        .collect()
}

/// The project a resource lives in, by its id, as any attribute that names it gives it. `None` where none does,
/// where all are numbers that no `google_project` of the state has, or where two disagree.
pub(super) fn project_of<'a>(ids: &Ids<'a>, r: &'a Resource) -> Option<&'a str> {
    let mut found = projects_written(r)
        .into_iter()
        .filter_map(|p| id_of(ids, p));
    let one = found.next()?;
    found.all(|p| p == one).then_some(one)
}

/// The projects the attributes of a resource name, as they are written.
pub(super) fn projects_written(r: &Resource) -> Vec<&str> {
    let in_name = |key: &str| {
        let mut segments = r
            .attrs
            .text(key)?
            .split('/')
            .skip_while(|s| *s != "projects");
        segments.nth(1).filter(|p| !p.is_empty())
    };
    let own = r.attrs.text("project");
    let own = own.map(|p| p.strip_prefix("projects/").unwrap_or(p));
    let has_cluster = [NODES, super::alloydb::INSTANCE].contains(&r.tf_type.as_str());
    let cluster = has_cluster.then(|| in_name("cluster")).flatten();
    let all = [own, in_name("id"), in_name("self_link"), cluster];
    let mut out: Vec<&str> = all.into_iter().flatten().collect();
    out.dedup();
    out
}

/// Whether the template `t` is the one that `group` names by `link`: a URL or the end of one, whose last part is
/// the name of the template or its unique id, with the unique id behind `?uniqueId=` too.
pub(super) fn is_template<'a>(
    ids: &Ids<'a>,
    link: &'a str,
    group: &'a Resource,
    t: &'a Resource,
) -> Same {
    let (url, asked) = match link.split_once("?uniqueId=") {
        Some((url, id)) => (url, Some(id)),
        None => (link, None),
    };
    let segments: Vec<&'a str> = url.split('/').filter(|s| !s.is_empty()).collect();
    let after = |c: &str| {
        let at = segments.iter().position(|s| *s == c)?;
        segments.get(at + 1).copied()
    };
    let regional = t.tf_type == INSTANCE_TEMPLATES[1];
    let (region, global) = (after("regions"), segments.contains(&"global"));
    if (region.is_some() && !regional) || (global && regional) {
        return Same::No;
    }
    // Without either the link does not say which kind it is of.
    let kind = match region.is_some() || global {
        true => Same::Yes,
        false => Same::Maybe,
    };
    let name = after("instanceTemplates").or(segments.last().copied());
    // "must comply with RFC1035": a name starts with a letter, so digits alone are the unique id.
    let (name, asked) = match name {
        Some(n) if is_number(n) => (None, Some(n)),
        n => (n, asked),
    };
    let unique = t.attrs.text("numeric_id").or_else(|| {
        let link = t.attrs.text("self_link_unique")?;
        Some(link.split_once("?uniqueId=")?.1)
    });
    let by_id = match (asked, unique) {
        (Some(a), Some(b)) if a == b => return Same::Yes,
        // The one of the name was made again.
        (Some(_), Some(_)) => return Same::No,
        (Some(_), None) => Same::Maybe,
        (None, _) => Same::Yes,
    };
    let projects = match after("projects") {
        Some(p) => vec![p],
        None => projects_written(group),
    };
    let mut parts = vec![name];
    if regional {
        parts.insert(0, region);
    }
    let these: Vec<Name<'a>> = match projects.is_empty() {
        true => vec![Name {
            project: None,
            parts,
        }],
        false => projects
            .into_iter()
            .map(|p| Name {
                project: Some(p),
                parts: parts.clone(),
            })
            .collect(),
    };
    same(ids, &these, &names_of(t)).min(kind).min(by_id)
}
