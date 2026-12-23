//! How a resource of Google Cloud names a secret, a crypto key, a key ring, a Cloud Run service, a
//! function or an instance (docs/data-policies.md, Implemented (P50e); docs/iam-import.md, Names and
//! accounts): `projects/P/secrets/S`, `P/L/R/K`, or a short name beside a `project`. The project may stand there by its id or by its number, and the state may not
//! say which project has a number. So two names are the same, may be the same, or are not.

use super::build::Ids;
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
        }
    }

    /// The attribute that gives the place in which a short name stands.
    fn place(self) -> Option<&'static str> {
        match self.collections()[0] {
            "locations" => Some("location"),
            "zones" => Some("zone"),
            _ => None,
        }
    }

    /// The attribute by which a grant names the thing it is on.
    pub(super) fn named_by(self) -> &'static str {
        match self {
            Thing::Secret | Thing::RegionalSecret => "secret_id",
            Thing::Ring => "key_ring_id",
            Thing::Key => "crypto_key_id",
            Thing::Service => "name",
            Thing::Function => "cloud_function",
            Thing::Instance => "instance_name",
        }
    }

    /// The thing a resource type stands for: its own, its versions' or its grants'.
    pub(super) fn of(tf_type: &str) -> Option<Thing> {
        let is = |front: &str| tf_type.starts_with(front);
        if is("google_secret_manager_secret") {
            Some(Thing::Secret)
        } else if is("google_secret_manager_regional_secret") {
            Some(Thing::RegionalSecret)
        } else if is("google_kms_crypto_key") {
            Some(Thing::Key)
        } else if is("google_kms_key_ring") {
            Some(Thing::Ring)
        } else {
            // Other types start with these names: `google_compute_instance_group`.
            [
                (SERVICE, Thing::Service),
                (FUNCTION, Thing::Function),
                (INSTANCE, Thing::Instance),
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

/// The types of the secrets the import declares.
pub(super) const SECRETS: [&str; 2] = [
    "google_secret_manager_secret",
    "google_secret_manager_regional_secret",
];
pub(super) const CRYPTO_KEY: &str = "google_kms_crypto_key";
pub(super) const SERVICE: &str = "google_cloud_run_v2_service";
pub(super) const FUNCTION: &str = "google_cloudfunctions2_function";
pub(super) const INSTANCE: &str = "google_compute_instance";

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
        out.extend(short(thing.named_by()));
    } else if [SERVICE, FUNCTION, INSTANCE].contains(&tf_type) {
        out.extend([full("id"), short("name")].into_iter().flatten());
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

fn is_number(project: &str) -> bool {
    !project.is_empty() && project.bytes().all(|b| b.is_ascii_digit())
}

/// The number of a project, by a `google_project` of the state.
fn number_of<'a>(ids: &Ids<'a>, id: &str) -> Option<&'a str> {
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
