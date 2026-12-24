//! The compute of Google Cloud that runs as a service account and is neither an instance, a Cloud Run service
//! nor a function (docs/compute-roles.md, Decisions 1 to 5, 11 and 12): managed instance groups, Cloud Run
//! jobs and Composer environments (P51c), and in [`gke`] GKE clusters and node pools (P51d). What each runs as is found here once for the whole state, by the emails
//! the state gives; [`iam_gcp`](super::iam_gcp) makes sets of them and holds the rows.
//!
//! A template is resolved within the project and the region of the group that names it. One that only may be
//! the one is read, and beside it what the state may not hold. What the state does not say is read toward
//! reachable, with a note.

pub(super) mod gke;

use super::build::{path, BuildError, Ids, Pass};
use super::gcp_names::{self, Same, INSTANCE_TEMPLATES, JOB};
use super::iam_names::joined;
use super::messaging::Notes;
use super::pubsub::first;
use super::skeleton::{Field, Ty};
use super::state::{Address, Resource};
use std::collections::HashSet;

pub(super) const GROUPS: [&str; 2] = [
    "google_compute_instance_group_manager",
    "google_compute_region_instance_group_manager",
];
/// The end of the email of a Compute Engine default service account, after the number of its project.
pub(super) const DEFAULT_ACCOUNT: &str = "-compute@developer.gserviceaccount.com";

pub(super) const COMPOSER: &str = "google_composer_environment";

/// The resource types that are components here.
pub(super) const KINDS: [&str; 6] = [
    GROUPS[0],
    GROUPS[1],
    JOB,
    COMPOSER,
    gke::CLUSTER,
    gke::NODES,
];

/// What some machine or task of a component runs as.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Runs<'a> {
    Nobody,
    /// The service account of this email.
    As(&'a str),
    /// The Compute Engine default service account of the project of this resource.
    Default(&'a Resource),
    /// The state does not say: any account of the project of this resource. `nobody`: or none.
    Unknown {
        of: &'a Resource,
        nobody: bool,
    },
    /// Each identity of a workload identity pool, or of every one where the state does not give it.
    Pool(Option<&'a str>),
}

/// A component of these kinds.
pub(super) struct Compute<'a> {
    pub of: &'a Resource,
    /// Each version of a group runs as its own account.
    pub runs: Vec<Runs<'a>>,
    /// Whoever gets onto a machine of it is in it.
    pub machines: bool,
}

/// The compute of a state.
#[derive(Default)]
pub(super) struct Computes<'a> {
    pub list: Vec<Compute<'a>>,
    /// The templates a group of the state uses, which are read into it.
    folded: HashSet<&'a Address>,
    notes: Vec<(&'a Address, String)>,
}

/// The email an attribute gives: alone, or at the end of the full name of the account. `default` is what the
/// API takes for the default account.
fn email(value: Option<&str>) -> Option<&str> {
    let value = value?;
    let bare = value.rsplit('/').next().unwrap_or(value);
    (bare != "default").then_some(bare)
}

fn named<'a>(value: Option<&'a str>, of: &'a Resource) -> Runs<'a> {
    email(value).map_or(Runs::Default(of), Runs::As)
}

/// What a machine made of an instance or a template runs as. The provider attaches no account where the
/// configuration has no `service_account` block, and the default one where the block has no email. `None`: the
/// state does not write the block at all, not even as an empty list.
pub(super) fn of_machine(r: &Resource) -> Option<Runs<'_>> {
    if !r.attrs.has("service_account") {
        return None;
    }
    let block = first(&r.attrs, "service_account");
    Some(block.map_or(Runs::Nobody, |b| named(b.text("email"), r)))
}

/// What a Cloud Run service, a function or a component of these kinds other than a group runs as: "If you
/// don't specify a service account when the Cloud Run resource is created, Cloud Run uses this service
/// account", the Compute Engine default one, and the others say the same.
pub(super) fn of_service(r: &Resource) -> Runs<'_> {
    let (block, key) = match r.tf_type.as_str() {
        gcp_names::FUNCTION => (first(&r.attrs, "service_config"), "service_account_email"),
        JOB => (
            first(&r.attrs, "template").and_then(|t| first(t, "template")),
            "service_account",
        ),
        COMPOSER => (
            first(&r.attrs, "config").and_then(|c| first(c, "node_config")),
            "service_account",
        ),
        _ => (first(&r.attrs, "template"), "service_account"),
    };
    match block {
        Some(b) => named(b.text(key), r),
        None => Runs::Unknown {
            of: r,
            nobody: false,
        },
    }
}

/// Whether a resource runs as an account that the state may not name: a group, by a template that may be of
/// another state, and any other where it gives none.
pub(super) fn may_run_by_default(r: &Resource) -> bool {
    match r.tf_type.as_str() {
        gcp_names::INSTANCE => matches!(of_machine(r), Some(Runs::Default(_))),
        gcp_names::SERVICE | gcp_names::FUNCTION | JOB | COMPOSER => {
            matches!(of_service(r), Runs::Default(_) | Runs::Unknown { .. })
        }
        t => GROUPS.contains(&t) || [gke::CLUSTER, gke::NODES].contains(&t),
    }
}

impl<'a> Computes<'a> {
    pub(super) fn analyze(ids: &'a Ids<'a>) -> Self {
        let mut out = Computes::default();
        let types = [GROUPS[0], GROUPS[1], JOB, COMPOSER];
        for r in ids.of_types(&types).into_iter().filter(|r| !r.is_data()) {
            let mut code = "the images it runs";
            let runs = if GROUPS.contains(&r.tf_type.as_str()) {
                code = "its images and startup scripts";
                let runs = out.versions(ids, r);
                out.about_group(ids, r, &runs);
                runs
            } else {
                let runs = of_service(r);
                if matches!(runs, Runs::Unknown { .. }) {
                    out.say(
                        r,
                        "the state does not give what it runs as; it is read as running as each \
                         service account of its project; an override of its runsAs narrows it",
                    );
                }
                vec![runs]
            };
            let mut unread = format!(
                "its network, the environment and the secrets it is given, and who may change {code} are \
                 not read yet"
            );
            if r.tf_type == COMPOSER {
                let bucket = first(&r.attrs, "config")
                    .and_then(|c| c.text("dag_gcs_prefix"))
                    .and_then(|p| p.strip_prefix("gs://")?.split('/').next())
                    .or_else(|| first(&r.attrs, "storage_config")?.text("bucket"));
                let bucket = bucket.map_or("its bucket".to_string(), |b| format!("the bucket {b}"));
                unread = format!(
                    "whoever may write {bucket} runs code in it as its service account, and who may is \
                     not read yet; nor are its network, its environment and the secrets it is given"
                );
            }
            out.say(r, unread);
            out.settle(ids, r);
            out.list.push(Compute {
                of: r,
                runs,
                machines: GROUPS.contains(&r.tf_type.as_str()),
            });
        }
        out.gke(ids);
        out
    }

    fn settle(&mut self, ids: &'a Ids<'a>, r: &'a Resource) {
        if gcp_names::project_of(ids, r).is_none() {
            self.say(
                r,
                "the state does not settle its project; a grant on any project that may be the one is read \
                 as reaching it, and no deny policy as closing it",
            );
        }
    }

    fn say(&mut self, of: &'a Resource, text: impl Into<String>) {
        self.notes.push((&of.address, text.into()));
    }

    /// What the machines of a group run as: the account of the template of each of its versions.
    fn versions(&mut self, ids: &'a Ids<'a>, group: &'a Resource) -> Vec<Runs<'a>> {
        let mut out: Vec<Runs<'a>> = Vec::new();
        let mut add = |runs: Runs<'a>| {
            if !out.contains(&runs) {
                out.push(runs);
            }
        };
        let mut lacks: Vec<String> = Vec::new();
        let versions = group.attrs.blocks("version");
        if versions.is_empty() {
            lacks.push("its versions".to_string());
        }
        for v in versions {
            let Some(link) = v.text("instance_template") else {
                lacks.push("the template of a version".to_string());
                continue;
            };
            let mut sure = false;
            for t in ids.of_types(&INSTANCE_TEMPLATES) {
                let same = gcp_names::is_template(ids, link, group, t);
                if same == Same::No {
                    continue;
                }
                if same == Same::Yes {
                    sure = true;
                    self.folded.insert(&t.address);
                }
                match of_machine(t) {
                    // The default account is that of the project the machines are in, and the state does
                    // not show which project's a template of another one gives.
                    Some(Runs::Default(_)) => {
                        add(Runs::Default(group));
                        if gcp_names::project_of(ids, t) != gcp_names::project_of(ids, group) {
                            add(Runs::Default(t));
                        }
                    }
                    Some(runs) => add(runs),
                    None => lacks.push(format!("the service account of {}", t.address)),
                }
            }
            if !sure {
                lacks.push(format!("the template {}", path(link)));
            }
        }
        if !lacks.is_empty() {
            add(Runs::Unknown {
                of: group,
                nobody: true,
            });
            lacks.dedup();
            self.say(
                group,
                format!(
                    "the state does not settle {}; it is read as running as each service account of its \
                     project too; an override of its runsAs narrows it",
                    joined(&lacks, "and")
                ),
            );
        }
        out
    }

    fn about_group(&mut self, ids: &'a Ids<'a>, r: &'a Resource, runs: &[Runs<'a>]) {
        self.say(
            r,
            "whoever holds compute.instanceGroupManagers.update on it is read as taking over its service \
             account without iam.serviceAccounts.actAs, and with compute.instanceTemplates.create or \
             .useReadOnly as acting as every service account of its project; no page says whether \
             Compute Engine asks for actAs there, and it was not tested",
        );
        let policy = first(&r.attrs, "update_policy").and_then(|u| u.text("type"));
        if policy != Some("PROACTIVE") {
            self.say(
                r,
                "a machine made before the last change of its template keeps the service account of the \
                 older one, which is not in the state",
            );
        }
        // What has no account asks for no `runsAs` on a member.
        let nobody = runs.iter().all(|x| *x == Runs::Nobody);
        let Some(own) = r.attrs.text("instance_group").filter(|_| !nobody) else {
            return;
        };
        let mut serves: Vec<String> = Vec::new();
        for b in ids.of_types(&[
            "google_compute_backend_service",
            "google_compute_region_backend_service",
        ]) {
            let mut backends = b.attrs.blocks("backend").into_iter();
            if backends.any(|x| x.text("group").is_some_and(|g| path(g) == path(own))) {
                serves.push(b.address.to_string());
            }
        }
        if serves.is_empty() {
            return;
        }
        let emails: Vec<String> = runs
            .iter()
            .filter_map(|x| match x {
                Runs::As(email) => Some(email.to_string()),
                Runs::Default(_) => Some("the Compute Engine default service account".to_string()),
                _ => None,
            })
            .collect();
        let who = match emails.is_empty() {
            true => String::new(),
            false => format!(", {}", joined(&emails, "and")),
        };
        self.say(
            r,
            format!(
                "it serves {}, and it is no member of that role: a member written by hand needs the \
                 runsAs of this one{who}",
                joined(&serves, "and")
            ),
        );
    }

    pub(super) fn get(&self, address: &Address) -> Option<&Compute<'a>> {
        self.list.iter().find(|c| &c.of.address == address)
    }

    /// `address` is read into a component, and is none itself.
    pub(super) fn folds(&self, address: &Address) -> bool {
        self.folded.contains(address)
    }

    /// The components that run as `email`, or that may.
    pub(super) fn run_as(&self, email: &str) -> Vec<String> {
        let may_be = |r: &Runs<'_>| match r {
            Runs::Nobody | Runs::Pool(_) => false,
            Runs::As(e) => *e == email,
            Runs::Default(_) => email.ends_with(DEFAULT_ACCOUNT),
            Runs::Unknown { .. } => true,
        };
        let all = self.list.iter();
        all.filter(|c| c.runs.iter().any(may_be))
            .map(|c| c.of.address.to_string())
            .collect()
    }

    pub(super) fn note(&self, notes: &mut Notes) {
        for (of, text) in &self.notes {
            notes.add(of, text);
        }
    }
}

/// The region of a component, by its own attribute, its zone or its full name.
fn region_of(r: &Resource) -> Option<&str> {
    let in_name = |key: &str, c: &str| {
        let mut segments = r.attrs.text(key)?.split('/').skip_while(move |s| *s != c);
        segments.nth(1).filter(|s| !s.is_empty())
    };
    let last = |v: &'_ str| v.len() - v.rsplit('/').next().map_or(0, str::len);
    for key in ["region", "location"] {
        if let Some(v) = r.attrs.text(key) {
            let v = &v[last(v)..];
            // A cluster may be in one zone, by its `location`.
            return match v.rsplit_once('-') {
                Some((region, letter)) if letter.len() == 1 && region.contains('-') => Some(region),
                _ => Some(v),
            };
        }
    }
    let names = ["id", "self_link", "cluster"];
    let find = |c: &str| names.iter().find_map(|k| in_name(k, c));
    find("regions").or_else(|| find("locations")).or_else(|| {
        let zone = r.attrs.text("zone").map(|v| &v[last(v)..]);
        let (region, letter) = zone.or_else(|| find("zones"))?.rsplit_once('-')?;
        (letter.len() == 1).then_some(region)
    })
}

/// The component of one of [`KINDS`] (Decision 1): its type and its region. What it runs as and its account are
/// written with the permission sets.
pub(super) fn component(r: &Resource, p: &mut Pass<'_>) -> Result<(), BuildError> {
    if p.compute_gcp.get(&r.address).is_none() {
        return Ok(());
    }
    let (word, compromisable) = match r.tf_type.as_str() {
        JOB => ("container", false),
        COMPOSER => ("workflow", true),
        gke::CLUSTER | gke::NODES => ("kubernetes", true),
        _ => ("vm", false),
    };
    let place = match region_of(r) {
        Some(region) => Field::In(vec![p.region_named(region)]),
        None => {
            p.note(format!(
                "{}: the state does not name its region, so it is in no region and no region loss \
                 reaches it",
                r.address
            ));
            Field::Scope("global")
        }
    };
    let mut fields = vec![Field::Type(word), place];
    if compromisable {
        fields.push(Field::Compromisable(true));
    }
    p.declare(r, Ty::Component, fields);
    Ok(())
}
