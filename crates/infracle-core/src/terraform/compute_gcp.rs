//! The compute of Google Cloud that runs as a service account and is neither an instance, a Cloud Run service
//! nor a function (docs/compute-roles.md, Decisions 1 to 5, 11 and 12): managed instance groups, Cloud Run jobs
//! and Composer environments (P51c), and in [`gke`] GKE clusters and node pools (P51d). What each runs as is found
//! once for the whole state, by the emails it gives; [`iam_gcp`](super::iam_gcp) makes sets of them and has the rows.
//!
//! A template is resolved within the project and the region of the group that names it. One that only may be
//! the one is read, and beside it what the state may not hold. What the state does not say is read toward
//! reachable, with a note.

pub(super) mod gke;
mod network;

use super::alloydb;
use super::build::{path, BuildError, Ids, Pass};
use super::gcp::Gcp;
use super::gcp_names::{self, Same, INSTANCE, INSTANCE_TEMPLATES, JOB};
use super::given::{self, Sources};
use super::iam_names::joined;
use super::messaging::Notes;
use super::position::{through_a_balancer, At, Position};
use super::pubsub::first;
use super::skeleton::{Field, Target, Ty};
use super::state::{Address, Attrs, Resource};
use network::Nets;
use std::collections::{BTreeMap, HashSet};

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

const PER_INSTANCE: [&str; 2] = [
    "google_compute_per_instance_config",
    "google_compute_region_per_instance_config",
];

/// Whether a config of [`PER_INSTANCE`] is, or may be, of the group.
fn of_group(config: &Resource, group: &Resource) -> bool {
    let manager = ["instance_group_manager", "region_instance_group_manager"];
    let named = manager.iter().find_map(|k| config.attrs.text(k));
    let own = [
        group.attrs.text("name"),
        group.id(),
        group.attrs.text("self_link"),
    ];
    let last = named.map(|n| n.rsplit('/').next().unwrap_or(n));
    named.is_none() || own.contains(&named) || own.contains(&last)
}

const USER_WORKLOADS: [&str; 2] = [
    "google_composer_user_workloads_secret",
    "google_composer_user_workloads_config_map",
];

const PROJECT_METADATA: [&str; 2] = [
    "google_compute_project_metadata",
    "google_compute_project_metadata_item",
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
    /// Those of them that the state names for the component itself. Each other is read toward reachable, and a
    /// model may leave it out.
    pub proved: Vec<Runs<'a>>,
    /// Some machine of it has access scopes that may keep its code from what its account may do. They do not
    /// concern the identities of a workload pool.
    pub scoped: bool,
    /// Whoever gets onto a machine of it is in it.
    pub machines: bool,
    pub position: Position<'a>,
}

/// The compute of a state.
#[derive(Default)]
pub(super) struct Computes<'a> {
    pub list: Vec<Compute<'a>>,
    /// The networks, by address or by the id of one that the state only names, in which something may be that no
    /// subnetwork of the state shows.
    pub loose: HashSet<String>,
    /// Those that the state only names in which a service is that no peering gets to, as a Cloud SQL instance.
    pub services: HashSet<String>,
    /// What each is given.
    pub given: BTreeMap<&'a Address, Sources<'a>>,
    /// The templates a group of the state uses, which are read into it.
    folded: HashSet<&'a Address>,
    notes: Vec<(&'a Address, String)>,
}

/// Whether the state does not hold the subnetwork of a network interface.
fn lacks_subnetwork(ids: &Ids<'_>, nic: &Attrs) -> bool {
    let named = nic.text("subnetwork").and_then(|s| ids.by_id(s));
    named.is_none_or(|r| r.tf_type != "google_compute_subnetwork")
}

const SQL: &str = "google_sql_database_instance";
const REDIS: &str = "google_redis_instance";
const FORWARDING_RULES: [&str; 2] = [
    "google_compute_global_forwarding_rule",
    "google_compute_forwarding_rule",
];

/// Whether a forwarding rule is for what is in a network, and not for the Internet.
pub(super) fn is_internal(rule: &Resource) -> bool {
    let scheme = rule.attrs.text("load_balancing_scheme");
    !matches!(scheme, None | Some("EXTERNAL" | "EXTERNAL_MANAGED"))
}

/// Whether an internal forwarding rule is an address of a network. One of Cloud Service Mesh is read by its proxies alone.
pub(super) fn is_addressed(rule: &Resource) -> bool {
    is_internal(rule) && rule.attrs.text("load_balancing_scheme") != Some("INTERNAL_SELF_MANAGED")
}

/// The network that a Cloud SQL or a Memorystore instance names, in which it has a private address.
fn service_network(r: &Resource) -> Option<&str> {
    if r.tf_type == REDIS {
        return r.attrs.text("authorized_network");
    }
    let settings = first(&r.attrs, "settings")?;
    first(settings, "ip_configuration")?.text("private_network")
}

/// Where such an instance, or one of AlloyDB, is by its private address.
fn place_of_service<'a>(nets: &Nets<'a, '_>, r: &'a Resource) -> At<'a> {
    if r.tf_type == alloydb::INSTANCE {
        let mut at = At::default();
        match alloydb::networks(nets.ids, r) {
            Ok(found) => {
                for (network, by) in found {
                    at.add(nets.service(network, by));
                }
            }
            Err(lack) => {
                at.add(nets.service_somewhere());
                at.say(format!(
                    "{lack}; it is written as uncertain(...) in each network that the state has, which \
                     an attacker uses and no flow does"
                ));
            }
        }
        return at;
    }
    service_network(r).map_or_else(At::default, |n| nets.service(n, r))
}

/// The networks that it attaches to.
pub(super) fn attaches_of_service(r: &Resource, p: &mut Pass<'_>) -> Vec<Target> {
    let (ids, gcp) = (p.ids, p.gcp);
    let at = place_of_service(&Nets { ids, gcp }, r);
    for note in &at.notes {
        p.note(format!("{}: {note}", r.address));
    }
    at.targets(r, p)
}

/// Where a network interface of an instance, or an internal forwarding rule, is whose subnetwork the state does not hold.
pub(super) fn place_of<'a>(
    ids: &'a Ids<'a>,
    gcp: &Gcp<'a>,
    nic: &'a Attrs,
    by: &'a Resource,
) -> At<'a> {
    Nets { ids, gcp }.interface(nic, by)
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

/// Whether the access scopes of the machines of this block, `service_account` or `node_config`, let through whatever
/// the account may do. The roles of the account and the scopes each have to allow a call: "Both of these configurations
/// must allow access" (Compute Engine, Service accounts). Only `cloud-platform` is for every service. The provider
/// writes the scopes that the API gives.
pub(super) fn is_unscoped(block: &Attrs) -> bool {
    let all = ["scopes", "oauth_scopes"];
    let mut all = all.iter().flat_map(|k| block.texts(k));
    all.any(|s| s.rsplit('/').next() == Some("cloud-platform"))
}

/// The same of an instance or a template.
pub(super) fn is_unscoped_machine(r: &Resource) -> bool {
    first(&r.attrs, "service_account").is_some_and(is_unscoped)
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
    pub(super) fn analyze(ids: &'a Ids<'a>, gcp: &Gcp<'a>) -> Self {
        let mut out = Computes::default();
        let nets = Nets { ids, gcp };
        let types = [GROUPS[0], GROUPS[1], JOB, COMPOSER];
        for r in ids.of_types(&types).into_iter().filter(|r| !r.is_data()) {
            out.given.insert(&r.address, Sources::of(vec![r]));
            let place;
            let (runs, proved, scoped) = if GROUPS.contains(&r.tf_type.as_str()) {
                let (runs, proved, of, scoped) = out.versions(&nets, r);
                place = of;
                out.about_group(ids, r, &runs);
                (runs, proved, scoped)
            } else {
                let runs = of_service(r);
                place = match r.tf_type.as_str() {
                    JOB => nets.job_place(r),
                    _ => nets.composer_place(r),
                };
                if matches!(runs, Runs::Unknown { .. }) {
                    out.say(
                        r,
                        "the state does not give what it runs as; it is read as running as each \
                         service account of its project; an override of its runsAs narrows it",
                    );
                }
                // "If `oauthScopes` is empty, defaults to" `cloud-platform` (Composer, NodeConfig; the field is of
                // Composer 1).
                let config = first(&r.attrs, "config").and_then(|c| first(c, "node_config"));
                let scoped = config.is_some_and(|c| c.is_set("oauth_scopes") && !is_unscoped(c));
                let proved = !matches!(runs, Runs::Unknown { .. });
                (
                    vec![runs],
                    proved.then_some(runs).into_iter().collect(),
                    scoped,
                )
            };
            if r.tf_type == COMPOSER {
                for w in ids.of_types(&USER_WORKLOADS) {
                    let named = w.attrs.text("environment");
                    let last = named.map(|n| n.rsplit('/').next().unwrap_or(n));
                    let theirs = gcp_names::projects_written(w);
                    let of = gcp_names::project_of(ids, r);
                    let here = gcp_names::same_project(ids, of, &theirs) != Same::No;
                    if here && (last.is_none() || last == r.attrs.text("name")) {
                        out.source(r).add_from(w);
                    }
                }
            }
            out.settle(ids, r);
            out.placed(r, &place);
            out.list.push(Compute {
                of: r,
                runs,
                proved,
                scoped,
                machines: GROUPS.contains(&r.tf_type.as_str()),
                position: Position::new(place),
            });
        }
        out.gke(&nets);
        let mut ats: Vec<At<'a>> = Vec::new();
        for r in ids.of_type(INSTANCE) {
            let cards = r.attrs.blocks("network_interface").into_iter();
            let lacking = cards.filter(|nic| lacks_subnetwork(ids, nic));
            ats.extend(lacking.map(|nic| nets.interface(nic, r)));
        }
        for r in ids.of_types(&FORWARDING_RULES) {
            if is_addressed(r) && lacks_subnetwork(ids, &r.attrs) {
                ats.push(nets.interface(&r.attrs, r));
            }
        }
        for r in ids.of_types(&[SQL, REDIS, alloydb::INSTANCE]) {
            let outside = place_of_service(&nets, r).outside.into_iter();
            out.services.extend(outside.map(|(id, _)| id));
        }
        let placed = out.list.iter().filter_map(|c| c.position.at());
        for at in placed.chain(&ats).filter(|at| at.adrift) {
            let held = at.networks.iter().map(|(n, _)| n.to_string());
            let outside = at.outside.iter().map(|(id, _)| id.clone());
            out.loose.extend(held.chain(outside));
        }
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

    fn placed(&mut self, of: &'a Resource, at: &At<'a>) {
        for note in &at.notes {
            self.say(of, note.clone());
        }
    }

    fn say(&mut self, of: &'a Resource, text: impl Into<String>) {
        self.notes.push((&of.address, text.into()));
    }

    /// What the machines of a group run as, the account of the template of each of its versions, and those that
    /// a template which is surely one of them gives.
    fn versions(
        &mut self,
        nets: &Nets<'a, '_>,
        group: &'a Resource,
    ) -> (Vec<Runs<'a>>, Vec<Runs<'a>>, At<'a>, bool) {
        let ids = nets.ids;
        let mut place = At::default();
        let mut out: Vec<Runs<'a>> = Vec::new();
        let mut proved: Vec<Runs<'a>> = Vec::new();
        let mut scoped = false;
        let mut add = |runs: Runs<'a>, sure: bool| {
            if !out.contains(&runs) {
                out.push(runs);
            }
            if sure && !proved.contains(&runs) {
                proved.push(runs);
            }
        };
        let mut lacks: Vec<String> = Vec::new();
        let versions = group.attrs.blocks("version");
        if versions.is_empty() {
            lacks.push("its versions".to_string());
            place.add(nets.lacks_template(group));
        }
        for v in versions {
            let Some(link) = v.text("instance_template") else {
                lacks.push("the template of a version".to_string());
                place.add(nets.lacks_template(group));
                continue;
            };
            let mut sure = false;
            for t in ids.of_types(&INSTANCE_TEMPLATES) {
                let same = gcp_names::is_template(ids, link, group, t);
                if same == Same::No {
                    continue;
                }
                self.source(group).add_if(t, same == Same::Yes);
                place.add(nets.template_place(group, t, same == Same::Yes));
                if same == Same::Yes {
                    sure = true;
                    self.folded.insert(&t.address);
                }
                scoped |= !is_unscoped_machine(t);
                match of_machine(t) {
                    // The default account is that of the project the machines are in, and the state does
                    // not show which project's a template of another one gives.
                    Some(Runs::Default(_)) => {
                        let one =
                            gcp_names::project_of(ids, t) == gcp_names::project_of(ids, group);
                        add(Runs::Default(group), one && same == Same::Yes);
                        if !one {
                            add(Runs::Default(t), false);
                        }
                    }
                    Some(runs) => add(runs, same == Same::Yes),
                    None => lacks.push(format!("the service account of {}", t.address)),
                }
            }
            if !sure {
                place.add(nets.lacks_template(group));
                lacks.push(format!("the template {}", path(link)));
            }
        }
        for config in ids.of_types(&PER_INSTANCE) {
            if of_group(config, group) {
                self.source(group).add_if(config, false);
            }
        }
        if !lacks.is_empty() {
            let mut given: Vec<String> = lacks.clone();
            given.dedup();
            self.source(group).lacks.push(format!(
                "the state does not settle {}",
                joined(&given, "and")
            ));
            let unknown = Runs::Unknown {
                of: group,
                nobody: true,
            };
            add(unknown, false);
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
        (out, proved, place, scoped)
    }

    fn source(&mut self, of: &'a Resource) -> &mut Sources<'a> {
        self.given.entry(&of.address).or_default()
    }

    /// The backend services that send to the instance groups `own` of `r`, with the note on them. It is no member of
    /// one (Decision 1), so `resistsCompromise` does not see what a load balancer lets through to it.
    fn behind_balancers(
        &mut self,
        ids: &'a Ids<'a>,
        r: &'a Resource,
        own: &[&'a str],
    ) -> Vec<String> {
        // The link of the group or that of its manager: they have one name.
        let group = |link: &str| path(link).replace("/instanceGroupManagers/", "/instanceGroups/");
        let own: Vec<String> = own.iter().map(|link| group(link)).collect();
        let mut serves: Vec<String> = Vec::new();
        for b in ids.of_types(&[
            "google_compute_backend_service",
            "google_compute_region_backend_service",
        ]) {
            let mut backends = b.attrs.blocks("backend").into_iter();
            if backends.any(|x| x.text("group").is_some_and(|g| own.contains(&group(g)))) {
                serves.push(b.address.to_string());
            }
        }
        let mut all = serves.clone();
        let pools = r.attrs.texts("target_pools");
        all.extend(pools.into_iter().map(|p| path(p).to_string()));
        if !all.is_empty() {
            self.say(r, through_a_balancer(&joined(&all, "and")));
        }
        serves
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
        let own: Vec<&str> = r.attrs.text("instance_group").into_iter().collect();
        let serves = self.behind_balancers(ids, r, &own);
        if nobody || serves.is_empty() {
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

    pub(super) fn note(&self, notes: &mut Notes) {
        for (of, text) in &self.notes {
            notes.gave(of, text);
        }
    }
}

/// The metadata of the project of `r`, by the resources of the state that may be of it.
pub(super) fn project_metadata<'a>(ids: &Ids<'a>, r: &'a Resource) -> Vec<&'a Resource> {
    let of = gcp_names::project_of(ids, r);
    let mut found = ids.of_types(&PROJECT_METADATA);
    found.retain(|m| {
        let theirs = gcp_names::projects_written(m);
        gcp_names::same_project(ids, of, &theirs) != Same::No
    });
    found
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
    let position = p.compute_gcp.get(&r.address).map(|c| &c.position);
    let mut fields = vec![Field::Type(word), place];
    fields.extend(position.and_then(|x| x.attaches(r, p)));
    if compromisable {
        fields.push(Field::Compromisable(true));
    }
    p.declare(r, Ty::Component, fields);
    Ok(())
}
