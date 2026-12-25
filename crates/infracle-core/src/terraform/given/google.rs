//! The components of Google Cloud.

use super::*;
use crate::terraform::compute_gcp::gke;
use crate::terraform::gcp_names::{self, Same, Thing, FUNCTION, INSTANCE, SERVICE};

pub(super) fn all<'a>(ids: &'a Ids<'a>, compute: &compute_gcp::Computes<'a>) -> Vec<Given<'a>> {
    let mut of: ByAddress<'a> = compute.given.iter().map(|(a, s)| (*a, s.clone())).collect();
    for r in ids.of_types(&[SERVICE, FUNCTION, INSTANCE]) {
        of.entry(&r.address).or_default().add_from(r);
    }
    let one = |(address, sources): (&'a Address, Sources<'a>)| {
        let mut reading = Reading::new(address, true);
        for lack in &sources.lacks {
            reading.lack(lack.clone());
        }
        for r in &sources.from {
            read(&mut reading, r);
        }
        let this = ids.resources().iter().find(|r| &r.address == address);
        if let Some(this) = this.filter(|r| is_machines(&r.tf_type)) {
            for r in compute_gcp::project_metadata(ids, this) {
                project(&mut reading, r);
            }
        }
        find(ids, reading, this, &sources)
    };
    of.into_iter().map(one).collect()
}

/// Where a container of Cloud Run is given something.
const CONTAINERS: [&[&str]; 3] = [
    &["containers", "env"],
    &["containers", "args"],
    &["containers", "command"],
];

/// Whether the machines of a component read the metadata of their project.
fn is_machines(tf_type: &str) -> bool {
    tf_type == INSTANCE
        || compute_gcp::GROUPS.contains(&tf_type)
        || [gke::CLUSTER, gke::NODES].contains(&tf_type)
}

fn read(to: &mut Reading<'_>, r: &Resource) {
    let own = to.of;
    let what = |part: &str| call(own, part, r);
    let a = &r.attrs;
    match r.tf_type.as_str() {
        SERVICE => {
            let template = what("template");
            to.blocks_of(a, "template", &template);
            to.expect_in(a, "template", &CONTAINERS, &template);
            to.expect_in(a, "template", &[&["volumes"]], &template);
            let name = what("environment of the build");
            for b in to.blocks(a, "build_config", &name) {
                to.map_of(b, "environment_variables", &name, false);
            }
        }
        gcp_names::JOB => {
            let template = what("template");
            to.blocks_of(a, "template", &template);
            for t in a.blocks("template") {
                to.expect_in(t, "template", &CONTAINERS, &template);
                to.expect_in(t, "template", &[&["volumes"]], &template);
            }
        }
        FUNCTION => {
            let configs = a.blocks("service_config");
            if configs.is_empty() {
                to.lack_all(format!("the state does not give {}", what("settings")));
            }
            for c in configs {
                function(to, c, &what("environment"));
            }
            let name = what("environment of the build");
            for b in to.blocks(a, "build_config", &name) {
                to.map_of(b, "environment_variables", &name, false);
            }
        }
        INSTANCE => machine(to, r),
        t if gcp_names::INSTANCE_TEMPLATES.contains(&t) => machine(to, r),
        t if compute_gcp::GROUPS.contains(&t) => {
            for b in to.blocks(a, "all_instances_config", &what("metadata")) {
                to.map_of(b, "metadata", &what("metadata"), false);
            }
        }
        "google_compute_per_instance_config" | "google_compute_region_per_instance_config" => {
            for b in to.blocks(a, "preserved_state", &what("metadata")) {
                to.map_of(b, "metadata", &what("metadata"), false);
            }
        }
        compute_gcp::COMPOSER => {
            let configs = a.blocks("config");
            let software: Vec<&Attrs> = configs
                .iter()
                .flat_map(|c| c.blocks("software_config"))
                .collect();
            if software.is_empty() {
                to.lack(format!("the state does not give {}", what("settings")));
            }
            for s in software {
                to.map_of(s, "env_variables", &what("environment"), false);
                let airflow = what("settings of Airflow");
                to.map_of(s, "airflow_config_overrides", &airflow, false);
            }
        }
        // Kubernetes secrets and config maps of the environment. No permission on the environment shows them.
        "google_composer_user_workloads_secret" | "google_composer_user_workloads_config_map" => {
            to.inside = true;
            to.map_of(a, "data", &r.address.to_string(), true);
            to.inside = false;
        }
        gke::CLUSTER => {
            nodes(to, a, &what("nodes"));
            for pool in to.blocks(a, "node_pool", &what("nodes")) {
                nodes(to, pool, &what("nodes"));
            }
        }
        gke::NODES => nodes(to, a, &what("nodes")),
        _ => to.cluster(r),
    }
}

fn function(to: &mut Reading<'_>, config: &Attrs, what: &str) {
    to.map_of(config, "environment_variables", what, false);
    for (key, name) in [
        ("secret_environment_variables", "key"),
        ("secret_volumes", "mount_path"),
    ] {
        for s in config.blocks(key) {
            let name = s.text(name).unwrap_or("a secret");
            match s.text("secret") {
                Some(secret) => to.google_secret(name, secret, s.text("project_id")),
                None => to.unnamed(name),
            }
        }
        if !is_whole_list(config, key) {
            to.unnamed("one of its secrets");
        }
    }
}

/// The metadata of a machine, and the script that the provider writes beside it.
fn machine(to: &mut Reading<'_>, r: &Resource) {
    let own = to.of;
    let what = |part: &str| call(own, part, r);
    to.map_of(&r.attrs, "metadata", &what("metadata"), false);
    let script = what("startup script");
    to.text_of(&r.attrs, "metadata_startup_script", &script, false);
}

/// The configurations of nodes in `of`. Where the state holds none, a note on the cluster says what is not
/// known of its nodes.
fn nodes(to: &mut Reading<'_>, of: &Attrs, what: &str) {
    for config in to.blocks(of, "node_config", what) {
        to.settings(&json(config), what);
        let metadata = format!("the metadata of {what}");
        to.map_of(config, "metadata", &metadata, false);
    }
}

/// "Project metadata … applies to all VMs in a project".
fn project(to: &mut Reading<'_>, r: &Resource) {
    let what = format!("the metadata of the project in {}", r.address);
    if r.tf_type == "google_compute_project_metadata" {
        return to.map_of(&r.attrs, "metadata", &what, true);
    }
    to.text_of(&r.attrs, "value", &what, true);
}

fn find<'a>(
    ids: &'a Ids<'a>,
    mut reading: Reading<'a>,
    this: Option<&'a Resource>,
    sources: &Sources<'a>,
) -> Given<'a> {
    let mut secrets: BTreeSet<&'a Address> = BTreeSet::new();
    let mut notes: Vec<String> = Vec::new();
    let all = ids.of_types(&gcp_names::SECRETS);
    for (name, named) in std::mem::take(&mut reading.named) {
        let Named::Google { secret, project } = &named else {
            continue;
        };
        if secret.contains(' ') || secret.is_empty() {
            reading.any_secret = true;
            let lack = format!("the state does not say which secret {name} is");
            reading.lacks_inside.insert(lack);
            continue;
        }
        // "projects/{project}/locations/{location}/secrets/{secret}" is a regional one.
        let thing = match secret.contains("/locations/") {
            true => Thing::RegionalSecret,
            false => Thing::Secret,
        };
        let found: Vec<(&'a Resource, Same)> = all
            .iter()
            .filter(|s| Thing::of(&s.tf_type) == Some(thing))
            .map(|s| {
                let named = gcp_names::Name::given(thing, secret, project.as_deref(), this);
                (*s, gcp_names::same(ids, &[named], &gcp_names::names_of(s)))
            })
            .filter(|(_, same)| *same != Same::No)
            .collect();
        if !found.iter().any(|(_, same)| *same == Same::Yes) {
            let maybe: Vec<String> = found.iter().map(|(s, _)| s.address.to_string()).collect();
            notes.push(match maybe.is_empty() {
                true => format!(
                    "it is given the secret {secret}, which is not in the state; what that holds is not read"
                ),
                false => format!(
                    "it is given the secret {secret}, which may be {}, and may be one that the state does \
                     not hold; it is read as each of the state",
                    maybe.join(" or ")
                ),
            });
        }
        secrets.extend(found.iter().map(|(s, _)| &s.address));
    }
    if reading.any_secret {
        let of = this.and_then(|t| gcp_names::project_of(ids, t));
        let here = |s: &&'a Resource| {
            let theirs: Vec<&str> = gcp_names::home(ids, s).into_iter().collect();
            gcp_names::same_project(ids, of, &theirs) != Same::No
        };
        let all: Vec<&'a Resource> = all.iter().copied().filter(here).collect();
        secrets.extend(all.iter().map(|s| &s.address));
        notes.push(match all.is_empty() {
            true => aws::NO_SECRET.to_string(),
            false => "the state does not show every secret it is given; it is read as given each secret of its \
                 project that the state holds; an override of its runsAs narrows it"
                .to_string(),
        });
    }
    reading.done(sources, secrets, Map::new(), notes)
}
