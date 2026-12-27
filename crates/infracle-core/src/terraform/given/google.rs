//! The components of Google Cloud.

use super::*;
use crate::terraform::compute_gcp::gke;
use crate::terraform::gcp_names::{self, Same, Thing, FUNCTION, INSTANCE, SERVICE};
use crate::terraform::iam_names::joined;

pub(super) fn all<'a>(ids: &'a Ids<'a>, compute: &compute_gcp::Computes<'a>) -> Vec<Given<'a>> {
    let mut of: ByAddress<'a> = compute.given.iter().map(|(a, s)| (*a, s.clone())).collect();
    for r in ids.of_types(&[SERVICE, FUNCTION, INSTANCE]) {
        of.entry(&r.address).or_default().add_from(r);
    }
    let one = |(address, sources): (&'a Address, Sources<'a>)| {
        let mut reading = Reading::new(address, true);
        // A function takes its code when it is updated (docs/compute-roles.md, Decision 7).
        reading.runs = address.tf_type() != FUNCTION;
        for lack in &sources.lacks {
            reading.lack(lack.clone());
            reading.lacks_of_analysis(lack);
        }
        for r in &sources.from {
            reading.sure = sources.is_sure(r);
            read(&mut reading, r);
        }
        reading.sure = true;
        if [gke::CLUSTER, gke::NODES].contains(&address.tf_type()) {
            reading.code.any_image();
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
            to.images_of(a, "template", false, &template);
            to.expect_in(a, "template", &[&["volumes"]], &template);
            let name = what("environment of the build");
            to.code_form(a, "build_config", &what("source"));
            for b in to.blocks(a, "build_config", &name) {
                to.map_of(b, "environment_variables", &name, false);
                // "The Cloud Storage bucket URI where the function source code is located."
                let source = what("source");
                match form(b, "source_location") {
                    Form::Is(Attr::Text(t)) => to.object(Some(t), &source, true),
                    Form::Null => to.null(&source, true),
                    _ => to.lack_code(&source),
                }
            }
        }
        gcp_names::JOB => {
            let template = what("template");
            to.blocks_of(a, "template", &template);
            for t in a.blocks("template") {
                to.expect_in(t, "template", &CONTAINERS, &template);
                to.images_of(t, "template", false, &template);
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
        t if gcp_names::INSTANCE_TEMPLATES.contains(&t) => {
            machine(to, r);
            // A group makes its machines again from it: a family names its newest image, and a name the image that has
            // it then.
            for image in a
                .blocks("disk")
                .iter()
                .filter_map(|d| d.text("source_image"))
            {
                to.machine_image(image.rsplit_once("projects/").map_or(image, |(_, i)| i));
            }
        }
        t if compute_gcp::GROUPS.contains(&t) => {
            to.code_form(a, "all_instances_config", &what("metadata"));
            for b in to.blocks(a, "all_instances_config", &what("metadata")) {
                metadata(to, b, &what("metadata"), false);
            }
        }
        "google_compute_per_instance_config" | "google_compute_region_per_instance_config" => {
            to.code_form(a, "preserved_state", &what("metadata"));
            for b in to.blocks(a, "preserved_state", &what("metadata")) {
                metadata(to, b, &what("metadata"), false);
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
                if let Some(Attr::Block(map)) = s.get("pypi_packages") {
                    packages(to, map);
                }
            }
            bucket(to, r);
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
    metadata(to, &r.attrs, &what("metadata"), false);
    let script = what("startup script");
    to.script_of(&r.attrs, "metadata_startup_script", &script, false);
}

/// The metadata of a machine: "startup-script-url … Second during each boot after the initial boot" (Compute
/// Engine, Linux startup scripts), the scripts beside it, and the `user-data` that cloud-init reads.
fn metadata(to: &mut Reading<'_>, attrs: &Attrs, what: &str, needed: bool) {
    let map = match to.map_of(attrs, "metadata", what, needed) {
        Said::Is(Attr::Block(map)) => map,
        Said::Unknown => return to.lack_code(what),
        _ => return to.code_form(attrs, "metadata", what),
    };
    for (key, value) in map.iter() {
        let called = format!("{key} in {what}");
        if let Attr::Text(t) = value {
            run(to, key, Some(t), &called);
        }
    }
    for key in map.nulls().chain(map.partial()).filter(|k| !map.has(k)) {
        run(to, key, None, &format!("{key} in {what}"));
    }
}

/// What a machine runs of one entry of its metadata.
fn run(to: &mut Reading<'_>, key: &str, value: Option<&str>, what: &str) {
    if key.ends_with("script-url") {
        return to.object(value, what, true);
    }
    // The declaration of a container, in YAML or in JSON, names its image under this key.
    if let Some(t) = value.filter(|_| key.contains("container-declaration")) {
        let images = t.split(['\n', ',', '{', '}']).filter_map(|l| {
            let (name, image) = l.split_once(':')?;
            let bare = |t: &str| {
                let t = t.trim().trim_start_matches("- ");
                t.trim_matches(['"', '\'', ' ']).to_string()
            };
            (bare(name) == "image").then(|| bare(image))
        });
        let images: Vec<String> = images.collect();
        if images.is_empty() {
            to.lack_image(what);
        }
        for image in images {
            to.image(Some(&image), what);
        }
    }
    match value {
        Some(t) if t.contains('\n') || RUN.iter().any(|k| key.contains(k)) => to.script(t, what),
        None if RUN.iter().any(|k| key.contains(k)) => to.lack_code(what),
        _ => {}
    }
}

/// The packages of Python that an environment installs.
fn packages(to: &mut Reading<'_>, map: &Attrs) {
    let names: Vec<String> = map.iter().map(|(name, _)| name.to_string()).collect();
    if !names.is_empty() {
        to.code.note(format!(
            "it installs {} from an index of packages outside the state: whoever may publish one of them runs code in \
             it, and who may is not read",
            joined(&names, "and")
        ));
    }
}

/// The entries of the metadata that run or that name what runs: `startup-script`, `shutdown-script`,
/// `windows-startup-script-ps1`, `sysprep-specialize-script-cmd`, `user-data`, `gce-container-declaration`.
const RUN: [&str; 3] = ["script", "user-data", "container"];

/// "Data from dags/, plugins/ and data/ folders are synchronized to Airflow scheduler(s) and workers" (Composer, Data
/// stored in Cloud Storage): the bucket of the environment, by the attribute that gives it or by the prefix of
/// its DAGs.
fn bucket(to: &mut Reading<'_>, r: &Resource) {
    let what = "the folder of its DAGs";
    let configs = r.attrs.blocks("config").into_iter();
    let prefix = configs.filter_map(|c| c.text("dag_gcs_prefix")).next();
    let storage = r.attrs.blocks("storage_config").into_iter();
    let own = storage.filter_map(|s| s.text("bucket")).next();
    let said = |t: &&str| !t.trim().is_empty() && !is_masked(t);
    match (prefix.filter(said), own.filter(said)) {
        (Some(p), _) => to.object(Some(p), what, true),
        // "Name of an existing Cloud Storage bucket to be used by the environment", with `gs://` or without.
        (None, Some(b)) => to.bucket(Some(b.strip_prefix("gs://").unwrap_or(b)), what, true),
        (None, None) => to.lack_code(what),
    }
}

/// The configurations of nodes in `of`. Where the state holds none, a note on the cluster says what is not
/// known of its nodes.
fn nodes(to: &mut Reading<'_>, of: &Attrs, what: &str) {
    to.code_form(of, "node_config", what);
    for config in to.blocks(of, "node_config", what) {
        to.settings(&json(config), what);
        let name = format!("the metadata of {what}");
        metadata(to, config, &name, false);
    }
}

/// "Project metadata … applies to all VMs in a project".
fn project(to: &mut Reading<'_>, r: &Resource) {
    let what = format!("the metadata of the project in {}", r.address);
    if r.tf_type == "google_compute_project_metadata" {
        return metadata(to, &r.attrs, &what, true);
    }
    let value = match to.text_of(&r.attrs, "value", &what, true) {
        Said::Is(Attr::Text(t)) => Some(t.as_str()),
        Said::Nothing => return,
        _ => None,
    };
    // One whose key the state does not give may be a script.
    let key = r.attrs.text("key").unwrap_or("startup-script");
    run(to, key, value, &format!("{key} in {what}"));
}

fn find<'a>(
    ids: &'a Ids<'a>,
    mut reading: Reading<'a>,
    this: Option<&'a Resource>,
    sources: &Sources<'a>,
) -> Given<'a> {
    let mut secrets: BTreeMap<&'a Address, bool> = BTreeMap::new();
    let mut notes: Vec<String> = Vec::new();
    let all = ids.of_types(&gcp_names::SECRETS);
    for (name, named, _) in std::mem::take(&mut reading.named) {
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
        // Which version it names is not read here, and an old one is not what the secret holds.
        for (s, _) in &found {
            secrets.entry(&s.address).or_default();
        }
    }
    if reading.any_secret {
        let of = this.and_then(|t| gcp_names::project_of(ids, t));
        let here = |s: &&'a Resource| {
            let theirs: Vec<&str> = gcp_names::home(ids, s).into_iter().collect();
            gcp_names::same_project(ids, of, &theirs) != Same::No
        };
        let all: Vec<&'a Resource> = all.iter().copied().filter(here).collect();
        for s in &all {
            secrets.entry(&s.address).or_default();
        }
        notes.push(match all.is_empty() {
            true => aws::NO_SECRET.to_string(),
            false => "the state does not show every secret it is given; it is read as given each secret of its \
                 project that the state holds; an override of its runsAs narrows it"
                .to_string(),
        });
    }
    reading.done(sources, secrets, Map::new(), notes)
}
