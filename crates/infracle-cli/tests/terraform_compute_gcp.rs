//! The compute of Google Cloud that runs as a service account and is a component of the import
//! (docs/compute-roles.md, Implemented (P51c)): what it runs as, who may put code into it, the Compute Engine
//! default service account, and the verdicts that follow. `prototype/permissions/compute/groups.py` checks the
//! same over random states.

mod common;
use common::*;
use serde_json::{json, Value};

const P: &str = "shop";
const Q: &str = "ops";
const URL: &str = "https://www.googleapis.com/compute/v1/";
const ATK: &str = "serviceAccount:atk@shop.iam.gserviceaccount.com";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    values
        .as_object_mut()
        .unwrap()
        .entry("id")
        .or_insert(json!(name));
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name,
           "schema_version": 0, "values": values})
}

fn with(mut r: Value, more: Value) -> Value {
    for (k, v) in more.as_object().unwrap() {
        r["values"][k] = v.clone();
    }
    r
}

fn email(name: &str, project: &str) -> String {
    format!("{name}@{project}.iam.gserviceaccount.com")
}

fn account_in(name: &str, project: &str) -> Value {
    let email = email(name, project);
    let id = format!("projects/{project}/serviceAccounts/{email}");
    res(
        &format!("google_service_account.{name}"),
        json!({"id": id, "name": id, "account_id": name, "project": project, "email": email}),
    )
}

fn accounts() -> Vec<Value> {
    vec![account_in("atk", P), account_in("run", P)]
}

/// A custom role of `atk` with these permissions, on what `on` says: a `google_<on>_iam_member` with its
/// attributes.
fn holds(label: &str, permissions: &[&str], on: &str, more: Value) -> Vec<Value> {
    let role = format!("projects/{P}/roles/{label}");
    vec![
        res(
            &format!("google_project_iam_custom_role.{label}"),
            json!({"id": role, "name": role, "project": P, "role_id": label, "stage": "GA",
                   "deleted": false, "permissions": permissions}),
        ),
        with(
            res(
                &format!("google_{on}_iam_member.{label}"),
                json!({"role": role, "member": ATK, "condition": []}),
            ),
            more,
        ),
    ]
}

fn atk(permissions: &[&str]) -> Vec<Value> {
    holds("narrow", permissions, "project", json!({"project": P}))
}

/// `google_compute_instance_template.<name>` of `project`, whose machines run as `service_account`.
fn template_in(name: &str, project: &str, service_account: Value) -> Value {
    let id = format!("projects/{project}/global/instanceTemplates/{name}");
    res(
        &format!("google_compute_instance_template.{name}"),
        json!({"id": id, "name": name, "project": project, "numeric_id": "42",
               "self_link": format!("{URL}{id}"),
               "self_link_unique": format!("{URL}{id}?uniqueId=42"),
               "service_account": service_account}),
    )
}

fn runs(name: &str) -> Value {
    json!([{"email": email(name, P), "scopes": []}])
}

/// The group `web` of `project`, one version for each link.
fn group_in(project: &str, links: &[&str]) -> Value {
    let versions: Vec<Value> = links
        .iter()
        .map(|l| json!({"instance_template": l, "name": null, "target_size": []}))
        .collect();
    let id = format!("projects/{project}/zones/asia-northeast1-a/instanceGroupManagers/web");
    res(
        "google_compute_instance_group_manager.web",
        json!({"id": id, "self_link": format!("{URL}{id}"), "name": "web", "project": project,
               "zone": "asia-northeast1-a", "version": versions}),
    )
}

fn link(name: &str) -> String {
    format!("{URL}projects/{P}/global/instanceTemplates/{name}")
}

/// A group whose machines run as `run`.
fn group() -> Vec<Value> {
    vec![
        template_in("web", P, runs("run")),
        group_in(P, &[&link("web")]),
    ]
}

fn job_in(label: &str, project: &str, service_account: Value) -> Value {
    res(
        &format!("google_cloud_run_v2_job.{label}"),
        json!({"id": format!("projects/{project}/locations/asia-northeast1/jobs/job"),
               "name": "job", "project": project, "location": "asia-northeast1",
               "template": [{"template": [{"service_account": service_account}]}]}),
    )
}

fn job() -> Value {
    job_in("job", P, json!(email("run", P)))
}

fn composer() -> Value {
    res(
        "google_composer_environment.air",
        json!({"id": format!("projects/{P}/locations/asia-northeast1/environments/air"),
               "name": "air", "project": P, "region": "asia-northeast1",
               "storage_config": [{"bucket": "dags"}],
               "config": [{"dag_gcs_prefix": "gs://dags/dags",
                           "node_config": [{"service_account": email("run", P)}]}]}),
    )
}

fn project(id: &str, number: &str) -> Value {
    res(
        &format!("google_project.{id}"),
        json!({"id": format!("projects/{id}"), "project_id": id, "number": number, "name": id}),
    )
}

/// A topic, which Editor may delete.
fn topic(project: &str) -> Value {
    res(
        &format!("google_pubsub_topic.{project}"),
        json!({"id": format!("projects/{project}/topics/t"), "name": "t", "project": project}),
    )
}

struct Import {
    _dir: tempfile::TempDir,
    state: String,
    out: String,
}

fn import(parts: Vec<Vec<Value>>) -> Import {
    let mut resources = accounts();
    resources.extend(parts.into_iter().flatten());
    import_of(resources)
}

/// Of these resources and no account beside them.
fn import_of(resources: Vec<Value>) -> Import {
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                       "values": {"root_module": {"resources": resources}}});
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json").display().to_string();
    std::fs::write(&path, state.to_string()).unwrap();
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    Import {
        _dir: dir,
        state: path,
        out: run.stdout,
    }
}

impl Import {
    fn verdict(&self, set: &str, deed: &str, target: &str) -> bool {
        let check = format!("cannot({set}, \"{deed}\", {target})");
        let (_dir, path) = fixture(&format!("{}\n{check}\n", self.out));
        let run = infracle(&["verify", &path]);
        let front = format!("{check}: ");
        match run.stdout.lines().find_map(|l| l.strip_prefix(&front)) {
            Some("unmet") => true,
            Some("met") => false,
            _ => panic!("{check}: {}{}\n{}", run.stdout, run.stderr, self.out),
        }
    }

    /// Whether `google_service_account.atk` may come to do the deed.
    fn may(&self, deed: &str, target: &str) -> bool {
        self.verdict("ServiceAccountAtk", deed, target)
    }

    fn line(&self, name: &str) -> &str {
        let front = format!("const {name}: ");
        let mut lines = self.out.lines();
        lines
            .find(|l| l.starts_with(&front))
            .unwrap_or_else(|| panic!("no {name} in {}", self.out))
    }

    fn runs_as(&self, name: &str) -> &str {
        let line = self.line(name);
        line.split_once("runsAs: [")
            .map_or("", |(_, rest)| rest.split(']').next().unwrap())
    }

    fn noted(&self, owner: &str, text: &str) {
        let front = format!("// note: {owner}: ");
        let mut notes = self.out.lines().filter_map(|l| l.strip_prefix(&front));
        assert!(notes.any(|n| n.contains(text)), "{text}\n{}", self.out);
    }
}

const GROUP: &str = "InstanceGroupManagerWeb";
const GROUP_AT: &str = "google_compute_instance_group_manager.web";
const JOB: &str = "CloudRunV2JobJob";
const DEFAULT: &str = "IdentityComputeShop";
const DEFAULT_AT: &str = "the Compute Engine default service account of shop";

// ---- the components and their rows -------------------------------------------------------------------

#[test]
fn each_kind_is_a_component_in_its_region_that_runs_as_its_account() {
    let out = import(vec![group(), vec![job(), composer()]]);
    for (name, rest) in [
        (GROUP, "type: \"vm\", in: AsiaNortheast1, runsAs: [ServiceAccountRun], account: GcpProjectShop"),
        (JOB, "type: \"container\", in: AsiaNortheast1, runsAs: [ServiceAccountRun], account: GcpProjectShop"),
        (
            "ComposerEnvironmentAir",
            "type: \"workflow\", in: AsiaNortheast1, compromisable: true, runsAs: [ServiceAccountRun], account: GcpProjectShop",
        ),
    ] {
        assert!(out.line(name).contains(rest), "{}", out.out);
    }
    assert!(!out.out.contains("// not modeled:"), "{}", out.out);
    out.noted(
        GROUP_AT,
        "whoever holds compute.instanceGroupManagers.update",
    );
    out.noted(
        "google_composer_environment.air",
        "whoever may write the bucket dags runs code in it",
    );
    // `check` asks no role of them, and `drift` does not compare what they run as.
    let (_dir, path) = fixture(&out.out);
    let run = infracle(&["check", &path]);
    assert!(!run.stdout.contains("OrphanComponent"), "{}", run.stdout);
    let (_dir, path) = fixture(&out.out.replace(
        "in: AsiaNortheast1, runsAs: [ServiceAccountRun]",
        "in: AsiaNortheast1",
    ));
    let run = infracle(&["drift", &path, &out.state]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    assert!(run.stdout.contains("is not compared"), "{}", run.stdout);
}

/// The permission alone gives the deed and the account, or needs `actAs` beside it, or gives nothing.
#[test]
fn each_permission_gives_its_deed_with_what_it_needs() {
    let act_as = "iam.serviceAccounts.actAs";
    let jobs = || vec![job()];
    let env = || vec![composer()];
    type Row = (
        &'static str,
        &'static str,
        &'static str,
        fn() -> Vec<Value>,
        bool,
    );
    let group_: fn() -> Vec<Value> = group;
    let rows: [Row; 13] = [
        (
            "compute.instanceGroupManagers.update",
            "write",
            GROUP,
            group_,
            false,
        ),
        (
            "compute.instanceGroupManagers.update",
            "delete",
            GROUP,
            group_,
            false,
        ),
        (
            "compute.instanceGroupManagers.delete",
            "delete",
            GROUP,
            group_,
            false,
        ),
        (
            "compute.instances.setMetadata",
            "write",
            GROUP,
            group_,
            true,
        ),
        (
            "compute.instances.setServiceAccount",
            "write",
            GROUP,
            group_,
            true,
        ),
        (
            "compute.projects.setCommonInstanceMetadata",
            "write",
            GROUP,
            group_,
            true,
        ),
        ("run.jobs.runWithOverrides", "write", JOB, jobs, false),
        ("run.jobs.update", "write", JOB, jobs, true),
        ("run.jobs.delete", "delete", JOB, jobs, false),
        ("run.jobs.setIamPolicy", "write", JOB, jobs, false),
        ("run.jobs.setIamPolicy", "delete", JOB, jobs, false),
        (
            "composer.environments.executeAirflowCommand",
            "write",
            "ComposerEnvironmentAir",
            env,
            false,
        ),
        (
            "composer.environments.update",
            "write",
            "ComposerEnvironmentAir",
            env,
            false,
        ),
    ];
    for (permission, deed, target, compute, needs) in rows {
        let alone = import(vec![compute(), atk(&[permission])]);
        assert_eq!(
            alone.may(deed, target),
            !needs,
            "{permission}\n{}",
            alone.out
        );
        if deed == "write" {
            assert_eq!(
                alone.may("hold", "ServiceAccountRun"),
                !needs,
                "{permission}"
            );
        }
        if needs {
            let both = import(vec![compute(), atk(&[permission, act_as])]);
            assert!(both.may(deed, target), "{permission}\n{}", both.out);
        }
    }
    let out = import(vec![env(), atk(&["composer.environments.delete"])]);
    assert!(out.may("delete", "ComposerEnvironmentAir"));
    // A machine of a group that is deleted is made again.
    let out = import(vec![group(), atk(&["compute.instances.delete"])]);
    assert!(!out.may("delete", GROUP), "{}", out.out);
}

#[test]
fn a_service_is_deleted_by_who_sets_its_policy_and_written_with_act_as() {
    let service = || {
        let at = format!("projects/{P}/locations/asia-northeast1/services/api");
        vec![res(
            "google_cloud_run_v2_service.api",
            json!({"id": at, "name": "api", "project": P, "location": "asia-northeast1",
                   "template": [{"service_account": email("run", P)}]}),
        )]
    };
    let policy = "run.services.setIamPolicy";
    let out = import(vec![service(), atk(&[policy])]);
    assert!(out.may("delete", "CloudRunV2ServiceApi") && !out.may("write", "CloudRunV2ServiceApi"));
    let out = import(vec![service(), atk(&[policy, "iam.serviceAccounts.actAs"])]);
    assert!(out.may("write", "CloudRunV2ServiceApi"));
}

#[test]
fn a_grant_on_a_job_reaches_that_job_and_none_beside_it() {
    let jobs = vec![job(), job_in("other", Q, json!(email("run", P)))];
    let on = json!({"project": P, "location": "asia-northeast1", "name": "job"});
    let more = holds("n", &["run.jobs.runWithOverrides"], "cloud_run_v2_job", on);
    let out = import(vec![jobs, more]);
    assert!(out.may("write", JOB) && !out.may("write", "CloudRunV2JobOther"));
    assert!(out.may("hold", "ServiceAccountRun"));
}

#[test]
fn a_grant_on_one_instance_reaches_no_group() {
    let on = json!({"project": P, "zone": "asia-northeast1-a", "instance_name": "web-0001"});
    let permissions = ["compute.instances.setMetadata", "iam.serviceAccounts.actAs"];
    let out = import(vec![
        group(),
        holds("n", &permissions, "compute_instance", on),
    ]);
    assert!(!out.may("write", GROUP), "{}", out.out);
}

#[test]
fn a_new_template_puts_any_account_of_the_project_on_a_group() {
    let update = "compute.instanceGroupManagers.update";
    let other = || vec![account_in("admin", P), account_in("far", Q)];
    let out = import(vec![group(), other(), atk(&[update])]);
    assert!(!out.may("hold", "ServiceAccountAdmin"), "{}", out.out);
    let both = [update, "compute.instanceTemplates.create"];
    let out = import(vec![group(), other(), atk(&both)]);
    assert!(out.may("hold", "ServiceAccountAdmin"), "{}", out.out);
    assert!(!out.may("hold", "ServiceAccountFar"), "{}", out.out);
    // Without a group there is no machine to put it on.
    let out = import(vec![other(), atk(&both)]);
    assert!(!out.may("hold", "ServiceAccountAdmin"), "{}", out.out);
}

// ---- templates ---------------------------------------------------------------------------------------

#[test]
fn a_group_that_runs_as_nobody_may_be_given_an_account_and_says_so() {
    let nobody = || {
        vec![
            template_in("web", P, json!([])),
            group_in(P, &[&link("web")]),
        ]
    };
    let update = "compute.instanceGroupManagers.update";
    let out = import(vec![nobody(), atk(&[update])]);
    assert!(!out.may("hold", "ServiceAccountRun"), "{}", out.out);
    out.noted(
        GROUP_AT,
        "no page says whether Compute Engine asks for actAs",
    );
    // A new template, or one that the state may not show.
    for template in ["create", "useReadOnly"] {
        let template = format!("compute.instanceTemplates.{template}");
        let out = import(vec![nobody(), atk(&[update, &template])]);
        assert!(out.may("hold", "ServiceAccountRun"), "{}", out.out);
        assert!(!import(vec![nobody(), atk(&[&template])]).may("hold", "ServiceAccountRun"));
    }
}

#[test]
fn a_template_is_found_by_each_form_of_its_name() {
    let id = format!("projects/{P}/global/instanceTemplates/web");
    for name in [
        id.clone(),
        link("web"),
        format!("{}?uniqueId=42", link("web")),
        link("42"),
        format!("{URL}projects/1001/global/instanceTemplates/web"),
        "global/instanceTemplates/web".to_string(),
    ] {
        // The unique id stands in either of two attributes.
        for lost in ["numeric_id", "self_link_unique"] {
            let mut template = template_in("web", P, runs("run"));
            template["values"][lost] = Value::Null;
            let out = import(vec![
                vec![project(P, "1001"), account_in("admin", P)],
                vec![template, group_in(P, &[&name])],
            ]);
            assert_eq!(
                out.runs_as(GROUP),
                "ServiceAccountRun",
                "{name}\n{}",
                out.out
            );
            assert!(!out.out.contains("does not settle"), "{name}\n{}", out.out);
        }
    }
}

#[test]
fn what_a_group_does_not_say_of_its_versions_is_every_account_of_the_project() {
    let all = [DEFAULT, "ServiceAccountAtk", "ServiceAccountRun"].join(", ");
    let out = import(vec![vec![
        template_in("web", P, runs("run")),
        group_in(P, &[]),
    ]]);
    assert_eq!(out.runs_as(GROUP), all, "{}", out.out);
    out.noted(GROUP_AT, "the state does not settle its versions");
    // The link asks for a unique id that the state does not give of the template.
    let mut template = template_in("web", P, runs("run"));
    template["values"]["numeric_id"] = Value::Null;
    template["values"]["self_link_unique"] = Value::Null;
    let name = format!("{}?uniqueId=42", link("web"));
    let out = import(vec![vec![template, group_in(P, &[&name])]]);
    assert_eq!(out.runs_as(GROUP), all, "{}", out.out);
}

#[test]
fn a_group_that_does_not_roll_out_at_once_may_keep_an_older_template() {
    let mut state = group();
    let out = import(vec![state.clone()]);
    out.noted(GROUP_AT, "keeps the service account of the older one");
    state[1]["values"]["update_policy"] = json!([{"type": "PROACTIVE"}]);
    let out = import(vec![state]);
    assert!(!out.out.contains("older one"), "{}", out.out);
}

#[test]
fn a_group_whose_attributes_give_no_region_has_that_of_its_full_name() {
    let mut state = group();
    let id = format!("projects/{P}/regions/asia-northeast1/instanceGroupManagers/web");
    state[1]["values"]["id"] = json!(id);
    state[1]["values"]["self_link"] = Value::Null;
    state[1]["values"]["zone"] = Value::Null;
    let out = import(vec![state]);
    assert!(
        out.line(GROUP).contains("in: AsiaNortheast1"),
        "{}",
        out.out
    );
}

#[test]
fn a_template_that_may_be_another_leaves_every_account_of_the_project() {
    for name in [
        // Another project, another name, one made again, a regional one, and a project by a number that the
        // state does not know.
        format!("projects/{Q}/global/instanceTemplates/web"),
        link("old"),
        format!("{}?uniqueId=7", link("web")),
        format!("projects/{P}/regions/asia-northeast1/instanceTemplates/web"),
        "projects/1001/global/instanceTemplates/web".to_string(),
        "web".to_string(),
    ] {
        let out = import(vec![
            vec![account_in("admin", P)],
            vec![template_in("web", P, runs("run")), group_in(P, &[&name])],
        ]);
        let all = [
            DEFAULT,
            "ServiceAccountAdmin",
            "ServiceAccountAtk",
            "ServiceAccountRun",
        ];
        assert_eq!(out.runs_as(GROUP), all.join(", "), "{name}\n{}", out.out);
        out.noted(GROUP_AT, "the state does not settle the template");
    }
}

#[test]
fn a_group_runs_as_the_account_of_each_version() {
    let out = import(vec![
        vec![
            account_in("admin", P),
            template_in("web", P, runs("run")),
            template_in("next", P, runs("admin")),
            group_in(P, &[&link("web"), &link("next")]),
        ],
        atk(&["compute.instances.setMetadata"]),
        holds(
            "act",
            &["iam.serviceAccounts.actAs"],
            "service_account",
            json!({"service_account_id": format!("projects/{P}/serviceAccounts/{}", email("run", P))}),
        ),
    ]);
    assert_eq!(out.runs_as(GROUP), "ServiceAccountAdmin, ServiceAccountRun");
    // On a machine of the first version the right on its account is enough.
    assert!(out.may("write", GROUP), "{}", out.out);
}

// ---- no account named --------------------------------------------------------------------------------

#[test]
fn a_template_without_an_account_runs_as_nobody_and_one_without_an_email_as_the_default() {
    let of = |block: Value| {
        import(vec![
            vec![topic(P), template_in("web", P, block)],
            vec![group_in(P, &[&link("web")])],
            atk(&["compute.instanceGroupManagers.update"]),
        ])
    };
    let out = of(json!([]));
    assert_eq!(out.runs_as(GROUP), "");
    assert!(!out.may("delete", "PubsubTopicShop"), "{}", out.out);
    for empty in [
        json!([{"scopes": []}]),
        json!([{"email": "", "scopes": []}]),
    ] {
        let out = of(empty);
        assert_eq!(out.runs_as(GROUP), DEFAULT, "{}", out.out);
        // Editor of the project.
        assert!(out.may("delete", "PubsubTopicShop"), "{}", out.out);
        out.noted(DEFAULT_AT, "unless an organization policy");
    }
    let out = of(Value::Null);
    let all = [DEFAULT, "ServiceAccountAtk", "ServiceAccountRun"];
    assert_eq!(out.runs_as(GROUP), all.join(", "), "{}", out.out);
}

#[test]
fn the_default_account_of_a_template_of_another_project_may_be_of_either() {
    let out = import(vec![
        vec![template_in("web", Q, json!([{"scopes": []}]))],
        vec![group_in(
            P,
            &[&format!("projects/{Q}/global/instanceTemplates/web")],
        )],
    ]);
    let either = format!("IdentityComputeOps, {DEFAULT}");
    assert_eq!(out.runs_as(GROUP), either, "{}", out.out);
}

#[test]
fn an_account_is_read_by_its_full_name_and_default_is_the_default_one() {
    let full = format!("projects/-/serviceAccounts/{}", email("run", P));
    let out = import(vec![vec![job_in("job", P, json!(full))]]);
    assert_eq!(out.runs_as(JOB), "ServiceAccountRun", "{}", out.out);
    let out = import(vec![vec![job_in("job", P, json!("default"))]]);
    assert_eq!(out.runs_as(JOB), DEFAULT, "{}", out.out);
}

#[test]
fn a_state_without_any_account_or_grant_gets_the_default_account() {
    let out = import_of(vec![job_in("job", P, Value::Null)]);
    assert_eq!(out.runs_as(JOB), DEFAULT, "{}", out.out);
    let template = template_in("web", P, json!([{"scopes": []}]));
    let out = import_of(vec![template, group_in(P, &[&link("web")])]);
    assert_eq!(out.runs_as(GROUP), DEFAULT, "{}", out.out);
}

#[test]
fn a_job_a_service_a_function_and_an_environment_without_an_account_run_as_the_default() {
    let at = format!("projects/{P}/locations/asia-northeast1");
    let mut air = composer();
    air["values"]["config"][0]["node_config"][0]["service_account"] = Value::Null;
    let out = import(vec![vec![
        job_in("job", P, Value::Null),
        air,
        res(
            "google_cloud_run_v2_service.api",
            json!({"id": format!("{at}/services/api"), "name": "api", "project": P,
                   "location": "asia-northeast1", "template": [{"service_account": null}]}),
        ),
        res(
            "google_cloudfunctions2_function.fn",
            json!({"id": format!("{at}/functions/fn"), "name": "fn", "project": P,
                   "location": "asia-northeast1",
                   "service_config": [{"service_account_email": null}]}),
        ),
    ]]);
    for name in [
        JOB,
        "ComposerEnvironmentAir",
        "CloudRunV2ServiceApi",
        "Cloudfunctions2FunctionFn",
    ] {
        assert_eq!(out.runs_as(name), DEFAULT, "{}", out.out);
    }
}

/// `google_project_iam_binding` of Editor on `project`, to `members`.
fn editors(project: &str, members: Value) -> Value {
    res(
        "google_project_iam_binding.editors",
        json!({"project": project, "role": "roles/editor", "members": members, "condition": []}),
    )
}

#[test]
fn an_authoritative_binding_without_the_default_account_takes_its_editor_role() {
    let state = |more: Vec<Value>| {
        import(vec![
            vec![topic(P), job_in("job", P, Value::Null)],
            more,
            atk(&["run.jobs.runWithOverrides"]),
        ])
    };
    let deletes = |out: &Import| out.may("delete", "PubsubTopicShop");
    let me = |n: &str| {
        json!([format!(
            "serviceAccount:{n}-compute@developer.gserviceaccount.com"
        )])
    };
    let policy = |data: Value| {
        res(
            "google_project_iam_policy.p",
            json!({"project": P, "policy_data": data}),
        )
    };
    assert!(deletes(&state(vec![])));
    assert!(!deletes(&state(vec![editors(
        P,
        json!(["user:eve@example.com"])
    )])));
    assert!(!deletes(&state(vec![policy(json!(
        json!({"bindings": []}).to_string()
    ))])));
    // One that names it, or may; of another project, or of one that only may be this; or that says nothing.
    assert!(deletes(&state(vec![editors(P, me("1001"))])));
    assert!(deletes(&state(vec![
        project(P, "1001"),
        editors(P, me("1001"))
    ])));
    assert!(deletes(&state(vec![editors(Q, json!([]))])));
    assert!(deletes(&state(vec![editors("2002", json!([]))])));
    assert!(deletes(&state(vec![editors(P, Value::Null)])));
    assert!(deletes(&state(vec![policy(Value::Null)])));
    // Another project's default account is not it.
    let out = state(vec![
        project(P, "1001"),
        project(Q, "2002"),
        editors(P, me("2002")),
    ]);
    assert!(!deletes(&out), "{}", out.out);
}

#[test]
fn the_default_account_has_one_set_whether_its_email_or_its_project_names_it() {
    let email = "1001-compute@developer.gserviceaccount.com";
    let set = "Identity1001ComputeDeveloper";
    let out = import(vec![vec![
        project(P, "1001"),
        job_in("job", P, Value::Null),
        job_in("other", P, json!(email)),
    ]]);
    assert_eq!(out.runs_as(JOB), set, "{}", out.out);
    assert_eq!(out.runs_as("CloudRunV2JobOther"), set);
    assert!(out.line(set).contains("account: GcpProjectShop"));
    // Without the number, the account that the state names by one may be this one.
    let out = import(vec![vec![
        job_in("job", P, Value::Null),
        job_in("other", P, json!(email)),
    ]]);
    assert_eq!(out.runs_as(JOB), format!("{set}, {DEFAULT}"), "{}", out.out);
}

#[test]
fn a_right_on_the_accounts_of_a_project_or_on_the_default_account_reaches_it() {
    let token = ["iam.serviceAccounts.getAccessToken"];
    let bare = || vec![job_in("job", P, Value::Null)];
    let out = import(vec![bare(), atk(&token)]);
    assert!(out.may("hold", DEFAULT), "{}", out.out);
    // A grant on the account itself, which is no resource of the state.
    let email = "1001-compute@developer.gserviceaccount.com";
    let on = json!({"service_account_id": format!("projects/{P}/serviceAccounts/{email}")});
    let more = holds("n", &token, "service_account", on);
    let out = import(vec![vec![project(P, "1001")], bare(), more]);
    assert!(
        out.may("hold", "Identity1001ComputeDeveloper"),
        "{}",
        out.out
    );
    // actAs on the project is actAs on it.
    let update = ["run.jobs.update", "iam.serviceAccounts.actAs"];
    let out = import(vec![bare(), atk(&update)]);
    assert!(out.may("write", JOB), "{}", out.out);
    assert!(!import(vec![bare(), atk(&update[..1])]).may("write", JOB));
}

#[test]
fn an_account_that_is_not_in_the_state_is_a_note_until_a_grant_names_it() {
    let far = email("far", Q);
    let out = import(vec![vec![job_in("job", P, json!(far))]]);
    assert_eq!(out.runs_as(JOB), "", "{}", out.out);
    out.noted(
        "google_cloud_run_v2_job.job",
        &format!("it runs as {far}, which is not in the state"),
    );
    let grant = res(
        "google_pubsub_topic_iam_member.g",
        json!({"topic": "t", "project": P, "role": "roles/pubsub.publisher", "condition": [],
               "member": format!("serviceAccount:{far}")}),
    );
    let out = import(vec![
        vec![job_in("job", P, json!(far)), topic(P), grant],
        atk(&["run.jobs.runWithOverrides"]),
    ]);
    assert_eq!(out.runs_as(JOB), "IdentityFarOps", "{}", out.out);
    assert!(out.may("write", "PubsubTopicShop"), "{}", out.out);
}

#[test]
fn a_right_on_the_accounts_of_a_project_reaches_the_default_account_nothing_runs_as() {
    let token = ["iam.serviceAccounts.getAccessToken"];
    let deletes = |parts: Vec<Vec<Value>>| {
        let out = import([vec![vec![topic(P)]], parts].concat());
        out.may("delete", "PubsubTopicShop")
    };
    // Nothing runs as it, and Editor of the project comes with it.
    assert!(deletes(vec![group(), atk(&token)]));
    assert!(deletes(vec![group(), atk(&["iam.serviceAccounts.actAs"])]));
    assert!(!deletes(vec![group(), atk(&["compute.instances.list"])]));
    // A state without Compute Engine does not say that the project has none.
    let out = import(vec![vec![topic(P)], atk(&token)]);
    assert!(out.may("delete", "PubsubTopicShop"), "{}", out.out);
    out.noted(
        DEFAULT_AT,
        "the state shows nothing of Compute Engine in shop",
    );
    let out = import(vec![group(), atk(&token)]);
    assert!(!out.out.contains("shows nothing of Compute Engine"));
    // The accounts of another project are not this one's.
    let on = json!({"project": Q});
    let out = import(vec![
        vec![topic(P)],
        group(),
        holds("n", &token, "project", on),
    ]);
    assert!(!out.may("delete", "PubsubTopicShop"), "{}", out.out);
}

#[test]
fn an_account_that_only_a_grant_names_may_be_the_one_a_lost_template_names() {
    let grant = res(
        "google_pubsub_topic_iam_member.g",
        json!({"topic": "t", "project": P, "role": "roles/pubsub.admin", "condition": [],
               "member": format!("serviceAccount:{}", email("lost", P))}),
    );
    let update = atk(&["compute.instanceGroupManagers.update"]);
    let state = |templates: Vec<Value>| {
        let more = vec![group_in(P, &[&link("web")]), topic(P), grant.clone()];
        import(vec![templates, more, update.clone()])
    };
    let out = state(vec![]);
    assert!(out.may("delete", "PubsubTopicShop"), "{}", out.out);
    let out = state(vec![template_in("web", P, runs("run"))]);
    assert!(!out.may("delete", "PubsubTopicShop"), "{}", out.out);
    // One of another project may be the one too, so it is not written as what nobody may run as.
    let far = res(
        "google_pubsub_topic_iam_member.far",
        json!({"topic": "t", "project": P, "role": "roles/pubsub.admin", "condition": [],
               "member": format!("serviceAccount:{}", email("far", Q))}),
    );
    let more = vec![group_in(P, &[&link("web")]), topic(P), far];
    let out = import(vec![more, update.clone()]);
    assert!(
        !out.line("IdentityFarOps").contains("trusts:"),
        "{}",
        out.out
    );
    // Or the one of a job whose account the state does not give.
    let run = atk(&["run.jobs.runWithOverrides"]);
    let lost = with(job(), json!({"template": []}));
    let no_editor = editors(P, json!(["user:eve@example.com"]));
    let out = import(vec![vec![lost, topic(P), grant.clone(), no_editor], run]);
    assert!(out.may("delete", "PubsubTopicShop"), "{}", out.out);
}

#[test]
fn an_account_that_a_job_runs_as_is_no_sender_yet() {
    let grant = res(
        "google_pubsub_topic_iam_member.g",
        json!({"topic": "t", "project": P, "role": "roles/pubsub.publisher", "condition": [],
               "member": format!("serviceAccount:{}", email("run", P))}),
    );
    let out = import(vec![vec![job(), topic(P), grant]]);
    out.noted(
        "google_service_account.run",
        "google_cloud_run_v2_job.job is not read as a sender yet",
    );
}

#[test]
fn an_editor_named_by_a_number_may_be_the_default_account_of_the_project() {
    let member = "serviceAccount:1001-compute@developer.gserviceaccount.com";
    let out = import(vec![vec![
        job_in("job", P, Value::Null),
        editors(P, json!([member])),
    ]]);
    assert!(!out.line(DEFAULT).contains("allow: []"), "{}", out.out);
}

// ---- projects, folders and deny policies -------------------------------------------------------------

#[test]
fn a_project_by_a_number_the_state_does_not_know_may_be_the_one_of_a_grant() {
    let mut state = job();
    state["values"]["project"] = json!("1001");
    state["values"]["id"] = Value::Null;
    let run = ["run.jobs.runWithOverrides"];
    let out = import(vec![vec![state.clone()], atk(&run)]);
    assert!(out.may("write", JOB), "{}", out.out);
    out.noted(
        "google_cloud_run_v2_job.job",
        "the state does not settle its project",
    );
    // The number of another project.
    let out = import(vec![
        vec![state, project(Q, "1001"), project(P, "2002")],
        atk(&run),
    ]);
    assert!(!out.may("write", JOB), "{}", out.out);
}

#[test]
fn a_grant_on_the_organization_reaches_the_compute_of_its_projects() {
    let of = |org: &str| {
        let mut p = project(P, "1001");
        p["values"]["org_id"] = json!("99");
        let more = holds(
            "n",
            &[
                "run.jobs.runWithOverrides",
                "compute.instanceGroupManagers.update",
            ],
            "organization",
            json!({"org_id": org}),
        );
        import(vec![vec![p, job()], group(), more])
    };
    let out = of("99");
    assert!(out.may("write", JOB), "{}", out.out);
    assert!(out.may("write", GROUP), "{}", out.out);
    assert!(out.may("hold", "ServiceAccountRun"), "{}", out.out);
    let out = of("88");
    assert!(!out.may("write", JOB), "{}", out.out);
    assert!(!out.may("write", GROUP), "{}", out.out);
}

#[test]
fn a_grant_on_a_folder_reaches_the_jobs_of_its_projects() {
    let mut p = project(P, "1001");
    p["values"]["folder_id"] = json!("77");
    let more = holds(
        "n",
        &["run.jobs.runWithOverrides"],
        "folder",
        json!({"folder": "folders/77"}),
    );
    let out = import(vec![vec![p, job()], more]);
    assert!(out.may("write", JOB), "{}", out.out);
}

/// A deny policy on `project` that denies everybody `permissions`.
fn denies(project: &str, permissions: &[&str]) -> Value {
    res(
        "google_iam_deny_policy.d",
        json!({"parent": format!("cloudresourcemanager.googleapis.com%2Fprojects%2F{project}"),
               "name": "d", "rules": [{"description": "", "deny_rule": [{
                   "denied_principals": ["principalSet://goog/public:all"],
                   "denied_permissions": permissions, "denial_condition": [],
                   "exception_principals": [], "exception_permissions": []}]}]}),
    )
}

#[test]
fn a_deny_closes_a_deed_only_with_every_permission_that_gives_it() {
    let run = "run.googleapis.com/jobs.";
    let all: Vec<String> = ["runWithOverrides", "update", "setIamPolicy"]
        .map(|p| format!("{run}{p}"))
        .into();
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    let state =
        |j: Value, deny: Value| import(vec![vec![j, deny], atk(&["run.jobs.runWithOverrides"])]);
    assert!(!state(job(), denies(P, &all)).may("write", JOB));
    let out = state(job(), denies(P, &all[..2]));
    assert!(out.may("write", JOB), "{}", out.out);
    out.noted(
        "google_iam_deny_policy.d",
        "run.jobs.setIamPolicy also give it",
    );
    // A job that only may be of the project stays open.
    let mut j = job();
    j["values"]["project"] = json!("1001");
    j["values"]["id"] = Value::Null;
    let out = state(j, denies(P, &all));
    assert!(out.may("write", JOB));
    assert!(!out.out.contains("Guardrail"), "{}", out.out);
}

#[test]
fn a_deny_closes_no_account_that_only_may_be_of_the_project() {
    let all = [
        "iam.googleapis.com/serviceAccounts.getAccessToken",
        "iam.googleapis.com/serviceAccounts.implicitDelegation",
        "iam.googleapis.com/serviceAccounts.signBlob",
        "iam.googleapis.com/serviceAccounts.signJwt",
        "iam.googleapis.com/serviceAccounts.setIamPolicy",
        "iam.googleapis.com/serviceAccountKeys.create",
    ];
    let out = import(vec![
        vec![
            job_in("job", P, Value::Null),
            job_in("other", P, json!(BY_NUMBER)),
        ],
        vec![denies(P, &all)],
    ]);
    let line = out.line("DenyD");
    let (_, denied) = line.split_once("deny: [").unwrap();
    let denied = denied.split_once(']').unwrap().0;
    assert!(denied.contains(DEFAULT), "{}", out.out);
    assert!(!denied.contains("Identity1001"), "{}", out.out);
}

const BY_NUMBER: &str = "1001-compute@developer.gserviceaccount.com";

/// Whom a deny binds or leaves out by the folder of the project: the account without a number is of the
/// project, and the one of a number only may be.
#[test]
fn a_deny_binds_who_surely_is_in_a_folder_and_leaves_out_who_may_be() {
    let bounds = |denied: &str, excepted: Value| {
        let mut p = project(P, "1001");
        p["values"]["number"] = Value::Null;
        p["values"]["folder_id"] = json!("77");
        let mut deny = denies(P, &["pubsub.googleapis.com/topics.delete"]);
        let rule = &mut deny["values"]["rules"][0]["deny_rule"][0];
        rule["denied_principals"] = json!([denied]);
        rule["exception_principals"] = excepted;
        let out = import(vec![vec![
            p,
            topic(P),
            job_in("job", P, Value::Null),
            job_in("other", P, json!(BY_NUMBER)),
            deny,
        ]]);
        let line = out.line("DenyD");
        let (_, rest) = line.split_once("bounds: [").unwrap();
        let bounds = rest.split_once(']').unwrap().0;
        ["ServiceAccountRun", DEFAULT, "Identity1001ComputeDeveloper"].map(|n| bounds.contains(n))
    };
    let folder =
        "principalSet://cloudresourcemanager.googleapis.com/folders/77/type/ServiceAccount";
    let all = "principalSet://goog/public:all";
    assert_eq!(bounds(folder, json!([])), [true, true, false]);
    assert_eq!(bounds(all, json!([folder])), [false, false, false]);
    let one = format!("principal://iam.googleapis.com/projects/-/serviceAccounts/{BY_NUMBER}");
    assert_eq!(bounds(all, json!([one])), [true, false, false]);
}

#[test]
fn a_project_is_read_from_the_full_name_and_two_that_disagree_settle_none() {
    let run = atk(&["run.jobs.runWithOverrides"]);
    let mut j = job();
    j["values"]["project"] = Value::Null;
    let out = import(vec![vec![j.clone()], run.clone()]);
    assert!(
        !out.out.contains("does not settle its project"),
        "{}",
        out.out
    );
    assert!(out.may("write", JOB), "{}", out.out);
    j["values"]["project"] = json!(Q);
    let out = import(vec![vec![j], run]);
    out.noted(
        "google_cloud_run_v2_job.job",
        "the state does not settle its project",
    );
}

#[test]
fn an_unknown_account_may_be_the_default_one_of_a_project_the_state_does_not_know() {
    let mut j = job();
    j["values"]["project"] = json!("1001");
    j["values"]["id"] = Value::Null;
    j["values"]["template"] = json!([]);
    let out = import(vec![vec![project(P, "2002"), j]]);
    let runs = out.runs_as(JOB);
    assert!(runs.contains("Identity1001ComputeDeveloper"), "{}", out.out);
    // One that the state holds, without its project.
    let mut own = account_in("own", P);
    own["values"]["email"] = json!(BY_NUMBER);
    own["values"]["project"] = Value::Null;
    let out = import(vec![vec![
        project(P, "1001"),
        own,
        with(job(), json!({"template": []})),
    ]]);
    assert!(
        out.runs_as(JOB).contains("ServiceAccountOwn"),
        "{}",
        out.out
    );
}

#[test]
fn a_group_behind_a_backend_service_asks_for_the_runs_as_of_a_member() {
    let ig = format!("{URL}projects/{P}/zones/asia-northeast1-a/instanceGroups/web");
    let mut state = group();
    state[1]["values"]["instance_group"] = json!(ig);
    state.push(res(
        "google_compute_backend_service.b",
        json!({"name": "b", "project": P, "self_link": format!("{URL}projects/{P}/global/backendServices/b"),
               "backend": [{"group": ig}]}),
    ));
    let out = import(vec![state]);
    out.noted(
        GROUP_AT,
        "it serves google_compute_backend_service.b, and it is no member of that role: a member written by \
         hand needs the runsAs of this one, run@shop.iam.gserviceaccount.com",
    );
}

#[test]
fn the_agent_of_the_google_apis_is_read_as_editor_with_the_conditions_of_that() {
    let out = import(vec![
        vec![topic(P)],
        atk(&["deploymentmanager.deployments.create"]),
    ]);
    assert!(out.may("delete", "PubsubTopicShop"), "{}", out.out);
    out.noted(
        "the Google APIs Service Agent of shop",
        "where the project was created before April 2026 or has the Cloud Deployment Manager API enabled",
    );
}
