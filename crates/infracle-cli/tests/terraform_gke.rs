//! GKE clusters and node pools as components of the import (docs/compute-roles.md, Implemented (P51d)): what
//! their nodes and pods run as, who may put code into them, and the verdicts that follow.
//! `prototype/permissions/compute/gke.py` checks the same over random states.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};

const P: &str = "shop";
const Q: &str = "ops";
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

fn project(id: &str, number: &str) -> Value {
    res(
        &format!("google_project.{id}"),
        json!({"id": format!("projects/{id}"), "project_id": id, "number": number, "name": id}),
    )
}

struct Import {
    _dir: tempfile::TempDir,
    state: String,
    /// Without the marks, and with them.
    out: String,
    marked: String,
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
        out: unmarked(&path, &run.stdout),
        marked: run.stdout,
        state: path,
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

    /// `drift` and `--check` find nothing between the state and its own import.
    fn is_followed(&self) {
        for text in [&self.out, &self.marked] {
            let (_dir, path) = fixture(text);
            let run = infracle(&["drift", &path, &self.state]);
            assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
        }
        let (_dir, path) = fixture(&self.marked);
        let run = infracle(&["import", "terraform", &self.state, "-o", &path, "--check"]);
        assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    }
}

// ---- a cluster ---------------------------------------------------------------------------------------

const R: &str = "asia-northeast1";
const CLUSTER: &str = "ContainerClusterMain";
const NODES: &str = "ContainerNodePoolWeb";

fn path(project: &str, location: &str, name: &str) -> String {
    format!("projects/{project}/locations/{location}/clusters/{name}")
}

fn nodes(account: &str) -> Value {
    json!([{"service_account": account, "machine_type": "e2-medium"}])
}

fn cluster_in(label: &str, project: &str, location: &str, name: &str) -> Value {
    res(
        &format!("google_container_cluster.{label}"),
        json!({"id": path(project, location, name), "name": name, "project": project, "location": location,
               "self_link": format!("https://container.googleapis.com/v1/{}", path(project, location, name)),
               "enable_autopilot": null, "node_pool": [], "node_config": [], "remove_default_node_pool": true,
               "cluster_autoscaling": [], "workload_identity_config": []}),
    )
}

/// The node pool `web` of `cluster`, as the resource names it.
fn pool_in(label: &str, project: &str, location: &str, cluster: &str, account: &str) -> Value {
    res(
        &format!("google_container_node_pool.{label}"),
        json!({"id": format!("projects/{project}/locations/{location}/clusters/{cluster}/nodePools/web"),
               "name": "web", "project": project, "location": location, "cluster": cluster,
               "node_config": nodes(account)}),
    )
}

/// The cluster `main`, whose node pool `web` runs as `run`.
fn cluster() -> Vec<Value> {
    vec![
        cluster_in("main", P, R, "main"),
        pool_in("web", P, R, "main", &email("run", P)),
    ]
}

/// The cluster in the workload identity pool of `project`.
fn in_pool(project: &str) -> Vec<Value> {
    let mut all = cluster();
    all[0]["values"]["workload_identity_config"] =
        json!([{"workload_pool": format!("{project}.svc.id.goog")}]);
    all
}

/// The account `name` of the shop, which the workload identity `member` may act as.
fn acts(name: &str, member: &str) -> Vec<Value> {
    vec![
        account_in(name, P),
        res(
            &format!("google_service_account_iam_member.{name}"),
            json!({"service_account_id": format!("projects/{P}/serviceAccounts/{}", email(name, P)),
                   "role": "roles/iam.workloadIdentityUser", "member": member, "condition": []}),
        ),
    ]
}

fn ksa(project: &str) -> String {
    format!("serviceAccount:{project}.svc.id.goog[prod/app]")
}

const INTO: &[&str] = &["container.pods.create"];

// ---- what it runs as ---------------------------------------------------------------------------------

#[test]
fn a_cluster_and_its_node_pool_run_as_the_nodes_and_the_pool() {
    let import = import(vec![in_pool(P), acts("app", &ksa(P)), atk(INTO)]);
    for name in [CLUSTER, NODES] {
        assert_eq!(
            import.runs_as(name),
            "IdentityShopSvcIdGoogProdApp, ServiceAccountRun",
            "{}",
            import.out
        );
        let line = import.line(name);
        assert!(
            line.contains(r#"type: "kubernetes", in: AsiaNortheast1, attaches: [Internet], compromisable: true"#),
            "{line}"
        );
        assert!(line.contains("account: GcpProjectShop"), "{line}");
        assert!(import.may("write", name));
        assert!(!import.may("delete", name));
    }
    assert!(import.may("hold", "ServiceAccountRun") && import.may("hold", "ServiceAccountApp"));
    assert!(
        !import.out.contains("not modeled: google_container"),
        "{}",
        import.out
    );
    import.noted("google_container_cluster.main", "what its RBAC gives whom");
    import.is_followed();
}

#[test]
fn each_way_an_account_gets_onto_nodes_is_read() {
    let run = email("run", P);
    let named = json!([{"service_account": run}]);
    let auto = |enabled: bool, defaults: Value| json!([{"enabled": enabled, "auto_provisioning_defaults": defaults}]);
    let of = |more: Value| {
        let import = import(vec![vec![with(cluster_in("main", P, R, "main"), more)]]);
        import.is_followed();
        import.runs_as(CLUSTER).to_string()
    };
    let default = "IdentityComputeShop";
    for (more, runs) in [
        (
            json!({"node_pool": [{"name": "a", "node_config": named}]}),
            "ServiceAccountRun",
        ),
        (
            json!({"node_pool": [{"name": "a", "node_config": nodes("default")}]}),
            default,
        ),
        (
            json!({"node_pool": [{"name": "a", "node_config": nodes("")}]}),
            default,
        ),
        (
            json!({"node_pool": [{"name": "a", "node_config": [{"service_account": null}]}]}),
            default,
        ),
        (json!({"node_config": named}), "ServiceAccountRun"),
        (
            json!({"node_pool": [{"name": "a", "node_config": named}], "cluster_autoscaling": auto(true, nodes("default"))}),
            "IdentityComputeShop, ServiceAccountRun",
        ),
        (
            json!({"node_pool": [{"name": "a", "node_config": named}], "cluster_autoscaling": auto(true, json!([]))}),
            "IdentityComputeShop, ServiceAccountRun",
        ),
        (
            json!({"node_pool": [{"name": "a", "node_config": named}], "cluster_autoscaling": auto(false, nodes("default"))}),
            "ServiceAccountRun",
        ),
        (
            json!({"enable_autopilot": true, "cluster_autoscaling": auto(false, named.clone())}),
            "ServiceAccountRun",
        ),
        (json!({"enable_autopilot": true}), default),
    ] {
        assert_eq!(of(more.clone()), runs, "{more}");
    }
    // A block that the state does not give says nothing, for Autopilot too, which always makes its own nodes.
    let open = |more: Value| {
        let shown = json!({"node_pool": [{"name": "a", "node_config": named}], "cluster_autoscaling": null});
        import(vec![vec![with(
            with(cluster_in("main", P, R, "main"), shown),
            more,
        )]])
    };
    let out = open(json!({}));
    let every = "IdentityComputeShop, ServiceAccountAtk, ServiceAccountRun";
    assert_eq!(out.runs_as(CLUSTER), every, "{}", out.out);
    out.noted(
        "google_container_cluster.main",
        "it makes node pools by itself",
    );
    let auto = open(json!({"enable_autopilot": true}));
    assert_eq!(auto.runs_as(CLUSTER), every, "{}", auto.out);
    // The pool that the resource made first and deleted has no nodes.
    let stale = json!({"node_config": nodes("default")});
    let state = |removed: bool| {
        let mut all = cluster();
        all[0] = with(
            with(all[0].clone(), stale.clone()),
            json!({"remove_default_node_pool": removed}),
        );
        import(vec![all]).runs_as(CLUSTER).to_string()
    };
    assert_eq!(state(true), "ServiceAccountRun");
    assert_eq!(state(false), "IdentityComputeShop, ServiceAccountRun");
}

/// The state may leave out a list, a block or an account: each account of the project may be the one.
#[test]
fn nodes_that_the_state_does_not_show_run_as_each_account_of_the_project() {
    let all = |mut c: Value, gone: &str| {
        c["values"].as_object_mut().unwrap().remove(gone);
        import(vec![vec![c, account_in("far", Q)]])
    };
    let every = "IdentityComputeShop, ServiceAccountAtk, ServiceAccountRun";
    let named = with(
        cluster_in("main", P, R, "main"),
        json!({"node_config": nodes(&email("run", P))}),
    );
    let out = all(named, "node_pool");
    assert_eq!(out.runs_as(CLUSTER), every, "{}", out.out);
    out.noted(
        "google_container_cluster.main",
        "does not list its node pools",
    );
    let empty = with(
        cluster_in("main", P, R, "main"),
        json!({"node_pool": [{"name": "a", "node_config": []}]}),
    );
    assert_eq!(all(empty, "x").runs_as(CLUSTER), every);
    // One node pool says nothing of another.
    let beside = json!({"node_pool": [{"name": "a", "node_config": nodes(&email("run", P))},
                                      {"name": "b", "node_config": []}]});
    let beside = with(cluster_in("main", P, R, "main"), beside);
    assert_eq!(all(beside, "x").runs_as(CLUSTER), every);
    let mut silent = cluster();
    silent[1]["values"]["node_config"] = json!([{"machine_type": "e2-medium"}]);
    assert_eq!(import(vec![silent]).runs_as(NODES), every);
}

#[test]
fn an_account_that_is_not_in_the_state_is_named_in_a_note() {
    let mut all = cluster();
    all[1]["values"]["node_config"] = nodes(&email("gone", P));
    let import = import(vec![all]);
    assert_eq!(import.runs_as(CLUSTER), "");
    for on in [
        "google_container_cluster.main",
        "google_container_node_pool.web",
    ] {
        import.noted(
            on,
            "it runs as gone@shop.iam.gserviceaccount.com, which is not in the state",
        );
    }
}

#[test]
fn a_pool_is_the_one_that_the_cluster_says() {
    let state = |project: &str| {
        let mut all = in_pool(project);
        all.extend(acts("app", &ksa(P)));
        all.extend(acts("far", &ksa(Q)));
        all.extend(atk(INTO));
        all
    };
    let shop = import(vec![state(P)]);
    assert!(shop.may("hold", "ServiceAccountApp") && !shop.may("hold", "ServiceAccountFar"));
    // The pool may be of another project than the cluster.
    let fleet = import(vec![state(Q)]);
    assert!(!fleet.may("hold", "ServiceAccountApp") && fleet.may("hold", "ServiceAccountFar"));
    // One that states no pool is in none, and one that states nothing may be in each.
    let config = |value: Option<Value>, autopilot: bool| {
        let mut all = state(P);
        let values = all[0]["values"].as_object_mut().unwrap();
        values.remove("workload_identity_config");
        values.insert("enable_autopilot".into(), json!(autopilot));
        if let Some(v) = value {
            values.insert("workload_identity_config".into(), v);
        }
        let out = import(vec![all]);
        let held = (
            out.may("hold", "ServiceAccountApp"),
            out.may("hold", "ServiceAccountFar"),
        );
        if held.0 {
            out.noted(
                "google_container_cluster.main",
                "does not give its workload identity pool",
            );
        }
        held
    };
    assert_eq!(config(Some(json!([])), false), (false, false));
    assert_eq!(config(Some(json!([])), true), (true, true));
    assert_eq!(config(Some(json!(null)), false), (true, true));
    assert_eq!(config(None, false), (true, true));
    assert_eq!(
        config(Some(json!([{"workload_pool": null}])), false),
        (true, true)
    );
}

#[test]
fn an_identity_of_a_pool_has_two_forms() {
    let front = format!(
        "//iam.googleapis.com/projects/1001/locations/global/workloadIdentityPools/{P}.svc.id.goog"
    );
    let cluster = format!("https://container.googleapis.com/v1/{}", path(P, R, "main"));
    for member in [
        ksa(P),
        format!("principal:{front}/subject/ns/prod/sa/app"),
        format!("principalSet:{front}/namespace/prod"),
        format!("principalSet:{front}/kubernetes.cluster/{cluster}"),
    ] {
        let out = import(vec![in_pool(P), acts("app", &member), atk(INTO)]);
        assert!(
            out.may("hold", "ServiceAccountApp"),
            "{member}\n{}",
            out.out
        );
    }
    // One of another kind of pool is no pod.
    let github = "principalSet://iam.googleapis.com/projects/1001/locations/global/workloadIdentityPools/github/*";
    assert!(
        !import(vec![in_pool(P), acts("app", github), atk(INTO)]).may("hold", "ServiceAccountApp")
    );
}

// ---- which cluster -----------------------------------------------------------------------------------

#[test]
fn a_node_pool_is_of_the_cluster_of_its_name_project_and_location() {
    let run = email("run", P);
    let clusters = || {
        vec![
            cluster_in("main", P, R, "main"),
            cluster_in("far", Q, R, "main"),
            cluster_in("us", P, "us-central1", "main"),
            cluster_in("next", P, R, "next"),
        ]
    };
    let of = |pool: Value| {
        let out = import(vec![clusters(), vec![pool]]);
        let on = [
            "ContainerClusterMain",
            "ContainerClusterFar",
            "ContainerClusterUs",
            "ContainerClusterNext",
        ];
        let runs = on.map(|c| out.runs_as(c).contains("ServiceAccountRun"));
        // One without nodes in the state runs as each account of its project.
        (runs[0], runs[1], out)
    };
    let names = [
        "main".to_string(),
        path(P, R, "main"),
        format!("projects/{P}/zones/{R}/clusters/main"),
        format!("https://container.googleapis.com/v1/{}", path(P, R, "main")),
    ];
    for name in names {
        let (main, far, out) = of(pool_in("web", P, R, &name, &run));
        assert!(main && !far, "{name}\n{}", out.out);
        assert_eq!(
            out.runs_as(NODES),
            "ServiceAccountRun",
            "{name}\n{}",
            out.out
        );
    }
    // Without its project, by its name, it may be of both, or of one that is not in the state.
    let bare = json!({"project": null, "id": null});
    let (main, far, out) = of(with(pool_in("web", P, R, "main", &run), bare));
    assert!(main && far, "{}", out.out);
    out.noted(
        "google_container_node_pool.web",
        "may be google_container_cluster.main or google_container_cluster.far",
    );
}

/// The `id` of a made-up state is no path.
#[test]
fn a_node_pool_may_name_its_cluster_by_its_id() {
    let mut all = cluster();
    all[0]["values"]["id"] = json!("wy69t76q");
    all[1]["values"]["cluster"] = json!("wy69t76q");
    assert_eq!(import(vec![all]).runs_as(CLUSTER), "ServiceAccountRun");
}

#[test]
fn a_node_pool_whose_cluster_is_not_in_the_state_runs_as_each_account_and_identity() {
    let state = vec![cluster().pop().unwrap(), account_in("other", P)];
    let out = import(vec![state, acts("app", &ksa(Q)), atk(INTO)]);
    let runs = "IdentityComputeShop, IdentityOpsSvcIdGoogProdApp, ServiceAccountApp, ServiceAccountAtk, ServiceAccountOther, ServiceAccountRun";
    assert_eq!(out.runs_as(NODES), runs, "{}", out.out);
    out.noted(
        "google_container_node_pool.web",
        "its cluster is not in the state",
    );
    assert!(out.may("write", NODES));
}

#[test]
fn a_cluster_of_one_zone_is_in_the_region() {
    let import = import(vec![vec![cluster_in(
        "main",
        P,
        "asia-northeast1-b",
        "main",
    )]]);
    assert!(
        import.line(CLUSTER).contains("in: AsiaNortheast1,"),
        "{}",
        import.out
    );
    assert!(!import.out.contains("AsiaNortheast1B"), "{}", import.out);
}

// ---- the rows ----------------------------------------------------------------------------------------

/// Each row of Decision 4 on a GKE cluster, by the data of `sources.py`.
#[test]
fn each_permission_of_the_memo_reaches_the_cluster() {
    let rows = include_str!("../../../prototype/permissions/compute/data/gcp-rows.tsv");
    let mut read = 0;
    for f in rows.lines().map(|l| l.split('\t').collect::<Vec<_>>()) {
        if f.len() < 3 || f[2] != "gke" || !["write", "delete"].contains(&f[1]) {
            continue;
        }
        read += 1;
        let mut permissions = vec![f[0]];
        permissions.extend(
            f.get(6)
                .and_then(|x| x.split(" or ").next())
                .filter(|x| !x.is_empty()),
        );
        let out = import(vec![cluster(), atk(&permissions)]);
        assert!(out.may(f[1], CLUSTER), "{permissions:?}\n{}", out.out);
        assert_eq!(out.may("write", NODES), f[1] == "write", "{permissions:?}");
    }
    assert_eq!(read, 65);
}

#[test]
fn a_permission_that_writes_only_beside_another_asks_for_it_on_the_same_cluster() {
    for (permission, beside) in [
        (
            "container.clusterRoleBindings.create",
            &["container.clusterRoles.bind"][..],
        ),
        (
            "container.roleBindings.update",
            &["container.roles.bind", "container.clusterRoles.bind"],
        ),
        ("container.roles.update", &["container.roles.escalate"]),
        (
            "container.clusterRoles.update",
            &["container.clusterRoles.escalate"],
        ),
        (
            "container.certificateSigningRequests.approve",
            &["container.certificateSigningRequests.create"],
        ),
    ] {
        let alone = import(vec![cluster(), atk(&[permission])]);
        assert!(!alone.may("write", CLUSTER), "{permission}\n{}", alone.out);
        alone.noted(
            "google_container_cluster.main",
            &format!("holds {permission} but not {}", beside.join(" or ")),
        );
        for second in beside {
            assert!(import(vec![cluster(), atk(&[permission, second])]).may("write", CLUSTER));
            // From two grants of the same member, on the project of the cluster and on another.
            let two = |project: &str| {
                let more = holds("more", &[second], "project", json!({"project": project}));
                import(vec![cluster(), atk(&[permission]), more]).may("write", CLUSTER)
            };
            assert!(two(P) && !two(Q), "{permission} {second}");
        }
    }
}

#[test]
fn a_grant_reaches_the_clusters_of_its_project_folder_and_organization() {
    let shop = |place: Value| with(project(P, "1001"), place);
    let of = |on: &str, on_what: Value, place: Value| {
        import(vec![
            cluster(),
            vec![shop(place)],
            holds("narrow", INTO, on, on_what),
        ])
        .may("write", CLUSTER)
    };
    let folder = json!({"folder_id": "77", "org_id": ""});
    let org = json!({"folder_id": "", "org_id": "99"});
    assert!(of("project", json!({"project": "1001"}), org.clone()));
    assert!(!of("project", json!({"project": Q}), org.clone()));
    assert!(of(
        "folder",
        json!({"folder": "folders/77"}),
        folder.clone()
    ));
    assert!(!of("folder", json!({"folder": "folders/77"}), org.clone()));
    assert!(of("organization", json!({"org_id": "99"}), org));
    // A condition on one cluster is not read.
    let one = json!([{"title": "one", "expression": "resource.name == \"x\""}]);
    let out = import(vec![
        cluster(),
        holds(
            "narrow",
            INTO,
            "project",
            json!({"project": P, "condition": one}),
        ),
    ]);
    assert!(out.may("write", CLUSTER));
    out.noted(
        "google_project_iam_member.narrow",
        "the condition one is not read",
    );
}

#[test]
fn whoever_makes_or_changes_a_cluster_has_the_identities_of_the_project() {
    let of = |state: Vec<Value>, permissions: &[&str]| {
        let out = import(vec![
            state,
            acts("app", &ksa(P)),
            acts("far", &ksa(Q)),
            atk(permissions),
        ]);
        assert!(!out.may("hold", "ServiceAccountFar"), "{}", out.out);
        out.may("hold", "ServiceAccountApp")
    };
    // A new cluster has nodes, whose account the caller has to be able to attach.
    let far = |permissions: &[&str]| of(vec![], permissions);
    assert!(!far(&["container.clusters.create"]));
    let on_one = holds(
        "one",
        &["iam.serviceAccounts.actAs"],
        "service_account",
        json!({"service_account_id": format!("projects/{P}/serviceAccounts/{}", email("run", P))}),
    );
    assert!(of(on_one, &["container.clusters.create"]));
    // Who changes one may put it in the pool, where there is one.
    assert!(of(cluster(), &["container.clusters.update"]));
    assert!(!far(&["container.clusters.update"]));
}

#[test]
fn nodes_are_machines_of_a_group_but_for_autopilot() {
    let state = |permissions: &[&str], more: Value| {
        let mut all = cluster();
        all[0] = with(all[0].clone(), more);
        import(vec![all, atk(permissions)])
    };
    for m in [
        "compute.instances.setMetadata",
        "compute.instances.setServiceAccount",
        "compute.projects.setCommonInstanceMetadata",
    ] {
        // On the account of the nodes alone: on the project it would reach the default account, an Editor.
        let of = |acts: bool, autopilot: bool| {
            let mut all = cluster();
            all[0]["values"]["enable_autopilot"] = json!(autopilot);
            if acts {
                let run = format!("projects/{P}/serviceAccounts/{}", email("run", P));
                let on = json!({"service_account_id": run});
                all.extend(holds(
                    "one",
                    &["iam.serviceAccounts.actAs"],
                    "service_account",
                    on,
                ));
            }
            import(vec![all, atk(&[m])]).may("write", NODES)
        };
        assert!(
            !of(false, false) && of(true, false) && !of(true, true),
            "{m}"
        );
    }
    let out = state(&["compute.instanceGroupManagers.update"], json!({}));
    for name in [CLUSTER, NODES] {
        assert!(
            out.may("write", name) && out.may("delete", name),
            "{name}\n{}",
            out.out
        );
    }
    let out = state(&["compute.instanceGroupManagers.delete"], json!({}));
    assert!(!out.may("write", NODES) && out.may("delete", NODES));
    // A new template puts any account of the project on the machines, as on those of a group.
    let new = [
        "compute.instanceGroupManagers.update",
        "compute.instanceTemplates.create",
    ];
    let other = |more: Value| {
        let mut all = cluster();
        all[0] = with(all[0].clone(), more);
        all.push(account_in("other", P));
        import(vec![all, atk(&new)]).may("hold", "ServiceAccountOther")
    };
    assert!(other(json!({})) && !other(json!({"enable_autopilot": true})));
}

#[test]
fn what_stops_a_cluster_and_what_stops_a_node_pool() {
    let of = |permission: &str| {
        let out = import(vec![cluster(), atk(&[permission])]);
        (out.may("delete", CLUSTER), out.may("delete", NODES))
    };
    assert_eq!(of("container.clusters.delete"), (true, true));
    assert_eq!(of("container.clusters.update"), (true, true));
    assert_eq!(of("container.deployments.delete"), (true, false));
    assert_eq!(of("container.deployments.updateScale"), (true, false));
    assert_eq!(of("container.clusters.connect"), (false, false));
}

// ---- deny policies -----------------------------------------------------------------------------------

fn deny(permissions: &[&str]) -> Value {
    let v2 = |p: &&str| p.replacen('.', ".googleapis.com/", 1);
    let permissions: Vec<String> = permissions.iter().map(v2).collect();
    res(
        "google_iam_deny_policy.d",
        json!({"name": "d", "parent": format!("cloudresourcemanager.googleapis.com%2Fprojects%2F{P}"),
               "rules": [{"description": "", "deny_rule": [{
                   "denied_principals": ["principalSet://goog/public:all"], "exception_principals": [],
                   "denied_permissions": permissions, "exception_permissions": [], "denial_condition": []}]}]}),
    )
}

#[test]
fn no_deny_policy_closes_the_write_of_a_cluster() {
    let out = import(vec![
        cluster(),
        atk(&["container.clusters.update", "container.pods.create"]),
        vec![deny(&[
            "container.clusters.update",
            "container.pods.create",
        ])],
    ]);
    assert!(out.may("write", CLUSTER), "{}", out.out);
    out.noted(
        "google_iam_deny_policy.d",
        "container.googleapis.com/pods.create not in the table of permissions",
    );
    // A node pool is stopped by four permissions, each of which a rule may name.
    let stops = [
        "container.clusters.update",
        "container.clusters.delete",
        "compute.instanceGroupManagers.update",
        "compute.instanceGroupManagers.delete",
    ];
    let of = |denied: &[&str]| {
        import(vec![cluster(), atk(&stops[..1]), vec![deny(denied)]]).may("delete", NODES)
    };
    assert!(!of(&stops));
    assert!(of(&stops[..3]));
}

/// The identities of a pool live in the pool, and a guardrail over the project does not protect them.
#[test]
fn no_deny_policy_closes_the_identities_of_a_pool() {
    let out = import(vec![
        in_pool(P),
        acts("app", &ksa(P)),
        atk(&["container.clusters.update"]),
        vec![deny(&[
            "container.clusters.update",
            "container.clusters.create",
        ])],
    ]);
    assert!(out.may("hold", "ServiceAccountApp"));
    assert!(!out.out.contains("Guardrail"), "{}", out.out);
}

// ---- notes -------------------------------------------------------------------------------------------

#[test]
fn a_right_on_a_cluster_that_the_state_does_not_hold_has_a_note() {
    let rights = ["container.pods.create", "container.clusters.connect"];
    let on = |state: Vec<Value>| import(vec![state, acts("app", &ksa(P)), atk(&rights)]);
    let away = "none in the state, which names the workload identity";
    let out = on(vec![]);
    out.noted("google_service_account.atk", away);
    out.noted(
        "google_service_account.atk",
        "container.pods.create may run code in it",
    );
    // A cluster of another project is none of this one.
    on(vec![cluster_in("far", Q, R, "main")]).noted("google_service_account.atk", away);
    let out = on(cluster());
    out.noted(
        "google_service_account.atk",
        "container.clusters.connect may connect to it",
    );
    assert!(
        !out.out.contains("container.pods.create may"),
        "{}",
        out.out
    );
}

#[test]
fn what_else_lets_somebody_in_has_a_note() {
    let of = |more: Value| import(vec![vec![with(cluster_in("main", P, R, "main"), more)]]);
    of(json!({"enable_legacy_abac": true})).noted(
        "google_container_cluster.main",
        "legacy authorization is on",
    );
    of(json!({"user_managed_keys_config": [{"service_account_signing_keys": ["k"]}]}))
        .noted("google_container_cluster.main", "with keys of the user's");
    let out = of(json!({"enable_legacy_abac": false, "user_managed_keys_config": []}));
    assert!(!out.out.contains("legacy authorization") && !out.out.contains("keys of the user's"));
}

// ---- what the random states do not single out ------------------------------------------------------------

#[test]
fn a_node_pool_without_its_nodes_is_unknown_beside_another() {
    let mut all = cluster();
    let mut bare = pool_in("bare", P, R, "main", "");
    bare["values"]["node_config"] = json!([]);
    all.push(bare);
    let every = "IdentityComputeShop, ServiceAccountAtk, ServiceAccountRun";
    let out = import(vec![all]);
    assert_eq!(out.runs_as("ContainerNodePoolBare"), every, "{}", out.out);
}

#[test]
fn a_cluster_that_shows_no_nodes_runs_as_each_account_of_its_project() {
    let out = import(vec![vec![cluster_in("main", P, R, "main")]]);
    let every = "IdentityComputeShop, ServiceAccountAtk, ServiceAccountRun";
    assert_eq!(out.runs_as(CLUSTER), every, "{}", out.out);
}

/// A pool that GKE did not make has no pods in it, also where the state does not give the pool of the cluster.
#[test]
fn an_unknown_pool_is_one_of_gke() {
    let front = "//iam.googleapis.com/projects/1001/locations/global/workloadIdentityPools";
    let mut all = cluster();
    all[0]["values"]["workload_identity_config"] = json!(null);
    let github = format!("principalSet:{front}/github/attribute.repository/x");
    let own = format!("principalSet:{front}/{P}.svc.id.goog/namespace/prod");
    let out = import(vec![all, acts("ci", &github), acts("app", &own), atk(INTO)]);
    assert!(out.may("hold", "ServiceAccountApp"), "{}", out.out);
    assert!(!out.may("hold", "ServiceAccountCi"), "{}", out.out);
}

#[test]
fn an_id_that_is_only_a_name_does_not_settle_the_cluster() {
    let listed = json!({"id": "main", "self_link": null,
                        "node_pool": [{"name": "a", "node_config": nodes(&email("other", P))}]});
    let of = |pool: Value| {
        let main = with(cluster_in("main", P, R, "main"), listed.clone());
        import(vec![vec![main, pool, account_in("other", P)]])
    };
    let run = email("run", P);
    let far = of(pool_in("web", Q, R, "main", &run));
    assert_eq!(far.runs_as(CLUSTER), "ServiceAccountOther", "{}", far.out);
    let near = of(pool_in("web", P, R, "main", &run));
    let both = "ServiceAccountOther, ServiceAccountRun";
    assert_eq!(near.runs_as(CLUSTER), both, "{}", near.out);
    // A node pool that does not say its cluster may be of each.
    let open = of(with(
        pool_in("web", P, R, "main", &run),
        json!({"cluster": null}),
    ));
    assert_eq!(open.runs_as(CLUSTER), both, "{}", open.out);
    open.noted(
        "google_container_node_pool.web",
        "its cluster may be google_container_cluster.main",
    );
}
