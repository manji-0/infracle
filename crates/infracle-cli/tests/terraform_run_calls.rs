//! Who calls a Cloud Run service or a function of the 2nd generation, who publishes to a Pub/Sub topic, and what a load
//! balancer does before a service (docs/callers.md, Specification of P54d): a row of the memo each, and with it what the
//! check says once the user knows of every caller that the state does not show.

mod common;
use common::*;
use serde_json::{json, Value};

const REGION: &str = "asia-northeast1";
const URI: &str = "https://api-abc123-an.a.run.app";
const NUMBERED: &str = "https://api-1234.asia-northeast1.run.app";
const OPEN: &str = "sendersAll: true";
const TRACE: &str = "senders: [], sendersUnread: true";
/// The channel is not written.
const NONE: &str = "no channel";
const INVOKER: &str = "roles/run.invoker";
const TOPIC: &str = "projects/p/topics/news";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    let v = values.as_object_mut().unwrap();
    v.entry("id").or_insert(json!(name));
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name, "schema_version": 0, "values": values})
}

fn email(name: &str) -> String {
    format!("{name}@p.iam.gserviceaccount.com")
}

fn member(name: &str) -> String {
    format!("serviceAccount:{}", email(name))
}

fn account(name: &str) -> Value {
    res(
        &format!("google_service_account.{name}"),
        json!({"account_id": name, "email": email(name), "project": "p", "unique_id": format!("9{name}"),
               "name": format!("projects/p/serviceAccounts/{}", email(name))}),
    )
}

/// A service of Cloud Run that runs as an account of its own. `more` replaces what it has.
fn service(name: &str, more: Value) -> Value {
    let uri = URI.replace("api", name);
    let mut values = json!({"id": format!("projects/p/locations/{REGION}/services/{name}"), "name": name, "project": "p",
        "location": REGION, "ingress": "INGRESS_TRAFFIC_ALL", "invoker_iam_disabled": false, "iap_enabled": false,
        "uri": uri, "urls": [NUMBERED.replace("api", name), uri],
        "template": [{"service_account": email(name), "volumes": [], "containers": [{"image": "nginx", "env": [], "args": [], "command": [],
                      "source_code": [], "volume_mounts": []}]}], "build_config": []});
    let more = more.as_object().unwrap().clone();
    values.as_object_mut().unwrap().extend(more);
    res(&format!("google_cloud_run_v2_service.{name}"), values)
}

/// A function of the 2nd generation. `config` replaces what its `service_config` has.
fn function(name: &str, config: Value, triggers: Value) -> Value {
    let mut c = json!({"service": format!("projects/p/locations/{REGION}/services/{}", name.replace('_', "-")),
        "uri": format!("https://{name}-xyz-an.a.run.app"), "gcf_uri": "", "ingress_settings": "ALLOW_ALL",
        "service_account_email": email(name)});
    let config = config.as_object().unwrap().clone();
    c.as_object_mut().unwrap().extend(config);
    res(
        &format!("google_cloudfunctions2_function.{name}"),
        json!({"id": format!("projects/p/locations/{REGION}/functions/{name}"), "name": name, "project": "p",
               "location": REGION, "url": format!("https://{REGION}-p.cloudfunctions.net/{name}"),
               "service_config": [c], "event_trigger": triggers}),
    )
}

fn grant(ty: &str, on: Value, role: &str, who: Value) -> Value {
    let mut values = on;
    let v = values.as_object_mut().unwrap();
    v.insert("role".into(), json!(role));
    v.insert("condition".into(), json!([]));
    v.insert("member".into(), who);
    res(&format!("google_{ty}_iam_member.g"), values)
}

fn named(mut r: Value, name: &str) -> Value {
    let ty = r["type"].as_str().unwrap().to_string();
    r["address"] = json!(format!("{ty}.{name}"));
    r["name"] = json!(name);
    r
}

fn on_service(role: &str, who: &str) -> Value {
    let on = json!({"name": "api", "location": REGION, "project": "p"});
    grant("cloud_run_v2_service", on, role, json!(who))
}

fn on_project(role: &str, who: &str) -> Value {
    grant("project", json!({"project": "p"}), role, json!(who))
}

fn on_topic(role: &str, who: &str) -> Value {
    grant(
        "pubsub_topic",
        json!({"topic": TOPIC, "project": "p"}),
        role,
        json!(who),
    )
}

fn topic(name: &str) -> Value {
    res(
        &format!("google_pubsub_topic.{name}"),
        json!({"id": format!("projects/p/topics/{name}"), "name": name, "project": "p",
               "ingestion_data_source_settings": []}),
    )
}

fn push(topic: Value, endpoint: Value, token: Value) -> Value {
    res(
        "google_pubsub_subscription.s",
        json!({"id": "projects/p/subscriptions/s", "name": "s", "project": "p", "topic": topic,
               "push_config": [{"push_endpoint": endpoint, "oidc_token": token}], "dead_letter_policy": [],
               "bigquery_config": [], "cloud_storage_config": []}),
    )
}

fn pull(name: &str, topic: Value, dead: Value) -> Value {
    res(
        &format!("google_pubsub_subscription.{name}"),
        json!({"id": format!("projects/p/subscriptions/{name}"), "name": name, "project": "p", "topic": topic,
               "push_config": [], "dead_letter_policy": dead, "bigquery_config": [], "cloud_storage_config": []}),
    )
}

fn imported(resources: &[Value]) -> String {
    let state = json!({"format_version": "1.0", "terraform_version": "1.17.0",
                       "values": {"root_module": {"resources": resources}}});
    let (_dir, path) = fixture(&state.to_string());
    let r = infracle(&["import", "terraform", &path]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    r.stdout
}

/// The import of the service `api`, which runs as an account of its own, and `more`.
fn with(api: Value, more: &[Value]) -> String {
    let mut all = vec![account("api"), service("api", api)];
    all.extend(more.iter().cloned());
    imported(&all)
}

/// Who may send to the channel `name`, as the import writes it.
fn senders<'m>(model: &'m str, name: &str) -> &'m str {
    let start = format!("const {name}: ");
    let Some(l) = model.lines().find(|l| l.starts_with(&start)) else {
        return NONE;
    };
    &l[l.find("senders").unwrap()..l.find(", deliversTo").unwrap()]
}

fn api(model: &str) -> &str {
    senders(model, "CloudRunV2ServiceApiCalls")
}

/// What `resistsCompromise` says of the part once the user knows of every other caller: with no part in the hands of an
/// attacker, and where that is met with one, which may be a principal outside the state.
fn verdict(model: &str, part: &str) -> &'static str {
    let account = "const GcpProjectP: Account = { ";
    assert!(model.contains(account), "{model}");
    let mut model = model.replace(account, &format!("{account}noUnseenCallers: true, "));
    if !model.contains("const Internet: ") {
        model.push_str("\nconst Internet: Network = { label: \"internet\" }\n");
    }
    model.push_str(&format!(
        "const Edge: Component = {{ label: \"edge\", type: \"vm\", attaches: [Internet], compromisable: false }}\n\
         resistsCompromise({part}, 0)\nresistsCompromise({part}, 1)\n"
    ));
    let (_dir, path) = fixture(&model);
    let run = infracle(&["compromise", &path]);
    let says = |n: u8| {
        let head = format!("resistsCompromise({part}, {n}) from Internet: ");
        let found = run.stdout.lines().find_map(|l| l.strip_prefix(&head));
        let found = found.unwrap_or_else(|| panic!("{}{}", run.stdout, run.stderr));
        let mut all = [MET, UNMET, OPEN_QUESTION].into_iter();
        all.find(|v| found.starts_with(v)).unwrap()
    };
    match says(0) {
        MET if model.contains("compromisable: true") && says(1) == UNMET => TAKEN,
        other => other,
    }
}

type Case = (&'static str, Value, Vec<Value>, &'static str, &'static str);

fn check_api(cases: Vec<Case>) {
    let mut bad = Vec::new();
    for (what, own, more, want, says) in cases {
        let model = with(own, &more);
        let got = (
            api(&model).to_string(),
            verdict(&model, "CloudRunV2ServiceApi"),
        );
        if got != (want.to_string(), says) {
            bad.push(format!("{what}: {got:?}, not {:?}", (want, says)));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

const MET: &str = "met";
const UNMET: &str = "unmet";
const OPEN_QUESTION: &str = "not decided";
/// It falls with a principal outside the state.
const TAKEN: &str = "met, and unmet with one part taken over";

#[test]
fn the_ingress_and_an_open_iam() {
    let anyone = || on_service(INVOKER, "allUsers");
    let ingress = |i: &str| json!({"ingress": i});
    check_api(vec![
        ("nobody", json!({}), vec![], NONE, MET),
        ("anyone", json!({}), vec![anyone()], OPEN, UNMET),
        (
            "anyone with an account of Google",
            json!({}),
            vec![on_service(INVOKER, "allAuthenticatedUsers")],
            OPEN,
            UNMET,
        ),
        (
            "no check of IAM",
            json!({"invoker_iam_disabled": true}),
            vec![],
            OPEN,
            UNMET,
        ),
        (
            "not said whether",
            json!({"invoker_iam_disabled": null}),
            vec![],
            NONE,
            MET,
        ),
        (
            "no ingress given",
            json!({"ingress": null}),
            vec![anyone()],
            OPEN,
            UNMET,
        ),
        (
            "a word that is not known",
            ingress("INGRESS_TRAFFIC_NEW"),
            vec![anyone()],
            OPEN,
            UNMET,
        ),
        (
            "load balancers and networks",
            ingress("INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"),
            vec![anyone()],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "networks",
            ingress("INGRESS_TRAFFIC_INTERNAL_ONLY"),
            vec![anyone()],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "networks, and nobody",
            ingress("INGRESS_TRAFFIC_INTERNAL_ONLY"),
            vec![],
            NONE,
            MET,
        ),
        // Whoever may change the ingress of what is open to anyone lets everybody in.
        (
            "networks, and one who may open it",
            ingress("INGRESS_TRAFFIC_INTERNAL_ONLY"),
            vec![
                anyone(),
                named(
                    grant(
                        "project",
                        json!({"project": "p"}),
                        "projects/p/roles/up",
                        json!(member("job")),
                    ),
                    "h",
                ),
                res(
                    "google_project_iam_custom_role.up",
                    json!({"id": "projects/p/roles/up", "name": "projects/p/roles/up",
                    "permissions": ["run.services.update"], "stage": "GA", "deleted": false}),
                ),
                account("job"),
                service("job", json!({})),
            ],
            "senders: [CloudRunV2ServiceJob], sendersUnread: true",
            OPEN_QUESTION,
        ),
        (
            "one who may open it, where IAM asks",
            ingress("INGRESS_TRAFFIC_INTERNAL_ONLY"),
            vec![
                grant(
                    "project",
                    json!({"project": "p"}),
                    "projects/p/roles/up",
                    json!(member("job")),
                ),
                res(
                    "google_project_iam_custom_role.up",
                    json!({"id": "projects/p/roles/up", "name": "projects/p/roles/up",
                    "permissions": ["run.services.update"], "stage": "GA", "deleted": false}),
                ),
                account("job"),
                service("job", json!({})),
            ],
            NONE,
            MET,
        ),
        (
            "IAP on the service",
            json!({"iap_enabled": true}),
            vec![],
            TRACE,
            OPEN_QUESTION,
        ),
    ]);
}

#[test]
fn whom_a_grant_names() {
    let job = || vec![account("job"), service("job", json!({}))];
    let and = |mut a: Vec<Value>, b: Vec<Value>| {
        a.extend(b);
        a
    };
    let to = |who: &str| vec![on_service(INVOKER, who)];
    let ci = || and(to(&member("ci")), vec![account("ci")]);
    let mut keyed = and(to(&member("job")), job());
    keyed.push(res(
        "google_service_account_key.k",
        json!({"service_account_id": format!("projects/p/serviceAccounts/{}", email("job"))}),
    ));
    let mut unsaid = and(to(&member("job")), job());
    unsaid.push(res(
        "google_service_account_key.k",
        json!({"service_account_id": null}),
    ));
    let theirs = "sync@other.iam.gserviceaccount.com";
    let pushed_by_theirs = vec![
        on_service(INVOKER, &format!("serviceAccount:{theirs}")),
        topic("news"),
        push(
            json!(TOPIC),
            json!(URI),
            json!([{"service_account_email": theirs}]),
        ),
    ];
    let on_account = |role: &str, who: &str| {
        let id = format!("projects/p/serviceAccounts/{}", email("job"));
        grant(
            "service_account",
            json!({"service_account_id": id}),
            role,
            json!(who),
        )
    };
    let acted =
        |role: &str, who: &str| and(and(to(&member("job")), job()), vec![on_account(role, who)]);
    let naming = |ty: &str| {
        let r = res(&format!("{ty}.x"), json!({"service_account": email("job")}));
        and(and(to(&member("job")), job()), vec![r])
    };
    const JOB: &str = "senders: [CloudRunV2ServiceJob]";
    const JOB_AND: &str = "senders: [CloudRunV2ServiceJob], sendersUnread: true";
    const JOB_AND_ANN: &str =
        "senders: [CloudRunV2ServiceJob, PrincipalAnnExample], sendersUnread: true";
    check_api(vec![
        (
            "a part",
            json!({}),
            and(to(&member("job")), job()),
            JOB,
            MET,
        ),
        (
            "an account that no part runs as",
            json!({}),
            ci(),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a user",
            json!({}),
            to("user:ann@example.com"),
            "senders: [PrincipalAnnExample]",
            TAKEN,
        ),
        (
            "a group",
            json!({}),
            to("group:ops@example.com"),
            "senders: [PrincipalOpsExample]",
            TAKEN,
        ),
        (
            "an account of another project",
            json!({}),
            to("serviceAccount:sync@partner.iam.gserviceaccount.com"),
            "senders: [PrincipalSyncPartner]",
            TAKEN,
        ),
        (
            "an agent of Google",
            json!({}),
            to("serviceAccount:service-1234@gcp-sa-pubsub.iam.gserviceaccount.com"),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "an agent by its older domain",
            json!({}),
            to("serviceAccount:service-1234@serverless-robot-prod.iam.gserviceaccount.com"),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "Cloud Build",
            json!({}),
            to("serviceAccount:1234@cloudbuild.gserviceaccount.com"),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "one that is deleted",
            json!({}),
            to("deleted:serviceAccount:x@p.iam.gserviceaccount.com?uid=1"),
            NONE,
            MET,
        ),
        (
            "the editors of the project",
            json!({}),
            to("projectEditor:p"),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a part whose account has a key",
            json!({}),
            keyed,
            JOB_AND,
            OPEN_QUESTION,
        ),
        (
            "a key that does not say of whom it is",
            json!({}),
            unsaid,
            JOB_AND,
            OPEN_QUESTION,
        ),
        (
            "an account of another project by which a topic calls too",
            json!({}),
            pushed_by_theirs,
            "senders: [PrincipalSyncOther]",
            TAKEN,
        ),
        (
            "a part as whose account a user may act",
            json!({}),
            acted(
                "roles/iam.serviceAccountTokenCreator",
                "user:ann@example.com",
            ),
            JOB_AND_ANN,
            OPEN_QUESTION,
        ),
        (
            "one who may make a key of the account",
            json!({}),
            acted("roles/iam.serviceAccountKeyAdmin", "user:ann@example.com"),
            JOB_AND,
            OPEN_QUESTION,
        ),
        (
            "one who may run something as the account",
            json!({}),
            acted("roles/iam.serviceAccountUser", "user:ann@example.com"),
            JOB_AND,
            OPEN_QUESTION,
        ),
        (
            "one who may change the policy of the account",
            json!({}),
            acted("roles/iam.securityAdmin", "user:ann@example.com"),
            JOB_AND,
            OPEN_QUESTION,
        ),
        (
            "one who may sign a token as the account",
            json!({}),
            acted(
                "roles/iam.serviceAccountOpenIdTokenCreator",
                "user:ann@example.com",
            ),
            JOB_AND_ANN,
            OPEN_QUESTION,
        ),
        (
            "the account itself may",
            json!({}),
            acted("roles/iam.serviceAccountTokenCreator", &member("job")),
            JOB,
            MET,
        ),
        (
            "one who may only look at it",
            json!({}),
            acted("roles/iam.serviceAccountViewer", "user:ann@example.com"),
            JOB,
            MET,
        ),
        (
            "a workflow has the account",
            json!({}),
            naming("google_workflows_workflow"),
            JOB_AND,
            OPEN_QUESTION,
        ),
        (
            "another provider has it",
            json!({}),
            naming("github_actions_variable"),
            JOB_AND,
            OPEN_QUESTION,
        ),
        (
            "a dashboard names it",
            json!({}),
            naming("google_monitoring_dashboard"),
            JOB,
            MET,
        ),
        (
            "a role that calls nothing",
            json!({}),
            vec![on_service("roles/run.viewer", "user:ann@example.com")],
            NONE,
            MET,
        ),
        (
            "one who writes the policy",
            json!({}),
            and(vec![on_service("roles/run.admin", &member("job"))], job()),
            JOB,
            MET,
        ),
    ]);
}

#[test]
fn on_what_a_grant_is() {
    let ann = "user:ann@example.com";
    const ANN: &str = "senders: [PrincipalAnnExample]";
    let v1 = |on: Value| grant("cloud_run_service", on, INVOKER, json!(ann));
    let policy = |data: Value| {
        res(
            "google_cloud_run_v2_service_iam_policy.g",
            json!({"name": "api", "location": REGION, "project": "p", "policy_data": data}),
        )
    };
    let text = |members: Value| {
        json!(json!({"bindings": [{"role": INVOKER, "members": members}]}).to_string())
    };
    let conditioned = {
        let mut g = on_service(INVOKER, ann);
        g["values"]["condition"] = json!([{"title": "later", "expression": "x"}]);
        g
    };
    let of_project = res(
        "google_project.p",
        json!({"project_id": "p", "number": "1234", "folder_id": "77", "org_id": ""}),
    );
    let folder = || {
        grant(
            "folder",
            json!({"folder": "folders/77"}),
            INVOKER,
            json!(ann),
        )
    };
    check_api(vec![
        (
            "the project",
            json!({}),
            vec![on_project(INVOKER, ann)],
            ANN,
            TAKEN,
        ),
        (
            "another project",
            json!({}),
            vec![grant(
                "project",
                json!({"project": "q"}),
                INVOKER,
                json!(ann),
            )],
            NONE,
            MET,
        ),
        (
            "its folder",
            json!({}),
            vec![of_project.clone(), folder()],
            ANN,
            TAKEN,
        ),
        (
            "a folder that may be above",
            json!({}),
            vec![folder()],
            ANN,
            TAKEN,
        ),
        (
            "the project by its number",
            json!({}),
            vec![grant(
                "project",
                json!({"project": "1234"}),
                INVOKER,
                json!(ann),
            )],
            ANN,
            TAKEN,
        ),
        (
            "the number of another",
            json!({}),
            vec![
                of_project,
                grant("project", json!({"project": "999"}), INVOKER, json!(ann)),
            ],
            NONE,
            MET,
        ),
        (
            "by the older resource",
            json!({}),
            vec![v1(
                json!({"service": "api", "location": REGION, "project": "p"}),
            )],
            ANN,
            TAKEN,
        ),
        (
            "the same of another region",
            json!({}),
            vec![v1(
                json!({"service": "api", "location": "us-central1", "project": "p"}),
            )],
            NONE,
            MET,
        ),
        ("a condition", json!({}), vec![conditioned], ANN, TAKEN),
        (
            "a role that is not known",
            json!({}),
            vec![on_service("roles/run.new", ann)],
            ANN,
            TAKEN,
        ),
        (
            "a policy",
            json!({}),
            vec![policy(text(json!([ann])))],
            ANN,
            TAKEN,
        ),
        (
            "a policy that is not there",
            json!({}),
            vec![policy(json!(null))],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a policy that is no JSON",
            json!({}),
            vec![policy(json!("{not"))],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a policy of nobody",
            json!({}),
            vec![policy(json!("{}"))],
            NONE,
            MET,
        ),
        (
            "a policy that hides a member",
            json!({}),
            vec![policy(text(json!([null])))],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a grant to somebody",
            json!({}),
            vec![grant(
                "cloud_run_v2_service",
                json!({"name": "api", "location": REGION, "project": "p"}),
                INVOKER,
                json!(null),
            )],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a grant to somebody, of no call",
            json!({}),
            vec![grant(
                "cloud_run_v2_service",
                json!({"name": "api", "location": REGION, "project": "p"}),
                "roles/run.viewer",
                json!(null),
            )],
            NONE,
            MET,
        ),
        (
            "a grant on some project",
            json!({}),
            vec![grant(
                "project",
                json!({"project": null}),
                INVOKER,
                json!(member("x")),
            )],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a grant on another service",
            json!({}),
            vec![grant(
                "cloud_run_v2_service",
                json!({"name": "web", "location": REGION, "project": "p"}),
                INVOKER,
                json!(null),
            )],
            NONE,
            MET,
        ),
    ]);
}

#[test]
fn what_calls_without_a_grant() {
    let token = || json!([{"service_account_email": email("push")}]);
    let ty = "google.cloud.pubsub.topic.v1.messagePublished";
    let eventarc = |to: Value, event: &str, topic: Value| {
        res(
            "google_eventarc_trigger.t",
            json!({"project": "p", "location": REGION, "destination": to, "service_account": email("push"),
                   "matching_criteria": [{"attribute": "type", "value": event}],
                   "transport": [{"pubsub": [{"topic": topic}]}]}),
        )
    };
    let run = |name: Value| json!([{"cloud_run_service": [{"service": name, "region": REGION}]}]);
    let names = |address: &str, values: Value| vec![res(address, values)];
    let news = || topic("news");
    let mapping = res(
        "google_cloud_run_domain_mapping.m",
        json!({"name": "shop.example.com", "location": REGION, "project": "p", "spec": [{"route_name": "web"}]}),
    );
    let bearer = vec![account("push"), on_service(INVOKER, &member("push"))];
    let and = |mut a: Vec<Value>, b: Vec<Value>| {
        a.extend(b);
        a
    };
    check_api(vec![
        // A private service behind a topic to which nobody publishes, by an account that nothing else has.
        (
            "a push subscription with an account",
            json!({}),
            and(
                bearer.clone(),
                vec![
                    news(),
                    push(json!(TOPIC), json!(format!("{URI}/in")), token()),
                ],
            ),
            NONE,
            MET,
        ),
        (
            "the account without the subscription",
            json!({}),
            and(bearer, vec![news()]),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a push subscription of a topic elsewhere",
            json!({}),
            vec![push(json!("projects/q/topics/x"), json!(URI), json!([]))],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "one to an address that the state does not give",
            json!({}),
            vec![news(), push(json!(TOPIC), json!(null), json!([]))],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "one to a domain that may be its own",
            json!({}),
            vec![
                news(),
                push(
                    json!(TOPIC),
                    json!("https://shop.example.com/in"),
                    json!([]),
                ),
            ],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "one to a domain that the state maps elsewhere",
            json!({}),
            vec![
                news(),
                push(
                    json!(TOPIC),
                    json!("https://shop.example.com/in"),
                    json!([]),
                ),
                mapping,
            ],
            NONE,
            MET,
        ),
        (
            "one to another service of Cloud Run",
            json!({}),
            vec![
                news(),
                push(
                    json!(TOPIC),
                    json!("https://web-xyz-an.a.run.app"),
                    json!([]),
                ),
            ],
            NONE,
            MET,
        ),
        (
            "the address by the number of the project",
            json!({"urls": null}),
            vec![push(
                json!("projects/q/topics/x"),
                json!(NUMBERED),
                json!([]),
            )],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "an address behind a tag",
            json!({}),
            vec![push(
                json!("projects/q/topics/x"),
                json!(URI.replace("https://", "https://blue---")),
                json!([]),
            )],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "Eventarc for a topic of the state",
            json!({}),
            vec![news(), eventarc(run(json!("api")), ty, json!(TOPIC))],
            NONE,
            MET,
        ),
        (
            "Eventarc for a topic elsewhere",
            json!({}),
            vec![eventarc(
                run(json!("api")),
                ty,
                json!("projects/q/topics/x"),
            )],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "Eventarc for a bucket",
            json!({}),
            vec![eventarc(
                run(json!("api")),
                "google.cloud.storage.object.v1.finalized",
                json!(null),
            )],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "Eventarc for another service",
            json!({}),
            vec![eventarc(run(json!("web")), ty, json!(null))],
            NONE,
            MET,
        ),
        (
            "Eventarc for some service",
            json!({}),
            vec![eventarc(run(json!(null)), ty, json!(null))],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a scheduler",
            json!({}),
            names(
                "google_cloud_scheduler_job.j",
                json!({"http_target": [{"uri": format!("{URI}/run")}]}),
            ),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a scheduler that calls something else",
            json!({}),
            names(
                "google_cloud_scheduler_job.j",
                json!({"http_target": [{"uri": "https://web-xyz-an.a.run.app"}]}),
            ),
            NONE,
            MET,
        ),
        (
            "the source of a workflow",
            json!({}),
            names(
                "google_workflows_workflow.w",
                json!({"source_contents": format!("- call: http.get\n  args: {{url: \"{URI}/x\"}}")}),
            ),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "its full name in a text of another provider",
            json!({}),
            names(
                "datadog_synthetics_test.t",
                json!({"message": "see projects/p/locations/asia-northeast1/services/api."}),
            ),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "the name of a longer one",
            json!({}),
            names(
                "datadog_synthetics_test.t",
                json!({"message": "projects/p/locations/asia-northeast1/services/api-two"}),
            ),
            NONE,
            MET,
        ),
        (
            "Base64",
            json!({}),
            // {"url": "https://api-abc123-an.a.run.app/x"}
            names(
                "google_api_gateway_api_config.c",
                json!({"openapi_documents": [{"document": [{"contents":
                "eyJ1cmwiOiAiaHR0cHM6Ly9hcGktYWJjMTIzLWFuLmEucnVuLmFwcC94In0="}]}]}),
            ),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "no document of two",
            json!({}),
            names(
                "google_endpoints_service.e",
                json!({"openapi_config": null, "grpc_config": null}),
            ),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "one document of two",
            json!({}),
            names(
                "google_endpoints_service.e",
                json!({"openapi_config": null, "grpc_config": "x"}),
            ),
            NONE,
            MET,
        ),
        (
            "hosting",
            json!({}),
            names(
                "google_firebase_hosting_version.v",
                json!({"config": [{"rewrites": [{"run": [{"service_id": "api", "region": REGION}]}]}]}),
            ),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "hosting, of the region that it takes by default",
            json!({}),
            names(
                "google_firebase_hosting_version.v",
                json!({"config": [{"rewrites": [{"run": [{"service_id": "api", "region": null}]}]}]}),
            ),
            NONE,
            MET,
        ),
        (
            "a dashboard",
            json!({}),
            names(
                "google_monitoring_dashboard.d",
                json!({"dashboard_json": URI}),
            ),
            NONE,
            MET,
        ),
    ]);
}

/// What a grant on a function, on the service below it or by a permission of the 1st generation does.
#[test]
fn the_calls_of_a_function() {
    let ann = "user:ann@example.com";
    const ANN: &str = "senders: [PrincipalAnnExample]";
    let on_f = |role: &str, who: &str| {
        let on = json!({"cloud_function": "send_mail", "location": REGION, "project": "p"});
        grant("cloudfunctions2_function", on, role, json!(who))
    };
    let below = |name: &str, who: &str| {
        let on = json!({"service": name, "location": REGION, "project": "p"});
        grant("cloud_run_service", on, INVOKER, json!(who))
    };
    let unnamed = json!({"service": null});
    let own_role = |permission: &str| {
        vec![
            on_project("projects/p/roles/r", ann),
            res(
                "google_project_iam_custom_role.r",
                json!({"id": "projects/p/roles/r", "name": "projects/p/roles/r", "permissions": [permission],
                       "stage": "GA", "deleted": false}),
            ),
        ]
    };
    let bucket = json!([{"event_type": "google.cloud.storage.object.v1.finalized", "pubsub_topic": "",
                         "service_account_email": ""}]);
    let of_topic = json!([{"event_type": "x", "pubsub_topic": TOPIC, "service_account_email": ""}]);
    let none = || json!([]);
    type Case = (
        &'static str,
        Value,
        Value,
        Vec<Value>,
        &'static str,
        &'static str,
    );
    let cases: Vec<Case> = vec![
        ("nobody", json!({}), none(), vec![], NONE, MET),
        (
            "anyone, on the service below",
            json!({}),
            none(),
            vec![below("send-mail", "allUsers")],
            OPEN,
            UNMET,
        ),
        (
            "a user, on the service below",
            json!({}),
            none(),
            vec![below("send-mail", ann)],
            ANN,
            TAKEN,
        ),
        (
            "another service",
            json!({}),
            none(),
            vec![below("other", ann)],
            NONE,
            MET,
        ),
        (
            "a name that it may have",
            unnamed.clone(),
            none(),
            vec![below("send-mail", ann)],
            ANN,
            TAKEN,
        ),
        (
            "the other that it may have",
            unnamed,
            none(),
            vec![below("send_mail", ann)],
            ANN,
            TAKEN,
        ),
        (
            "a user, on the function",
            json!({}),
            none(),
            vec![on_f(INVOKER, ann)],
            ANN,
            TAKEN,
        ),
        (
            "anyone, on the function",
            json!({}),
            none(),
            vec![on_f(INVOKER, "allUsers")],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "the invoker of the 1st generation",
            json!({}),
            none(),
            vec![on_f("roles/cloudfunctions.invoker", "allUsers")],
            NONE,
            MET,
        ),
        (
            "the call of the 1st",
            json!({}),
            none(),
            own_role("cloudfunctions.functions.call"),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "the policy of the function",
            json!({}),
            none(),
            own_role("cloudfunctions.functions.setIamPolicy"),
            NONE,
            MET,
        ),
        (
            "an event of a bucket",
            json!({}),
            bucket,
            vec![],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "an event of a topic",
            json!({}),
            of_topic.clone(),
            vec![topic("news")],
            NONE,
            MET,
        ),
        (
            "an event of a topic elsewhere",
            json!({}),
            of_topic,
            vec![],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a workflow that names the service below it",
            json!({}),
            none(),
            vec![res(
                "google_workflows_workflow.w",
                json!({"name": "w", "source_contents": format!("run projects/p/locations/{REGION}/services/send-mail")}),
            )],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "whoever may change the policy of the service below it",
            json!({}),
            none(),
            own_role("run.services.setIamPolicy"),
            ANN,
            TAKEN,
        ),
        (
            "networks, anyone, and one who may open it by the function",
            json!({"ingress_settings": "ALLOW_INTERNAL_ONLY"}),
            none(),
            {
                let mut all = own_role("cloudfunctions.functions.update");
                all.push(below("send-mail", "allUsers"));
                all
            },
            "senders: [PrincipalAnnExample], sendersUnread: true",
            OPEN_QUESTION,
        ),
        (
            "networks, and anyone",
            json!({"ingress_settings": "ALLOW_INTERNAL_ONLY"}),
            none(),
            vec![below("send-mail", "allUsers")],
            TRACE,
            OPEN_QUESTION,
        ),
    ];
    let mut bad = Vec::new();
    for (what, config, triggers, more, want, says) in cases {
        let mut all = vec![
            account("send_mail"),
            function("send_mail", config, triggers),
        ];
        all.extend(more);
        let model = imported(&all);
        let name = "Cloudfunctions2FunctionSendMail";
        let got = (
            senders(&model, &format!("{name}Calls")),
            verdict(&model, name),
        );
        if got != (want, says) {
            bad.push(format!("{what}: {got:?}, not {:?}", (want, says)));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// The topic `news` pushes to the service, which nobody calls.
#[test]
fn who_publishes_to_a_topic() {
    let publisher = "roles/pubsub.publisher";
    let ann = "user:ann@example.com";
    const ANN: &str = "senders: [PrincipalAnnExample]";
    const NOBODY: &str = "senders: []";
    let fills = |address: &str, values: Value| vec![res(address, values)];
    let ingests = {
        let mut t = topic("news");
        t["values"]["ingestion_data_source_settings"] = json!([{"aws_kinesis": []}]);
        t
    };
    let dead = |to: Value| json!([{"dead_letter_topic": to, "max_delivery_attempts": 5}]);
    let policy = |data: Value| {
        vec![res(
            "google_pubsub_topic_iam_policy.g",
            json!({"topic": TOPIC, "project": "p", "policy_data": data}),
        )]
    };
    type Case = (&'static str, Vec<Value>, &'static str, &'static str);
    let cases: Vec<Case> = vec![
        ("nobody", vec![], NOBODY, MET),
        ("anyone", vec![on_topic(publisher, "allUsers")], OPEN, UNMET),
        ("a user", vec![on_topic(publisher, ann)], ANN, TAKEN),
        (
            "a user, on the project",
            vec![on_project(publisher, ann)],
            ANN,
            TAKEN,
        ),
        (
            "a user, on the organization",
            vec![grant(
                "organization",
                json!({"org_id": "9"}),
                publisher,
                json!(ann),
            )],
            ANN,
            TAKEN,
        ),
        (
            "one who writes its policy",
            vec![on_topic("roles/iam.securityAdmin", ann)],
            ANN,
            TAKEN,
        ),
        (
            "one who reads it",
            vec![on_topic("roles/pubsub.subscriber", ann)],
            NOBODY,
            MET,
        ),
        (
            "an account without a part",
            vec![on_topic(publisher, &member("ci"))],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "the writer of a log sink",
            vec![on_topic(
                publisher,
                "serviceAccount:service-1@gcp-sa-logging.iam.gserviceaccount.com",
            )],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a policy that is not there",
            policy(json!(null)),
            TRACE,
            OPEN_QUESTION,
        ),
        ("a source of its own", vec![ingests], TRACE, OPEN_QUESTION),
        (
            "a bucket that notifies",
            fills(
                "google_storage_notification.n",
                json!({"topic": format!("//pubsub.googleapis.com/{TOPIC}")}),
            ),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a bucket that notifies some topic",
            fills("google_storage_notification.n", json!({"topic": null})),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a log sink",
            fills(
                "google_logging_project_sink.k",
                json!({"destination": format!("pubsub.googleapis.com/{TOPIC}")}),
            ),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a log sink to a bucket",
            fills(
                "google_logging_project_sink.k",
                json!({"destination": "storage.googleapis.com/x"}),
            ),
            NOBODY,
            MET,
        ),
        (
            "a short name where one names a topic",
            fills(
                "google_cloudbuild_trigger.b",
                json!({"pubsub_config": [{"topic": "news"}], "project": "p"}),
            ),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a short name elsewhere",
            fills(
                "google_cloudbuild_trigger.b",
                json!({"name": "news", "project": "p"}),
            ),
            NOBODY,
            MET,
        ),
        (
            "the dead letters of a topic elsewhere",
            vec![pull("d", json!("projects/q/topics/x"), dead(json!(TOPIC)))],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "the dead letters of a topic of the state",
            vec![
                topic("other"),
                pull("d", json!("projects/p/topics/other"), dead(json!(TOPIC))),
            ],
            NOBODY,
            MET,
        ),
        (
            "dead letters to some topic",
            vec![
                topic("other"),
                pull("d", json!("projects/p/topics/other"), dead(json!(null))),
            ],
            TRACE,
            OPEN_QUESTION,
        ),
    ];
    let mut bad = Vec::new();
    for (what, more, want, says) in cases {
        let mut more = more;
        if !more
            .iter()
            .any(|r| r["address"] == "google_pubsub_topic.news")
        {
            more.push(topic("news"));
        }
        more.push(push(json!(TOPIC), json!(URI), json!([])));
        let model = with(json!({}), &more);
        let got = (
            senders(&model, "PubsubTopicNews"),
            verdict(&model, "CloudRunV2ServiceApi"),
        );
        assert_eq!(api(&model), NONE, "{what}");
        if got != (want, says) {
            bad.push(format!("{what}: {got:?}, not {:?}", (want, says)));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

fn group(cloud_run: Value) -> Value {
    res(
        "google_compute_region_network_endpoint_group.neg",
        json!({"id": format!("projects/p/regions/{REGION}/networkEndpointGroups/neg"), "project": "p", "region": REGION,
               "name": "neg", "network_endpoint_type": "SERVERLESS", "cloud_run": [cloud_run], "cloud_function": []}),
    )
}

fn balancer(scheme: Value, iap: Value) -> Vec<Value> {
    let link =
        |kind: &str| format!("https://www.googleapis.com/compute/v1/projects/p/global/{kind}/web");
    let all = [
        (
            "google_compute_backend_service.web",
            "backendServices",
            json!({"backend": [{"group": format!("projects/p/regions/{REGION}/networkEndpointGroups/neg")}], "iap": iap}),
        ),
        (
            "google_compute_url_map.web",
            "urlMaps",
            json!({"default_service": link("backendServices")}),
        ),
        (
            "google_compute_target_https_proxy.web",
            "targetHttpsProxies",
            json!({"url_map": link("urlMaps")}),
        ),
        (
            "google_compute_global_forwarding_rule.web",
            "forwardingRules",
            json!({"target": link("targetHttpsProxies"), "load_balancing_scheme": scheme, "ip_address": "1.2.3.4"}),
        ),
    ];
    all.into_iter()
        .map(|(address, kind, mut values)| {
            let v = values.as_object_mut().unwrap();
            v.insert("name".into(), json!("web"));
            v.insert("project".into(), json!("p"));
            v.insert("self_link".into(), json!(link(kind)));
            v.insert("id".into(), json!(format!("projects/p/global/{kind}/web")));
            res(address, values)
        })
        .collect()
}

#[test]
fn a_load_balancer_lets_in_whom_the_service_lets_in() {
    let external = || json!("EXTERNAL_MANAGED");
    let of_api = || json!({"service": "api", "tag": "", "url_mask": ""});
    let anyone = || on_service(INVOKER, "allUsers");
    let iap = |on: bool| json!([{"enabled": on}]);
    let via = |i: &str| json!({"ingress": i});
    let both = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER";
    let networks = "INGRESS_TRAFFIC_INTERNAL_ONLY";
    // (what, the service, the group, the scheme, iap, more), then whether it forwards, the calls and the verdict.
    type Case = (
        &'static str,
        Value,
        Value,
        Value,
        Value,
        Vec<Value>,
        bool,
        &'static str,
        &'static str,
    );
    let cases: Vec<Case> = vec![
        (
            "a private service",
            json!({}),
            of_api(),
            external(),
            json!([]),
            vec![],
            false,
            NONE,
            MET,
        ),
        (
            "an open one",
            json!({}),
            of_api(),
            external(),
            json!([]),
            vec![anyone()],
            true,
            OPEN,
            UNMET,
        ),
        (
            "an open one by it alone",
            via(both),
            of_api(),
            external(),
            json!([]),
            vec![anyone()],
            true,
            TRACE,
            UNMET,
        ),
        (
            "IAP before it",
            via(both),
            of_api(),
            external(),
            iap(true),
            vec![anyone()],
            false,
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "IAP turned off",
            via(both),
            of_api(),
            external(),
            iap(false),
            vec![anyone()],
            true,
            TRACE,
            UNMET,
        ),
        (
            "only networks",
            via(networks),
            of_api(),
            external(),
            json!([]),
            vec![anyone()],
            false,
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a scheme that is not given",
            via(networks),
            of_api(),
            json!(null),
            json!([]),
            vec![anyone()],
            true,
            TRACE,
            UNMET,
        ),
        (
            "a mask of an address",
            json!({}),
            json!({"service": "", "tag": "", "url_mask": "<service>.example.com"}),
            external(),
            json!([]),
            vec![],
            false,
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a mask of an address, and an open service",
            json!({}),
            json!({"service": "", "tag": "", "url_mask": "<service>.example.com"}),
            external(),
            json!([]),
            vec![anyone()],
            true,
            OPEN,
            UNMET,
        ),
    ];
    let mut bad = Vec::new();
    for (what, own, neg, scheme, iap, more, forwards, want, says) in cases {
        let mut all = balancer(scheme, iap);
        all.push(group(neg));
        all.extend(more);
        let model = with(own, &all);
        let start = "const GlobalForwardingRuleWeb: ";
        let lb = model.lines().find(|l| l.starts_with(start)).unwrap();
        assert!(lb.contains("requires: [BackendServiceWeb]"), "{what}: {lb}");
        assert!(
            !model.contains("not modeled: google_compute_region_network_endpoint_group"),
            "{what}: {model}"
        );
        let run = "const CloudRunV2ServiceApi: ";
        let run = model.lines().find(|l| l.starts_with(run)).unwrap();
        assert!(run.contains("BackendServiceWeb"), "{what}: {run}");
        let got = (lb.contains("forwardsTo: [BackendServiceWeb]"), api(&model));
        let verdict = verdict(&model, "CloudRunV2ServiceApi");
        if (got.0, got.1, verdict) != (forwards, want, says) {
            bad.push(format!(
                "{what}: {got:?} {verdict}, not {:?}",
                (forwards, want, says)
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// A backend service that has instances too forwards as before, though nobody may call the service beside them.
#[test]
fn a_load_balancer_still_leads_to_the_instances_beside_a_private_service() {
    let mut all = balancer(json!("EXTERNAL_MANAGED"), json!([]));
    all.push(group(json!({"service": "api", "tag": "", "url_mask": ""})));
    let backends = &mut all[0]["values"]["backend"];
    let of_instances =
        json!({"group": "projects/p/zones/asia-northeast1-a/instanceGroups/machines"});
    backends.as_array_mut().unwrap().push(of_instances);
    let model = with(json!({}), &all);
    let start = "const GlobalForwardingRuleWeb: ";
    let lb = model.lines().find(|l| l.starts_with(start)).unwrap();
    assert!(lb.contains("forwardsTo: [BackendServiceWeb]"), "{model}");
}

/// The deeds that the permission sets have on the calls, and those by the service below a function on the function.
#[test]
fn the_permission_sets_hold_the_calls() {
    let mut all = vec![
        account("api"),
        service("api", json!({})),
        account("send"),
        function("send", json!({}), json!([])),
        account("job"),
        service("job", json!({})),
        on_service("roles/run.admin", &member("job")),
        named(
            grant(
                "cloud_run_service",
                json!({"service": "send", "location": REGION, "project": "p"}),
                "roles/run.admin",
                json!(member("job")),
            ),
            "below",
        ),
    ];
    let set = |all: &[Value]| {
        let model = imported(all);
        let start = "const ServiceAccountJob: ";
        let found = model.lines().find(|l| l.starts_with(start));
        found.unwrap_or_else(|| panic!("{model}")).to_string()
    };
    let job = set(&all);
    for part in [
        "write(CloudRunV2ServiceApiCalls, Cloudfunctions2FunctionSendCalls)",
        "grant(CloudRunV2ServiceApiCalls, Cloudfunctions2FunctionSendCalls)",
        "delete(CloudRunV2ServiceApi)",
        "delete(Cloudfunctions2FunctionSend).uncertain()",
    ] {
        assert!(job.contains(part), "no {part} in {job}");
    }
    // What the state does not show to let anybody in marks the right.
    all[1] = service("api", json!({"ingress": "INGRESS_TRAFFIC_INTERNAL_ONLY"}));
    let job = set(&all);
    assert!(
        job.contains("write(Cloudfunctions2FunctionSendCalls)"),
        "{job}"
    );
}

/// What random states showed against the second reading (`prototype/callers/gcp.py`).
#[test]
fn what_random_states_showed() {
    let maker = "roles/iam.serviceAccountTokenCreator";
    let partner = "sync@partner.iam.gserviceaccount.com";
    let on_partner = |who: &str| {
        let id = format!("projects/partner/serviceAccounts/{partner}");
        let on = json!({"service_account_id": id});
        grant("service_account", on, maker, json!(who))
    };
    // Whoever may act as an account of another project calls as that account.
    let model = with(
        json!({}),
        &[
            on_service(INVOKER, &format!("serviceAccount:{partner}")),
            on_partner("user:ann@example.com"),
        ],
    );
    assert_eq!(
        api(&model),
        "senders: [PrincipalAnnExample, PrincipalSyncPartner], sendersUnread: true"
    );
    assert_eq!(verdict(&model, "CloudRunV2ServiceApi"), OPEN_QUESTION);
    // The permission sets say so of a part of the state that may.
    let model = with(
        json!({}),
        &[
            account("job"),
            service("job", json!({})),
            on_service(INVOKER, &format!("serviceAccount:{partner}")),
            on_partner(&member("job")),
        ],
    );
    let job = model
        .lines()
        .find(|l| l.starts_with("const ServiceAccountJob: "))
        .unwrap();
    assert!(job.contains("assume(IdentitySyncPartner)"), "{job}");

    // A key names its account by the short name too.
    let key = json!({"service_account_id": "job", "name": "projects/p/serviceAccounts/x/keys/1"});
    let model = with(
        json!({}),
        &[
            account("job"),
            service("job", json!({})),
            on_service(INVOKER, &member("job")),
            res("google_service_account_key.k", key),
        ],
    );
    assert_eq!(
        api(&model),
        "senders: [CloudRunV2ServiceJob], sendersUnread: true"
    );

    // The state gives one address of the two that a function has on run.app.
    let numbered = "https://send-1234.asia-northeast1.run.app";
    for (uri, to) in [
        (numbered, "https://send-xyz-an.a.run.app/x"),
        ("https://send-xyz-an.a.run.app", numbered),
    ] {
        let model = imported(&[
            account("send"),
            function("send", json!({"uri": uri}), json!([])),
            topic("news"),
            push(json!(TOPIC), json!(to), json!([])),
        ]);
        let calls = senders(&model, "Cloudfunctions2FunctionSendCalls");
        let news = model
            .lines()
            .find(|l| l.starts_with("const PubsubTopicNews: "))
            .unwrap();
        assert!(
            calls == TRACE || news.contains("deliversTo: [PubsubTopicNewsReaders]"),
            "{to}: {model}"
        );
    }

    // The default account of a project may hold Editor, and so may who makes an ID token for each account of it.
    let on = json!({"project": "p"});
    let model = with(
        json!({}),
        &[
            account("job"),
            service("job", json!({})),
            grant(
                "project",
                on,
                "roles/iam.serviceAccountOpenIdTokenCreator",
                json!(member("job")),
            ),
        ],
    );
    let job = model
        .lines()
        .find(|l| l.starts_with("const ServiceAccountJob: "))
        .unwrap();
    assert!(
        job.contains("write(CloudRunV2ServiceApiCalls")
            && job.contains("CloudRunV2ServiceJobCalls"),
        "{job}"
    );

    // A function without an account of its own runs as the default one, which may pull.
    let project = res(
        "google_project.p",
        json!({"project_id": "p", "number": "1234", "folder_id": null, "org_id": null}),
    );
    let reader = grant(
        "pubsub_subscription",
        json!({"subscription": "s", "project": "p"}),
        "roles/pubsub.subscriber",
        json!("serviceAccount:1234-compute@developer.gserviceaccount.com"),
    );
    let model = imported(&[
        project,
        function("send", json!({"service_account_email": null}), json!([])),
        topic("news"),
        pull("s", json!(TOPIC), json!([])),
        reader,
    ]);
    let send = model
        .lines()
        .find(|l| l.starts_with("const Cloudfunctions2FunctionSend: "))
        .unwrap();
    assert!(send.contains("fulfils: [PubsubTopicNewsReaders"), "{send}");
}

/// A right on every account of a project reaches the accounts that only a grant names, too.
#[test]
fn a_right_on_a_project_reaches_the_accounts_that_a_grant_names() {
    let line = |model: &str, front: &str| {
        let found = model.lines().find(|l| l.starts_with(front));
        found
            .unwrap_or_else(|| panic!("{front}: {model}"))
            .to_string()
    };
    for (email, name) in [
        ("worker@p.iam.gserviceaccount.com", "IdentityWorkerP"),
        ("p@appspot.gserviceaccount.com", "IdentityPAppspot"),
    ] {
        let calls = on_service(INVOKER, &format!("serviceAccount:{email}"));
        let on =
            |role: &str, who: &str| grant("project", json!({"project": "p"}), role, json!(who));
        // Whoever acts as each account of the project.
        let acts = on(
            "roles/iam.serviceAccountTokenCreator",
            "user:ann@example.com",
        );
        let model = with(json!({}), &[calls.clone(), acts]);
        let ann = line(&model, "const IdentityAnnExample: ");
        assert!(ann.contains("assume(") && ann.contains(name), "{ann}");
        assert!(ann.contains("write(CloudRunV2ServiceApiCalls)"), "{ann}");
        // Anyone, by ID tokens alone.
        let tokens = on("roles/iam.serviceAccountOpenIdTokenCreator", "allUsers");
        let model = with(json!({}), &[calls.clone(), tokens]);
        assert_eq!(api(&model), "sendersAll: true", "{email}");
        let all = line(&model, "const IdentityAllUsers: ");
        assert!(all.contains("write(CloudRunV2ServiceApiCalls)"), "{all}");
        // An account of another project is not reached.
        let other = grant(
            "project",
            json!({"project": "q"}),
            "roles/iam.serviceAccountTokenCreator",
            json!("user:ann@example.com"),
        );
        let model = with(json!({}), &[calls, other]);
        let ann = line(&model, "const IdentityAnnExample: ");
        assert!(!ann.contains(name), "{ann}");
        assert!(!api(&model).contains("PrincipalAnnExample"), "{model}");
    }
}

/// So does a right on an account that the state does not say, and one that somebody may ask for.
#[test]
fn a_right_on_an_unsaid_account_reaches_those_that_a_grant_names() {
    let maker = "roles/iam.serviceAccountTokenCreator";
    for (member, before) in [
        (
            "serviceAccount:ci@p.iam.gserviceaccount.com",
            "senders: [], sendersUnread: true",
        ),
        (
            "serviceAccount:sync@partner.iam.gserviceaccount.com",
            "senders: [PrincipalSyncPartner]",
        ),
    ] {
        let calls = on_service(INVOKER, member);
        assert_eq!(api(&with(json!({}), std::slice::from_ref(&calls))), before);
        let on = json!({"service_account_id": null});
        let unsaid = grant("service_account", on, maker, json!("user:ann@example.com"));
        let model = with(json!({}), &[calls, unsaid]);
        assert!(api(&model).ends_with("sendersUnread: true"), "{model}");
    }
}

/// An account of a project that the state does not show may lie below a folder or an organization, as one of a project
/// whose place the state does not give.
#[test]
fn a_right_on_a_folder_reaches_the_accounts_of_a_project_that_only_a_grant_names() {
    let calls = on_service(
        INVOKER,
        "serviceAccount:sync@partner.iam.gserviceaccount.com",
    );
    let place = |v: Value| res("google_project.p", v);
    let apart = place(json!({"project_id": "p", "number": "77", "folder_id": null, "org_id": "8"}));
    let folder = json!({"folder": "folders/9"});
    let organization = json!({"org_id": "9"});
    let maker = "roles/iam.serviceAccountTokenCreator";
    let ann = |model: &str| {
        let mut lines = model.lines();
        let found = lines.find(|l| l.starts_with("const IdentityAnnExample: "));
        found.unwrap_or_default().to_string()
    };
    for (ty, on) in [("folder", folder.clone()), ("organization", organization)] {
        // Neither the folder nor the organization is above `p`, so all that is reached is of the partner.
        for (role, says) in [
            (maker, "assume(IdentitySyncPartner)"),
            ("roles/resourcemanager.projectIamAdmin", "grant("),
        ] {
            let right = grant(ty, on.clone(), role, json!("user:ann@example.com"));
            let model = with(json!({}), &[apart.clone(), calls.clone(), right]);
            assert!(
                api(&model).ends_with("sendersUnread: true"),
                "{ty} {role}: {model}"
            );
            assert!(ann(&model).contains(says), "{ty} {role}: {}", ann(&model));
            assert!(!model.contains("ComputePartner"), "{model}");
        }
    }
    // A number that no project of the state has may be the partner's.
    let numbered = grant(
        "project",
        json!({"project": "99"}),
        maker,
        json!("user:ann@example.com"),
    );
    let model = with(json!({}), &[apart.clone(), calls.clone(), numbered]);
    assert!(
        ann(&model).contains("IdentitySyncPartner"),
        "{}",
        ann(&model)
    );
    // Nothing shows a default account of the partner.
    assert!(!model.contains("ComputePartner"), "{model}");
    // The account of App Engine lies in the project it is named by.
    let app = on_service(
        INVOKER,
        "serviceAccount:partner@appspot.gserviceaccount.com",
    );
    let right = grant(
        "folder",
        folder.clone(),
        maker,
        json!("user:ann@example.com"),
    );
    let model = with(json!({}), &[apart.clone(), app, right]);
    assert!(
        ann(&model).contains("assume(IdentityPartnerAppspot)"),
        "{}",
        ann(&model)
    );
    // An agent of Google lies in a project of Google.
    for service in ["gcp-sa-pubsub", "serverless-robot-prod"] {
        let agent = format!("serviceAccount:service-77@{service}.iam.gserviceaccount.com");
        let right = grant(
            "folder",
            folder.clone(),
            maker,
            json!("user:ann@example.com"),
        );
        let model = with(
            json!({}),
            &[apart.clone(), on_service(INVOKER, &agent), right],
        );
        assert!(
            !ann(&model).contains("assume("),
            "{service}: {}",
            ann(&model)
        );
    }
}

/// A part that is given a key calls as its account, also where a whole policy alone names that.
#[test]
fn a_key_of_an_account_that_only_a_policy_names() {
    let worker = "worker@p.iam.gserviceaccount.com";
    let file = json!({"type": "service_account", "client_email": worker,
                      "private_key": "-----BEGIN PRIVATE KEY-----MII"});
    let container = json!({"image": "nginx", "env": [{"name": "KEY", "value": file.to_string(), "value_source": []}],
                           "args": [], "command": [], "source_code": [], "volume_mounts": []});
    let template =
        json!([{"service_account": email("job"), "volumes": [], "containers": [container]}]);
    let policy =
        json!({"bindings": [{"role": INVOKER, "members": [format!("serviceAccount:{worker}")]}]});
    let on = json!({"name": "api", "location": REGION, "project": "p", "policy_data": policy.to_string()});
    let model = with(
        json!({}),
        &[
            account("job"),
            service("job", json!({"template": template})),
            res("google_cloud_run_v2_service_iam_policy.g", on),
        ],
    );
    assert!(api(&model).contains("CloudRunV2ServiceJob"), "{model}");
}

/// "either the full email address of the service account or its name", also of one that the state names alone.
#[test]
fn a_key_names_an_account_of_a_grant_by_the_short_name() {
    let partner = on_service(
        INVOKER,
        "serviceAccount:sync@partner.iam.gserviceaccount.com",
    );
    let of = |id: &str| {
        let key = res(
            "google_service_account_key.k",
            json!({"service_account_id": id}),
        );
        api(&with(json!({}), &[partner.clone(), key])).to_string()
    };
    assert_eq!(
        of("sync"),
        "senders: [PrincipalSyncPartner], sendersUnread: true"
    );
    assert_eq!(of("other"), "senders: [PrincipalSyncPartner]");
}

/// The Editor that an agent of Google is assumed to hold is no reason to leave out what the state gives it.
#[test]
fn an_agent_that_may_call_a_function_of_the_1st_generation() {
    let number = json!({"project_id": "p", "number": "77", "folder_id": null, "org_id": null});
    let role = json!({"role_id": "called", "project": "p", "name": "projects/p/roles/called", "stage": "GA",
                      "deleted": false, "permissions": ["cloudfunctions.functions.call"]});
    let on = json!({"cloud_function": "send", "location": REGION, "project": "p"});
    let agent = json!("serviceAccount:77@cloudservices.gserviceaccount.com");
    let model = imported(&[
        res("google_project.p", number),
        account("send"),
        function("send", json!({}), json!([])),
        res("google_project_iam_custom_role.called", role),
        grant(
            "cloudfunctions2_function",
            on,
            "projects/p/roles/called",
            agent,
        ),
    ]);
    assert_eq!(senders(&model, "Cloudfunctions2FunctionSendCalls"), TRACE);
}

/// The agent of Cloud Build has one set, which holds what the state gives it.
#[test]
fn an_agent_that_a_grant_names_has_one_set() {
    let number = json!({"project_id": "p", "number": "77", "folder_id": null, "org_id": null});
    let agent = "serviceAccount:77@cloudbuild.gserviceaccount.com";
    let model = with(
        json!({}),
        &[res("google_project.p", number), on_service(INVOKER, agent)],
    );
    let sets: Vec<&str> = model
        .lines()
        .filter(|l| l.contains(": PermissionSet = ") && l.contains("Cloud") && l.contains("uild"))
        .collect();
    let [set] = sets[..] else { panic!("{sets:?}") };
    assert!(set.contains("write(CloudRunV2ServiceApiCalls)"), "{set}");
}

/// A key that does not say of which account may be one of the default account, whose email the state may not give.
#[test]
fn a_key_of_no_account_may_be_one_of_the_default_account() {
    let editor = |key: Value| {
        let mut all = vec![service(
            "job",
            json!({"template": [{"service_account": null}]}),
        )];
        all.push(res("google_service_account_key.k", key));
        with(json!({}), &all)
    };
    let of = |id: Value| api(&editor(json!({"service_account_id": id}))).to_string();
    assert!(of(Value::Null).contains("sendersUnread: true"));
    let default = "projects/p/serviceAccounts/77-compute@developer.gserviceaccount.com";
    assert!(of(json!(default)).contains("sendersUnread: true"));
    assert!(!of(json!(
        "projects/p/serviceAccounts/x@p.iam.gserviceaccount.com"
    ))
    .contains("sendersUnread"));
}

/// A state without a service, a function or a topic says of a role that only calls what it said before.
#[test]
fn a_state_without_a_service_is_read_as_before() {
    let model = imported(&[
        account("ci"),
        on_project(INVOKER, &member("ci")),
        group(json!({"service": "api"})),
    ]);
    assert!(
        model.contains("roles/run.invoker"),
        "no note on the role: {model}"
    );
    assert!(
        model.contains("not modeled: google_compute_region_network_endpoint_group.neg"),
        "{model}"
    );
}

/// The rights and the traces that the second reading added.
#[test]
fn what_the_second_reading_added() {
    let ann = "user:ann@example.com";
    const ANN: &str = "senders: [PrincipalAnnExample]";
    const ANN_AND: &str = "senders: [PrincipalAnnExample], sendersUnread: true";
    let own_role = |permissions: Value| {
        res(
            "google_project_iam_custom_role.r",
            json!({"id": "projects/p/roles/r", "name": "projects/p/roles/r", "permissions": permissions, "stage": "GA",
                   "deleted": false}),
        )
    };
    let of_own_role = |ty: &str, on: Value, permission: &str| {
        vec![
            grant(ty, on, "projects/p/roles/r", json!(ann)),
            own_role(json!([permission])),
        ]
    };
    let policy = |of: &str| format!("resourcemanager.{of}.setIamPolicy");
    let on_p = || json!({"project": "p"});
    let place = res(
        "google_project.p",
        json!({"project_id": "p", "number": "1", "folder_id": "7", "org_id": null}),
    );
    let above = |ty: &str, on: Value, of: &str| {
        let mut all = of_own_role(ty, on, &policy(of));
        all.push(place.clone());
        all
    };
    let on_ci = |role: &str, who: &str| {
        let id = format!("projects/p/serviceAccounts/{}", email("ci"));
        grant(
            "service_account",
            json!({"service_account_id": id}),
            role,
            json!(who),
        )
    };
    let maker = "roles/iam.serviceAccountOpenIdTokenCreator";
    let ci = |who: &str| {
        vec![
            account("ci"),
            on_service(INVOKER, &member("ci")),
            on_ci(maker, who),
        ]
    };
    let entitled = |parent: Value, role: Value| {
        res(
            "google_privileged_access_manager_entitlement.e",
            json!({"parent": parent, "location": "global", "entitlement_id": "e",
                   "privileged_access": [{"gcp_iam_access": [{"resource": "//cloudresourcemanager.googleapis.com/projects/p",
                       "resource_type": "cloudresourcemanager.googleapis.com/Project", "role_bindings": [{"role": role}]}]}]}),
        )
    };
    let asked = |parent: &str, role: &str| vec![entitled(json!(parent), json!(role))];
    let pushed = |to: &str, audience: &str| {
        vec![
            topic("news"),
            push(
                json!(TOPIC),
                json!(to),
                json!([{"service_account_email": email("api"), "audience": audience}]),
            ),
        ]
    };
    let names = |address: &str, values: Value| vec![res(address, values)];
    let sends_to = |uri: &str| {
        json!({"project": "p", "location": REGION, "destination": [{"http_endpoint": [{"uri": uri}]}],
               "matching_criteria": [{"attribute": "type", "value": "google.cloud.storage.object.v1.finalized"}],
               "transport": []})
    };
    let other = "https://other-xyz-an.a.run.app/in";
    let data = |mut r: Value| {
        r["mode"] = json!("data");
        r["address"] = json!(format!("data.{}", r["address"].as_str().unwrap()));
        r
    };
    let secret = || {
        res(
            "google_secret_manager_secret_version.v",
            json!({"secret": "projects/p/secrets/s", "secret_data": URI}),
        )
    };
    check_api(vec![
        // Whoever sets the policy of the project gives himself the right.
        (
            "who sets the policy of the project",
            json!({}),
            of_own_role("project", on_p(), &policy("projects")),
            ANN,
            TAKEN,
        ),
        (
            "anyone may set the policy of the project",
            json!({}),
            vec![
                on_project("projects/p/roles/r", "allUsers"),
                own_role(json!([policy("projects")])),
            ],
            OPEN,
            UNMET,
        ),
        (
            "anyone may set the policy of the service",
            json!({}),
            vec![
                on_service("projects/p/roles/r", "allUsers"),
                own_role(json!(["run.services.setIamPolicy"])),
            ],
            OPEN,
            UNMET,
        ),
        (
            "who sets the policy of its folder",
            json!({}),
            above("folder", json!({"folder": "folders/7"}), "folders"),
            ANN,
            TAKEN,
        ),
        (
            "who sets the policy of its projects by its folder",
            json!({}),
            above("folder", json!({"folder": "folders/7"}), "projects"),
            ANN,
            TAKEN,
        ),
        (
            "who sets the policy of folders, by the project",
            json!({}),
            of_own_role("project", on_p(), &policy("folders")),
            NONE,
            MET,
        ),
        (
            "who sets the policy of the organization that may be above",
            json!({}),
            of_own_role(
                "organization",
                json!({"org_id": "9"}),
                &policy("organizations"),
            ),
            ANN,
            TAKEN,
        ),
        (
            "who sets the policy of the folders of the organization right above",
            json!({}),
            {
                let on = json!({"org_id": "9"});
                let mut all = of_own_role("organization", on, &policy("folders"));
                all.push(res(
                    "google_project.p",
                    json!({"project_id": "p", "number": "1", "folder_id": null, "org_id": "9"}),
                ));
                all
            },
            NONE,
            MET,
        ),
        (
            "who sets the policy of the folders of an organization that may be above",
            json!({}),
            of_own_role("organization", json!({"org_id": "9"}), &policy("folders")),
            ANN,
            TAKEN,
        ),
        (
            "who sets the policy of another project",
            json!({}),
            of_own_role("project", json!({"project": "q"}), &policy("projects")),
            NONE,
            MET,
        ),
        (
            "the policy of its project lets one act as an account that calls",
            json!({}),
            {
                let mut all = of_own_role("project", on_p(), &policy("projects"));
                all.extend([
                    account("job"),
                    service("job", json!({})),
                    named(on_service(INVOKER, &member("job")), "h"),
                ]);
                all
            },
            "senders: [CloudRunV2ServiceJob, PrincipalAnnExample], sendersUnread: true",
            OPEN_QUESTION,
        ),
        // An ID token of an account that may call.
        (
            "who makes ID tokens",
            json!({}),
            ci(ann),
            ANN_AND,
            OPEN_QUESTION,
        ),
        (
            "anyone makes ID tokens",
            json!({}),
            ci("allUsers"),
            OPEN,
            UNMET,
        ),
        (
            "ID tokens of an account that calls nothing",
            json!({}),
            vec![account("ci"), on_ci(maker, ann)],
            NONE,
            MET,
        ),
        // What one may ask for.
        (
            "an entitlement to call",
            json!({}),
            asked("projects/p", INVOKER),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "an entitlement of an organization",
            json!({}),
            asked("organizations/9", "roles/owner"),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "an entitlement to act as an account that calls",
            json!({}),
            {
                let mut all = asked("projects/p", "roles/iam.serviceAccountTokenCreator");
                all.extend([
                    account("job"),
                    service("job", json!({})),
                    on_service(INVOKER, &member("job")),
                ]);
                all
            },
            "senders: [CloudRunV2ServiceJob], sendersUnread: true",
            OPEN_QUESTION,
        ),
        (
            "an entitlement to read logs",
            json!({}),
            asked("projects/p", "roles/logging.viewer"),
            NONE,
            MET,
        ),
        (
            "an entitlement of another project",
            json!({}),
            asked("projects/q", INVOKER),
            NONE,
            MET,
        ),
        (
            "an entitlement that does not say to what",
            json!({}),
            vec![entitled(json!("projects/q"), json!(null))],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "an entitlement that does not say where",
            json!({}),
            vec![entitled(json!(null), json!(INVOKER))],
            TRACE,
            OPEN_QUESTION,
        ),
        // The token of a push subscription.
        (
            "a token for it that goes elsewhere",
            json!({}),
            pushed(other, URI),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a token for it that goes to it",
            json!({}),
            pushed(&format!("{URI}/in"), URI),
            NONE,
            MET,
        ),
        (
            "a token for something else",
            json!({}),
            pushed(other, other),
            NONE,
            MET,
        ),
        // Accounts and forms.
        (
            "the account of App Engine of another project",
            json!({}),
            vec![on_service(
                INVOKER,
                "serviceAccount:q@appspot.gserviceaccount.com",
            )],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "an account of another domain of Google",
            json!({}),
            vec![on_service(
                INVOKER,
                "serviceAccount:x@new.gserviceaccount.com",
            )],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "every account of a project",
            json!({}),
            vec![on_service(
                INVOKER,
                "principalSet://cloudresourcemanager.googleapis.com/projects/1/type/ServiceAccount",
            )],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a role of its own that does not say what it holds",
            json!({}),
            vec![on_project("projects/p/roles/r", ann), own_role(json!(null))],
            // By the default account of its project too, which it may act as.
            ANN_AND,
            OPEN_QUESTION,
        ),
        (
            "nobody said, on the organization that may be above",
            json!({}),
            vec![grant(
                "organization",
                json!({"org_id": "9"}),
                INVOKER,
                json!(null),
            )],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "nobody said, in a role that acts as an account that calls",
            json!({}),
            vec![
                grant(
                    "project",
                    on_p(),
                    "roles/iam.serviceAccountUser",
                    json!(null),
                ),
                account("job"),
                service("job", json!({})),
                on_service(INVOKER, &member("job")),
            ],
            "senders: [CloudRunV2ServiceJob], sendersUnread: true",
            OPEN_QUESTION,
        ),
        (
            "a trigger that sends to some domain",
            json!({}),
            names(
                "google_eventarc_trigger.t",
                sends_to("https://shop.example.com/in"),
            ),
            NONE,
            MET,
        ),
        (
            "a trigger that sends to its address",
            json!({}),
            names("google_eventarc_trigger.t", sends_to(URI)),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "nobody said, in a role that calls nothing",
            json!({}),
            vec![grant(
                "project",
                on_p(),
                "roles/logging.logWriter",
                json!(null),
            )],
            NONE,
            MET,
        ),
        // What only a push subscription is asked of: a domain that may be its own.
        (
            "a scheduler of some domain",
            json!({}),
            names(
                "google_cloud_scheduler_job.j",
                json!({"http_target": [{"uri": "https://shop.example.com/run"}]}),
            ),
            NONE,
            MET,
        ),
        (
            "a scheduler that does not say what it calls",
            json!({}),
            names(
                "google_cloud_scheduler_job.j",
                json!({"http_target": [{"uri": null}]}),
            ),
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a secret that holds its address",
            json!({}),
            vec![secret()],
            TRACE,
            OPEN_QUESTION,
        ),
        (
            "a secret that is only looked up",
            json!({}),
            vec![data(secret())],
            NONE,
            MET,
        ),
    ]);
}

/// Who may have a topic, or a subscription of it, rewrite its messages publishes to it, and so does whoever may ask for that.
#[test]
fn what_the_second_reading_added_to_a_topic() {
    let ann = "user:ann@example.com";
    let role = |permission: &str| {
        res(
            "google_project_iam_custom_role.r",
            json!({"id": "projects/p/roles/r", "name": "projects/p/roles/r", "permissions": [permission], "stage": "GA",
                   "deleted": false}),
        )
    };
    let own = "projects/p/roles/r";
    let sub = || pull("s", json!(TOPIC), json!([]));
    let on_sub = grant(
        "pubsub_subscription",
        json!({"subscription": "s", "project": "p"}),
        own,
        json!(ann),
    );
    let asked = res(
        "google_privileged_access_manager_entitlement.e",
        json!({"parent": "projects/p", "privileged_access": [{"gcp_iam_access": [{"role_bindings": [
            {"role": "roles/pubsub.publisher"}]}]}]}),
    );
    const ANN: &str = "senders: [PrincipalAnnExample]";
    let policy = "resourcemanager.projects.setIamPolicy";
    let cases: Vec<(&str, Vec<Value>, &str)> = vec![
        ("nobody", vec![sub()], "senders: []"),
        (
            "who changes the topic",
            vec![sub(), on_topic(own, ann), role("pubsub.topics.update")],
            ANN,
        ),
        (
            "who changes a subscription",
            vec![sub(), on_sub.clone(), role("pubsub.subscriptions.update")],
            ANN,
        ),
        (
            "who changes the subscriptions of the project",
            vec![
                sub(),
                on_project(own, ann),
                role("pubsub.subscriptions.update"),
            ],
            ANN,
        ),
        (
            "the same without a subscription",
            vec![on_project(own, ann), role("pubsub.subscriptions.update")],
            "senders: []",
        ),
        (
            "who changes the topic, by a grant on a subscription",
            vec![sub(), on_sub, role("pubsub.topics.update")],
            "senders: []",
        ),
        (
            "who sets the policy of the project",
            vec![sub(), on_project(own, ann), role(policy)],
            ANN,
        ),
        ("who may ask to publish", vec![sub(), asked], TRACE),
    ];
    let mut bad = Vec::new();
    for (what, more, want) in cases {
        let mut all = vec![topic("news")];
        all.extend(more);
        let model = imported(&all);
        let got = senders(&model, "PubsubTopicNews");
        if got != want {
            bad.push(format!("{what}: {got}, not {want}"));
        }
        let line = model
            .lines()
            .find(|l| l.starts_with("const PubsubTopicNews: "))
            .unwrap();
        assert!(
            line.contains("account: GcpProjectP, shareable: true"),
            "{line}"
        );
        // A mark comes with a deed that is no step of a page.
        if want == ANN && what != "who sets the policy of the project" {
            assert!(
                model.contains("allow: [write(PubsubTopicNews).uncertain()]"),
                "{what}: {model}"
            );
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// The names that a rewrite of Firebase Hosting and an endpoint group of another platform give, and the proxy in front of
/// a private service.
#[test]
fn what_the_second_reading_added_to_names_and_load_balancers() {
    let hosting = |name: &str| {
        res(
            "google_firebase_hosting_version.v",
            json!({"site_id": "s", "config": [{"rewrites": [{"glob": "**", "function": name}]}]}),
        )
    };
    let f = || vec![account("mail"), function("mail", json!({}), json!([]))];
    for (name, want) in [("mail", TRACE), ("other", NONE)] {
        let mut all = f();
        all.push(hosting(name));
        let model = imported(&all);
        assert_eq!(
            senders(&model, "Cloudfunctions2FunctionMailCalls"),
            want,
            "{name}"
        );
    }
    let of_platform = |resource: Value| {
        let mut g = group(json!({"service": "api"}));
        g["values"]["cloud_run"] = json!([]);
        g["values"]["serverless_deployment"] = json!([{"platform": "apigateway.googleapis.com", "resource": resource, "url_mask": "", "version": ""}]);
        g
    };
    for (resource, want) in [
        (json!("api"), TRACE),
        (json!(null), TRACE),
        (json!("other"), NONE),
    ] {
        let mut all = balancer(json!("EXTERNAL_MANAGED"), json!([]));
        all.push(of_platform(resource.clone()));
        let model = with(json!({}), &all);
        assert_eq!(api(&model), want, "{resource}");
        let run = model
            .lines()
            .find(|l| l.starts_with("const CloudRunV2ServiceApi: "))
            .unwrap();
        assert!(!run.contains("BackendServiceWeb"), "{run}");
    }
    let networks = "INGRESS_TRAFFIC_INTERNAL_ONLY";
    for (ingress, scheme, want) in [
        ("INGRESS_TRAFFIC_ALL", "EXTERNAL_MANAGED", TRACE),
        (networks, "EXTERNAL_MANAGED", NONE),
        (networks, "INTERNAL_MANAGED", TRACE),
    ] {
        let mut all = balancer(json!(scheme), json!([{"enabled": true}]));
        all[0]["values"]["load_balancing_scheme"] = json!(scheme);
        all.push(group(json!({"service": "api", "tag": "", "url_mask": ""})));
        let model = with(json!({"ingress": ingress}), &all);
        assert_eq!(api(&model), want, "{ingress} {scheme}");
        let says = if want == NONE { MET } else { OPEN_QUESTION };
        assert_eq!(
            verdict(&model, "CloudRunV2ServiceApi"),
            says,
            "{ingress} {scheme}"
        );
    }
}

/// Every form in one state, made with `terraform` and mock providers. The answers are in the header of the intent, which
/// every sample's test reads.
#[test]
fn the_sample_is_what_the_import_writes() {
    let state = "prototype/terraform/patterns/gcp-run-calls/state.json";
    let r = infracle(&["import", "terraform", state]);
    assert_eq!(r.stdout, sample_text("terraform-run-calls/generated.infra"));
    let model = sample("terraform-run-calls/intent.infra");
    let r = infracle(&["drift", &model, state]);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
}

/// The verdicts of `survives` on what comes by the balancer, for each service that stops. `intent` is what the user
/// writes over the import.
fn survives(model: &str, intent: &str, stops: &[&str]) -> Vec<String> {
    let mut text = format!(
        "extends \"./generated.infra\"\n{intent}\nconst Web: Service = {{ label: \"web\", requires: [GlobalForwardingRuleWebEntry] }}\n"
    );
    for (i, s) in stops.iter().enumerate() {
        text += &format!(
            "const Lose{i}: Scenario = {{ label: \"l\", fails: [{s}] }}\nsurvives(Web, Lose{i})\n"
        );
    }
    let (dir, path) = fixture(&text);
    std::fs::write(dir.path().join("generated.infra"), model).unwrap();
    let run = infracle(&["verify", &path]);
    let out = format!("{}{}", run.stdout, run.stderr);
    assert!(!out.contains("error["), "{out}");
    let lines = run.stdout.lines().filter(|l| l.starts_with("survives("));
    lines
        .map(|l| l.split(": ").nth(1).unwrap().split(' ').next().unwrap())
        .map(String::from)
        .collect()
}

/// A service of the region.
fn another(name: &str, region: &str) -> Value {
    let id = format!("projects/p/locations/{region}/services/{name}");
    service(name, json!({"id": id, "location": region}))
}

/// The URL of a request names the service (`url_mask`), and no other answers for one that is down.
#[test]
fn a_group_that_names_no_service_needs_each_that_it_may_be_of() {
    let masked = || group(json!({"service": "", "tag": "", "url_mask": "example.com/<service>"}));
    let null = || group(json!({"service": null, "tag": null, "url_mask": null}));
    let role = |model: &str| {
        let line = model
            .lines()
            .find(|l| l.starts_with("const BackendServiceWeb: "));
        line.unwrap().to_string()
    };
    for neg in [masked, null] {
        let mut all = balancer(json!("EXTERNAL_MANAGED"), json!([]));
        all.push(neg());
        // One: it is the member.
        let model = with(json!({}), &all);
        assert!(role(&model).contains("needs: 1,"), "{model}");
        assert!(!model.contains("names no service"), "{model}");
        assert_eq!(survives(&model, "", &["CloudRunV2ServiceApi"]), ["unmet"]);
        // Two of its region, and one of another, which no request to the group reaches.
        all.extend([another("admin", REGION), another("far", "us-central1")]);
        let model = with(json!({}), &all);
        assert!(role(&model).contains("needs: 2,"), "{model}");
        let note = "google_compute_region_network_endpoint_group.neg names no service, so the role needs each that may be behind it: google_cloud_run_v2_service.api, google_cloud_run_v2_service.admin;";
        assert!(model.contains(note), "{model}");
        let stops = [
            "CloudRunV2ServiceApi",
            "CloudRunV2ServiceAdmin",
            "CloudRunV2ServiceFar",
        ];
        assert_eq!(survives(&model, "", &stops), ["unmet", "unmet", "met"]);
        // What the note says to do for one that is not behind it.
        let admin = model
            .lines()
            .find(|l| l.starts_with("const CloudRunV2ServiceAdmin: "))
            .unwrap();
        let fulfils = admin
            .split("fulfils: [")
            .nth(1)
            .unwrap()
            .split(']')
            .next()
            .unwrap();
        let rest: Vec<&str> = fulfils
            .split(", ")
            .filter(|r| *r != "BackendServiceWeb")
            .collect();
        let narrowed = format!(
            "override BackendServiceWeb {{ needs: 1 }}\noverride CloudRunV2ServiceAdmin {{ fulfils: [{}] }}",
            rest.join(", ")
        );
        assert_eq!(survives(&model, &narrowed, &stops), ["unmet", "met", "met"]);
        // The state does not prove that member, so `drift` does not ask for it.
        let (dir, path) = fixture(&format!("extends \"./generated.infra\"\n{narrowed}\n"));
        std::fs::write(dir.path().join("generated.infra"), &model).unwrap();
        let mut state = vec![account("api"), service("api", json!({}))];
        state.extend(all.iter().cloned());
        let json =
            json!({"format_version": "1.0", "values": {"root_module": {"resources": state}}});
        let file = dir.path().join("state.json");
        std::fs::write(&file, json.to_string()).unwrap();
        let run = infracle(&["drift", &path, &file.display().to_string()]);
        assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
        // None in the state: `check` stops, as at a group of machines that the state does not have.
        let mut far = balancer(json!("EXTERNAL_MANAGED"), json!([]));
        let mut neg = neg();
        neg["values"]["region"] = json!("europe-west1");
        neg["values"]["id"] = json!("projects/p/regions/europe-west1/networkEndpointGroups/neg");
        far[0]["values"]["backend"] =
            json!([{"group": "projects/p/regions/europe-west1/networkEndpointGroups/neg"}]);
        far.push(neg);
        let (_dir, path) = fixture(&with(json!({}), &far));
        let run = infracle(&["check", &path]);
        let out = format!("{}{}", run.stdout, run.stderr);
        assert!(
            out.contains("error[RoleUnderfilled]: role `BackendServiceWeb`"),
            "{out}"
        );
    }
}

/// A backend service before two groups of two regions, each of which names the service of its region.
fn two_regions(backend: Value, near: Value, far: Value) -> Vec<Value> {
    let mut all = balancer(json!("EXTERNAL_MANAGED"), json!([]));
    let mut second = group(json!({"service": "api", "tag": "", "url_mask": ""}));
    second["address"] = json!("google_compute_region_network_endpoint_group.two");
    second["name"] = json!("two");
    second["values"]["name"] = json!("two");
    second["values"]["region"] = json!("us-central1");
    let id = "projects/p/regions/us-central1/networkEndpointGroups/two";
    second["values"]["id"] = json!(id);
    let b = all[0]["values"].as_object_mut().unwrap();
    b.insert("load_balancing_scheme".into(), json!("EXTERNAL_MANAGED"));
    b["backend"]
        .as_array_mut()
        .unwrap()
        .push(json!({"group": id}));
    b.extend(backend.as_object().unwrap().clone());
    let mut other = another("api", "us-central1");
    other["address"] = json!("google_cloud_run_v2_service.far");
    other["name"] = json!("far");
    let more = |r: &mut Value, more: Value| {
        let v = r["values"].as_object_mut().unwrap();
        v.extend(more.as_object().unwrap().clone());
    };
    more(&mut other, far);
    let mut own = service("api", json!({}));
    more(&mut own, near);
    all.push(group(json!({"service": "api", "tag": "", "url_mask": ""})));
    all.extend([other, second, account("api"), own]);
    all
}

/// What a load balancer needs to see of a service to leave it: a readiness probe, and an instance to ask.
fn seen(probe: bool, of_service: i64, of_revision: i64) -> Value {
    let probe = if probe {
        json!([{"http_get": [{"path": "/ready"}]}])
    } else {
        json!([])
    };
    json!({"scaling": [{"min_instance_count": of_service}],
           "template": [{"service_account": email("api"), "volumes": [], "scaling": [{"min_instance_count": of_revision}],
                         "containers": [{"image": "nginx", "env": [], "readiness_probe": probe}]}]})
}

const BOTH: [&str; 2] = ["CloudRunV2ServiceApi", "CloudRunV2ServiceFar"];

/// A load balancer goes on sending to a region whose service fails, unless outlier detection or the health of both
/// services tells it.
#[test]
fn a_region_stands_in_for_another_only_where_the_load_balancer_moves() {
    let outlier = |v: Value| json!({"outlier_detection": [v]});
    let none = || json!({});
    let with_probe = || seen(true, 1, 0);
    let by_errors = json!({"enforcing_consecutive_errors": 100, "enforcing_consecutive_gateway_failure": 0, "max_ejection_percent": 50});
    let by_gateway = json!({"enforcing_consecutive_errors": 0, "enforcing_consecutive_gateway_failure": 100, "max_ejection_percent": 50});
    let never = json!({"enforcing_consecutive_errors": 0, "enforcing_consecutive_gateway_failure": 0, "max_ejection_percent": 50});
    let mut classic = outlier(by_errors.clone());
    classic["load_balancing_scheme"] = json!("EXTERNAL");
    let mut inner = outlier(by_errors.clone());
    inner["load_balancing_scheme"] = json!("INTERNAL_MANAGED");
    let mut iap = outlier(by_errors.clone());
    iap["iap"] = json!([{"enabled": true}]);
    let mut unknown = outlier(by_errors.clone());
    unknown["load_balancing_scheme"] = json!(null);
    let mut two_containers = seen(true, 1, 0);
    let containers = two_containers["template"][0]["containers"]
        .as_array_mut()
        .unwrap();
    containers.push(json!({"image": "front", "env": [], "ports": [{"container_port": 8080}], "readiness_probe": []}));
    let cases = [
        ("nothing", none(), none(), none(), false),
        ("errors", outlier(by_errors), none(), none(), true),
        ("gateway errors", outlier(by_gateway), none(), none(), true),
        (
            "the defaults",
            outlier(json!({"max_ejection_percent": 50})),
            none(),
            none(),
            true,
        ),
        ("it ejects nothing", outlier(never), none(), none(), false),
        (
            "one is off, the other not said",
            outlier(json!({"enforcing_consecutive_errors": 0, "max_ejection_percent": 50})),
            none(),
            none(),
            false,
        ),
        (
            "no part of them",
            outlier(json!({"max_ejection_percent": 0})),
            none(),
            none(),
            false,
        ),
        ("a classic one", classic, none(), none(), false),
        ("a scheme that is not said", unknown, none(), none(), false),
        ("IAP", iap, none(), none(), false),
        (
            "IAP and health",
            json!({"iap": [{"enabled": true}]}),
            with_probe(),
            with_probe(),
            false,
        ),
        (
            "the share of one of two is not covered",
            outlier(json!({"enforcing_consecutive_errors": 100, "max_ejection_percent": 49})),
            none(),
            none(),
            false,
        ),
        (
            "a share that is not said",
            outlier(json!({"enforcing_consecutive_errors": 100})),
            none(),
            none(),
            false,
        ),
        (
            "the whole",
            outlier(json!({"enforcing_consecutive_errors": 100, "max_ejection_percent": 100})),
            none(),
            none(),
            true,
        ),
        ("an inner one across regions", inner, none(), none(), true),
        ("health", none(), with_probe(), seen(true, 0, 2), true),
        ("health of one alone", none(), with_probe(), none(), false),
        (
            "no instance to ask",
            none(),
            with_probe(),
            seen(true, 0, 0),
            false,
        ),
        ("no probe", none(), with_probe(), seen(false, 1, 1), false),
        (
            "the probe of a sidecar",
            none(),
            with_probe(),
            two_containers,
            false,
        ),
    ];
    for (what, backend, near, far, moves) in cases {
        let model = imported(&two_regions(backend, near, far));
        let want = if moves { ["met"; 2] } else { ["unmet"; 2] };
        assert_eq!(survives(&model, "", &BOTH), want, "{what}: {model}");
        let note = "google_compute_backend_service.web: the state does not show that the load balancer leaves every region whose service fails";
        assert_eq!(model.contains(note), !moves, "{what}: {model}");
    }
    // A classic load balancer leaves no region, also before a backend service that could.
    let errors = || json!({"outlier_detection": [{"enforcing_consecutive_errors": 100, "max_ejection_percent": 50}]});
    let mut all = two_regions(errors(), none(), none());
    all[3]["values"]["load_balancing_scheme"] = json!("EXTERNAL");
    assert_eq!(survives(&imported(&all), "", &BOTH), ["unmet"; 2]);
    all[3]["values"]["load_balancing_scheme"] = json!(null);
    assert_eq!(survives(&imported(&all), "", &BOTH), ["unmet"; 2]);
    // Nor does one of a region.
    let mut all = two_regions(errors(), none(), none());
    all[0]["address"] = json!("google_compute_region_backend_service.web");
    all[0]["type"] = json!("google_compute_region_backend_service");
    let note = "google_compute_region_backend_service.web: the state does not show";
    assert!(imported(&all).contains(note));
    // What the state shows of a service is of its newest revision, which may not be the one that gets the requests.
    let served = |percent: i64| {
        let mut s = with_probe();
        s["traffic"] = json!([{"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST", "percent": 100 - percent, "revision": ""},
                              {"type": "TRAFFIC_TARGET_ALLOCATION_TYPE_REVISION", "percent": percent, "revision": "old"}]);
        s
    };
    for (percent, want) in [(0, "met"), (10, "unmet")] {
        let all = two_regions(none(), with_probe(), served(percent));
        assert_eq!(survives(&imported(&all), "", &BOTH), [want; 2]);
    }
    // A backend that the state does not have may be of a service without a probe.
    let mut all = two_regions(none(), with_probe(), with_probe());
    let backends = all[0]["values"]["backend"].as_array_mut().unwrap();
    backends.push(json!({"group": "projects/p/regions/europe-west1/networkEndpointGroups/gone"}));
    assert_eq!(survives(&imported(&all), "", &BOTH), ["unmet"; 2]);
    // The health of a service is not asked behind a tag.
    let mut all = two_regions(none(), with_probe(), with_probe());
    let neg = all
        .iter_mut()
        .find(|r| r["address"].as_str().unwrap().ends_with("group.two"));
    neg.unwrap()["values"]["cloud_run"] =
        json!([{"service": "api", "tag": "blue", "url_mask": ""}]);
    assert_eq!(survives(&imported(&all), "", &BOTH), ["unmet"; 2]);
    // With a mask on either, a request may be for what only one region has.
    let mut all = two_regions(errors(), none(), none());
    let neg = all
        .iter_mut()
        .find(|r| r["address"].as_str().unwrap().ends_with("group.two"));
    neg.unwrap()["values"]["cloud_run"] =
        json!([{"service": "", "tag": "", "url_mask": "<service>.example.com"}]);
    assert_eq!(survives(&imported(&all), "", &BOTH), ["unmet"; 2]);
}

/// Outlier detection takes out no more than its share: with half of three, the load balancer leaves one region.
#[test]
fn the_share_of_outlier_detection_says_how_many_regions_it_leaves() {
    for (share, one, two) in [
        (33, "unmet", "unmet"),
        (34, "met", "unmet"),
        (50, "met", "unmet"),
        (67, "met", "met"),
        (100, "met", "met"),
    ] {
        let detection = json!({"outlier_detection": [{"enforcing_consecutive_errors": 100, "max_ejection_percent": share}]});
        let mut all = two_regions(detection, json!({}), json!({}));
        let id = "projects/p/regions/europe-west1/networkEndpointGroups/three";
        let backends = all[0]["values"]["backend"].as_array_mut().unwrap();
        backends.push(json!({"group": id}));
        let mut third = group(json!({"service": "api", "tag": "", "url_mask": ""}));
        third["address"] = json!("google_compute_region_network_endpoint_group.three");
        third["name"] = json!("three");
        third["values"]["name"] = json!("three");
        third["values"]["region"] = json!("europe-west1");
        third["values"]["id"] = json!(id);
        let mut last = another("api", "europe-west1");
        last["address"] = json!("google_cloud_run_v2_service.last");
        last["name"] = json!("last");
        all.extend([third, last]);
        let stops = [
            "CloudRunV2ServiceApi",
            "CloudRunV2ServiceApi, CloudRunV2ServiceLast",
        ];
        assert_eq!(survives(&imported(&all), "", &stops), [one, two], "{share}");
    }
}

/// Two of four regions will do, and `check` would ask what they hold: the import says it.
#[test]
fn regions_of_which_two_may_fail_are_interchangeable() {
    for (share, needs, says) in [
        (50, "needs: 2,", true),
        (25, "needs: 3,", false),
        (100, "needs: 1,", false),
    ] {
        let detection = json!({"outlier_detection": [{"enforcing_consecutive_errors": 100, "max_ejection_percent": share}]});
        let mut all = two_regions(detection, json!({}), json!({}));
        for (name, region) in [("three", "europe-west1"), ("four", "europe-north1")] {
            let id = format!("projects/p/regions/{region}/networkEndpointGroups/{name}");
            let backends = all[0]["values"]["backend"].as_array_mut().unwrap();
            backends.push(json!({"group": id}));
            let mut neg = group(json!({"service": "api", "tag": "", "url_mask": ""}));
            neg["address"] = json!(format!(
                "google_compute_region_network_endpoint_group.{name}"
            ));
            neg["name"] = json!(name);
            for (key, value) in [("name", name), ("region", region), ("id", &id)] {
                neg["values"][key] = json!(value);
            }
            let mut run = another("api", region);
            run["address"] = json!(format!("google_cloud_run_v2_service.{name}"));
            run["name"] = json!(name);
            all.extend([neg, run]);
        }
        let model = imported(&all);
        let role = model
            .lines()
            .find(|l| l.starts_with("const BackendServiceWeb: "))
            .unwrap();
        assert!(role.contains(needs), "{role}");
        assert_eq!(role.contains("interchangeable: true"), says, "{role}");
        let (_dir, path) = fixture(&model);
        let run = infracle(&["check", &path]);
        let out = format!("{}{}", run.stdout, run.stderr);
        assert!(!out.contains("QuorumUnstated"), "{out}");
        // The user knows better: the field of the import stays, and `drift` takes the word.
        let intent = "extends \"./generated.infra\"\noverride BackendServiceWeb { needs: 1 }\n";
        let (dir, path) = fixture(intent);
        std::fs::write(dir.path().join("generated.infra"), &model).unwrap();
        let json = json!({"format_version": "1.0", "values": {"root_module": {"resources": all}}});
        let file = dir.path().join("state.json");
        std::fs::write(&file, json.to_string()).unwrap();
        for args in [
            &["check", &path][..],
            &["drift", &path, &file.display().to_string()],
        ] {
            let run = infracle(args);
            assert_eq!(run.code, 0, "{share} {args:?} {}{}", run.stdout, run.stderr);
        }
    }
}

/// What the note says to write where a region does stand in, and `drift` takes it.
#[test]
fn an_override_says_that_a_region_stands_in() {
    let state = two_regions(json!({}), json!({}), json!({}));
    let model = imported(&state);
    let intent = "override BackendServiceWeb { needs: 1 }";
    assert_eq!(survives(&model, intent, &BOTH), ["met"; 2]);
    let (dir, path) = fixture(&format!("extends \"./generated.infra\"\n{intent}\n"));
    std::fs::write(dir.path().join("generated.infra"), &model).unwrap();
    let json = json!({"format_version": "1.0", "values": {"root_module": {"resources": state}}});
    let file = dir.path().join("state.json");
    std::fs::write(&file, json.to_string()).unwrap();
    let run = infracle(&["drift", &path, &file.display().to_string()]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
}
