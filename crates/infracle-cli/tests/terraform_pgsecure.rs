//! Pub/Sub topics, Cloud Run services and functions in `infracle import terraform` and
//! `infracle drift` (docs/compromise.md, S3c), on `prototype/terraform/pgsecure.tfstate.json` and
//! on edits of it: the expected files and the verdicts of the example, how the grants are read,
//! what the subscriptions deliver, and every row of the drift table.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

const SAMPLE: &str = "terraform-pubsub-secure";

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn state_named(file: &str) -> Value {
    serde_json::from_str(&read(repo_root().join("prototype/terraform").join(file))).unwrap()
}

fn pgsecure_state() -> Value {
    state_named("pgsecure.tfstate.json")
}

/// The state in a temporary file named `file`, so that the first line of `import` is the
/// expected file's.
fn state_file(state: &Value, file: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(file);
    std::fs::write(&path, serde_json::to_string_pretty(state).unwrap()).unwrap();
    let path = path.display().to_string();
    (dir, path)
}

/// The import as the command prints it, with its marks.
fn printed(state: &Value, file: &str) -> String {
    let (_dir, path) = state_file(state, file);
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    run.stdout
}

fn import_named(state: &Value, file: &str) -> String {
    let (_dir, path) = state_file(state, file);
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    unmarked(&path, &run.stdout)
}

fn import_of(state: &Value) -> String {
    import_named(state, "pgsecure.tfstate.json")
}

fn decl_line<'a>(out: &'a str, name: &str) -> &'a str {
    out.lines()
        .find(|l| l.starts_with(&format!("const {name}:")))
        .unwrap_or_else(|| panic!("no declaration {name} in\n{out}"))
}

fn has_decl(out: &str, name: &str) -> bool {
    out.lines()
        .any(|l| l.starts_with(&format!("const {name}:")))
}

fn resources(state: &mut Value) -> &mut Vec<Value> {
    state["values"]["root_module"]["resources"]
        .as_array_mut()
        .expect("the state has root resources")
}

/// The values of the resource at `address`. A test that edits a resource the state does not
/// have has edited nothing, so it fails here.
fn values<'a>(state: &'a mut Value, address: &str) -> &'a mut Value {
    &mut resources(state)
        .iter_mut()
        .find(|r| r["address"] == address)
        .unwrap_or_else(|| panic!("the state has no {address}"))["values"]
}

/// Sets `key` of the resource at `address` to `value`, which must change it.
fn set(state: &mut Value, address: &str, key: &str, value: Value) {
    let values = values(state, address);
    assert_ne!(values[key], value, "{address}.{key} is already {value}");
    values[key] = value;
}

fn remove_resource(state: &mut Value, address: &str) {
    let all = resources(state);
    let before = all.len();
    all.retain(|r| r["address"] != address);
    assert_eq!(all.len(), before - 1, "the state has no {address}");
}

fn add_resource(state: &mut Value, address: &str, values: Value) {
    let (tf_type, name) = address.split_once('.').unwrap();
    resources(state).push(json!({
        "address": address, "mode": "managed", "type": tf_type, "name": name,
        "provider_name": "registry.terraform.io/hashicorp/google", "schema_version": 0,
        "values": values
    }));
}

// ---- what a rewrite changes -----------------------------------------------------------------------

/// The lines of `new` that `base` does not have, and the lines of `base` that `new` does not
/// have, each as a sorted list: the blank lines left out.
fn changes(base: &str, new: &str) -> (Vec<String>, Vec<String>) {
    fn count(text: &str) -> BTreeMap<&str, i64> {
        let mut lines = BTreeMap::new();
        for l in text.lines().filter(|l| !l.is_empty()) {
            *lines.entry(l).or_insert(0) += 1;
        }
        lines
    }
    let (b, n) = (count(base), count(new));
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for line in b
        .keys()
        .chain(n.keys())
        .collect::<std::collections::BTreeSet<_>>()
    {
        let delta = n.get(line).unwrap_or(&0) - b.get(line).unwrap_or(&0);
        let to = if delta < 0 { &mut removed } else { &mut added };
        to.extend(std::iter::repeat_n(
            line.to_string(),
            delta.unsigned_abs() as usize,
        ));
    }
    (removed, added)
}

fn generated() -> String {
    read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("generated.infra"),
    )
}

/// The files of the sample in a temporary directory, its intent with or without the
/// `resistsCompromise` checks.
fn model_with(checks: bool) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    std::fs::write(dir.path().join("generated.infra"), generated()).unwrap();
    let intent: String = read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("intent.infra"),
    )
    .lines()
    .filter(|l| checks || !l.starts_with("resistsCompromise"))
    .map(|l| format!("{l}\n"))
    .collect();
    std::fs::write(dir.path().join("intent.infra"), intent).unwrap();
    let path = dir.path().display().to_string();
    (dir, path)
}

fn drift_with(model: &str, state: &Value) -> Run {
    let (_dir, path) = state_file(state, "pgsecure.tfstate.json");
    infracle(&["drift", model, &path])
}

/// The findings of a run as (code, the line after the code). The sample's `PubsubTopicOrphan`
/// is an `OrphanComponent`, which is not a finding of `drift`.
fn coded(run: &Run) -> Vec<(String, String)> {
    run.stdout
        .lines()
        .filter(|l| l.contains(": error[") || l.contains(": warning["))
        .filter(|l| !l.contains("warning[OrphanComponent]"))
        .map(|l| {
            let at = l.find("error[").or_else(|| l.find("warning[")).unwrap();
            let rest = &l[at..];
            let close = rest.find("]: ").unwrap();
            (
                rest[rest.find('[').unwrap() + 1..close].to_string(),
                rest[close + 3..].to_string(),
            )
        })
        .collect()
}

// ---- the example of docs/compromise.md ----------------------------------------------------------

#[test]
fn import_of_the_pgsecure_state_is_the_expected_file_and_the_generated_half_of_the_sample() {
    let out = printed(&pgsecure_state(), "pgsecure.tfstate.json");
    assert_eq!(
        out,
        read(repo_root().join("prototype/terraform/pgsecure.expected.infra"))
    );
    assert_eq!(out, generated());
    // The sample's intent is the prototype's, under its `// expect:` line.
    let intent = read(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("intent.infra"),
    );
    let (head, rest) = intent.split_once('\n').unwrap();
    assert!(head.starts_with("// expect: "));
    assert_eq!(
        rest,
        read(repo_root().join("prototype/terraform/pgsecure.intent.infra"))
    );
}

/// `pgsecure.tfstate.json` without the resources `gsecure.tfstate.json` has: the topics,
/// subscriptions, services, functions and IAM alone.
fn pubsub_only() -> Value {
    let gsecure = state_named("gsecure.tfstate.json");
    let known: Vec<Value> = gsecure["values"]["root_module"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["address"].clone())
        .collect();
    let mut state = pgsecure_state();
    resources(&mut state).retain(|r| !known.contains(&r["address"]));
    state
}

#[test]
fn a_state_of_topics_services_and_functions_alone_is_the_expected_file() {
    let out = printed(&pubsub_only(), "alone.json");
    let expected = read(repo_root().join("prototype/terraform/palone.expected.infra"));
    // The first line names the state file; the expected file's is `alone.json` too.
    assert_eq!(out, expected);
    assert!(out.starts_with(
        "// generated by infracle import terraform from alone.json, read with the Google Cloud \
         predefined roles fetched 2026-12-21\nimport { CloudFunctions, CloudRun } from \"gcp\"\n"
    ));
    assert!(
        has_decl(&out, "AsiaNortheast1") && has_decl(&out, "Internet"),
        "{out}"
    );
}

#[test]
fn the_notes_of_s3c_follow_those_of_s3b_in_a_state_of_both() {
    // The resources of qsecure.tfstate.json, then those of pgsecure.tfstate.json.
    let mut state = pgsecure_state();
    let mut both = state_named("qsecure.tfstate.json")["values"]["root_module"]["resources"]
        .as_array()
        .unwrap()
        .clone();
    both.append(resources(&mut state));
    *resources(&mut state) = both;
    let out = printed(&state, "pgq.json");
    assert_eq!(
        out,
        read(repo_root().join("prototype/terraform/pgq.expected.infra"))
    );
    let notes: Vec<&str> = out.lines().filter(|l| l.starts_with("// note:")).collect();
    let at = |text: &str| notes.iter().position(|n| n.contains(text)).unwrap();
    assert!(at("Account444455556666") < at("google_cloud_run_v2_service.intake"));
}

#[test]
fn the_generated_part_is_the_block_of_the_document() {
    let doc = read(repo_root().join("docs/compromise.md"));
    let block = doc
        .split("```text\n")
        .find(|b| b.starts_with("const InstanceReports: GceInstance"))
        .and_then(|b| b.split("```").next())
        .expect("docs/compromise.md has the block of S3c の例");
    let out = generated();
    let lines: Vec<&str> = block.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 8);
    // The first line leaves fields out as `...`: its two ends are the declaration's.
    for line in lines {
        let (front, back) = line.split_once(" ..., ").unwrap_or((line, ""));
        assert!(
            out.lines()
                .any(|l| l.starts_with(front) && l.ends_with(back)),
            "{line}"
        );
    }
}

/// The verdicts of the S3c column of the table of S3c example.
const VERDICTS: [&str; 11] = [
    "resistsCompromise(SqlDatabaseInstanceOrders, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion}, {CloudRunV2ServiceWorker, InstanceReports, PrincipalOpsExample}",
    "resistsCompromise(InstanceReports, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion}, {CloudRunV2ServiceWorker, PrincipalOpsExample}",
    "resistsCompromise(BatchA, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {InstanceBastion, InstanceReports}, {InstanceBastion, RegionInstanceGroupManagerBatch}, {CloudRunV2ServiceWorker, InstanceReports, PrincipalOpsExample}",
    "resistsCompromise(InstanceMetrics, 0) from Internet: met  sets: (none)",
    "resistsCompromise(SqlDatabaseInstanceCache, 0) from Internet: unmet  sets: {}",
    "resistsCompromise(CloudRunV2ServiceWorker, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {PrincipalOpsExample}",
    "resistsCompromise(CloudRunV2ServiceIntake, 0) from Internet: unmet  sets: {}",
    "resistsCompromise(Cloudfunctions2FunctionNotifier, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}",
    "resistsCompromise(Cloudfunctions2FunctionPartnerSync, 0) from Internet: not decided (Cloudfunctions2FunctionPartnerSync may have callers that the model does not name)  sets: {PrincipalSyncPartnerProject}",
    "resistsCompromise(PubsubTopicAudit, 1) from Internet: not decided (the target attaches to no network)  sets: (none)",
    "resistsCompromise(PubsubTopicJobsDead, 1) from Internet: unmet  sets: {InstanceAppA}, {InstanceAppB}, {PrincipalOpsExample}",
];

/// The `resistsCompromise` blocks of `compromise` output as one line each, the sets joined.
fn verdict_lines(stdout: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for block in stdout.split("\nresistsCompromise(").skip(1) {
        let mut lines = block.lines();
        let head = format!("resistsCompromise({}", lines.next().unwrap());
        let sets: Vec<&str> = lines
            .filter_map(|l| l.strip_prefix("    "))
            .filter(|l| l.starts_with('{'))
            .collect();
        let sets = if sets.is_empty() {
            "(none)".to_string()
        } else {
            sets.join(", ")
        };
        out.push(format!("{head}  sets: {sets}"));
    }
    out
}

#[test]
fn compromise_gives_the_verdicts_of_the_example() {
    let run = infracle(&["compromise", &sample(SAMPLE)]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    assert_eq!(verdict_lines(&run.stdout), VERDICTS);
    // Each check is told that it reads no permissions, which the compute of the example has.
    let unread = run.stdout.matches("warning[PermissionsNotRead]").count();
    assert_eq!(unread, VERDICTS.len());
    // The other warnings of the example (docs/compromise.md, S3c example).
    let warnings: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| l.contains(": warning[") && !l.contains("[PermissionsNotRead]"))
        .map(|l| l.split_once(": warning[").unwrap().1)
        .collect();
    assert_eq!(
        warnings,
        [
            "Unguarded]: `External198_51_100_0_24` has no `guardedBy`: anyone the routes carry can connect to it",
            "OrphanComponent]: component `PubsubTopicOrphan` fulfils no role",
            "Unguarded]: `PrincipalOpsExample` has no `guardedBy`: anyone the routes carry can connect to it",
            "Unguarded]: `PrincipalSyncPartnerProject` has no `guardedBy`: anyone the routes carry can connect to it",
        ]
    );
}

#[test]
fn the_state_the_model_was_generated_from_has_no_drift() {
    let run = infracle(&[
        "drift",
        &sample(SAMPLE),
        &repo_root()
            .join("prototype/terraform/pgsecure.tfstate.json")
            .display()
            .to_string(),
    ]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(coded(&run).is_empty(), "{}", run.stdout);
    assert!(run.stdout.ends_with("\nok\n"), "{}", run.stdout);
}

// ---- the generation ---------------------------------------------------------------------------

#[test]
fn a_topic_writes_its_senders_by_name_and_the_readers_of_its_subscriptions() {
    let out = import_of(&pgsecure_state());
    // Senders by name, a person among them.
    assert!(decl_line(&out, "PubsubTopicJobs").contains(
        "scope: \"global\", senders: [InstanceAppA, InstanceAppB, PrincipalOpsExample], sendersUnread: true, deliversTo: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform:"
    ));
    // `sendersAll` instead of the senders.
    assert!(decl_line(&out, "PubsubTopicOpen")
        .contains("scope: \"global\", sendersAll: true, deliversTo: [PubsubTopicOpenReaders]"));
    // A dead-letter topic fulfils the readers of the topic that forwards to it.
    assert!(decl_line(&out, "PubsubTopicJobsDead")
        .contains("senders: [], sendersUnread: true, deliversTo: [], fulfils: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform:"));
    assert!(!has_decl(&out, "PubsubTopicOrphanReaders"));
    // An instance that pulls a subscription keeps its roles and reads the topic after them.
    assert!(decl_line(&out, "InstanceReports").contains(
        "fulfils: [BackendServiceReports, RegionBackendServiceAdmin, PubsubTopicResultsReaders], runsAs: [ServiceAccountReports], account: GcpProjectShopSynthetic, terraform:"
    ));
    // A service or a function attaches to no network.
    for name in ["CloudRunV2ServiceWorker", "Cloudfunctions2FunctionNotifier"] {
        assert!(!decl_line(&out, name).contains("attaches"), "{name}");
    }
    // The declarations of S3c come after the firewalls and the external sources, the
    // principals last; the types read are no longer `not modeled`, and the data source is not
    // read at all.
    let order: Vec<usize> = [
        "External198_51_100_0_24",
        "PubsubTopicAudit",
        "PubsubTopicResults",
        "PubsubTopicJobsReaders",
        "CloudRunV2ServiceIntake",
        "Cloudfunctions2FunctionNotifier",
        "PrincipalOpsExample",
    ]
    .iter()
    .map(|n| {
        out.lines()
            .position(|l| l.starts_with(&format!("const {n}:")))
            .unwrap()
    })
    .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{order:?}");
    // The managed group is a component, and its template is read into it (docs/compute-roles.md, P51c).
    assert!(!out.contains("// not modeled:"), "{out}");
    assert!(!out.contains("data.google_iam_policy"), "{out}");
    // The notes of S3c follow those of S2b, the ones for the principals last; then the one of
    // the entry of the load balancer that forwards to two backend services (docs/terraform.md,
    // Entry and forwarding targets), after every other. The condition note of the sets (P45) is
    // S3c's, written once.
    let notes: Vec<&str> = out.lines().filter(|l| l.starts_with("// note:")).collect();
    let at = |text: &str| notes.iter().position(|n| n.contains(text)).unwrap();
    assert!(at("google_compute_network.ops") < at("google_cloud_run_v2_service.intake"));
    // Then the notes of the permission sets (P45), here the two roles that hold no permission
    // of the action table (P46), ci's legacy basic role (P48, Decision 9) and what of it is not
    // read (docs/compute-roles.md, P51a), and the two agents whose email the state does not give
    // (P48, Decision 12).
    let sets = notes
        .iter()
        .filter(|n| {
            n.contains("no permission of the action table")
                || n.contains("is a legacy basic role")
                || n.contains("actions that are not read, on")
                || n.contains("its email needs the number of")
                // The default account under both its names and the managed group (docs/compute-roles.md, P51c).
                || n.contains("so it is not read as holding what Google may grant it")
                || n.contains("google_compute_region_instance_group_manager.batch: ")
                // What compute is given (docs/compute-roles.md, P51e).
                || n.contains("the state gives null for")
                || n.contains("what it is given cannot be compared")
                // The images of the two services (docs/compute-roles.md, P51g).
                || n.contains("it runs images from outside the state")
        })
        .count();
    // The managed group has one more, on its load balancer (P51f).
    assert_eq!(sets, 24, "{notes:?}");
    assert_eq!(at("PrincipalSyncPartnerProject"), notes.len() - 2 - sets);
    assert_eq!(
        at("google_compute_global_forwarding_rule.app: it forwards to"),
        notes.len() - 1 - sets
    );
}

#[test]
fn a_service_a_topic_delivers_to_is_decided_though_it_attaches_to_no_network() {
    // `worker` is reached by the topic only: its check has an answer (docs/compromise.md, Additions
    // to S3a). Without the topic's delivery it rests on who else calls it, which the state shows in part: `ci` may
    // (docs/callers.md, Specification of P54d).
    let out = import_of(&pgsecure_state());
    let worker = |text: &str| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("MODEL"), "").unwrap();
        std::fs::write(dir.path().join("generated.infra"), text).unwrap();
        // The hand-written part without its checks, and the one check.
        let (rest, _) = model_with(false);
        let intent = read(rest.path().join("intent.infra"));
        std::fs::write(
            dir.path().join("intent.infra"),
            intent + "resistsCompromise(CloudRunV2ServiceWorker, 1)\n",
        )
        .unwrap();
        let run = infracle(&["compromise", &dir.path().display().to_string()]);
        verdict_lines(&run.stdout).remove(0)
    };
    assert!(worker(&out).contains(": unmet  sets: "));
    let cut = out.replace(
        "fulfils: [PubsubTopicJobsReaders, CloudRunV2ServiceWorkerCallsReaders], runsAs: [ServiceAccountWorker], account:",
        "fulfils: [CloudRunV2ServiceWorkerCallsReaders], runsAs: [ServiceAccountWorker], account:",
    );
    assert_ne!(cut, out);
    assert!(
        worker(&cut).contains(
            ": not decided (CloudRunV2ServiceWorker may have callers that the model does not name)"
        ),
        "{}",
        worker(&cut)
    );
}

#[test]
fn a_state_with_one_kind_of_resource_still_declares_what_the_topics_name() {
    let only = |addresses: &[&str]| {
        let mut state = pgsecure_state();
        resources(&mut state).retain(|r| addresses.contains(&r["address"].as_str().unwrap()));
        assert_eq!(resources(&mut state).len(), addresses.len());
        import_of(&state)
    };
    // A topic: no region, no import line.
    assert_eq!(
        only(&["google_pubsub_topic.orphan"]),
        r##"// generated by infracle import terraform from pgsecure.tfstate.json

const PubsubTopicOrphan: Component = { label: "google_pubsub_topic.orphan", type: "topic", scope: "global", senders: [], deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orphan" }
const GcpProjectShopSynthetic: Account = { label: "shop-synthetic" }

// note: google_pubsub_topic.orphan: no subscription in the state delivers the topic
"##
    );
    // A principal: the Internet it attaches to, though nothing else does.
    assert_eq!(
        only(&[
            "google_pubsub_topic.partner_in",
            "google_pubsub_topic_iam_member.partner_in_partner"
        ]),
        r##"// generated by infracle import terraform from pgsecure.tfstate.json, read with the Google Cloud predefined roles fetched 2026-12-21

const Internet: Network = { label: "インターネット" }
const PubsubTopicPartnerIn: Component = { label: "google_pubsub_topic.partner_in", type: "topic", scope: "global", senders: [PrincipalSyncPartnerProject], deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.partner_in" }
const PrincipalSyncPartnerProject: Component = { label: "serviceAccount:sync@partner-project.iam.gserviceaccount.com", type: "external", scope: "external", attaches: [Internet], compromisable: true, runsAs: [IdentitySyncPartnerProject], account: GcpProjectPartnerProject }
const GcpProjectPartnerProject: Account = { label: "partner-project" }
const GcpProjectShopSynthetic: Account = { label: "shop-synthetic" }
const IdentitySyncPartnerProject: PermissionSet = { label: "serviceAccount:sync@partner-project.iam.gserviceaccount.com", allow: [write(PubsubTopicPartnerIn)], trusts: [], account: GcpProjectPartnerProject }

// note: google_pubsub_topic.partner_in: no subscription in the state delivers the topic
// note: PrincipalSyncPartnerProject: serviceAccount:sync@partner-project.iam.gserviceaccount.com may publish to google_pubsub_topic.partner_in; read as a part an attacker may take over
"##
    );
    // A service: its region and the import of `CloudRun`. It runs as the default account of its project, which Google may
    // have given Editor, by which it calls itself.
    assert_eq!(
        only(&["google_cloud_run_v2_service.intake"]),
        r##"// generated by infracle import terraform from pgsecure.tfstate.json, read with the Google Cloud predefined roles fetched 2026-12-21
import { CloudRun } from "gcp"

const AsiaNortheast1: Region = { label: "asia-northeast1" }
const CloudRunV2ServiceIntake: CloudRun = { label: "google_cloud_run_v2_service.intake", in: AsiaNortheast1, fulfils: [CloudRunV2ServiceIntakeCallsReaders], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.intake" }
const CloudRunV2ServiceIntakeCalls: Component = { label: "google_cloud_run_v2_service.intake (calls)", type: "call", in: AsiaNortheast1, senders: [CloudRunV2ServiceIntake], deliversTo: [CloudRunV2ServiceIntakeCallsReaders], account: GcpProjectShopSynthetic, shareable: true }
const CloudRunV2ServiceIntakeCallsReaders: Role = { label: "google_cloud_run_v2_service.intake (calls) (readers)", needs: 1 }
const GcpProjectShopSynthetic: Account = { label: "shop-synthetic" }

// note: google_cloud_run_v2_service.intake: it runs images from outside the state, of projects/shop-synthetic/locations/asia-northeast1/repositories/app: whoever may push there runs code in it, and who may is not read
"##
    );
    // A subscription whose topic is not in the state: its project is still an `Account` of the
    // state, as in a state with IAM.
    assert_eq!(
        only(&["google_pubsub_subscription.orders_bq"]),
        r##"// generated by infracle import terraform from pgsecure.tfstate.json

const GcpProjectShopSynthetic: Account = { label: "shop-synthetic" }

// note: google_pubsub_subscription.orders_bq: the topic projects/shop-synthetic/topics/orders is not in the state
"##
    );
}

#[test]
fn a_topic_without_a_name_fails_the_import() {
    let mut state = pgsecure_state();
    set(&mut state, "google_pubsub_topic.jobs", "name", json!(""));
    let (_dir, path) = state_file(&state, "pgsecure.tfstate.json");
    let run = infracle(&["import", "terraform", &path]);
    assert_ne!(run.code, 0);
    assert!(
        run.stderr
            .contains("google_pubsub_topic.jobs: the state has no `name`"),
        "{}",
        run.stderr
    );
}

/// What a rewrite of the state changes in the generated file: the lines that are no longer
/// there and the lines that are new, blank lines left out. They are `pg_import.py`'s, run on the
/// output of the generator before S3c for the rewritten state and set against its output for
/// `pgsecure.tfstate.json`. `prototype/terraform/pg_cases.py` makes them and
/// `pg_cases_rust.py` writes this table. A rewrite that the generator reads as the same state
/// changes nothing.
///
/// The P47 part of each entry was taken from the binary, not from the prototype, and reviewed by
/// kind of change (docs/grant-scope.md, Implemented): `account` on every component and set and
/// the `Account` declarations, `runsAs` and `account` on external senders, `anyone`, created
/// sets, the identities of other accounts (O8) and deny-holding documents as `Policy`
/// declarations.
struct Rewrite {
    name: &'static str,
    edit: fn(&mut Value),
    removed: &'static [&'static str],
    added: &'static [&'static str],
}

const REWRITES: &[Rewrite] = &[
    Rewrite {
        name: "a user and a group of the same name",
        edit: |s| {
            add_resource(
                s,
                "google_pubsub_topic_iam_member.jobs_ops_group",
                json!({"condition": [], "etag": "BwYAAAAAAAA=", "id": "projects/shop-synthetic/topics/jobs/roles/pubsub.publisher/group:ops@example.com", "member": "group:ops@example.com", "project": "shop-synthetic", "role": "roles/pubsub.publisher", "topic": "jobs"}),
            )
        },
        removed: &[
            r##"// note: PrincipalOpsExample: user:ops@example.com may publish to google_pubsub_topic.jobs; read as a part an attacker may take over"##,
            r##"const IdentityOpsExample: PermissionSet = { label: "user:ops@example.com", allow: [write(PubsubTopicJobs)], trusts: [], account: GcpDomainExampleCom }"##,
            r##"const PrincipalOpsExample: Component = { label: "user:ops@example.com", type: "external", scope: "external", attaches: [Internet], compromisable: true, runsAs: [IdentityOpsExample], account: GcpDomainExampleCom }"##,
            r##"const PubsubTopicJobs: Component = { label: "google_pubsub_topic.jobs", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB, PrincipalOpsExample], sendersUnread: true, deliversTo: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs" }"##,
        ],
        added: &[
            r##"// note: PrincipalOpsExample2: user:ops@example.com may publish to google_pubsub_topic.jobs; read as a part an attacker may take over"##,
            r##"// note: PrincipalOpsExample: group:ops@example.com may publish to google_pubsub_topic.jobs; read as a part an attacker may take over"##,
            r##"const IdentityOpsExample2: PermissionSet = { label: "user:ops@example.com", allow: [write(PubsubTopicJobs)], trusts: [], account: GcpDomainExampleCom }"##,
            r##"const IdentityOpsExample: PermissionSet = { label: "group:ops@example.com", allow: [write(PubsubTopicJobs)], trusts: [], account: GcpDomainExampleCom }"##,
            r##"const PrincipalOpsExample2: Component = { label: "user:ops@example.com", type: "external", scope: "external", attaches: [Internet], compromisable: true, runsAs: [IdentityOpsExample2], account: GcpDomainExampleCom }"##,
            r##"const PrincipalOpsExample: Component = { label: "group:ops@example.com", type: "external", scope: "external", attaches: [Internet], compromisable: true, runsAs: [IdentityOpsExample], account: GcpDomainExampleCom }"##,
            r##"const PubsubTopicJobs: Component = { label: "google_pubsub_topic.jobs", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB, PrincipalOpsExample, PrincipalOpsExample2], sendersUnread: true, deliversTo: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs" }"##,
        ],
    },
    Rewrite {
        name: "a member outside the state of a topic anyone may publish to",
        edit: |s| {
            add_resource(
                s,
                "google_pubsub_topic_iam_member.open_someone",
                json!({"condition": [], "etag": "BwYAAAAAAAA=", "id": "projects/shop-synthetic/topics/open/roles/pubsub.publisher/user:someone@example.com", "member": "user:someone@example.com", "project": "shop-synthetic", "role": "roles/pubsub.publisher", "topic": "open"}),
            )
        },
        removed: &[],
        added: &[
            r##"const IdentitySomeoneExample: PermissionSet = { label: "user:someone@example.com", allow: [write(PubsubTopicOpen)], trusts: [], account: GcpDomainExampleCom }"##,
        ],
    },
    Rewrite {
        name: "an account of another project on a topic anyone may publish to",
        edit: |s| {
            add_resource(
                s,
                "google_pubsub_topic_iam_member.open_partner",
                json!({"condition": [], "etag": "BwYAAAAAAAA=", "id": "projects/shop-synthetic/topics/open/roles/pubsub.publisher/serviceAccount:sync@partner-project.iam.gserviceaccount.com", "member": "serviceAccount:sync@partner-project.iam.gserviceaccount.com", "project": "shop-synthetic", "role": "roles/pubsub.publisher", "topic": "open"}),
            )
        },
        removed: &[
            r##"const IdentitySyncPartnerProject: PermissionSet = { label: "serviceAccount:sync@partner-project.iam.gserviceaccount.com", allow: [write(PubsubTopicPartnerIn)], account: GcpProjectPartnerProject }"##,
        ],
        added: &[
            r##"const IdentitySyncPartnerProject: PermissionSet = { label: "serviceAccount:sync@partner-project.iam.gserviceaccount.com", allow: [write(PubsubTopicOpen, PubsubTopicPartnerIn)], account: GcpProjectPartnerProject }"##,
        ],
    },
    Rewrite {
        name: "allAuthenticatedUsers",
        edit: |s| {
            set(
                s,
                "google_pubsub_topic_iam_member.orders_app",
                "member",
                json!("allAuthenticatedUsers"),
            )
        },
        removed: &[
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const PubsubTopicOrders: Component = { label: "google_pubsub_topic.orders", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [PubsubTopicOrdersReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orders" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
        added: &[
            r##"const IdentityAllAuthenticatedUsers: PermissionSet = { label: "allAuthenticatedUsers", allow: [write(PubsubTopicOrders)], trusts: [], anyone: true }"##,
            r##"const PubsubTopicOrders: Component = { label: "google_pubsub_topic.orders", type: "topic", scope: "global", sendersAll: true, deliversTo: [PubsubTopicOrdersReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orders" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
    },
    Rewrite {
        name: "a domain",
        edit: |s| {
            set(
                s,
                "google_pubsub_topic_iam_member.orders_app",
                "member",
                json!("domain:example.com"),
            )
        },
        removed: &[
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const PubsubTopicOrders: Component = { label: "google_pubsub_topic.orders", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [PubsubTopicOrdersReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orders" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
        added: &[
            r##"// note: PrincipalExampleCom: domain:example.com may publish to google_pubsub_topic.orders; read as a part an attacker may take over"##,
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const IdentityExampleCom: PermissionSet = { label: "domain:example.com", allow: [write(PubsubTopicOrders)], trusts: [], account: GcpDomainExampleCom }"##,
            r##"const PrincipalExampleCom: Component = { label: "domain:example.com", type: "external", scope: "external", attaches: [Internet], compromisable: true, runsAs: [IdentityExampleCom], account: GcpDomainExampleCom }"##,
            r##"const PubsubTopicOrders: Component = { label: "google_pubsub_topic.orders", type: "topic", scope: "global", senders: [PrincipalExampleCom], sendersUnread: true, deliversTo: [PubsubTopicOrdersReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orders" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
    },
    Rewrite {
        // S3c does not read a federated member for who may publish; since P46 the sets read
        // it as an identity.
        name: "a member kind that is not read",
        edit: |s| {
            add_resource(
                s,
                "google_pubsub_topic_iam_member.results_pool",
                json!({"condition": [], "etag": "BwYAAAAAAAA=", "id": "projects/shop-synthetic/topics/results/roles/pubsub.publisher/principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/ci/subject/build", "member": "principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/ci/subject/build", "project": "shop-synthetic", "role": "roles/pubsub.publisher", "topic": "results"}),
            )
        },
        removed: &[
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker], sendersUnread: true, deliversTo: [PubsubTopicResultsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
        ],
        added: &[
            r##"// note: PrincipalWorkloadCiBuild: principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/ci/subject/build may publish to google_pubsub_topic.results; read as a part an attacker may take over"##,
            r##"const GcpWorkloadPoolCi: Account = { label: "projects/123456789012/locations/global/workloadIdentityPools/ci" }"##,
            r##"const IdentityWorkloadCiBuild: PermissionSet = { label: "principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/ci/subject/build", allow: [write(PubsubTopicResults)], trusts: [], account: GcpWorkloadPoolCi }"##,
            r##"const PrincipalWorkloadCiBuild: Component = { label: "principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/ci/subject/build", type: "external", scope: "external", attaches: [Internet], compromisable: true, runsAs: [IdentityWorkloadCiBuild], account: GcpWorkloadPoolCi }"##,
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker, PrincipalWorkloadCiBuild], sendersUnread: true, deliversTo: [PubsubTopicResultsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
        ],
    },
    Rewrite {
        name: "a Compute Engine default account no part runs as",
        edit: |s| {
            add_resource(
                s,
                "google_pubsub_topic_iam_member.orphan_default",
                json!({"condition": [], "etag": "BwYAAAAAAAA=", "id": "projects/shop-synthetic/topics/orphan/roles/pubsub.publisher/serviceAccount:999999999999-compute@developer.gserviceaccount.com", "member": "serviceAccount:999999999999-compute@developer.gserviceaccount.com", "project": "shop-synthetic", "role": "roles/pubsub.publisher", "topic": "orphan"}),
            )
        },
        removed: &[
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const ServiceAccountCi: PermissionSet = { label: "google_service_account.ci", allow: [read(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), write(CloudRunV2ServiceIntake, CloudRunV2ServiceIntakeCalls, CloudRunV2ServiceWorker, CloudRunV2ServiceWorkerCalls, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionNotifierCalls, Cloudfunctions2FunctionPartnerSync, Cloudfunctions2FunctionPartnerSyncCalls, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), delete(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildShopSynthetic, IdentityCloudservicesShopSynthetic, IdentityComputeShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker), pass(Identity123456789012ComputeDeveloper, IdentityComputeShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker)], account: GcpProjectShopSynthetic, terraform: "google_service_account.ci" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: 999999999999-compute@developer.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; 999999999999-compute@developer.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: serviceAccount:999999999999-compute@developer.gserviceaccount.com: an authoritative binding of roles/editor on shop-synthetic leaves it out, so it is not read as holding what Google may grant it by default"##,
            r##"const Identity999999999999ComputeDeveloper: PermissionSet = { label: "serviceAccount:999999999999-compute@developer.gserviceaccount.com", allow: [write(PubsubTopicOrphan)] }"##,
            r##"const ServiceAccountCi: PermissionSet = { label: "google_service_account.ci", allow: [read(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), write(CloudRunV2ServiceIntake, CloudRunV2ServiceIntakeCalls, CloudRunV2ServiceWorker, CloudRunV2ServiceWorkerCalls, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionNotifierCalls, Cloudfunctions2FunctionPartnerSync, Cloudfunctions2FunctionPartnerSyncCalls, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), delete(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), assume(Identity123456789012ComputeDeveloper, Identity999999999999ComputeDeveloper, IdentityCloudbuildShopSynthetic, IdentityCloudservicesShopSynthetic, IdentityComputeShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker), pass(Identity123456789012ComputeDeveloper, Identity999999999999ComputeDeveloper, IdentityComputeShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker)], account: GcpProjectShopSynthetic, terraform: "google_service_account.ci" }"##,
        ],
    },
    Rewrite {
        name: "the Compute Engine default account the parts run as",
        edit: |s| {
            add_resource(
                s,
                "google_pubsub_topic_iam_member.orphan_default",
                json!({"condition": [], "etag": "BwYAAAAAAAA=", "id": "projects/shop-synthetic/topics/orphan/roles/pubsub.publisher/serviceAccount:123456789012-compute@developer.gserviceaccount.com", "member": "serviceAccount:123456789012-compute@developer.gserviceaccount.com", "project": "shop-synthetic", "role": "roles/pubsub.publisher", "topic": "orphan"}),
            )
        },
        removed: &[
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const Identity123456789012ComputeDeveloper: PermissionSet = { label: "serviceAccount:123456789012-compute@developer.gserviceaccount.com", allow: [] }"##,
            r##"const PubsubTopicOrphan: Component = { label: "google_pubsub_topic.orphan", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orphan" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: 123456789012-compute@developer.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const Identity123456789012ComputeDeveloper: PermissionSet = { label: "serviceAccount:123456789012-compute@developer.gserviceaccount.com", allow: [write(PubsubTopicOrphan)] }"##,
            r##"const PubsubTopicOrphan: Component = { label: "google_pubsub_topic.orphan", type: "topic", scope: "global", senders: [CloudRunV2ServiceIntake, Cloudfunctions2FunctionPartnerSync], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orphan" }"##,
        ],
    },
    Rewrite {
        name: "an account of the project that is not in the state",
        edit: |s| {
            add_resource(
                s,
                "google_pubsub_topic_iam_member.orphan_batch",
                json!({"condition": [], "etag": "BwYAAAAAAAA=", "id": "projects/shop-synthetic/topics/orphan/roles/pubsub.publisher/serviceAccount:shop-batch@shop-synthetic.iam.gserviceaccount.com", "member": "serviceAccount:shop-batch@shop-synthetic.iam.gserviceaccount.com", "project": "shop-synthetic", "role": "roles/pubsub.publisher", "topic": "orphan"}),
            )
        },
        removed: &[
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const ServiceAccountCi: PermissionSet = { label: "google_service_account.ci", allow: [read(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), write(CloudRunV2ServiceIntake, CloudRunV2ServiceIntakeCalls, CloudRunV2ServiceWorker, CloudRunV2ServiceWorkerCalls, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionNotifierCalls, Cloudfunctions2FunctionPartnerSync, Cloudfunctions2FunctionPartnerSyncCalls, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), delete(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildShopSynthetic, IdentityCloudservicesShopSynthetic, IdentityComputeShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker), pass(Identity123456789012ComputeDeveloper, IdentityComputeShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker)], account: GcpProjectShopSynthetic, terraform: "google_service_account.ci" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-batch@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-batch@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const IdentityShopBatchShopSynthetic: PermissionSet = { label: "serviceAccount:shop-batch@shop-synthetic.iam.gserviceaccount.com", allow: [write(PubsubTopicOrphan)], account: GcpProjectShopSynthetic }"##,
            r##"const ServiceAccountCi: PermissionSet = { label: "google_service_account.ci", allow: [read(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), write(CloudRunV2ServiceIntake, CloudRunV2ServiceIntakeCalls, CloudRunV2ServiceWorker, CloudRunV2ServiceWorkerCalls, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionNotifierCalls, Cloudfunctions2FunctionPartnerSync, Cloudfunctions2FunctionPartnerSyncCalls, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), delete(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildShopSynthetic, IdentityCloudservicesShopSynthetic, IdentityComputeShopSynthetic, IdentityShopBatchShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker), pass(Identity123456789012ComputeDeveloper, IdentityComputeShopSynthetic, IdentityShopBatchShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker)], account: GcpProjectShopSynthetic, terraform: "google_service_account.ci" }"##,
        ],
    },
    Rewrite {
        name: "a log sink writer on another topic",
        edit: |s| {
            set(
                s,
                "google_pubsub_topic_iam_member.audit_sink",
                "topic",
                json!("orders"),
            )
        },
        removed: &[
            r##"// note: google_pubsub_topic.audit: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_member.audit_sink lets serviceAccount:p123456789012-111111@gcp-sa-logging.iam.gserviceaccount.com publish to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-notifier@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; shop-reports@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_partner, google_compute_firewall.allow_proxy_only, google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor"##,
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.audit: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-notifier@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; shop-reports@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_partner, google_compute_firewall.allow_proxy_only, google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor"##,
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_member.audit_sink lets serviceAccount:p123456789012-111111@gcp-sa-logging.iam.gserviceaccount.com publish to it; shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
        ],
    },
    Rewrite {
        name: "a service agent of Pub/Sub on a topic",
        edit: |s| {
            add_resource(
                s,
                "google_pubsub_topic_iam_member.orders_agent",
                json!({"condition": [], "etag": "BwYAAAAAAAA=", "id": "projects/shop-synthetic/topics/orders/roles/pubsub.publisher/serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com", "member": "serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com", "project": "shop-synthetic", "role": "roles/pubsub.publisher", "topic": "orders"}),
            )
        },
        removed: &[
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_member.orders_agent lets serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com publish to it; shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
        ],
    },
    Rewrite {
        name: "a conditional grant",
        edit: |s| {
            set(
                s,
                "google_pubsub_topic_iam_member.orders_app",
                "condition",
                json!([{"description": null, "expression": "request.time.getDayOfWeek() < 5", "title": "weekdays"}]),
            )
        },
        removed: &[],
        added: &[
            r##"// note: google_pubsub_topic_iam_member.orders_app: the condition weekdays is not read; read as granting roles/pubsub.publisher to serviceAccount:shop-app@shop-synthetic.iam.gserviceaccount.com"##,
        ],
    },
    Rewrite {
        name: "a conditional binding of a topic policy",
        edit: |s| {
            set(s, "google_pubsub_topic_iam_policy.jobs_dead", "policy_data", json!("{\"bindings\":[{\"members\":[\"serviceAccount:shop-app@shop-synthetic.iam.gserviceaccount.com\"],\"role\":\"roles/pubsub.publisher\",\"condition\":{\"title\":\"drain\",\"expression\":\"true\"}}]}"))
        },
        removed: &[
            r##"// note: google_pubsub_topic.jobs_dead: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_policy.jobs_dead lets serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com publish to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], fulfils: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs_dead" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.jobs_dead: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic_iam_policy.jobs_dead: the condition drain is not read; read as granting roles/pubsub.publisher to serviceAccount:shop-app@shop-synthetic.iam.gserviceaccount.com"##,
            r##"const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [], fulfils: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs_dead" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
    },
    Rewrite {
        name: "a topic policy that names a part",
        edit: |s| {
            set(s, "google_pubsub_topic_iam_policy.jobs_dead", "policy_data", json!("{\"bindings\":[{\"members\":[\"serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com\"],\"role\":\"roles/pubsub.publisher\"},{\"members\":[\"serviceAccount:shop-worker@shop-synthetic.iam.gserviceaccount.com\",\"serviceAccount:shop-notifier@shop-synthetic.iam.gserviceaccount.com\"],\"role\":\"roles/pubsub.editor\"}]}"))
        },
        removed: &[
            r##"// note: google_pubsub_topic.jobs_dead: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_policy.jobs_dead lets serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com publish to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], fulfils: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs_dead" }"##,
            r##"const ServiceAccountNotifier: PermissionSet = { label: "google_service_account.notifier", allow: [write(PubsubTopicAudit)], account: GcpProjectShopSynthetic, terraform: "google_service_account.notifier" }"##,
            r##"const ServiceAccountWorker: PermissionSet = { label: "google_service_account.worker", allow: [read(PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults), write(PubsubTopicResults), delete(PubsubTopicResults)], account: GcpProjectShopSynthetic, terraform: "google_service_account.worker" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.jobs_dead: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_policy.jobs_dead lets serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com publish to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-notifier@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; shop-worker@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor"##,
            r##"const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier], sendersUnread: true, deliversTo: [], fulfils: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs_dead" }"##,
            r##"const ServiceAccountNotifier: PermissionSet = { label: "google_service_account.notifier", allow: [read(PubsubTopicJobsDead), write(PubsubTopicAudit, PubsubTopicJobsDead), delete(PubsubTopicJobsDead)], account: GcpProjectShopSynthetic, terraform: "google_service_account.notifier" }"##,
            r##"const ServiceAccountWorker: PermissionSet = { label: "google_service_account.worker", allow: [read(PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults), write(PubsubTopicJobsDead, PubsubTopicResults), delete(PubsubTopicJobsDead, PubsubTopicResults)], account: GcpProjectShopSynthetic, terraform: "google_service_account.worker" }"##,
        ],
    },
    Rewrite {
        name: "a predefined role that does not publish",
        edit: |s| {
            set(
                s,
                "google_pubsub_topic_iam_member.orders_app",
                "role",
                json!("roles/pubsub.viewer"),
            )
        },
        removed: &[
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_service_account.app: roles/monitoring.metricWriter holds no permission of the action table; read as giving nothing"##,
            r##"const PubsubTopicOrders: Component = { label: "google_pubsub_topic.orders", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [PubsubTopicOrdersReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orders" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_service_account.app: roles/monitoring.metricWriter, roles/pubsub.viewer hold no permission of the action table; read as giving nothing"##,
            r##"const PubsubTopicOrders: Component = { label: "google_pubsub_topic.orders", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [PubsubTopicOrdersReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orders" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
    },
    Rewrite {
        name: "a predefined role of the table",
        edit: |s| {
            set(
                s,
                "google_pubsub_topic_iam_member.orders_app",
                "role",
                json!("roles/iam.devOps"),
            )
        },
        removed: &[
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
        added: &[
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [read(PubsubTopicOrders), write(PubsubTopicJobs, PubsubTopicOrders), delete(PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
    },
    Rewrite {
        name: "a service agent role",
        edit: |s| {
            set(
                s,
                "google_pubsub_topic_iam_member.orders_app",
                "role",
                json!("roles/pubsub.serviceAgent"),
            )
        },
        // P48 (docs/managed-templates.md, Decision 6): the role data lists what each service
        // agent role holds, and roles/pubsub.serviceAgent holds no pubsub.topics.publish, so S3c
        // no longer reads it as a publisher (the prototype, pg_import.py, still does).
        removed: &[
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const PubsubTopicOrders: Component = { label: "google_pubsub_topic.orders", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [PubsubTopicOrdersReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orders" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const PubsubTopicOrders: Component = { label: "google_pubsub_topic.orders", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [PubsubTopicOrdersReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orders" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
    },
    Rewrite {
        name: "a role not in the table that ends in agent",
        // P48 (docs/managed-templates.md, Decision 7): a roles/ name the role data does not list
        // holds every permission of the action table, and S3c reads it as a publisher.
        edit: |s| {
            set(
                s,
                "google_pubsub_topic_iam_member.orders_app",
                "role",
                json!("roles/run.serviceAgentViewer"),
            )
        },
        removed: &[
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic_iam_member.orders_app: roles/run.serviceAgentViewer is not in the data of predefined roles (fetched 2026-12-21); read as allowing pubsub.topics.publish"##,
            r##"// note: google_pubsub_topic_iam_member.orders_app: roles/run.serviceAgentViewer is not in the data of predefined roles (fetched 2026-12-21); read as holding every permission of the action table"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [read(PubsubTopicOrders), write(PubsubTopicJobs, PubsubTopicOrders), delete(PubsubTopicOrders), grant(PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
    },
    Rewrite {
        name: "a custom role that is not in the state",
        edit: |s| {
            add_resource(
                s,
                "google_pubsub_topic_iam_member.orphan_custom",
                json!({"condition": [], "etag": "BwYAAAAAAAA=", "id": "projects/shop-synthetic/topics/orphan/projects/other-project/roles/mystery/serviceAccount:shop-app@shop-synthetic.iam.gserviceaccount.com", "member": "serviceAccount:shop-app@shop-synthetic.iam.gserviceaccount.com", "project": "shop-synthetic", "role": "projects/other-project/roles/mystery", "topic": "orphan"}),
            )
        },
        removed: &[
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const PubsubTopicOrphan: Component = { label: "google_pubsub_topic.orphan", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orphan" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic_iam_member.orphan_custom: the content of projects/other-project/roles/mystery is not in the state; read as allowing pubsub.topics.publish"##,
            r##"// note: google_pubsub_topic_iam_member.orphan_custom: the content of projects/other-project/roles/mystery is not in the state; read as holding every permission of the action table"##,
            r##"const PubsubTopicOrphan: Component = { label: "google_pubsub_topic.orphan", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orphan" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [read(PubsubTopicOrphan), write(PubsubTopicJobs, PubsubTopicOrders, PubsubTopicOrphan), delete(PubsubTopicOrphan), grant(PubsubTopicOrphan)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
    },
    Rewrite {
        name: "a custom role of an organization that is not in the state",
        edit: |s| {
            add_resource(
                s,
                "google_pubsub_topic_iam_member.orphan_custom",
                json!({"condition": [], "etag": "BwYAAAAAAAA=", "id": "projects/shop-synthetic/topics/orphan/organizations/123/roles/mystery/serviceAccount:shop-app@shop-synthetic.iam.gserviceaccount.com", "member": "serviceAccount:shop-app@shop-synthetic.iam.gserviceaccount.com", "project": "shop-synthetic", "role": "organizations/123/roles/mystery", "topic": "orphan"}),
            )
        },
        removed: &[
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const PubsubTopicOrphan: Component = { label: "google_pubsub_topic.orphan", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orphan" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic_iam_member.orphan_custom: the content of organizations/123/roles/mystery is not in the state; read as allowing pubsub.topics.publish"##,
            r##"// note: google_pubsub_topic_iam_member.orphan_custom: the content of organizations/123/roles/mystery is not in the state; read as holding every permission of the action table"##,
            r##"const PubsubTopicOrphan: Component = { label: "google_pubsub_topic.orphan", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orphan" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [read(PubsubTopicOrphan), write(PubsubTopicJobs, PubsubTopicOrders, PubsubTopicOrphan), delete(PubsubTopicOrphan), grant(PubsubTopicOrphan)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
    },
    Rewrite {
        name: "a custom role without the publish",
        edit: |s| {
            set(
                s,
                "google_project_iam_custom_role.audit_writer",
                "permissions",
                json!(["pubsub.topics.get"]),
            )
        },
        removed: &[
            r##"// note: google_pubsub_topic.audit: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_member.audit_sink lets serviceAccount:p123456789012-111111@gcp-sa-logging.iam.gserviceaccount.com publish to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-notifier@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; shop-reports@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_partner, google_compute_firewall.allow_proxy_only, google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor"##,
            r##"const PubsubTopicAudit: Component = { label: "google_pubsub_topic.audit", type: "topic", scope: "global", senders: [Cloudfunctions2FunctionNotifier, InstanceReports], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.audit" }"##,
            r##"const ServiceAccountNotifier: PermissionSet = { label: "google_service_account.notifier", allow: [write(PubsubTopicAudit)], account: GcpProjectShopSynthetic, terraform: "google_service_account.notifier" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.audit: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_member.audit_sink lets serviceAccount:p123456789012-111111@gcp-sa-logging.iam.gserviceaccount.com publish to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-reports@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_partner, google_compute_firewall.allow_proxy_only, google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor"##,
            r##"// note: google_service_account.notifier: projects/shop-synthetic/roles/auditWriter holds no permission of the action table; read as giving nothing"##,
            r##"const PubsubTopicAudit: Component = { label: "google_pubsub_topic.audit", type: "topic", scope: "global", senders: [InstanceReports], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.audit" }"##,
            r##"const ServiceAccountNotifier: PermissionSet = { label: "google_service_account.notifier", allow: [], account: GcpProjectShopSynthetic, terraform: "google_service_account.notifier" }"##,
        ],
    },
    Rewrite {
        name: "a project grant in the project of the topics",
        // P48 (docs/managed-templates.md, Decisions 9 and 12): the legacy basic role note, and
        // the agents of each project Editor is granted on, with their default roles.
        edit: |s| {
            set(
                s,
                "google_project_iam_member.app_metrics",
                "role",
                json!("roles/editor"),
            )
        },
        removed: &[
            r##"// note: google_cloud_run_v2_service.intake: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloud_run_v2_service.worker: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloudfunctions2_function.notifier: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloudfunctions2_function.partner_sync: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic.audit: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_member.audit_sink lets serviceAccount:p123456789012-111111@gcp-sa-logging.iam.gserviceaccount.com publish to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-notifier@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; shop-reports@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_partner, google_compute_firewall.allow_proxy_only, google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor"##,
            r##"// note: google_pubsub_topic.jobs: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic.jobs_dead: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_policy.jobs_dead lets serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com publish to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic.partner_in: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic.results: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-worker@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor"##,
            r##"// note: google_service_account.app: roles/monitoring.metricWriter holds no permission of the action table; read as giving nothing"##,
            r##"const CloudRunV2ServiceIntakeCalls: Component = { label: "google_cloud_run_v2_service.intake (calls)", type: "call", in: AsiaNortheast1, senders: [], sendersUnread: true, deliversTo: [CloudRunV2ServiceIntakeCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const CloudRunV2ServiceWorkerCalls: Component = { label: "google_cloud_run_v2_service.worker (calls)", type: "call", in: AsiaNortheast1, senders: [], sendersUnread: true, deliversTo: [CloudRunV2ServiceWorkerCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const Cloudfunctions2FunctionNotifierCalls: Component = { label: "google_cloudfunctions2_function.notifier (calls)", type: "call", in: AsiaNortheast1, senders: [], sendersUnread: true, deliversTo: [Cloudfunctions2FunctionNotifierCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const Cloudfunctions2FunctionPartnerSyncCalls: Component = { label: "google_cloudfunctions2_function.partner_sync (calls)", type: "call", in: AsiaNortheast1, senders: [], sendersUnread: true, deliversTo: [Cloudfunctions2FunctionPartnerSyncCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const PubsubTopicAudit: Component = { label: "google_pubsub_topic.audit", type: "topic", scope: "global", senders: [Cloudfunctions2FunctionNotifier, InstanceReports], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.audit" }"##,
            r##"const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], fulfils: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs_dead" }"##,
            r##"const PubsubTopicOrphan: Component = { label: "google_pubsub_topic.orphan", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orphan" }"##,
            r##"const PubsubTopicPartnerIn: Component = { label: "google_pubsub_topic.partner_in", type: "topic", scope: "global", senders: [PrincipalSyncPartnerProject], sendersUnread: true, deliversTo: [PubsubTopicPartnerInReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.partner_in" }"##,
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker], sendersUnread: true, deliversTo: [PubsubTopicResultsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
            r##"const ServiceAccountCreatedShopSynthetic: PermissionSet = { label: "a service account created in shop-synthetic", allow: [], account: GcpProjectShopSynthetic, createdBy: [ServiceAccountCi] }"##,
        ],
        added: &[
            r##"// note: google_cloud_run_v2_service.intake: the state does not show everyone who calls it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may call it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and somebody else may act as it by google_project_iam_member.app_metrics"##,
            r##"// note: google_cloud_run_v2_service.worker: the state does not show everyone who calls it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may call it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and somebody else may act as it by google_project_iam_member.app_metrics"##,
            r##"// note: google_cloudfunctions2_function.notifier: the state does not show everyone who calls it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may call it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and somebody else may act as it by google_project_iam_member.app_metrics"##,
            r##"// note: google_cloudfunctions2_function.partner_sync: the state does not show everyone who calls it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may call it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and somebody else may act as it by google_project_iam_member.app_metrics"##,
            r##"// note: google_pubsub_topic.audit: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_member.audit_sink lets serviceAccount:p123456789012-111111@gcp-sa-logging.iam.gserviceaccount.com publish to it; shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_member.app_metrics; shop-notifier@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor, google_project_iam_member.app_metrics; shop-reports@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_partner, google_compute_firewall.allow_proxy_only, google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor, google_project_iam_member.app_metrics"##,
            r##"// note: google_pubsub_topic.jobs: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_member.app_metrics"##,
            r##"// note: google_pubsub_topic.jobs_dead: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_policy.jobs_dead lets serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com publish to it; shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_member.app_metrics"##,
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_member.app_metrics"##,
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_member.app_metrics"##,
            r##"// note: google_pubsub_topic.partner_in: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_member.app_metrics"##,
            r##"// note: google_pubsub_topic.results: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_member.app_metrics; shop-worker@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor, google_project_iam_member.app_metrics"##,
            r##"// note: google_service_account.app: roles/editor also holds 8 actions that are not read, on a Compute Engine instance (google_compute_instance.app["a"], google_compute_instance.app["b"], google_compute_instance.bastion and 2 more)"##,
            r##"// note: google_service_account.app: roles/editor is a legacy basic role: its members also get what BigQuery special group membership gives, which the import does not model"##,
            r##"const CloudRunV2ServiceIntakeCalls: Component = { label: "google_cloud_run_v2_service.intake (calls)", type: "call", in: AsiaNortheast1, senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [CloudRunV2ServiceIntakeCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const CloudRunV2ServiceWorkerCalls: Component = { label: "google_cloud_run_v2_service.worker (calls)", type: "call", in: AsiaNortheast1, senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [CloudRunV2ServiceWorkerCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const Cloudfunctions2FunctionNotifierCalls: Component = { label: "google_cloudfunctions2_function.notifier (calls)", type: "call", in: AsiaNortheast1, senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [Cloudfunctions2FunctionNotifierCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const Cloudfunctions2FunctionPartnerSyncCalls: Component = { label: "google_cloudfunctions2_function.partner_sync (calls)", type: "call", in: AsiaNortheast1, senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [Cloudfunctions2FunctionPartnerSyncCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const PubsubTopicAudit: Component = { label: "google_pubsub_topic.audit", type: "topic", scope: "global", senders: [Cloudfunctions2FunctionNotifier, InstanceAppA, InstanceAppB, InstanceReports], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.audit" }"##,
            r##"const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [], fulfils: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs_dead" }"##,
            r##"const PubsubTopicOrphan: Component = { label: "google_pubsub_topic.orphan", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orphan" }"##,
            r##"const PubsubTopicPartnerIn: Component = { label: "google_pubsub_topic.partner_in", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB, PrincipalSyncPartnerProject], sendersUnread: true, deliversTo: [PubsubTopicPartnerInReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.partner_in" }"##,
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker, InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [PubsubTopicResultsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [read(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), write(CloudRunV2ServiceIntake, CloudRunV2ServiceIntakeCalls, CloudRunV2ServiceWorker, CloudRunV2ServiceWorkerCalls, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionNotifierCalls, Cloudfunctions2FunctionPartnerSync, Cloudfunctions2FunctionPartnerSyncCalls, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), delete(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildShopSynthetic, IdentityCloudservicesShopSynthetic, IdentityComputeShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker), pass(Identity123456789012ComputeDeveloper, IdentityComputeShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
            r##"const ServiceAccountCreatedShopSynthetic: PermissionSet = { label: "a service account created in shop-synthetic", allow: [], account: GcpProjectShopSynthetic, createdBy: [ServiceAccountApp, ServiceAccountCi] }"##,
        ],
    },
    Rewrite {
        name: "a project grant in another project",
        // P48 (docs/managed-templates.md, Decisions 9 and 12): the legacy basic role note, and
        // the agents of each project Editor is granted on, with their default roles.
        edit: |s| {
            set(
                s,
                "google_project_iam_member.app_metrics",
                "role",
                json!("roles/editor"),
            );
            set(
                s,
                "google_project_iam_member.app_metrics",
                "project",
                json!("other-project"),
            );
        },
        removed: &[
            r##"// note: google_service_account.app: roles/monitoring.metricWriter holds no permission of the action table; read as giving nothing"##,
            r##"const Identity123456789012ComputeDeveloper: PermissionSet = { label: "serviceAccount:123456789012-compute@developer.gserviceaccount.com", allow: [] }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
        added: &[
            r##"// note: google_service_account.app: roles/editor is a legacy basic role: its members also get what BigQuery special group membership gives, which the import does not model"##,
            r##"// note: serviceAccount:123456789012-compute@developer.gserviceaccount.com: it is read with roles/editor on other-project, which may be its project: Google grants it by default, unless an organization policy (iam.automaticIamGrantsForDefaultServiceAccounts) keeps it from that, and the state does not say; a google_project_iam_binding of roles/editor without it, or an override of its allow, takes it away"##,
            r##"// note: serviceAccount:123456789012-compute@developer.gserviceaccount.com: roles/editor is a legacy basic role: its members also get what BigQuery special group membership gives, which the import does not model"##,
            r##"// note: the Compute Engine default service account of other-project: it is read with roles/editor on other-project: Google grants it by default, unless an organization policy (iam.automaticIamGrantsForDefaultServiceAccounts) keeps it from that, and the state does not say; a google_project_iam_binding of roles/editor without it, or an override of its allow, takes it away"##,
            r##"// note: the Compute Engine default service account of other-project: roles/editor is a legacy basic role: its members also get what BigQuery special group membership gives, which the import does not model"##,
            r##"// note: the Compute Engine default service account of other-project: the state shows nothing of Compute Engine in other-project; a project has this account from when that API is enabled, and it is read as having it"##,
            r##"// note: the Google APIs Service Agent of other-project: Google grants it roles/editor where the project was created before April 2026 or has the Cloud Deployment Manager API enabled, which the state does not say; it is read as holding it"##,
            r##"// note: the Google APIs Service Agent of other-project: its email needs the number of other-project, which no google_project of the state gives, so no grant of the state is read as naming it; it is read with roles/editor"##,
            r##"// note: the Google APIs Service Agent of other-project: roles/editor is a legacy basic role: its members also get what BigQuery special group membership gives, which the import does not model"##,
            r##"// note: the legacy Cloud Build service account of other-project: its email needs the number of other-project, which no google_project of the state gives, so no grant of the state is read as naming it; it is read with roles/cloudbuild.builds.builder, which Google grants it by default"##,
            r##"const GcpProjectOtherProject: Account = { label: "other-project" }"##,
            r##"const Identity123456789012ComputeDeveloper: PermissionSet = { label: "serviceAccount:123456789012-compute@developer.gserviceaccount.com", allow: [assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildOtherProject, IdentityCloudservicesOtherProject, IdentityComputeOtherProject, ServiceAccountCreatedOtherProject), pass(Identity123456789012ComputeDeveloper, IdentityComputeOtherProject, ServiceAccountCreatedOtherProject)] }"##,
            r##"const IdentityCloudbuildOtherProject: PermissionSet = { label: "the legacy Cloud Build service account of other-project", allow: [assume(IdentityCloudbuildOtherProject)], account: GcpProjectOtherProject }"##,
            r##"const IdentityCloudservicesOtherProject: PermissionSet = { label: "the Google APIs Service Agent of other-project", allow: [assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildOtherProject, IdentityCloudservicesOtherProject, IdentityComputeOtherProject, ServiceAccountCreatedOtherProject), pass(Identity123456789012ComputeDeveloper, IdentityComputeOtherProject, ServiceAccountCreatedOtherProject)], account: GcpProjectOtherProject }"##,
            r##"const IdentityComputeOtherProject: PermissionSet = { label: "the Compute Engine default service account of other-project", allow: [assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildOtherProject, IdentityCloudservicesOtherProject, IdentityComputeOtherProject, ServiceAccountCreatedOtherProject), pass(Identity123456789012ComputeDeveloper, IdentityComputeOtherProject, ServiceAccountCreatedOtherProject)], account: GcpProjectOtherProject }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicOrders), assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildOtherProject, IdentityCloudservicesOtherProject, IdentityComputeOtherProject, ServiceAccountCreatedOtherProject), pass(Identity123456789012ComputeDeveloper, IdentityComputeOtherProject, ServiceAccountCreatedOtherProject)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
            r##"const ServiceAccountCreatedOtherProject: PermissionSet = { label: "a service account created in other-project", allow: [], account: GcpProjectOtherProject, createdBy: [Identity123456789012ComputeDeveloper, IdentityCloudservicesOtherProject, IdentityComputeOtherProject, ServiceAccountApp] }"##,
        ],
    },
    Rewrite {
        name: "a project binding in another project",
        // P48 (docs/managed-templates.md, Decisions 9 and 12): the legacy basic role note, and
        // the agents of each project Editor is granted on, with their default roles.
        edit: |s| {
            set(
                s,
                "google_project_iam_binding.ci_editor",
                "project",
                json!("other-project"),
            )
        },
        removed: &[
            r##"// note: google_cloud_run_v2_service.intake: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloud_run_v2_service.worker: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloudfunctions2_function.notifier: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloudfunctions2_function.partner_sync: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic.audit: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_member.audit_sink lets serviceAccount:p123456789012-111111@gcp-sa-logging.iam.gserviceaccount.com publish to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-notifier@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; shop-reports@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_partner, google_compute_firewall.allow_proxy_only, google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor"##,
            r##"// note: google_pubsub_topic.jobs: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic.jobs_dead: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_policy.jobs_dead lets serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com publish to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic.partner_in: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_topic.results: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-worker@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor"##,
            r##"// note: google_service_account.ci: roles/editor also holds 8 actions that are not read, on a Compute Engine instance (google_compute_instance.app["a"], google_compute_instance.app["b"], google_compute_instance.bastion and 2 more)"##,
            r##"// note: serviceAccount:123456789012-compute@developer.gserviceaccount.com: an authoritative binding of roles/editor on shop-synthetic leaves it out, so it is not read as holding what Google may grant it by default"##,
            r##"// note: the Compute Engine default service account of shop-synthetic: an authoritative binding of roles/editor on shop-synthetic leaves it out, so it is not read as holding what Google may grant it by default"##,
            r##"// note: the Google APIs Service Agent of shop-synthetic: its email needs the number of shop-synthetic, which no google_project of the state gives, so no grant of the state is read as naming it; an authoritative binding of roles/editor on the project leaves it out"##,
            r##"const CloudRunV2ServiceIntakeCalls: Component = { label: "google_cloud_run_v2_service.intake (calls)", type: "call", in: AsiaNortheast1, senders: [], sendersUnread: true, deliversTo: [CloudRunV2ServiceIntakeCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const CloudRunV2ServiceWorkerCalls: Component = { label: "google_cloud_run_v2_service.worker (calls)", type: "call", in: AsiaNortheast1, senders: [], sendersUnread: true, deliversTo: [CloudRunV2ServiceWorkerCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const Cloudfunctions2FunctionNotifierCalls: Component = { label: "google_cloudfunctions2_function.notifier (calls)", type: "call", in: AsiaNortheast1, senders: [], sendersUnread: true, deliversTo: [Cloudfunctions2FunctionNotifierCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const Cloudfunctions2FunctionPartnerSyncCalls: Component = { label: "google_cloudfunctions2_function.partner_sync (calls)", type: "call", in: AsiaNortheast1, senders: [], sendersUnread: true, deliversTo: [Cloudfunctions2FunctionPartnerSyncCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const Identity123456789012ComputeDeveloper: PermissionSet = { label: "serviceAccount:123456789012-compute@developer.gserviceaccount.com", allow: [] }"##,
            r##"const IdentityCloudservicesShopSynthetic: PermissionSet = { label: "the Google APIs Service Agent of shop-synthetic", allow: [], account: GcpProjectShopSynthetic }"##,
            r##"const IdentityComputeShopSynthetic: PermissionSet = { label: "the Compute Engine default service account of shop-synthetic", allow: [], account: GcpProjectShopSynthetic }"##,
            r##"const PubsubTopicAudit: Component = { label: "google_pubsub_topic.audit", type: "topic", scope: "global", senders: [Cloudfunctions2FunctionNotifier, InstanceReports], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.audit" }"##,
            r##"const PubsubTopicJobs: Component = { label: "google_pubsub_topic.jobs", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB, PrincipalOpsExample], sendersUnread: true, deliversTo: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs" }"##,
            r##"const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], fulfils: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs_dead" }"##,
            r##"const PubsubTopicOrders: Component = { label: "google_pubsub_topic.orders", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [PubsubTopicOrdersReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orders" }"##,
            r##"const PubsubTopicOrphan: Component = { label: "google_pubsub_topic.orphan", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orphan" }"##,
            r##"const PubsubTopicPartnerIn: Component = { label: "google_pubsub_topic.partner_in", type: "topic", scope: "global", senders: [PrincipalSyncPartnerProject], sendersUnread: true, deliversTo: [PubsubTopicPartnerInReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.partner_in" }"##,
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker], sendersUnread: true, deliversTo: [PubsubTopicResultsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
            r##"const ServiceAccountCi: PermissionSet = { label: "google_service_account.ci", allow: [read(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), write(CloudRunV2ServiceIntake, CloudRunV2ServiceIntakeCalls, CloudRunV2ServiceWorker, CloudRunV2ServiceWorkerCalls, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionNotifierCalls, Cloudfunctions2FunctionPartnerSync, Cloudfunctions2FunctionPartnerSyncCalls, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), delete(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildShopSynthetic, IdentityCloudservicesShopSynthetic, IdentityComputeShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker), pass(Identity123456789012ComputeDeveloper, IdentityComputeShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker)], account: GcpProjectShopSynthetic, terraform: "google_service_account.ci" }"##,
            r##"const ServiceAccountCreatedShopSynthetic: PermissionSet = { label: "a service account created in shop-synthetic", allow: [], account: GcpProjectShopSynthetic, createdBy: [ServiceAccountCi] }"##,
        ],
        added: &[
            r##"// note: google_cloud_run_v2_service.intake: the state does not show everyone who calls it, so its channel has sendersUnread: 123456789012-compute@developer.gserviceaccount.com may call it, and somebody else may act as it by google_project_iam_binding.ci_editor"##,
            r##"// note: google_cloud_run_v2_service.worker: the state does not show everyone who calls it, so its channel has sendersUnread: 123456789012-compute@developer.gserviceaccount.com may call it, and somebody else may act as it by google_project_iam_binding.ci_editor"##,
            r##"// note: google_cloudfunctions2_function.notifier: the state does not show everyone who calls it, so its channel has sendersUnread: 123456789012-compute@developer.gserviceaccount.com may call it, and somebody else may act as it by google_project_iam_binding.ci_editor"##,
            r##"// note: google_cloudfunctions2_function.partner_sync: the state does not show everyone who calls it, so its channel has sendersUnread: 123456789012-compute@developer.gserviceaccount.com may call it, and somebody else may act as it by google_project_iam_binding.ci_editor"##,
            r##"// note: google_pubsub_topic.audit: the state does not show everyone who publishes to it, so its channel has sendersUnread: 123456789012-compute@developer.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; google_pubsub_topic_iam_member.audit_sink lets serviceAccount:p123456789012-111111@gcp-sa-logging.iam.gserviceaccount.com publish to it; shop-reports@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_partner, google_compute_firewall.allow_proxy_only, google_compute_firewall.allow_reports_from_app"##,
            r##"// note: google_pubsub_topic.jobs: the state does not show everyone who publishes to it, so its channel has sendersUnread: 123456789012-compute@developer.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app"##,
            r##"// note: google_pubsub_topic.jobs_dead: the state does not show everyone who publishes to it, so its channel has sendersUnread: 123456789012-compute@developer.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; google_pubsub_topic_iam_policy.jobs_dead lets serviceAccount:service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com publish to it"##,
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: 123456789012-compute@developer.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app"##,
            r##"// note: google_pubsub_topic.orphan: the state does not show everyone who publishes to it, so its channel has sendersUnread: 123456789012-compute@developer.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor"##,
            r##"// note: google_pubsub_topic.partner_in: the state does not show everyone who publishes to it, so its channel has sendersUnread: 123456789012-compute@developer.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor"##,
            r##"// note: google_pubsub_topic.results: the state does not show everyone who publishes to it, so its channel has sendersUnread: 123456789012-compute@developer.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor"##,
            r##"// note: serviceAccount:123456789012-compute@developer.gserviceaccount.com: an authoritative binding of roles/editor on other-project leaves it out, so it is not read as holding what Google may grant it by default"##,
            r##"// note: serviceAccount:123456789012-compute@developer.gserviceaccount.com: it is read with roles/editor on shop-synthetic, which may be its project: Google grants it by default, unless an organization policy (iam.automaticIamGrantsForDefaultServiceAccounts) keeps it from that, and the state does not say; a google_project_iam_binding of roles/editor without it, or an override of its allow, takes it away"##,
            r##"// note: serviceAccount:123456789012-compute@developer.gserviceaccount.com: roles/editor also holds 8 actions that are not read, on a Compute Engine instance (google_compute_instance.app["a"], google_compute_instance.app["b"], google_compute_instance.bastion and 2 more)"##,
            r##"// note: serviceAccount:123456789012-compute@developer.gserviceaccount.com: roles/editor is a legacy basic role: its members also get what BigQuery special group membership gives, which the import does not model"##,
            r##"// note: the Compute Engine default service account of other-project: an authoritative binding of roles/editor on other-project leaves it out, so it is not read as holding what Google may grant it by default"##,
            r##"// note: the Google APIs Service Agent of other-project: its email needs the number of other-project, which no google_project of the state gives, so no grant of the state is read as naming it; an authoritative binding of roles/editor on the project leaves it out"##,
            r##"// note: the Google APIs Service Agent of shop-synthetic: Google grants it roles/editor where the project was created before April 2026 or has the Cloud Deployment Manager API enabled, which the state does not say; it is read as holding it"##,
            r##"// note: the Google APIs Service Agent of shop-synthetic: its email needs the number of shop-synthetic, which no google_project of the state gives, so no grant of the state is read as naming it; it is read with roles/editor"##,
            r##"// note: the Google APIs Service Agent of shop-synthetic: roles/editor also holds 8 actions that are not read, on a Compute Engine instance (google_compute_instance.app["a"], google_compute_instance.app["b"], google_compute_instance.bastion and 2 more)"##,
            r##"// note: the Google APIs Service Agent of shop-synthetic: roles/editor is a legacy basic role: its members also get what BigQuery special group membership gives, which the import does not model"##,
            r##"// note: the legacy Cloud Build service account of other-project: its email needs the number of other-project, which no google_project of the state gives, so no grant of the state is read as naming it; it is read with roles/cloudbuild.builds.builder, which Google grants it by default"##,
            r##"const CloudRunV2ServiceIntakeCalls: Component = { label: "google_cloud_run_v2_service.intake (calls)", type: "call", in: AsiaNortheast1, senders: [CloudRunV2ServiceIntake, Cloudfunctions2FunctionPartnerSync], sendersUnread: true, deliversTo: [CloudRunV2ServiceIntakeCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const CloudRunV2ServiceWorkerCalls: Component = { label: "google_cloud_run_v2_service.worker (calls)", type: "call", in: AsiaNortheast1, senders: [CloudRunV2ServiceIntake, Cloudfunctions2FunctionPartnerSync], sendersUnread: true, deliversTo: [CloudRunV2ServiceWorkerCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const Cloudfunctions2FunctionNotifierCalls: Component = { label: "google_cloudfunctions2_function.notifier (calls)", type: "call", in: AsiaNortheast1, senders: [CloudRunV2ServiceIntake, Cloudfunctions2FunctionPartnerSync], sendersUnread: true, deliversTo: [Cloudfunctions2FunctionNotifierCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const Cloudfunctions2FunctionPartnerSyncCalls: Component = { label: "google_cloudfunctions2_function.partner_sync (calls)", type: "call", in: AsiaNortheast1, senders: [CloudRunV2ServiceIntake, Cloudfunctions2FunctionPartnerSync], sendersUnread: true, deliversTo: [Cloudfunctions2FunctionPartnerSyncCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const GcpProjectOtherProject: Account = { label: "other-project" }"##,
            r##"const Identity123456789012ComputeDeveloper: PermissionSet = { label: "serviceAccount:123456789012-compute@developer.gserviceaccount.com", allow: [read(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), write(CloudRunV2ServiceIntake, CloudRunV2ServiceIntakeCalls, CloudRunV2ServiceWorker, CloudRunV2ServiceWorkerCalls, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionNotifierCalls, Cloudfunctions2FunctionPartnerSync, Cloudfunctions2FunctionPartnerSyncCalls, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), delete(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildShopSynthetic, IdentityCloudservicesShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker), pass(Identity123456789012ComputeDeveloper, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker)] }"##,
            r##"const IdentityCloudbuildOtherProject: PermissionSet = { label: "the legacy Cloud Build service account of other-project", allow: [assume(IdentityCloudbuildOtherProject)], account: GcpProjectOtherProject }"##,
            r##"const IdentityCloudservicesOtherProject: PermissionSet = { label: "the Google APIs Service Agent of other-project", allow: [], account: GcpProjectOtherProject }"##,
            r##"const IdentityCloudservicesShopSynthetic: PermissionSet = { label: "the Google APIs Service Agent of shop-synthetic", allow: [read(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), write(CloudRunV2ServiceIntake, CloudRunV2ServiceIntakeCalls, CloudRunV2ServiceWorker, CloudRunV2ServiceWorkerCalls, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionNotifierCalls, Cloudfunctions2FunctionPartnerSync, Cloudfunctions2FunctionPartnerSyncCalls, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), delete(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildShopSynthetic, IdentityCloudservicesShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker), pass(Identity123456789012ComputeDeveloper, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker)], account: GcpProjectShopSynthetic }"##,
            r##"const IdentityComputeOtherProject: PermissionSet = { label: "the Compute Engine default service account of other-project", allow: [], account: GcpProjectOtherProject }"##,
            r##"const PubsubTopicAudit: Component = { label: "google_pubsub_topic.audit", type: "topic", scope: "global", senders: [CloudRunV2ServiceIntake, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceReports], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.audit" }"##,
            r##"const PubsubTopicJobs: Component = { label: "google_pubsub_topic.jobs", type: "topic", scope: "global", senders: [CloudRunV2ServiceIntake, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, PrincipalOpsExample], sendersUnread: true, deliversTo: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs" }"##,
            r##"const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [CloudRunV2ServiceIntake, Cloudfunctions2FunctionPartnerSync], sendersUnread: true, deliversTo: [], fulfils: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs_dead" }"##,
            r##"const PubsubTopicOrders: Component = { label: "google_pubsub_topic.orders", type: "topic", scope: "global", senders: [CloudRunV2ServiceIntake, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [PubsubTopicOrdersReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orders" }"##,
            r##"const PubsubTopicOrphan: Component = { label: "google_pubsub_topic.orphan", type: "topic", scope: "global", senders: [CloudRunV2ServiceIntake, Cloudfunctions2FunctionPartnerSync], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orphan" }"##,
            r##"const PubsubTopicPartnerIn: Component = { label: "google_pubsub_topic.partner_in", type: "topic", scope: "global", senders: [CloudRunV2ServiceIntake, Cloudfunctions2FunctionPartnerSync, PrincipalSyncPartnerProject], sendersUnread: true, deliversTo: [PubsubTopicPartnerInReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.partner_in" }"##,
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionPartnerSync], sendersUnread: true, deliversTo: [PubsubTopicResultsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
            r##"const ServiceAccountCi: PermissionSet = { label: "google_service_account.ci", allow: [assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildOtherProject, IdentityCloudservicesOtherProject, IdentityComputeOtherProject, ServiceAccountCreatedOtherProject), pass(Identity123456789012ComputeDeveloper, IdentityComputeOtherProject, ServiceAccountCreatedOtherProject)], account: GcpProjectShopSynthetic, terraform: "google_service_account.ci" }"##,
            r##"const ServiceAccountCreatedOtherProject: PermissionSet = { label: "a service account created in other-project", allow: [], account: GcpProjectOtherProject, createdBy: [ServiceAccountCi] }"##,
            r##"const ServiceAccountCreatedShopSynthetic: PermissionSet = { label: "a service account created in shop-synthetic", allow: [], account: GcpProjectShopSynthetic, createdBy: [Identity123456789012ComputeDeveloper, IdentityCloudservicesShopSynthetic] }"##,
        ],
    },
    Rewrite {
        name: "a topic named in full",
        edit: |s| {
            set(
                s,
                "google_pubsub_topic_iam_binding.jobs_publishers",
                "topic",
                json!("projects/shop-synthetic/topics/jobs"),
            )
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "a topic named short",
        edit: |s| {
            set(
                s,
                "google_pubsub_topic_iam_member.orders_app",
                "topic",
                json!("orders"),
            )
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "a topic named in full in another project",
        edit: |s| {
            set(
                s,
                "google_pubsub_topic_iam_member.orders_app",
                "topic",
                json!("projects/other-project/topics/orders"),
            )
        },
        removed: &[
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-app@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const PubsubTopicOrders: Component = { label: "google_pubsub_topic.orders", type: "topic", scope: "global", senders: [InstanceAppA, InstanceAppB], sendersUnread: true, deliversTo: [PubsubTopicOrdersReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orders" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs, PubsubTopicOrders)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.orders: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it"##,
            r##"const PubsubTopicOrders: Component = { label: "google_pubsub_topic.orders", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [PubsubTopicOrdersReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.orders" }"##,
            r##"const ServiceAccountApp: PermissionSet = { label: "google_service_account.app", allow: [write(PubsubTopicJobs)], account: GcpProjectShopSynthetic, terraform: "google_service_account.app" }"##,
        ],
    },
    Rewrite {
        name: "a short topic name in another project",
        edit: |s| {
            set(
                s,
                "google_pubsub_topic_iam_member.orders_app",
                "project",
                json!("other-project"),
            )
        },
        removed: &[
            r##"const Identity123456789012ComputeDeveloper: PermissionSet = { label: "serviceAccount:123456789012-compute@developer.gserviceaccount.com", allow: [] }"##,
        ],
        added: &[
            r##"// note: serviceAccount:123456789012-compute@developer.gserviceaccount.com: it is read with roles/editor on other-project, which may be its project: Google grants it by default, unless an organization policy (iam.automaticIamGrantsForDefaultServiceAccounts) keeps it from that, and the state does not say; a google_project_iam_binding of roles/editor without it, or an override of its allow, takes it away"##,
            r##"// note: serviceAccount:123456789012-compute@developer.gserviceaccount.com: roles/editor is a legacy basic role: its members also get what BigQuery special group membership gives, which the import does not model"##,
            r##"// note: the Google APIs Service Agent of other-project: Google grants it roles/editor where the project was created before April 2026 or has the Cloud Deployment Manager API enabled, which the state does not say; it is read as holding it"##,
            r##"// note: the Google APIs Service Agent of other-project: its email needs the number of other-project, which no google_project of the state gives, so no grant of the state is read as naming it; it is read with roles/editor"##,
            r##"// note: the Google APIs Service Agent of other-project: roles/editor is a legacy basic role: its members also get what BigQuery special group membership gives, which the import does not model"##,
            r##"// note: the legacy Cloud Build service account of other-project: its email needs the number of other-project, which no google_project of the state gives, so no grant of the state is read as naming it; it is read with roles/cloudbuild.builds.builder, which Google grants it by default"##,
            r##"const GcpProjectOtherProject: Account = { label: "other-project" }"##,
            r##"const Identity123456789012ComputeDeveloper: PermissionSet = { label: "serviceAccount:123456789012-compute@developer.gserviceaccount.com", allow: [assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildOtherProject, IdentityCloudservicesOtherProject, ServiceAccountCreatedOtherProject), pass(Identity123456789012ComputeDeveloper, ServiceAccountCreatedOtherProject)] }"##,
            r##"const IdentityCloudbuildOtherProject: PermissionSet = { label: "the legacy Cloud Build service account of other-project", allow: [assume(IdentityCloudbuildOtherProject)], account: GcpProjectOtherProject }"##,
            r##"const IdentityCloudservicesOtherProject: PermissionSet = { label: "the Google APIs Service Agent of other-project", allow: [assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildOtherProject, IdentityCloudservicesOtherProject, ServiceAccountCreatedOtherProject), pass(Identity123456789012ComputeDeveloper, ServiceAccountCreatedOtherProject)], account: GcpProjectOtherProject }"##,
            r##"const ServiceAccountCreatedOtherProject: PermissionSet = { label: "a service account created in other-project", allow: [], account: GcpProjectOtherProject, createdBy: [Identity123456789012ComputeDeveloper, IdentityCloudservicesOtherProject] }"##,
        ],
    },
    Rewrite {
        name: "a subscription to a short topic name in another project",
        edit: |s| {
            set(
                s,
                "google_pubsub_subscription.open_intake",
                "project",
                json!("other-project"),
            )
        },
        removed: &[
            r##"// note: google_cloud_run_v2_service.intake: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"const CloudRunV2ServiceIntake: CloudRun = { label: "google_cloud_run_v2_service.intake", in: AsiaNortheast1, fulfils: [PubsubTopicOpenReaders, CloudRunV2ServiceIntakeCallsReaders], runsAs: [Identity123456789012ComputeDeveloper], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.intake" }"##,
            r##"const Identity123456789012ComputeDeveloper: PermissionSet = { label: "serviceAccount:123456789012-compute@developer.gserviceaccount.com", allow: [] }"##,
            r##"const PubsubTopicOpen: Component = { label: "google_pubsub_topic.open", type: "topic", scope: "global", sendersAll: true, deliversTo: [PubsubTopicOpenReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.open" }"##,
            r##"const PubsubTopicOpenReaders: Role = { label: "google_pubsub_topic.open (readers)", needs: 1 }"##,
        ],
        added: &[
            r##"// note: google_cloud_run_v2_service.intake: the state does not show everyone who calls it, so its channel has sendersUnread: google_pubsub_subscription.open_intake pushes to it from a topic outside the state; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_subscription.open_intake: the topic open is not in the state"##,
            r##"// note: google_pubsub_topic.open: no subscription in the state delivers the topic"##,
            r##"// note: serviceAccount:123456789012-compute@developer.gserviceaccount.com: it is read with roles/editor on other-project, which may be its project: Google grants it by default, unless an organization policy (iam.automaticIamGrantsForDefaultServiceAccounts) keeps it from that, and the state does not say; a google_project_iam_binding of roles/editor without it, or an override of its allow, takes it away"##,
            r##"// note: serviceAccount:123456789012-compute@developer.gserviceaccount.com: roles/editor is a legacy basic role: its members also get what BigQuery special group membership gives, which the import does not model"##,
            r##"// note: the Google APIs Service Agent of other-project: Google grants it roles/editor where the project was created before April 2026 or has the Cloud Deployment Manager API enabled, which the state does not say; it is read as holding it"##,
            r##"// note: the Google APIs Service Agent of other-project: its email needs the number of other-project, which no google_project of the state gives, so no grant of the state is read as naming it; it is read with roles/editor"##,
            r##"// note: the Google APIs Service Agent of other-project: roles/editor is a legacy basic role: its members also get what BigQuery special group membership gives, which the import does not model"##,
            r##"// note: the legacy Cloud Build service account of other-project: its email needs the number of other-project, which no google_project of the state gives, so no grant of the state is read as naming it; it is read with roles/cloudbuild.builds.builder, which Google grants it by default"##,
            r##"const CloudRunV2ServiceIntake: CloudRun = { label: "google_cloud_run_v2_service.intake", in: AsiaNortheast1, fulfils: [CloudRunV2ServiceIntakeCallsReaders], runsAs: [Identity123456789012ComputeDeveloper], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.intake" }"##,
            r##"const GcpProjectOtherProject: Account = { label: "other-project" }"##,
            r##"const Identity123456789012ComputeDeveloper: PermissionSet = { label: "serviceAccount:123456789012-compute@developer.gserviceaccount.com", allow: [assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildOtherProject, IdentityCloudservicesOtherProject, ServiceAccountCreatedOtherProject), pass(Identity123456789012ComputeDeveloper, ServiceAccountCreatedOtherProject)] }"##,
            r##"const IdentityCloudbuildOtherProject: PermissionSet = { label: "the legacy Cloud Build service account of other-project", allow: [assume(IdentityCloudbuildOtherProject)], account: GcpProjectOtherProject }"##,
            r##"const IdentityCloudservicesOtherProject: PermissionSet = { label: "the Google APIs Service Agent of other-project", allow: [assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildOtherProject, IdentityCloudservicesOtherProject, ServiceAccountCreatedOtherProject), pass(Identity123456789012ComputeDeveloper, ServiceAccountCreatedOtherProject)], account: GcpProjectOtherProject }"##,
            r##"const PubsubTopicOpen: Component = { label: "google_pubsub_topic.open", type: "topic", scope: "global", sendersAll: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.open" }"##,
            r##"const ServiceAccountCreatedOtherProject: PermissionSet = { label: "a service account created in other-project", allow: [], account: GcpProjectOtherProject, createdBy: [Identity123456789012ComputeDeveloper, IdentityCloudservicesOtherProject] }"##,
        ],
    },
    Rewrite {
        name: "a Cloud Storage subscription",
        edit: |s| {
            set(
                s,
                "google_pubsub_subscription.orders_bq",
                "bigquery_config",
                json!([]),
            );
            set(
                s,
                "google_pubsub_subscription.orders_bq",
                "cloud_storage_config",
                json!([{"avro_config": [], "bucket": "shop-archive", "filename_prefix": null, "max_duration": "300s"}]),
            );
        },
        removed: &[
            r##"// note: google_pubsub_subscription.orders_bq: delivers to the BigQuery table shop-synthetic.analytics.orders, outside the state"##,
        ],
        added: &[
            r##"// note: google_pubsub_subscription.orders_bq: delivers to the bucket shop-archive, outside the state"##,
        ],
    },
    Rewrite {
        name: "a push to a URL outside the state",
        edit: |s| {
            values(s, "google_pubsub_subscription.jobs_worker")["push_config"][0]["push_endpoint"] =
                json!("https://hooks.example.com/jobs")
        },
        removed: &[
            r##"// note: google_cloud_run_v2_service.intake: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloud_run_v2_service.worker: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloudfunctions2_function.notifier: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloudfunctions2_function.partner_sync: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"const CloudRunV2ServiceWorker: CloudRun = { label: "google_cloud_run_v2_service.worker", in: AsiaNortheast1, fulfils: [PubsubTopicJobsReaders, CloudRunV2ServiceWorkerCallsReaders], runsAs: [ServiceAccountWorker], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.worker" }"##,
        ],
        added: &[
            r##"// note: google_cloud_run_v2_service.intake: the state does not show everyone who calls it, so its channel has sendersUnread: google_pubsub_subscription.jobs_worker may push to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloud_run_v2_service.worker: the state does not show everyone who calls it, so its channel has sendersUnread: google_pubsub_subscription.jobs_worker may push to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloudfunctions2_function.notifier: the state does not show everyone who calls it, so its channel has sendersUnread: google_pubsub_subscription.jobs_worker may push to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloudfunctions2_function.partner_sync: the state does not show everyone who calls it, so its channel has sendersUnread: google_pubsub_subscription.jobs_worker may push to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_subscription.jobs_worker: pushes to https://hooks.example.com/jobs, outside the state"##,
            r##"const CloudRunV2ServiceWorker: CloudRun = { label: "google_cloud_run_v2_service.worker", in: AsiaNortheast1, fulfils: [CloudRunV2ServiceWorkerCallsReaders], runsAs: [ServiceAccountWorker], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.worker" }"##,
        ],
    },
    Rewrite {
        name: "a push to a path under a function",
        edit: |s| {
            values(s, "google_pubsub_subscription.open_intake")["push_config"][0]["push_endpoint"] =
                json!("https://notifier-a1b2c3d4e5-an.a.run.app/open")
        },
        removed: &[
            r##"const CloudRunV2ServiceIntake: CloudRun = { label: "google_cloud_run_v2_service.intake", in: AsiaNortheast1, fulfils: [PubsubTopicOpenReaders, CloudRunV2ServiceIntakeCallsReaders], runsAs: [Identity123456789012ComputeDeveloper], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.intake" }"##,
            r##"const Cloudfunctions2FunctionNotifier: CloudFunctions = { label: "google_cloudfunctions2_function.notifier", in: AsiaNortheast1, fulfils: [PubsubTopicOrdersReaders, Cloudfunctions2FunctionNotifierCallsReaders], runsAs: [ServiceAccountNotifier], account: GcpProjectShopSynthetic, terraform: "google_cloudfunctions2_function.notifier" }"##,
        ],
        added: &[
            r##"const CloudRunV2ServiceIntake: CloudRun = { label: "google_cloud_run_v2_service.intake", in: AsiaNortheast1, fulfils: [CloudRunV2ServiceIntakeCallsReaders], runsAs: [Identity123456789012ComputeDeveloper], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.intake" }"##,
            r##"const Cloudfunctions2FunctionNotifier: CloudFunctions = { label: "google_cloudfunctions2_function.notifier", in: AsiaNortheast1, fulfils: [PubsubTopicOpenReaders, PubsubTopicOrdersReaders, Cloudfunctions2FunctionNotifierCallsReaders], runsAs: [ServiceAccountNotifier], account: GcpProjectShopSynthetic, terraform: "google_cloudfunctions2_function.notifier" }"##,
        ],
    },
    Rewrite {
        name: "a push to the URL of a function",
        edit: |s| {
            values(s, "google_pubsub_subscription.open_intake")["push_config"][0]["push_endpoint"] =
                json!("https://asia-northeast1-shop-synthetic.cloudfunctions.net/notifier")
        },
        removed: &[
            r##"const CloudRunV2ServiceIntake: CloudRun = { label: "google_cloud_run_v2_service.intake", in: AsiaNortheast1, fulfils: [PubsubTopicOpenReaders, CloudRunV2ServiceIntakeCallsReaders], runsAs: [Identity123456789012ComputeDeveloper], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.intake" }"##,
            r##"const Cloudfunctions2FunctionNotifier: CloudFunctions = { label: "google_cloudfunctions2_function.notifier", in: AsiaNortheast1, fulfils: [PubsubTopicOrdersReaders, Cloudfunctions2FunctionNotifierCallsReaders], runsAs: [ServiceAccountNotifier], account: GcpProjectShopSynthetic, terraform: "google_cloudfunctions2_function.notifier" }"##,
        ],
        added: &[
            r##"const CloudRunV2ServiceIntake: CloudRun = { label: "google_cloud_run_v2_service.intake", in: AsiaNortheast1, fulfils: [CloudRunV2ServiceIntakeCallsReaders], runsAs: [Identity123456789012ComputeDeveloper], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.intake" }"##,
            r##"const Cloudfunctions2FunctionNotifier: CloudFunctions = { label: "google_cloudfunctions2_function.notifier", in: AsiaNortheast1, fulfils: [PubsubTopicOpenReaders, PubsubTopicOrdersReaders, Cloudfunctions2FunctionNotifierCallsReaders], runsAs: [ServiceAccountNotifier], account: GcpProjectShopSynthetic, terraform: "google_cloudfunctions2_function.notifier" }"##,
        ],
    },
    Rewrite {
        name: "a push to a URL that starts like a service",
        edit: |s| {
            values(s, "google_pubsub_subscription.open_intake")["push_config"][0]["push_endpoint"] =
                json!("https://intake-a1b2c3d4e5-an.a.run.app.example.com")
        },
        removed: &[
            r##"// note: google_cloud_run_v2_service.intake: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloud_run_v2_service.worker: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloudfunctions2_function.notifier: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloudfunctions2_function.partner_sync: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"const CloudRunV2ServiceIntake: CloudRun = { label: "google_cloud_run_v2_service.intake", in: AsiaNortheast1, fulfils: [PubsubTopicOpenReaders, CloudRunV2ServiceIntakeCallsReaders], runsAs: [Identity123456789012ComputeDeveloper], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.intake" }"##,
            r##"const PubsubTopicOpen: Component = { label: "google_pubsub_topic.open", type: "topic", scope: "global", sendersAll: true, deliversTo: [PubsubTopicOpenReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.open" }"##,
            r##"const PubsubTopicOpenReaders: Role = { label: "google_pubsub_topic.open (readers)", needs: 1 }"##,
        ],
        added: &[
            r##"// note: google_cloud_run_v2_service.intake: the state does not show everyone who calls it, so its channel has sendersUnread: google_pubsub_subscription.open_intake may push to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloud_run_v2_service.worker: the state does not show everyone who calls it, so its channel has sendersUnread: google_pubsub_subscription.open_intake may push to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloudfunctions2_function.notifier: the state does not show everyone who calls it, so its channel has sendersUnread: google_pubsub_subscription.open_intake may push to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloudfunctions2_function.partner_sync: the state does not show everyone who calls it, so its channel has sendersUnread: google_pubsub_subscription.open_intake may push to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_pubsub_subscription.open_intake: pushes to https://intake-a1b2c3d4e5-an.a.run.app.example.com, outside the state"##,
            r##"// note: google_pubsub_topic.open: no subscription in the state delivers the topic"##,
            r##"const CloudRunV2ServiceIntake: CloudRun = { label: "google_cloud_run_v2_service.intake", in: AsiaNortheast1, fulfils: [CloudRunV2ServiceIntakeCallsReaders], runsAs: [Identity123456789012ComputeDeveloper], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.intake" }"##,
            r##"const PubsubTopicOpen: Component = { label: "google_pubsub_topic.open", type: "topic", scope: "global", sendersAll: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.open" }"##,
        ],
    },
    Rewrite {
        name: "a dead-letter topic outside the state",
        edit: |s| {
            values(s, "google_pubsub_subscription.jobs_worker")["dead_letter_policy"][0]
                ["dead_letter_topic"] = json!("projects/shop-synthetic/topics/gone")
        },
        removed: &[
            r##"const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], fulfils: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs_dead" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_subscription.jobs_worker: forwards to the dead-letter topic projects/shop-synthetic/topics/gone, outside the state"##,
            r##"const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs_dead" }"##,
        ],
    },
    Rewrite {
        name: "no dead-letter policy",
        edit: |s| {
            set(
                s,
                "google_pubsub_subscription.jobs_worker",
                "dead_letter_policy",
                json!([]),
            )
        },
        removed: &[
            r##"const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], fulfils: [PubsubTopicJobsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs_dead" }"##,
        ],
        added: &[
            r##"const PubsubTopicJobsDead: Component = { label: "google_pubsub_topic.jobs_dead", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.jobs_dead" }"##,
        ],
    },
    Rewrite {
        name: "a subscription to a topic outside the state",
        edit: |s| {
            set(
                s,
                "google_pubsub_subscription.orders_bq",
                "topic",
                json!("projects/other-project/topics/orders"),
            )
        },
        removed: &[
            r##"// note: google_pubsub_subscription.orders_bq: delivers to the BigQuery table shop-synthetic.analytics.orders, outside the state"##,
        ],
        added: &[
            r##"// note: google_pubsub_subscription.orders_bq: the topic projects/other-project/topics/orders is not in the state"##,
        ],
    },
    Rewrite {
        name: "a pull subscription a part may consume by a binding",
        edit: |s| {
            add_resource(
                s,
                "google_pubsub_subscription_iam_binding.audit_readers",
                json!({"condition": [], "etag": "BwYAAAAAAAA=", "id": "projects/shop-synthetic/subscriptions/audit-pull/roles/pubsub.subscriber", "members": ["serviceAccount:shop-worker@shop-synthetic.iam.gserviceaccount.com", "user:ops@example.com"], "project": "shop-synthetic", "role": "roles/pubsub.subscriber", "subscription": "audit-pull"}),
            )
        },
        removed: &[
            r##"// note: google_pubsub_subscription.audit_pull: a pull subscription; a reader that pulls it is not in the state"##,
            r##"// note: google_pubsub_topic.audit: no subscription in the state delivers the topic"##,
            r##"const CloudRunV2ServiceWorker: CloudRun = { label: "google_cloud_run_v2_service.worker", in: AsiaNortheast1, fulfils: [PubsubTopicJobsReaders, CloudRunV2ServiceWorkerCallsReaders], runsAs: [ServiceAccountWorker], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.worker" }"##,
            r##"const IdentityOpsExample: PermissionSet = { label: "user:ops@example.com", allow: [write(PubsubTopicJobs)], trusts: [], account: GcpDomainExampleCom }"##,
            r##"const PubsubTopicAudit: Component = { label: "google_pubsub_topic.audit", type: "topic", scope: "global", senders: [Cloudfunctions2FunctionNotifier, InstanceReports], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.audit" }"##,
        ],
        added: &[
            r##"const CloudRunV2ServiceWorker: CloudRun = { label: "google_cloud_run_v2_service.worker", in: AsiaNortheast1, fulfils: [PubsubTopicAuditReaders, PubsubTopicJobsReaders, CloudRunV2ServiceWorkerCallsReaders], runsAs: [ServiceAccountWorker], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.worker" }"##,
            r##"const IdentityOpsExample: PermissionSet = { label: "user:ops@example.com", allow: [read(PubsubTopicAudit), write(PubsubTopicJobs)], trusts: [], account: GcpDomainExampleCom }"##,
            r##"const PubsubTopicAudit: Component = { label: "google_pubsub_topic.audit", type: "topic", scope: "global", senders: [Cloudfunctions2FunctionNotifier, InstanceReports], sendersUnread: true, deliversTo: [PubsubTopicAuditReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.audit" }"##,
            r##"const PubsubTopicAuditReaders: Role = { label: "google_pubsub_topic.audit (readers)", needs: 1 }"##,
        ],
    },
    Rewrite {
        name: "a pull subscription granted with a role that does not consume",
        edit: |s| {
            set(
                s,
                "google_pubsub_subscription_iam_member.results_reports",
                "role",
                json!("roles/pubsub.viewer"),
            )
        },
        removed: &[
            r##"const InstanceReports: GceInstance = { label: "google_compute_instance.reports", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowPartner, FirewallAllowProxyOnly, FirewallAllowReportsFromApp], fulfils: [BackendServiceReports, RegionBackendServiceAdmin, PubsubTopicResultsReaders], runsAs: [ServiceAccountReports], account: GcpProjectShopSynthetic, terraform: "google_compute_instance.reports" }"##,
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker], sendersUnread: true, deliversTo: [PubsubTopicResultsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
            r##"const PubsubTopicResultsReaders: Role = { label: "google_pubsub_topic.results (readers)", needs: 1 }"##,
            r##"const ServiceAccountReports: PermissionSet = { label: "google_service_account.reports", allow: [read(PubsubTopicResults), write(PubsubTopicAudit)], account: GcpProjectShopSynthetic, terraform: "google_service_account.reports" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_subscription.results_reports: a pull subscription; a reader that pulls it is not in the state"##,
            r##"// note: google_pubsub_topic.results: no subscription in the state delivers the topic"##,
            r##"// note: google_service_account.reports: roles/pubsub.viewer holds no permission of the action table; read as giving nothing"##,
            r##"const InstanceReports: GceInstance = { label: "google_compute_instance.reports", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowPartner, FirewallAllowProxyOnly, FirewallAllowReportsFromApp], fulfils: [BackendServiceReports, RegionBackendServiceAdmin], runsAs: [ServiceAccountReports], account: GcpProjectShopSynthetic, terraform: "google_compute_instance.reports" }"##,
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
            r##"const ServiceAccountReports: PermissionSet = { label: "google_service_account.reports", allow: [write(PubsubTopicAudit)], account: GcpProjectShopSynthetic, terraform: "google_service_account.reports" }"##,
        ],
    },
    Rewrite {
        name: "a pull subscription granted with a role that publishes only",
        edit: |s| {
            set(
                s,
                "google_pubsub_subscription_iam_member.results_reports",
                "role",
                json!("roles/pubsub.publisher"),
            )
        },
        removed: &[
            r##"const InstanceReports: GceInstance = { label: "google_compute_instance.reports", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowPartner, FirewallAllowProxyOnly, FirewallAllowReportsFromApp], fulfils: [BackendServiceReports, RegionBackendServiceAdmin, PubsubTopicResultsReaders], runsAs: [ServiceAccountReports], account: GcpProjectShopSynthetic, terraform: "google_compute_instance.reports" }"##,
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker], sendersUnread: true, deliversTo: [PubsubTopicResultsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
            r##"const PubsubTopicResultsReaders: Role = { label: "google_pubsub_topic.results (readers)", needs: 1 }"##,
            r##"const ServiceAccountReports: PermissionSet = { label: "google_service_account.reports", allow: [read(PubsubTopicResults), write(PubsubTopicAudit)], account: GcpProjectShopSynthetic, terraform: "google_service_account.reports" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_subscription.results_reports: a pull subscription; a reader that pulls it is not in the state"##,
            r##"// note: google_pubsub_topic.results: no subscription in the state delivers the topic"##,
            r##"const InstanceReports: GceInstance = { label: "google_compute_instance.reports", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowPartner, FirewallAllowProxyOnly, FirewallAllowReportsFromApp], fulfils: [BackendServiceReports, RegionBackendServiceAdmin], runsAs: [ServiceAccountReports], account: GcpProjectShopSynthetic, terraform: "google_compute_instance.reports" }"##,
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
            r##"const ServiceAccountReports: PermissionSet = { label: "google_service_account.reports", allow: [write(PubsubTopicAudit)], account: GcpProjectShopSynthetic, terraform: "google_service_account.reports" }"##,
        ],
    },
    Rewrite {
        name: "a pull subscription granted in full name",
        edit: |s| {
            set(
                s,
                "google_pubsub_subscription_iam_member.results_reports",
                "subscription",
                json!("projects/shop-synthetic/subscriptions/results-reports"),
            )
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "the project grant of consume removed",
        edit: |s| remove_resource(s, "google_project_iam_member.worker_subscriber"),
        removed: &[
            r##"const ServiceAccountWorker: PermissionSet = { label: "google_service_account.worker", allow: [read(PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults), write(PubsubTopicResults), delete(PubsubTopicResults)], account: GcpProjectShopSynthetic, terraform: "google_service_account.worker" }"##,
        ],
        added: &[
            r##"const ServiceAccountWorker: PermissionSet = { label: "google_service_account.worker", allow: [read(PubsubTopicResults), write(PubsubTopicResults), delete(PubsubTopicResults)], account: GcpProjectShopSynthetic, terraform: "google_service_account.worker" }"##,
        ],
    },
    Rewrite {
        name: "a trigger on a topic outside the state",
        edit: |s| {
            values(s, "google_cloudfunctions2_function.partner_sync")["event_trigger"][0]
                ["pubsub_topic"] = json!("projects/shop-synthetic/topics/gone")
        },
        removed: &[
            r##"// note: google_cloudfunctions2_function.partner_sync: the state does not show everyone who calls it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"const Cloudfunctions2FunctionPartnerSync: CloudFunctions = { label: "google_cloudfunctions2_function.partner_sync", in: AsiaNortheast1, fulfils: [PubsubTopicPartnerInReaders, Cloudfunctions2FunctionPartnerSyncCallsReaders], runsAs: [Identity123456789012ComputeDeveloper], account: GcpProjectShopSynthetic, terraform: "google_cloudfunctions2_function.partner_sync" }"##,
            r##"const PubsubTopicPartnerIn: Component = { label: "google_pubsub_topic.partner_in", type: "topic", scope: "global", senders: [PrincipalSyncPartnerProject], sendersUnread: true, deliversTo: [PubsubTopicPartnerInReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.partner_in" }"##,
            r##"const PubsubTopicPartnerInReaders: Role = { label: "google_pubsub_topic.partner_in (readers)", needs: 1 }"##,
        ],
        added: &[
            r##"// note: google_cloudfunctions2_function.partner_sync: the state does not show everyone who calls it, so its channel has sendersUnread: its event_trigger calls it for google.cloud.pubsub.topic.v1.messagePublished; shop-ci@shop-synthetic.iam.gserviceaccount.com may call it, and no part of the state is proved to run as it"##,
            r##"// note: google_cloudfunctions2_function.partner_sync: triggered by projects/shop-synthetic/topics/gone, outside the state"##,
            r##"// note: google_pubsub_topic.partner_in: no subscription in the state delivers the topic"##,
            r##"const Cloudfunctions2FunctionPartnerSync: CloudFunctions = { label: "google_cloudfunctions2_function.partner_sync", in: AsiaNortheast1, fulfils: [Cloudfunctions2FunctionPartnerSyncCallsReaders], runsAs: [Identity123456789012ComputeDeveloper], account: GcpProjectShopSynthetic, terraform: "google_cloudfunctions2_function.partner_sync" }"##,
            r##"const PubsubTopicPartnerIn: Component = { label: "google_pubsub_topic.partner_in", type: "topic", scope: "global", senders: [PrincipalSyncPartnerProject], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.partner_in" }"##,
        ],
    },
    Rewrite {
        name: "a trigger on a short topic name",
        edit: |s| {
            values(s, "google_cloudfunctions2_function.partner_sync")["event_trigger"][0]
                ["pubsub_topic"] = json!("partner-in")
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "a service in another region",
        edit: |s| {
            set(
                s,
                "google_cloud_run_v2_service.worker",
                "location",
                json!("us-central1"),
            )
        },
        removed: &[
            r##"const CloudRunV2ServiceWorker: CloudRun = { label: "google_cloud_run_v2_service.worker", in: AsiaNortheast1, fulfils: [PubsubTopicJobsReaders, CloudRunV2ServiceWorkerCallsReaders], runsAs: [ServiceAccountWorker], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.worker" }"##,
            r##"const CloudRunV2ServiceWorkerCalls: Component = { label: "google_cloud_run_v2_service.worker (calls)", type: "call", in: AsiaNortheast1, senders: [], sendersUnread: true, deliversTo: [CloudRunV2ServiceWorkerCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
        ],
        added: &[
            r##"const CloudRunV2ServiceWorker: CloudRun = { label: "google_cloud_run_v2_service.worker", in: UsCentral1, fulfils: [PubsubTopicJobsReaders, CloudRunV2ServiceWorkerCallsReaders], runsAs: [ServiceAccountWorker], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.worker" }"##,
            r##"const CloudRunV2ServiceWorkerCalls: Component = { label: "google_cloud_run_v2_service.worker (calls)", type: "call", in: UsCentral1, senders: [], sendersUnread: true, deliversTo: [CloudRunV2ServiceWorkerCallsReaders], account: GcpProjectShopSynthetic, shareable: true }"##,
            r##"const UsCentral1: Region = { label: "us-central1" }"##,
        ],
    },
    Rewrite {
        name: "a service only internal traffic reaches",
        edit: |s| {
            set(
                s,
                "google_cloud_run_v2_service.intake",
                "ingress",
                json!("INGRESS_TRAFFIC_INTERNAL_AND_CLOUD_LOAD_BALANCING"),
            )
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "a function every call reaches",
        edit: |s| {
            values(s, "google_cloudfunctions2_function.partner_sync")["service_config"][0]
                ["ingress_settings"] = json!("ALLOW_ALL")
        },
        removed: &[],
        added: &[],
    },
    Rewrite {
        name: "an instance with no service account",
        edit: |s| {
            set(
                s,
                "google_compute_instance.reports",
                "service_account",
                json!([]),
            )
        },
        removed: &[
            r##"// note: google_pubsub_topic.audit: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_member.audit_sink lets serviceAccount:p123456789012-111111@gcp-sa-logging.iam.gserviceaccount.com publish to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-notifier@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; shop-reports@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_partner, google_compute_firewall.allow_proxy_only, google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor"##,
            r##"const InstanceReports: GceInstance = { label: "google_compute_instance.reports", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion, FirewallAllowPartner, FirewallAllowProxyOnly, FirewallAllowReportsFromApp], fulfils: [BackendServiceReports, RegionBackendServiceAdmin, PubsubTopicResultsReaders], runsAs: [ServiceAccountReports], account: GcpProjectShopSynthetic, terraform: "google_compute_instance.reports" }"##,
            r##"const PubsubTopicAudit: Component = { label: "google_pubsub_topic.audit", type: "topic", scope: "global", senders: [Cloudfunctions2FunctionNotifier, InstanceReports], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.audit" }"##,
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker], sendersUnread: true, deliversTo: [PubsubTopicResultsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
            r##"const PubsubTopicResultsReaders: Role = { label: "google_pubsub_topic.results (readers)", needs: 1 }"##,
        ],
        added: &[
            r##"// note: google_pubsub_subscription.results_reports: a pull subscription; a reader that pulls it is not in the state"##,
            r##"// note: google_pubsub_topic.audit: the state does not show everyone who publishes to it, so its channel has sendersUnread: google_pubsub_topic_iam_member.audit_sink lets serviceAccount:p123456789012-111111@gcp-sa-logging.iam.gserviceaccount.com publish to it; shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-notifier@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor; shop-reports@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-reports@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_compute_firewall.allow_partner, google_compute_firewall.allow_proxy_only, google_compute_firewall.allow_reports_from_app, google_project_iam_binding.ci_editor"##,
            r##"// note: google_pubsub_topic.results: no subscription in the state delivers the topic"##,
            r##"const InstanceReports: GceInstance = { label: "google_compute_instance.reports", in: AsiaNortheast1A, attaches: [SubnetworkApp], guardedBy: [FirewallAllowFromBastion], fulfils: [BackendServiceReports, RegionBackendServiceAdmin], account: GcpProjectShopSynthetic, terraform: "google_compute_instance.reports" }"##,
            r##"const PubsubTopicAudit: Component = { label: "google_pubsub_topic.audit", type: "topic", scope: "global", senders: [Cloudfunctions2FunctionNotifier], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.audit" }"##,
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker], sendersUnread: true, deliversTo: [], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
        ],
    },
    Rewrite {
        name: "a service as another account",
        edit: |s| {
            values(s, "google_cloud_run_v2_service.worker")["template"][0]["service_account"] =
                json!("serviceAccount:shop-pusher@shop-synthetic.iam.gserviceaccount.com")
        },
        removed: &[
            r##"// note: google_pubsub_topic.results: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-worker@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor"##,
            r##"const CloudRunV2ServiceWorker: CloudRun = { label: "google_cloud_run_v2_service.worker", in: AsiaNortheast1, fulfils: [PubsubTopicJobsReaders, CloudRunV2ServiceWorkerCallsReaders], runsAs: [ServiceAccountWorker], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.worker" }"##,
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [CloudRunV2ServiceWorker], sendersUnread: true, deliversTo: [PubsubTopicResultsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
            r##"const ServiceAccountCi: PermissionSet = { label: "google_service_account.ci", allow: [read(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), write(CloudRunV2ServiceIntake, CloudRunV2ServiceIntakeCalls, CloudRunV2ServiceWorker, CloudRunV2ServiceWorkerCalls, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionNotifierCalls, Cloudfunctions2FunctionPartnerSync, Cloudfunctions2FunctionPartnerSyncCalls, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), delete(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildShopSynthetic, IdentityCloudservicesShopSynthetic, IdentityComputeShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker), pass(Identity123456789012ComputeDeveloper, IdentityComputeShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker)], account: GcpProjectShopSynthetic, terraform: "google_service_account.ci" }"##,
        ],
        added: &[
            r##"// note: google_pubsub_topic.results: the state does not show everyone who publishes to it, so its channel has sendersUnread: shop-ci@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-worker@shop-synthetic.iam.gserviceaccount.com may publish to it, and no part of the state is proved to run as it; shop-worker@shop-synthetic.iam.gserviceaccount.com may publish to it, and somebody else may act as it by google_project_iam_binding.ci_editor"##,
            r##"const CloudRunV2ServiceWorker: CloudRun = { label: "google_cloud_run_v2_service.worker", in: AsiaNortheast1, fulfils: [PubsubTopicJobsReaders, CloudRunV2ServiceWorkerCallsReaders], runsAs: [IdentityServiceAccountShopPusherShopSynthetic], account: GcpProjectShopSynthetic, terraform: "google_cloud_run_v2_service.worker" }"##,
            r##"const IdentityServiceAccountShopPusherShopSynthetic: PermissionSet = { label: "serviceAccount:serviceAccount:shop-pusher@shop-synthetic.iam.gserviceaccount.com", allow: [], account: GcpProjectShopSynthetic }"##,
            r##"const PubsubTopicResults: Component = { label: "google_pubsub_topic.results", type: "topic", scope: "global", senders: [], sendersUnread: true, deliversTo: [PubsubTopicResultsReaders], account: GcpProjectShopSynthetic, shareable: true, terraform: "google_pubsub_topic.results" }"##,
            r##"const ServiceAccountCi: PermissionSet = { label: "google_service_account.ci", allow: [read(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), write(CloudRunV2ServiceIntake, CloudRunV2ServiceIntakeCalls, CloudRunV2ServiceWorker, CloudRunV2ServiceWorkerCalls, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionNotifierCalls, Cloudfunctions2FunctionPartnerSync, Cloudfunctions2FunctionPartnerSyncCalls, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), delete(CloudRunV2ServiceIntake, CloudRunV2ServiceWorker, Cloudfunctions2FunctionNotifier, Cloudfunctions2FunctionPartnerSync, InstanceAppA, InstanceAppB, InstanceBastion, InstanceMetrics, InstanceReports, PubsubTopicAudit, PubsubTopicJobs, PubsubTopicJobsDead, PubsubTopicOpen, PubsubTopicOrders, PubsubTopicOrphan, PubsubTopicPartnerIn, PubsubTopicResults, RegionInstanceGroupManagerBatch, SqlDatabaseInstanceCache, SqlDatabaseInstanceOrders), assume(Identity123456789012ComputeDeveloper, IdentityCloudbuildShopSynthetic, IdentityCloudservicesShopSynthetic, IdentityComputeShopSynthetic, IdentityServiceAccountShopPusherShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker), pass(Identity123456789012ComputeDeveloper, IdentityComputeShopSynthetic, IdentityServiceAccountShopPusherShopSynthetic, ServiceAccountApp, ServiceAccountCi, ServiceAccountCreatedShopSynthetic, ServiceAccountNotifier, ServiceAccountPusher, ServiceAccountReports, ServiceAccountWorker)], account: GcpProjectShopSynthetic, terraform: "google_service_account.ci" }"##,
        ],
    },
];

#[test]
fn every_rewrite_changes_the_output_as_the_prototype_does() {
    let base = import_of(&pgsecure_state());
    let mut changed = 0;
    for r in REWRITES {
        let mut state = pgsecure_state();
        (r.edit)(&mut state);
        assert_ne!(
            state,
            pgsecure_state(),
            "{}: the rewrite changes nothing",
            r.name
        );
        let (removed, added) = changes(&base, &import_of(&state));
        let sorted = |lines: &[&str]| {
            let mut v: Vec<String> = lines.iter().map(|l| l.to_string()).collect();
            v.sort();
            v
        };
        assert_eq!(removed, sorted(r.removed), "{}: removed", r.name);
        assert_eq!(added, sorted(r.added), "{}: added", r.name);
        changed += usize::from(!r.removed.is_empty() || !r.added.is_empty());
    }
    // Some rewrites are meant to leave the output as it is.
    assert!(changed >= 35 && changed < REWRITES.len(), "{changed}");
}

#[test]
fn the_rewrites_that_change_nothing_are_the_readings_the_design_chose() {
    // Each of these is a choice of docs/compromise.md, S3c: a part to take over adds nothing to a
    // topic anyone may publish to; a grant of another project does not apply; an account of the
    // platform is a trace on a topic that has one already, which its note names; a name is the same short or in full; a grant on the
    // project does not make a puller. They may change what a permission set holds (P45), and
    // nothing else, and the note on a role that holds no permission of the action table (P46).
    for name in [
        "a member outside the state of a topic anyone may publish to",
        "an account of another project on a topic anyone may publish to",
        "a project grant in another project",
        "a log sink writer on another topic",
        "a service agent of Pub/Sub on a topic",
        "a topic named in full",
        "a topic named short",
        "a short topic name in another project",
        "a pull subscription granted in full name",
        "the project grant of consume removed",
        "a trigger on a short topic name",
    ] {
        let r = REWRITES.iter().find(|r| r.name == name).unwrap();
        // A grant in another project may write a set created there and that project's
        // `Account` (P47), the agents of that project and the notes of the sets (P48), and no
        // component.
        let set = |l: &&str| {
            l.contains(": PermissionSet = {")
                || l.contains(": Account = {")
                || l.ends_with("no permission of the action table; read as giving nothing")
                || l.contains("is a legacy basic role")
                || l.contains("its email needs the number of")
                // By default: the agent, and the default account (docs/compute-roles.md, P51c).
                || l.contains("Google grants it ")
                || l.contains("so its channel has sendersUnread: ")
                || l.contains("the state shows nothing of Compute Engine in")
        };
        assert!(
            r.removed.iter().all(set) && r.added.iter().all(set),
            "{name}"
        );
    }
}

// ---- the drift table of docs/compromise.md --------------------------------------------------------

type Edit = fn(&mut Value);

/// The rows of S3c drift check: the edit, and the finding's code and declaration.
const ROWS: [(&str, Edit, &str, &str); 7] = [
    (
        "orders_app removed",
        |s| remove_resource(s, "google_pubsub_topic_iam_member.orders_app"),
        "DriftMismatch",
        "PubsubTopicOrders",
    ),
    (
        "worker runs as shop-pusher",
        |s| {
            values(s, "google_cloud_run_v2_service.worker")["template"][0]["service_account"] =
                json!("shop-pusher@shop-synthetic.iam.gserviceaccount.com")
        },
        "DriftMismatch",
        "PubsubTopicResults",
    ),
    (
        "open_all removed",
        |s| remove_resource(s, "google_pubsub_topic_iam_member.open_all"),
        "DriftMismatch",
        "PubsubTopicOpen",
    ),
    (
        "jobs_worker removed",
        |s| remove_resource(s, "google_pubsub_subscription.jobs_worker"),
        "DriftMismatch",
        "PubsubTopicJobs",
    ),
    (
        "results_reports grant removed",
        |s| remove_resource(s, "google_pubsub_subscription_iam_member.results_reports"),
        "DriftMismatch",
        "PubsubTopicResults",
    ),
    (
        "notifier's event_trigger emptied",
        |s| {
            set(
                s,
                "google_cloudfunctions2_function.notifier",
                "event_trigger",
                json!([]),
            )
        },
        "DriftMismatch",
        "PubsubTopicOrders",
    ),
    (
        "worker removed",
        |s| remove_resource(s, "google_cloud_run_v2_service.worker"),
        "DriftMissing",
        "CloudRunV2ServiceWorker",
    ),
];

/// Rows of our own: a service is compared on its region, a principal by its label, and an
/// instance that no longer pulls changes the readers only.
const MORE_ROWS: [(&str, Edit, &str, &str); 4] = [
    (
        "worker in another region",
        |s| {
            set(
                s,
                "google_cloud_run_v2_service.worker",
                "location",
                json!("us-central1"),
            )
        },
        "DriftMismatch",
        "CloudRunV2ServiceWorker",
    ),
    (
        "jobs without the person",
        |s| {
            values(s, "google_pubsub_topic_iam_binding.jobs_publishers")["members"] =
                json!(["serviceAccount:shop-app@shop-synthetic.iam.gserviceaccount.com"])
        },
        "DriftMismatch",
        "PubsubTopicJobs",
    ),
    (
        "partner_sync removed",
        |s| remove_resource(s, "google_cloudfunctions2_function.partner_sync"),
        "DriftMissing",
        "Cloudfunctions2FunctionPartnerSync",
    ),
    (
        "reports removed",
        |s| remove_resource(s, "google_compute_instance.reports"),
        "DriftMissing",
        "InstanceReports",
    ),
];

#[test]
fn every_row_of_the_drift_table_gives_one_finding() {
    let (_dir, path) = model_with(true);
    for (row, edit, code, name) in ROWS.iter().chain(&MORE_ROWS) {
        let mut state = pgsecure_state();
        edit(&mut state);
        let run = drift_with(&path, &state);
        let found = coded(&run);
        assert_eq!(found.len(), 1, "{row}\n{}", run.stdout);
        assert_eq!(found[0].0, *code, "{row}: {}", found[0].1);
        assert!(
            found[0].1.starts_with(&format!("`{name}`")),
            "{row}: {}",
            found[0].1
        );
    }
}

#[test]
fn the_messages_name_what_differs() {
    let (_dir, path) = model_with(true);
    let found = |row: usize| {
        let mut state = pgsecure_state();
        (ROWS[row].1)(&mut state);
        coded(&drift_with(&path, &state)).remove(0).1
    };
    let ends = [
        (0, "senders: model [`google_compute_instance.app[\"a\"]`, `google_compute_instance.app[\"b\"]`], state []"),
        (1, "senders: model [`google_cloud_run_v2_service.worker`], state []"),
        (2, "sendersAll: model true, state false; sendersUnread: model false, state true"),
        (3, "deliversTo: model [`google_cloud_run_v2_service.worker`, `google_pubsub_topic.jobs_dead`], state []"),
        (4, "deliversTo: model [`google_compute_instance.reports`], state []"),
        (5, "deliversTo: model [`google_cloudfunctions2_function.notifier`], state []"),
    ];
    for (row, end) in ends {
        assert!(found(row).ends_with(end), "{}", found(row));
    }
    // A principal is compared by its label.
    let mut state = pgsecure_state();
    (MORE_ROWS[1].1)(&mut state);
    let message = coded(&drift_with(&path, &state)).remove(0).1;
    assert!(
        message.ends_with("senders: model [`google_compute_instance.app[\"a\"]`, `google_compute_instance.app[\"b\"]`, `user:ops@example.com`], state [`google_compute_instance.app[\"a\"]`, `google_compute_instance.app[\"b\"]`]"),
        "{message}"
    );
}

#[test]
fn without_resists_compromise_only_a_removed_resource_is_found() {
    let (_dir, path) = model_with(false);
    for (row, edit, code, _) in ROWS.iter().chain(&MORE_ROWS) {
        let mut state = pgsecure_state();
        edit(&mut state);
        let found = coded(&drift_with(&path, &state));
        if *code == "DriftMissing" || *row == "worker in another region" {
            assert_eq!(found.len(), 1, "{row}: {found:?}");
            assert_eq!(found[0].0, *code, "{row}");
        } else {
            assert!(found.is_empty(), "{row}: {found:?}");
        }
    }
}

#[test]
fn a_reader_written_by_hand_is_compared_by_its_address() {
    // The readers of `results` as a role of the model's own with the instance a member: the same
    // readers. The roles of the readers carry no address and are not compared themselves.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("MODEL"), "").unwrap();
    std::fs::copy(
        repo_root()
            .join("samples")
            .join(SAMPLE)
            .join("intent.infra"),
        dir.path().join("intent.infra"),
    )
    .unwrap();
    let model = dir.path().display().to_string();
    let renamed = generated().replace("PubsubTopicResultsReaders", "ReportsReaders");
    std::fs::write(dir.path().join("generated.infra"), &renamed).unwrap();
    let run = drift_with(&model, &pgsecure_state());
    assert!(coded(&run).is_empty(), "{}", run.stdout);
    // With another instance in its place, the readers differ.
    let without = renamed
        .replace(
            "RegionBackendServiceAdmin, ReportsReaders]",
            "RegionBackendServiceAdmin]",
        )
        .replace(
            "guardedBy: [NetworkOpsImpliedDeny], account",
            "guardedBy: [NetworkOpsImpliedDeny], fulfils: [ReportsReaders], account",
        );
    assert_ne!(without, renamed);
    std::fs::write(dir.path().join("generated.infra"), without).unwrap();
    let found = coded(&drift_with(&model, &pgsecure_state()));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0]
            .1
            .ends_with("deliversTo: model [`google_compute_instance.metrics`], state [`google_compute_instance.reports`]"),
        "{found:?}"
    );
}
