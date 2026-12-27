//! A grant on a Cloud Run service or job, a function or an instance is on the one of its project and its
//! location (docs/iam-import.md, Names and accounts): several projects of a state use one name.

mod common;
use common::unmarked::unmarked;
use common::*;
use serde_json::{json, Value};

const ATK: &str = "serviceAccount:atk@shop-prod.iam.gserviceaccount.com";

/// The types a grant may be on: the type, the attribute of the grant that names one, the collection and
/// the attribute of its place, an admin role, and the start of the name of its declaration.
const KINDS: [[&str; 6]; 4] = [
    [
        "google_cloud_run_v2_job",
        "name",
        "locations/asia-northeast1/jobs",
        "location",
        "roles/run.admin",
        "CloudRunV2Job",
    ],
    [
        "google_cloud_run_v2_service",
        "name",
        "locations/asia-northeast1/services",
        "location",
        "roles/run.admin",
        "CloudRunV2Service",
    ],
    [
        "google_cloudfunctions2_function",
        "cloud_function",
        "locations/asia-northeast1/functions",
        "location",
        "roles/cloudfunctions.admin",
        "Cloudfunctions2Function",
    ],
    [
        "google_compute_instance",
        "instance_name",
        "zones/asia-northeast1-a/instances",
        "zone",
        "roles/compute.instanceAdmin.v1",
        "Instance",
    ],
];

fn res(address: String, values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name,
           "schema_version": 0, "values": values})
}

fn place(kind: &[&str; 6]) -> String {
    kind[2].split('/').nth(1).unwrap().to_string()
}

/// `api` of `project`, at the address `label`.
fn api(kind: &[&str; 6], label: &str, project: &str) -> Value {
    let id = format!("projects/{project}/{}/api", kind[2]);
    let mut r = json!({"id": id, "name": "api", "project": project});
    r[kind[3]] = json!(place(kind));
    res(format!("{}.{label}", kind[0]), r)
}

/// A grant of the admin role to the attacker on `name`.
fn grant(kind: &[&str; 6], name: &str, project: Option<&str>) -> Value {
    let mut r = json!({"id": "g", "role": kind[4], "member": ATK, "condition": []});
    r[kind[1]] = json!(name);
    if let Some(p) = project {
        r["project"] = json!(p);
        r[kind[3]] = json!(place(kind));
    }
    res(format!("{}_iam_member.g", kind[0]), r)
}

/// The import of a state with the attacker's account.
fn import(resources: &[Value]) -> String {
    let id = "projects/shop-prod/serviceAccounts/atk@shop-prod.iam.gserviceaccount.com";
    let atk = json!({"id": id, "name": id, "account_id": "atk", "project": "shop-prod",
                     "email": "atk@shop-prod.iam.gserviceaccount.com"});
    let mut all = vec![res("google_service_account.atk".into(), atk)];
    all.extend_from_slice(resources);
    let state = json!({"format_version": "1.0", "terraform_version": "1.9.0",
                       "values": {"root_module": {"resources": all}}});
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    std::fs::write(&path, state.to_string()).unwrap();
    let run = infracle(&["import", "terraform", &path.display().to_string()]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    unmarked(&path.display().to_string(), &run.stdout)
}

/// Whether the attacker may delete the thing at each of `labels`.
fn deletes(out: &str, kind: &[&str; 6], labels: &[&str]) -> Vec<bool> {
    let atk = out
        .lines()
        .find(|l| l.starts_with("const ServiceAccountAtk:"));
    let atk = atk.unwrap_or_else(|| panic!("{out}"));
    let after = atk.split_once("delete(").map_or("", |x| x.1);
    let targets: Vec<&str> = after.split(')').next().unwrap().split(", ").collect();
    let of = labels.iter();
    of.map(|l| targets.contains(&format!("{}{l}", kind[5]).as_str()))
        .collect()
}

#[test]
fn a_grant_is_on_the_one_of_its_project() {
    for kind in &KINDS {
        let full = format!("projects/shop-dev/{}/api", kind[2]);
        for name in ["api", &full] {
            for order in [["shop-prod", "shop-dev"], ["shop-dev", "shop-prod"]] {
                let [a, b] = order;
                let out = import(&[
                    api(kind, "a", a),
                    api(kind, "b", b),
                    grant(kind, name, Some("shop-dev")),
                ]);
                let want = [a == "shop-dev", b == "shop-dev"];
                assert_eq!(deletes(&out, kind, &["A", "B"]), want, "{name}\n{out}");
                assert!(!out.contains("does not settle"), "{out}");
            }
        }
    }
}

#[test]
fn a_grant_is_on_the_one_of_its_location() {
    for kind in &KINDS {
        let mut far = api(kind, "far", "shop-dev");
        let there = place(kind).replace("asia-northeast1", "us-central1");
        let id = far["values"]["id"].as_str().unwrap().to_string();
        far["values"]["id"] = json!(id.replace(&place(kind), &there));
        far["values"][kind[3]] = json!(there);
        let near = api(kind, "near", "shop-dev");
        let out = import(&[far, near, grant(kind, "api", Some("shop-dev"))]);
        assert_eq!(
            deletes(&out, kind, &["Far", "Near"]),
            [false, true],
            "{out}"
        );
    }
}

#[test]
fn a_grant_that_names_no_project_is_read_on_each_with_a_note() {
    for kind in &KINDS {
        let out = import(&[
            api(kind, "a", "shop-prod"),
            api(kind, "b", "shop-dev"),
            grant(kind, "api", None),
        ]);
        assert_eq!(deletes(&out, kind, &["A", "B"]), [true, true], "{out}");
        let note = format!(
            "{t}_iam_member.g: api may be {t}.a, {t}.b, which the state does not settle; read as on each",
            t = kind[0]
        );
        assert!(out.contains(&note), "{out}");
    }
}

#[test]
fn a_grant_on_one_the_state_lacks_is_on_none_and_a_note_says_so() {
    for kind in &KINDS {
        let out = import(&[
            api(kind, "a", "shop-prod"),
            grant(kind, "api", Some("shop-dev")),
        ]);
        assert_eq!(deletes(&out, kind, &["A"]), [false], "{out}");
        let note = format!("{}_iam_member.g: the ", kind[0]);
        assert!(out.contains(&note), "{out}");
        assert!(
            out.contains("api is not in the state; the grant is not read"),
            "{out}"
        );
    }
}
