//! Google Secret Manager and Cloud KMS as the import reads them (docs/data-policies.md, Decisions 7,
//! 9 and 12), through the binary. Each rule that could leave a reader out stands beside the case that
//! must still reach the secret, the key or what they hold.

mod common;
use common::*;
use serde_json::{json, Value};

const P: &str = "shop-prod";
const NUMBER: &str = "123456789012";
const KEY: &str = "projects/shop-prod/locations/asia-northeast1/keyRings/r/cryptoKeys/k";
const RING: &str = "projects/shop-prod/locations/asia-northeast1/keyRings/r";
const SECRET: &str = "SecretManagerSecretDb";
const K: &str = "KmsCryptoKeyK";
const ATK: &str = "ServiceAccountAtk";
const ACCESSOR: &str = "roles/secretmanager.secretAccessor";
const DECRYPTER: &str = "roles/cloudkms.cryptoKeyDecrypter";

fn res(address: &str, mut values: Value) -> Value {
    let data = address.strip_prefix("data.");
    let (tf_type, name) = data.unwrap_or(address).split_once('.').unwrap();
    if values.get("id").is_none() {
        values["id"] = json!(name);
    }
    let mode = if data.is_some() { "data" } else { "managed" };
    json!({"address": address, "mode": mode, "type": tf_type, "name": name,
           "schema_version": 0, "values": values})
}

fn over(mut base: Value, more: Value) -> Value {
    for (k, v) in more.as_object().unwrap() {
        base[k] = v.clone();
    }
    base
}

fn state(resources: &[Value]) -> Value {
    json!({"format_version": "1.0", "terraform_version": "1.9.0",
           "values": {"root_module": {"resources": resources}}})
}

fn state_file(state: &Value) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    std::fs::write(&path, state.to_string()).unwrap();
    let path = path.display().to_string();
    (dir, path)
}

fn import(resources: &[Value]) -> String {
    let (_dir, path) = state_file(&state(resources));
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    let (_dir, model) = fixture(&run.stdout);
    let check = infracle(&["check", &model]);
    assert_eq!(check.code, 0, "{}{}", check.stdout, check.stderr);
    run.stdout
}

fn email(name: &str) -> String {
    format!("{name}@{P}.iam.gserviceaccount.com")
}

fn member(name: &str) -> String {
    format!("serviceAccount:{}", email(name))
}

fn sa(name: &str) -> Value {
    let id = format!("projects/{P}/serviceAccounts/{}", email(name));
    res(
        &format!("google_service_account.{name}"),
        json!({"id": id, "name": id, "account_id": name, "email": email(name), "project": P}),
    )
}

/// A grant of `role` to the attacker, by the attributes `on` of a type `<of>_iam_member`.
fn grant(of: &str, name: &str, role: &str, on: Value) -> Value {
    let base = json!({"role": role, "member": member("atk"), "condition": []});
    res(&format!("google_{of}_iam_member.{name}"), over(base, on))
}

fn on_project(role: &str) -> Value {
    grant("project", "atk", role, json!({"project": P}))
}

fn on_secret(role: &str) -> Value {
    let on = json!({"project": P, "secret_id": "db"});
    grant("secret_manager_secret", "atk", role, on)
}

fn secret_with(more: Value) -> Value {
    let base = json!({"id": "projects/shop-prod/secrets/db", "secret_id": "db", "project": P,
        "name": format!("projects/{NUMBER}/secrets/db"),
        "replication": [{"auto": [{"customer_managed_encryption": []}], "user_managed": []}]});
    res("google_secret_manager_secret.db", over(base, more))
}

fn secret() -> Value {
    secret_with(json!({}))
}

fn key_with(more: Value) -> Value {
    let base = json!({"id": KEY, "name": "k", "key_ring": RING, "purpose": "ENCRYPT_DECRYPT"});
    res("google_kms_crypto_key.k", over(base, more))
}

fn key() -> Value {
    key_with(json!({}))
}

fn number(id: &str, number: &str) -> Value {
    res(
        &format!("google_project.{}", id.replace('-', "_")),
        json!({"id": format!("projects/{id}"), "project_id": id, "number": number}),
    )
}

/// The attacker and these resources.
fn with(more: Vec<Value>) -> String {
    let mut all = vec![sa("atk")];
    all.extend(more);
    import(&all)
}

fn custom(name: &str, permissions: &[&str]) -> (Value, String) {
    let id = format!("projects/{P}/roles/{name}");
    let role = res(
        &format!("google_project_iam_custom_role.{name}"),
        json!({"id": id, "name": id, "role_id": name, "project": P, "stage": "GA",
               "deleted": false, "permissions": permissions}),
    );
    (role, id)
}

/// What the attacker reaches with one permission on the project.
fn by(permission: &str, more: Vec<Value>) -> String {
    let (role, id) = custom("one", &[permission]);
    let mut all = vec![role, on_project(&id)];
    all.extend(more);
    with(all)
}

fn decl<'t>(out: &'t str, name: &str) -> &'t str {
    out.lines()
        .find(|l| l.starts_with(&format!("const {name}: ")))
        .unwrap_or_else(|| panic!("no {name} in\n{out}"))
}

fn field(out: &str, name: &str, field: &str) -> Option<String> {
    let line = decl(out, name);
    let at = line.find(&format!(", {field}: ["))? + field.len() + 4;
    let end = line[at..].find(']').unwrap() + at + 1;
    Some(line[at..end].to_string())
}

fn noted(out: &str, part: &str) -> bool {
    out.lines()
        .any(|l| l.starts_with("// note: ") && l.contains(part))
}

fn note(out: &str, part: &str) {
    assert!(noted(out, part), "no note {part:?} in\n{out}");
}

/// Whether the check, added to the generated file, is unmet.
fn reaches(out: &str, set: &str, deed: &str, target: &str) -> bool {
    let check = format!("cannot({set}, \"{deed}\", {target})");
    let (_dir, path) = fixture(&format!("{out}\n{check}\n"));
    let run = infracle(&["verify", &path]);
    let verdict = run
        .stdout
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{check}: ")).map(str::to_string));
    verdict.unwrap_or_else(|| panic!("no verdict of {check} in\n{}{}", run.stdout, run.stderr))
        == "unmet"
}

/// The attacker's own set has a `grant` that names the target.
fn grants(out: &str, target: &str) -> bool {
    let line = decl(out, ATK);
    let names = |after: &str| {
        let end = after.find(')').unwrap_or(after.len());
        after[..end]
            .split([',', '[', ']', ' '])
            .any(|w| w == target)
    };
    line.match_indices("grant(")
        .any(|(at, w)| names(&line[at + w.len()..]))
}

/// The deeds of the attacker on the target, one letter each.
fn deeds(out: &str, target: &str) -> String {
    ["read", "write", "delete", "grant"]
        .iter()
        .filter(|d| match **d {
            "grant" => grants(out, target),
            deed => reaches(out, ATK, deed, target),
        })
        .map(|d| &d[..1])
        .collect()
}

fn deny(name: &str, permissions: &[&str], more: Value) -> Value {
    let base = json!({"denied_principals": ["principalSet://goog/public:all"],
        "denied_permissions": permissions, "denial_condition": [], "exception_principals": [],
        "exception_permissions": []});
    res(
        &format!("google_iam_deny_policy.{name}"),
        json!({"name": name, "parent": format!("cloudresourcemanager.googleapis.com%2Fprojects%2F{P}"),
               "rules": [{"deny_rule": [over(base, more)]}]}),
    )
}

// ---- Decision 12: the rows -----------------------------------------------------------------------

#[test]
fn a_secret_and_a_key_are_components_of_their_project() {
    let out = with(vec![secret(), key(), on_project("roles/viewer")]);
    for (name, ty) in [(SECRET, "secret"), (K, "key")] {
        let line = decl(&out, name);
        assert!(line.contains(&format!("type: \"{ty}\"")), "{line}");
        assert!(line.contains("account: GcpProjectShopProd"), "{line}");
        assert!(line.contains("shareable: true"), "{line}");
        assert!(!line.contains("admits"), "{line}");
        assert_eq!(deeds(&out, name), "", "{out}");
    }
    assert!(decl(&out, K).contains("in: AsiaNortheast1"), "{out}");
    note(&out, "google_kms_crypto_key.k: no action writes a key");
}

#[test]
fn a_secret_replicated_to_one_region_is_in_it() {
    let one = json!([{"auto": [], "user_managed": [{"replicas": [{"location": "asia-northeast1",
        "customer_managed_encryption": []}]}]}]);
    let out = with(vec![
        secret_with(json!({"replication": one})),
        on_project("roles/viewer"),
    ]);
    assert!(decl(&out, SECRET).contains("in: AsiaNortheast1"), "{out}");
    let two = json!([{"auto": [], "user_managed": [{"replicas": [{"location": "asia-northeast1"},
        {"location": "us-east1"}]}]}]);
    let out = with(vec![
        secret_with(json!({"replication": two})),
        on_project("roles/viewer"),
    ]);
    assert!(decl(&out, SECRET).contains("scope: \"global\""), "{out}");
    note(
        &out,
        "google_secret_manager_secret.db: it is replicated to 2 regions",
    );
}

#[test]
fn each_permission_gives_its_deed() {
    for (permission, target, want) in [
        ("secretmanager.versions.access", SECRET, "r"),
        ("secretmanager.versions.add", SECRET, "w"),
        ("secretmanager.secrets.delete", SECRET, "d"),
        ("secretmanager.versions.destroy", SECRET, "d"),
        // An expiry deletes the secret, and an alias makes its readers get another version.
        ("secretmanager.secrets.update", SECRET, "wd"),
        ("secretmanager.secrets.rotate", SECRET, "w"),
        ("secretmanager.secrets.enableManagedRotation", SECRET, "w"),
        // A backup is a copy of every version, which a restore writes to a secret of its own.
        ("secretmanager.secrets.backup", SECRET, "r"),
        ("secretmanager.backups.restore", SECRET, "r"),
        ("secretmanager.backups.create", SECRET, ""),
        ("cloudkms.cryptoKeyVersions.useToDecrypt", K, "r"),
        (
            "cloudkms.cryptoKeyVersions.useToDecryptViaDelegation",
            K,
            "r",
        ),
        ("cloudkms.cryptoKeyVersions.destroy", K, "d"),
        ("secretmanager.versions.disable", SECRET, ""),
        ("secretmanager.secrets.get", SECRET, ""),
        ("cloudkms.cryptoKeyVersions.useToEncrypt", K, ""),
        ("cloudkms.cryptoKeyVersions.delete", K, ""),
        ("cloudkms.cryptoKeys.update", K, ""),
    ] {
        let out = by(permission, vec![secret(), key()]);
        assert_eq!(deeds(&out, target), want, "{permission}\n{out}");
        let other = if target == K { SECRET } else { K };
        assert_eq!(deeds(&out, other), "", "{permission}\n{out}");
    }
    // Who may name another member reads through it.
    for (permission, target) in [
        ("secretmanager.secrets.setIamPolicy", SECRET),
        ("cloudkms.cryptoKeys.setIamPolicy", K),
        ("cloudkms.keyRings.setIamPolicy", K),
    ] {
        let out = by(permission, vec![secret(), key()]);
        assert!(grants(&out, target), "{permission}\n{out}");
        assert!(reaches(&out, ATK, "read", target), "{permission}\n{out}");
    }
}

#[test]
fn predefined_basic_and_unknown_roles_give_what_they_hold() {
    let of = |role: &str| {
        let out = with(vec![secret(), key(), on_project(role)]);
        (deeds(&out, SECRET), deeds(&out, K))
    };
    let is = |s: &str, k: &str| (s.to_string(), k.to_string());
    assert_eq!(of("roles/viewer"), is("", ""));
    assert_eq!(of(ACCESSOR), is("r", ""));
    assert_eq!(of(DECRYPTER), is("", "r"));
    assert_eq!(of("roles/secretmanager.admin"), is("rwdg", ""));
    // It names no other member, but it may write a version and destroy one.
    let (s, _) = of("roles/editor");
    assert!(
        s.contains('w') && s.contains('d') && !s.contains('r'),
        "{s}"
    );
    let (s, k) = of("roles/not.listed");
    assert_eq!(s, "rwdg");
    assert!(k.contains('r') && k.contains('d') && k.contains('g'), "{k}");
}

// ---- where IAM attaches --------------------------------------------------------------------------

#[test]
fn a_grant_on_the_secret_or_the_key_reaches_it_by_every_form_of_its_name() {
    for name in [
        "db",
        "projects/shop-prod/secrets/db",
        "projects/123456789012/secrets/db",
    ] {
        let on = json!({"secret_id": name, "project": P});
        let out = with(vec![
            secret(),
            grant("secret_manager_secret", "a", ACCESSOR, on),
        ]);
        assert_eq!(deeds(&out, SECRET), "r", "{name}\n{out}");
    }
    for id in [KEY, "shop-prod/asia-northeast1/r/k", "asia-northeast1/r/k"] {
        let on = json!({"crypto_key_id": id});
        let out = with(vec![key(), grant("kms_crypto_key", "a", DECRYPTER, on)]);
        assert_eq!(deeds(&out, K), "r", "{id}\n{out}");
    }
    for id in [RING, "shop-prod/asia-northeast1/r", "asia-northeast1/r"] {
        let on = json!({"key_ring_id": id});
        let out = with(vec![key(), grant("kms_key_ring", "a", DECRYPTER, on)]);
        assert_eq!(deeds(&out, K), "r", "{id}\n{out}");
    }
}

#[test]
fn a_grant_on_another_secret_key_or_ring_does_not_reach_it() {
    let cases = [
        (
            "secret_manager_secret",
            json!({"secret_id": "db", "project": "shop-dev"}),
            SECRET,
        ),
        (
            "secret_manager_secret",
            json!({"secret_id": "db2", "project": P}),
            SECRET,
        ),
        (
            "secret_manager_secret",
            json!({"secret_id": "projects/shop-dev/secrets/db", "project": P}),
            SECRET,
        ),
        (
            "kms_crypto_key",
            json!({"crypto_key_id": KEY.replace("shop-prod", "shop-dev")}),
            K,
        ),
        (
            "kms_crypto_key",
            json!({"crypto_key_id": KEY.replace("/r/", "/r2/")}),
            K,
        ),
        (
            "kms_crypto_key",
            json!({"crypto_key_id": format!("{KEY}2")}),
            K,
        ),
        (
            "kms_key_ring",
            json!({"key_ring_id": format!("{RING}2")}),
            K,
        ),
        (
            "kms_key_ring",
            json!({"key_ring_id": RING.replace("asia-northeast1", "us-east1")}),
            K,
        ),
    ];
    for (of, on, target) in cases {
        let role = if target == K {
            "roles/cloudkms.admin"
        } else {
            "roles/secretmanager.admin"
        };
        let out = with(vec![secret(), key(), grant(of, "a", role, on.clone())]);
        assert_eq!(deeds(&out, target), "", "{on}\n{out}");
    }
}

#[test]
fn a_binding_and_a_policy_grant_as_a_member_does() {
    let policy =
        |role: &str| json!({"bindings": [{"role": role, "members": [member("atk")]}]}).to_string();
    for (of, on, role, target) in [
        (
            "secret_manager_secret",
            json!({"secret_id": "db", "project": P}),
            ACCESSOR,
            SECRET,
        ),
        (
            "kms_crypto_key",
            json!({"crypto_key_id": KEY}),
            DECRYPTER,
            K,
        ),
        ("kms_key_ring", json!({"key_ring_id": RING}), DECRYPTER, K),
    ] {
        let binding = res(
            &format!("google_{of}_iam_binding.a"),
            over(
                json!({"role": role, "members": [member("atk")], "condition": []}),
                on.clone(),
            ),
        );
        let whole = res(
            &format!("google_{of}_iam_policy.a"),
            over(json!({"policy_data": policy(role)}), on),
        );
        for g in [binding, whole] {
            let address = g["address"].clone();
            let out = with(vec![secret(), key(), g]);
            assert_eq!(deeds(&out, target), "r", "{address}\n{out}");
        }
    }
}

#[test]
fn a_ring_is_over_each_of_its_keys_and_no_grant_on_a_key_is_over_the_ring() {
    let other = |ring: &str| {
        res(
            "google_kms_crypto_key.other",
            json!({"id": format!("{ring}/cryptoKeys/other"), "name": "other", "key_ring": ring}),
        )
    };
    let on = json!({"key_ring_id": RING});
    let (role, id) = custom("one", &["cloudkms.keyRings.setIamPolicy"]);
    let g = grant("kms_key_ring", "a", &id, on);
    let out = with(vec![key(), other(RING), role.clone(), g.clone()]);
    for k in [K, "KmsCryptoKeyOther"] {
        assert!(grants(&out, k), "{k}\n{out}");
    }
    let out = with(vec![key(), other(&format!("{RING}2")), role.clone(), g]);
    assert!(!grants(&out, "KmsCryptoKeyOther"), "{out}");
    let g = grant("kms_crypto_key", "a", &id, json!({"crypto_key_id": KEY}));
    let out = with(vec![key(), role, g]);
    assert_eq!(deeds(&out, K), "", "{out}");
}

#[test]
fn a_grant_on_a_folder_or_an_organization_reaches_the_secrets_and_keys_below() {
    let project = |folder: &str| {
        res(
            "google_project.p",
            json!({"id": format!("projects/{P}"), "project_id": P, "number": NUMBER, "folder_id": folder}),
        )
    };
    let folder = res(
        "google_folder.f",
        json!({"id": "folders/77", "name": "folders/77", "folder_id": "77",
               "parent": "organizations/999"}),
    );
    let on_folder = grant("folder", "a", ACCESSOR, json!({"folder": "folders/77"}));
    let on_org = grant("organization", "a", DECRYPTER, json!({"org_id": "999"}));
    let out = with(vec![
        secret(),
        key(),
        project("77"),
        folder.clone(),
        on_folder.clone(),
        on_org,
    ]);
    assert_eq!(deeds(&out, SECRET), "r", "{out}");
    assert_eq!(deeds(&out, K), "r", "{out}");
    let out = with(vec![secret(), project("78"), folder, on_folder]);
    assert_eq!(deeds(&out, SECRET), "", "{out}");
}

#[test]
fn a_condition_and_a_convenience_value_are_read_as_reaching() {
    let on = json!({"secret_id": "db", "project": P,
        "condition": [{"title": "hours", "expression": "request.time.getHours() < 9"}]});
    let out = with(vec![
        secret(),
        grant("secret_manager_secret", "a", ACCESSOR, on),
    ]);
    assert_eq!(deeds(&out, SECRET), "r", "{out}");
    note(&out, "the condition hours is not read");
    for (of, on, role, target) in [
        (
            "secret_manager_secret",
            json!({"secret_id": "db", "project": P}),
            ACCESSOR,
            SECRET,
        ),
        (
            "kms_crypto_key",
            json!({"crypto_key_id": KEY}),
            DECRYPTER,
            K,
        ),
        ("kms_key_ring", json!({"key_ring_id": RING}), DECRYPTER, K),
    ] {
        let on = over(on, json!({"member": format!("projectViewer:{P}")}));
        let g = grant(of, "a", role, on);
        let out = with(vec![secret(), key(), on_project("roles/viewer"), g.clone()]);
        assert_eq!(deeds(&out, target), "r", "{of}\n{out}");
        let out = with(vec![secret(), key(), g]);
        assert_eq!(deeds(&out, target), "", "{of}\n{out}");
        note(&out, "stands for the members of roles/viewer");
    }
}

#[test]
fn anyone_reaches_a_secret_granted_to_all_users() {
    for who in ["allUsers", "allAuthenticatedUsers"] {
        let on = json!({"secret_id": "db", "project": P, "member": who});
        let out = with(vec![
            secret(),
            grant("secret_manager_secret", "a", ACCESSOR, on),
        ]);
        assert_eq!(deeds(&out, SECRET), "r", "{who}\n{out}");
    }
}

#[test]
fn what_the_state_does_not_name_is_read_as_every_one_it_may_be() {
    // Known after apply: the attribute is not there.
    let role = "roles/owner";
    for (of, target) in [
        ("secret_manager_secret", SECRET),
        ("kms_crypto_key", K),
        ("kms_key_ring", K),
    ] {
        let out = with(vec![secret(), key(), grant(of, "a", role, json!({}))]);
        assert!(deeds(&out, target).starts_with('r'), "{of}\n{out}");
        note(
            &out,
            "the state does not name what it is on; read as on every one of the state",
        );
    }
    // A number nothing in the state gives a project.
    let plain = secret_with(json!({"name": null}));
    let on = json!({"secret_id": "projects/999/secrets/db", "project": P});
    let g = grant("secret_manager_secret", "a", ACCESSOR, on);
    let out = with(vec![plain.clone(), g.clone()]);
    assert_eq!(deeds(&out, SECRET), "r", "{out}");
    note(&out, "may be google_secret_manager_secret.db");
    // The state gives the number of the project, which is another one.
    let out = with(vec![plain, number(P, NUMBER), g]);
    assert_eq!(deeds(&out, SECRET), "", "{out}");
    let on = json!({"crypto_key_id": KEY.replace("shop-prod", "999")});
    let g = grant("kms_crypto_key", "a", DECRYPTER, on);
    let out = with(vec![key(), g]);
    assert_eq!(deeds(&out, K), "r", "{out}");
}

#[test]
fn a_secret_or_a_key_whose_project_is_not_known_is_in_every_project() {
    let nameless = secret_with(json!({"id": "x", "name": null, "project": null}));
    let out = with(vec![nameless, on_project(ACCESSOR)]);
    assert_eq!(deeds(&out, SECRET), "r", "{out}");
    note(
        &out,
        "google_secret_manager_secret.db: the state does not give its project",
    );
    // A project given by a number that no google_project of the state has.
    let numbered =
        secret_with(json!({"id": "projects/555/secrets/db", "name": null, "project": "555"}));
    let out = with(vec![numbered.clone(), on_project(ACCESSOR)]);
    assert_eq!(deeds(&out, SECRET), "r", "{out}");
    let out = with(vec![
        numbered.clone(),
        number(P, "555"),
        on_project(ACCESSOR),
    ]);
    assert_eq!(deeds(&out, SECRET), "r", "{out}");
    assert!(
        decl(&out, SECRET).contains("account: GcpProjectShopProd"),
        "{out}"
    );
    let out = with(vec![
        numbered,
        number(P, NUMBER),
        number("shop-dev", "555"),
        on_project(ACCESSOR),
    ]);
    assert_eq!(deeds(&out, SECRET), "", "{out}");
    let loose = key_with(json!({"id": "k", "key_ring": null}));
    let out = with(vec![loose, on_project(DECRYPTER)]);
    assert_eq!(deeds(&out, K), "r", "{out}");
    note(
        &out,
        "google_kms_crypto_key.k: the state does not give its project",
    );
}

#[test]
fn a_ring_with_no_key_of_the_state_has_a_note() {
    let on = json!({"key_ring_id": RING});
    let out = with(vec![grant("kms_key_ring", "a", DECRYPTER, on)]);
    note(&out, "no key of the ring projects/shop-prod/locations/asia-northeast1/keyRings/r is in the state");
    let out = with(vec![grant(
        "kms_crypto_key",
        "a",
        DECRYPTER,
        json!({"crypto_key_id": KEY}),
    )]);
    note(&out, "the key projects/shop-prod/locations/asia-northeast1/keyRings/r/cryptoKeys/k is not in the state");
}

#[test]
fn a_service_account_that_reads_the_secret_is_reached_by_who_impersonates_it() {
    let on = json!({"secret_id": "db", "project": P, "member": member("app")});
    let token = grant(
        "service_account",
        "a",
        "roles/iam.serviceAccountTokenCreator",
        json!({"service_account_id": format!("projects/{P}/serviceAccounts/{}", email("app"))}),
    );
    let all = vec![
        sa("app"),
        secret(),
        grant("secret_manager_secret", "a", ACCESSOR, on),
    ];
    let out = with(all.clone());
    assert_eq!(deeds(&out, SECRET), "", "{out}");
    let out = with([all, vec![token]].concat());
    assert_eq!(deeds(&out, SECRET), "r", "{out}");
}

// ---- deny policies --------------------------------------------------------------------------------

const DELETES: [&str; 3] = [
    "secretmanager.googleapis.com/secrets.update",
    "secretmanager.googleapis.com/secrets.delete",
    "secretmanager.googleapis.com/versions.destroy",
];

#[test]
fn a_deny_closes_a_deed_only_when_it_covers_every_row_of_it() {
    let (role, id) = custom(
        "del",
        &[
            "secretmanager.secrets.update",
            "secretmanager.secrets.delete",
            "secretmanager.versions.destroy",
        ],
    );
    let base = vec![secret(), role, on_project(&id)];
    let run = |d: Value| with([base.clone(), vec![d]].concat());
    for one in DELETES {
        let out = run(deny("d", &[one], json!({})));
        assert!(deeds(&out, SECRET).ends_with('d'), "{one}\n{out}");
        note(&out, "denies no delete on google_secret_manager_secret.db");
    }
    let out = run(deny("d", &DELETES, json!({})));
    assert_eq!(deeds(&out, SECRET), "w", "{out}");
    let whole = run(deny("d", &["secretmanager.googleapis.com/*.*"], json!({})));
    assert_eq!(deeds(&whole, SECRET), "", "{whole}");
    // A rule with a condition is not read, and one that excepts the attacker does not bind it.
    let every = ["secretmanager.googleapis.com/*.*"];
    let condition = json!([{"title": "t", "expression": "resource.matchTag('a/b', 'c')"}]);
    let out = run(deny("d", &every, json!({"denial_condition": condition})));
    assert_eq!(deeds(&out, SECRET), "wd", "{out}");
    note(&out, "has a denial condition");
    let but = format!(
        "principal://iam.googleapis.com/projects/-/serviceAccounts/{}",
        email("atk")
    );
    let out = run(deny("d", &every, json!({"exception_principals": [but]})));
    assert_eq!(deeds(&out, SECRET), "wd", "{out}");
}

#[test]
fn a_deny_of_one_project_does_not_close_a_secret_that_may_be_in_another() {
    let nameless = secret_with(json!({"id": "x", "name": null, "project": null}));
    let d = deny("d", &["secretmanager.googleapis.com/*.*"], json!({}));
    let out = with(vec![nameless, on_project(ACCESSOR), d]);
    assert_eq!(deeds(&out, SECRET), "r", "{out}");
}

#[test]
fn a_deny_of_the_access_alone_leaves_the_backups_open() {
    let base = vec![secret(), key(), on_project(ACCESSOR), {
        grant("project", "k", DECRYPTER, json!({"project": P}))
    }];
    let run = |permissions: &[&str]| {
        with([base.clone(), vec![deny("d", permissions, json!({}))]].concat())
    };
    let access = "secretmanager.googleapis.com/versions.access";
    let out = run(&[access]);
    assert_eq!(deeds(&out, SECRET), "r", "{out}");
    note(
        &out,
        "secretmanager.backups.restore, secretmanager.secrets.backup also give it",
    );
    let out = run(&[
        access,
        "secretmanager.googleapis.com/secrets.backup",
        "secretmanager.googleapis.com/backups.restore",
    ]);
    assert_eq!(deeds(&out, SECRET), "", "{out}");
    // No deny policy can name the decryption through another service.
    let out = run(&["cloudkms.googleapis.com/cryptoKeyVersions.useToDecrypt"]);
    assert_eq!(deeds(&out, K), "r", "{out}");
    note(
        &out,
        "cloudkms.cryptoKeyVersions.useToDecryptViaDelegation also give it",
    );
}

#[test]
fn a_grant_on_the_secret_is_none_on_a_backup_of_it() {
    let (role, id) = custom("one", &["secretmanager.backups.restore"]);
    let on = json!({"secret_id": "db", "project": P});
    let out = with(vec![
        secret(),
        role,
        grant("secret_manager_secret", "a", &id, on),
    ]);
    assert_eq!(deeds(&out, SECRET), "", "{out}");
}

#[test]
fn a_key_of_encapsulation_is_read_by_who_decapsulates() {
    let permission = "cloudkms.cryptoKeyVersions.useToDecapsulate";
    for (purpose, want) in [
        (json!("KEY_ENCAPSULATION"), "r"),
        (json!("ENCRYPT_DECRYPT"), ""),
        (json!(null), "r"),
    ] {
        let out = by(permission, vec![key_with(json!({"purpose": purpose}))]);
        assert_eq!(deeds(&out, K), want, "{purpose}\n{out}");
    }
}

#[test]
fn what_of_a_key_is_not_read_has_a_note() {
    let of = |more: Value| with(vec![key_with(more), on_project("roles/viewer")]);
    for purpose in ["ASYMMETRIC_SIGN", "MAC"] {
        note(
            &of(json!({"purpose": purpose})),
            "it signs, and who may sign with it is not read",
        );
    }
    let hsm = json!({"version_template": [{"protection_level": "HSM_SINGLE_TENANT"}]});
    note(
        &of(hsm),
        "whoever has its single-tenant HSM instance deleted deletes it",
    );
    let plain = of(json!({}));
    assert!(
        !noted(&plain, "it signs") && !noted(&plain, "HSM"),
        "{plain}"
    );
    note(&plain, "cloudkms.cryptoKeyVersions.trustedImportExport");
    let external = json!({"version_template": [{"protection_level": "EXTERNAL_VPC"}]});
    note(&of(external), "its key material is outside Google Cloud");
}

#[test]
fn who_has_a_single_tenant_hsm_deleted_deletes_its_keys() {
    let permission = "cloudkms.singleTenantHsmInstanceProposals.execute";
    for (level, want) in [
        (json!("HSM_SINGLE_TENANT"), "d"),
        (json!("SOFTWARE"), ""),
        (json!(null), "d"),
    ] {
        let template = json!({"version_template": [{"protection_level": level}]});
        let out = by(permission, vec![key_with(template)]);
        assert_eq!(deeds(&out, K), want, "{level}\n{out}");
    }
}

// ---- Decision 7: what a key encrypts -----------------------------------------------------------------

fn bucket(more: Value) -> Value {
    let base = json!({"id": "data", "name": "data", "project": P, "location": "ASIA-NORTHEAST1",
        "uniform_bucket_level_access": true, "encryption": []});
    res("google_storage_bucket.data", over(base, more))
}

fn sql_with(name: &str, more: Value) -> Value {
    let base = json!({"id": name, "name": name, "project": P, "region": "asia-northeast1",
        "database_version": "POSTGRES_16",
        "settings": [{"availability_type": "ZONAL",
                      "location_preference": [{"zone": "asia-northeast1-a"}]}]});
    res(
        &format!("google_sql_database_instance.{name}"),
        over(base, more),
    )
}

fn instance(more: Value) -> Value {
    let base = json!({"id": "projects/shop-prod/zones/asia-northeast1-a/instances/app", "name": "app",
        "project": P, "zone": "asia-northeast1-a", "network_interface": [], "service_account": []});
    res("google_compute_instance.app", over(base, more))
}

/// Each component the import declares that may name a key of the customer's, under the key `k`.
fn encrypted(k: &str) -> Vec<(&'static str, Vec<Value>)> {
    let secret_of = |replication: Value| vec![secret_with(json!({"replication": [replication]}))];
    let disk = |more: Value| {
        let base = json!({"id": "projects/shop-prod/zones/asia-northeast1-a/disks/d", "name": "d",
            "zone": "asia-northeast1-a", "project": P,
            "self_link": "https://www.googleapis.com/compute/v1/projects/shop-prod/zones/asia-northeast1-a/disks/d",
            "disk_encryption_key": [{"kms_key_self_link": k, "raw_key": null}]});
        res("google_compute_disk.d", over(base, more))
    };
    let attached = json!([{"source": "projects/shop-prod/zones/asia-northeast1-a/disks/d"}]);
    vec![
        (
            "StorageBucketData",
            vec![bucket(json!({"encryption": [{"default_kms_key_name": k}]}))],
        ),
        (
            "StorageBucketData",
            vec![
                bucket(json!({})),
                res(
                    "google_storage_bucket_object.o",
                    json!({"bucket": "data", "name": "o", "kms_key_name": k}),
                ),
            ],
        ),
        (
            "SqlDatabaseInstanceOrders",
            vec![sql_with("orders", json!({"encryption_key_name": k}))],
        ),
        (
            "PubsubTopicJobs",
            vec![res(
                "google_pubsub_topic.jobs",
                json!({"id": "projects/shop-prod/topics/jobs", "name": "jobs", "project": P, "kms_key_name": k}),
            )],
        ),
        (
            SECRET,
            secret_of(json!({"auto": [{"customer_managed_encryption": [{"kms_key_name": k}]}]})),
        ),
        (
            SECRET,
            secret_of(json!({"user_managed": [{"replicas": [
                {"location": "us-east1", "customer_managed_encryption": []},
                {"location": "asia-northeast1", "customer_managed_encryption": [{"kms_key_name": k}]}]}]})),
        ),
        (
            "SecretManagerRegionalSecretDb",
            vec![regional(
                json!({"customer_managed_encryption": [{"kms_key_name": k}]}),
            )],
        ),
        (
            "RedisInstanceCachePrimary",
            vec![res(
                "google_redis_instance.cache",
                json!({"id": "cache", "name": "cache", "project": P, "region": "asia-northeast1",
                       "tier": "BASIC", "location_id": "asia-northeast1-a", "customer_managed_key": k}),
            )],
        ),
        (
            "InstanceApp",
            vec![instance(json!({"boot_disk": [{"kms_key_self_link": k}]}))],
        ),
        (
            "InstanceApp",
            vec![instance(
                json!({"attached_disk": [{"kms_key_self_link": k}]}),
            )],
        ),
        (
            "InstanceApp",
            vec![instance(
                json!({"instance_encryption_key": [{"kms_key_self_link": k}]}),
            )],
        ),
        (
            "InstanceApp",
            vec![instance(json!({"boot_disk": attached})), disk(json!({}))],
        ),
        (
            "InstanceApp",
            vec![
                instance(json!({"attached_disk": attached})),
                disk(json!({})),
            ],
        ),
        (
            "InstanceApp",
            vec![
                instance(json!({})),
                disk(json!({})),
                res(
                    "google_compute_attached_disk.a",
                    json!({"disk": "projects/shop-prod/zones/asia-northeast1-a/disks/d",
                           "instance": "projects/shop-prod/zones/asia-northeast1-a/instances/app"}),
                ),
            ],
        ),
        (
            "CloudRunV2ServiceApi",
            vec![res(
                "google_cloud_run_v2_service.api",
                json!({"id": "api", "name": "api", "project": P, "location": "asia-northeast1",
                       "template": [{"encryption_key": k}]}),
            )],
        ),
        (
            "Cloudfunctions2FunctionF",
            vec![res(
                "google_cloudfunctions2_function.f",
                json!({"id": "f", "name": "f", "project": P, "location": "asia-northeast1",
                       "kms_key_name": k, "service_config": [], "event_trigger": []}),
            )],
        ),
    ]
}

fn regional(more: Value) -> Value {
    let base = json!({"id": "projects/shop-prod/locations/asia-northeast1/secrets/db", "secret_id": "db",
        "project": P, "location": "asia-northeast1",
        "name": format!("projects/{NUMBER}/locations/asia-northeast1/secrets/db")});
    res("google_secret_manager_regional_secret.db", over(base, more))
}

#[test]
fn whoever_deletes_a_key_deletes_every_component_under_it() {
    for (name, resources) in encrypted(KEY) {
        let mut all = vec![key(), on_project("roles/cloudkms.admin")];
        all.extend(resources);
        let out = with(all);
        assert_eq!(
            field(&out, name, "encryptedWith").as_deref(),
            Some("[KmsCryptoKeyK]"),
            "{name}\n{out}"
        );
        assert!(reaches(&out, ATK, "delete", name), "{name}\n{out}");
        assert!(!reaches(&out, ATK, "read", name), "{name}\n{out}");
        assert!(!out.contains("not read yet"), "{out}");
    }
}

#[test]
fn a_key_outside_the_state_has_a_note_on_each_component_under_it() {
    for (name, resources) in encrypted("projects/other/locations/us/keyRings/x/cryptoKeys/y") {
        let mut all = vec![key(), on_project("roles/cloudkms.admin")];
        all.extend(resources);
        let out = with(all);
        assert_eq!(field(&out, name, "encryptedWith"), None, "{name}\n{out}");
        note(
            &out,
            "it is encrypted with the key projects/other/locations/us/keyRings/x/cryptoKeys/y, which is \
             no google_kms_crypto_key of the state",
        );
    }
}

#[test]
fn a_reader_of_a_store_under_a_key_needs_no_right_on_the_key() {
    let store = bucket(json!({"encryption": [{"default_kms_key_name": KEY}]}));
    let out = with(vec![key(), store, on_project("roles/storage.objectViewer")]);
    assert!(!out.contains("caller("), "{out}");
    assert!(reaches(&out, ATK, "read", "StorageBucketData"), "{out}");
    assert!(!reaches(&out, ATK, "read", K), "{out}");
    let cmek = json!([{"auto": [{"customer_managed_encryption": [{"kms_key_name": KEY}]}]}]);
    let out = with(vec![
        key(),
        secret_with(json!({"replication": cmek})),
        on_secret(ACCESSOR),
    ]);
    assert_eq!(deeds(&out, SECRET), "r", "{out}");
}

#[test]
fn a_key_is_named_by_a_version_a_url_or_the_number_of_its_project() {
    let run = |named: &str, more: Vec<Value>| {
        let store = bucket(json!({"encryption": [{"default_kms_key_name": named}]}));
        let out = with([vec![key(), store, on_project("roles/cloudkms.admin")], more].concat());
        (
            field(&out, "StorageBucketData", "encryptedWith").is_some(),
            out,
        )
    };
    for named in [
        format!("{KEY}/cryptoKeyVersions/3"),
        format!("https://cloudkms.googleapis.com/v1/{KEY}"),
        KEY.replace(P, NUMBER),
    ] {
        let (found, out) = run(&named, vec![number(P, NUMBER)]);
        assert!(found, "{named}\n{out}");
    }
    // With no google_project the number may be that of the key's project.
    let (found, out) = run(&KEY.replace(P, NUMBER), vec![]);
    assert!(found, "{out}");
    note(&out, "may be google_kms_crypto_key.k");
    let (found, out) = run(&KEY.replace(P, "999"), vec![number(P, NUMBER)]);
    assert!(!found, "{out}");
}

#[test]
fn both_parts_of_a_highly_available_database_are_under_its_key() {
    let ha = json!([{"availability_type": "REGIONAL", "location_preference":
        [{"zone": "asia-northeast1-a", "secondary_zone": "asia-northeast1-b"}]}]);
    let db = sql_with(
        "orders",
        json!({"settings": ha, "encryption_key_name": KEY}),
    );
    let out = with(vec![key(), db, on_project("roles/cloudkms.admin")]);
    for part in ["Primary", "Standby"] {
        let name = format!("SqlDatabaseInstanceOrders{part}");
        assert!(reaches(&out, ATK, "delete", &name), "{name}\n{out}");
    }
}

#[test]
fn the_keys_are_read_in_a_state_with_no_iam() {
    let out = import(&[
        key(),
        sql_with("orders", json!({"encryption_key_name": KEY})),
    ]);
    let keys = field(&out, "SqlDatabaseInstanceOrders", "encryptedWith");
    assert_eq!(keys.as_deref(), Some("[KmsCryptoKeyK]"), "{out}");
}

// ---- drift --------------------------------------------------------------------------------------------

fn drift(model: &str, resources: &[Value]) -> String {
    let (_dir, path) = state_file(&state(resources));
    let (_model, model) = fixture(&format!(
        "{model}\ncannot({ATK}, \"write\", StorageBucketData)\n"
    ));
    let run = infracle(&["drift", &model, &path]);
    format!("{}{}", run.stdout, run.stderr)
}

#[test]
fn drift_compares_the_key_of_a_store() {
    let store = bucket(json!({"encryption": [{"default_kms_key_name": KEY}]}));
    let all = [sa("atk"), key(), store, on_project("roles/viewer")];
    let out = import(&all);
    assert!(
        !drift(&out, &all).contains("encryptedWith"),
        "{}",
        drift(&out, &all)
    );
    let none = out.replace(", encryptedWith: [KmsCryptoKeyK]", "");
    assert_ne!(none, out);
    let text = drift(&none, &all);
    assert!(text.contains("encryptedWith: model"), "{text}");
}
