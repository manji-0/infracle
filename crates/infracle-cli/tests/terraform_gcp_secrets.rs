//! Google Secret Manager and Cloud KMS as the import reads them (docs/data-policies.md, Decisions 7,
//! 9 and 12), through the binary. Each rule that could leave a reader out stands beside the case that
//! must still reach the secret, the key or what they hold.

mod common;
use common::unmarked::unmarked;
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
    unmarked(&path, &run.stdout)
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
    let other = folder_in("78", "organizations/999");
    let out = with(vec![secret(), project("78"), folder, other, on_folder]);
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
            // The key is that of its cluster.
            "AlloydbInstanceDbPrimary",
            vec![
                res(
                    "google_alloydb_cluster.c",
                    json!({"id": "projects/shop-prod/locations/asia-northeast1/clusters/c", "project": P,
                           "location": "asia-northeast1", "encryption_config": [{"kms_key_name": k}]}),
                ),
                res(
                    "google_alloydb_instance.db",
                    json!({"id": "projects/shop-prod/locations/asia-northeast1/clusters/c/instances/db",
                           "cluster": "projects/shop-prod/locations/asia-northeast1/clusters/c",
                           "instance_type": "PRIMARY", "availability_type": "ZONAL"}),
                ),
            ],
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

// ---- Decision 9: what a secret unlocks ------------------------------------------------------------

const DB: &str = "SqlDatabaseInstanceOrders";
const LOGIN: &str = "[SqlDatabaseInstanceOrdersLogin]";
const PASSWORD: &str = "fake-word-of-app";
const ADDRESS: &str = "10.20.30.40";
const CONNECTION: &str = "shop-prod:asia-northeast1:orders";
const WAY_OUT: &str = "write `override SecretManagerSecretDb { unlocks: [] }`";

fn sql(more: Value) -> Value {
    let base = json!({"connection_name": CONNECTION, "ip_address": [{"ip_address": ADDRESS}]});
    sql_with("orders", over(base, more))
}

fn user(name: &str, more: Value) -> Value {
    let base = json!({"id": format!("{name}//orders"), "name": name, "instance": "orders", "project": P,
        "password": null, "type": ""});
    res(&format!("google_sql_user.{name}"), over(base, more))
}

/// The database with one user, whose password the state gives.
fn known() -> Vec<Value> {
    vec![sql(json!({})), user("app", json!({"password": PASSWORD}))]
}

fn version(name: &str, more: Value) -> Value {
    let base = json!({"id": format!("projects/{NUMBER}/secrets/db/versions/1"),
        "secret": "projects/shop-prod/secrets/db", "enabled": true, "is_secret_data_base64": false});
    res(
        &format!("google_secret_manager_secret_version.{name}"),
        over(base, more),
    )
}

fn value(text: &str) -> Value {
    version("v", json!({"secret_data": text}))
}

/// The attacker reads the secret, which has this value.
fn with_value(text: &str, more: Vec<Value>) -> String {
    with([vec![on_secret(ACCESSOR), secret(), value(text)], more].concat())
}

fn unlocks(out: &str) -> String {
    field(out, SECRET, "unlocks").unwrap_or_default()
}

fn encoded(text: &str) -> String {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in text.as_bytes().chunks(3) {
        let n = c.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b)) << (8 * (3 - c.len()));
        for i in 0..4 {
            out.push(if i <= c.len() {
                SET[(n >> (18 - 6 * i)) as usize & 63] as char
            } else {
                '='
            });
        }
    }
    out
}

#[test]
fn a_value_that_is_or_holds_a_password_unlocks_the_database() {
    let json = json!({"username": "app", "password": PASSWORD}).to_string();
    for text in [
        PASSWORD.to_string(),
        json.clone(),
        json!({"db": {"url": format!("postgres://app:{PASSWORD}@db/app")}}).to_string(),
        format!("DB_USER=app\nDB_PASSWORD={PASSWORD}\n"),
        encoded(PASSWORD),
        encoded(&json),
    ] {
        let out = with_value(&text, known());
        assert_eq!(unlocks(&out), LOGIN, "{text}\n{out}");
        assert!(
            reaches(&out, ATK, "read", DB) && reaches(&out, ATK, "write", DB),
            "{out}"
        );
        assert!(!reaches(&out, ATK, "delete", DB), "{out}");
        assert!(!noted(&out, WAY_OUT), "{out}");
    }
    let out = with_value("another-fake-value", known());
    assert_eq!(unlocks(&out), "", "{out}");
    assert!(!reaches(&out, ATK, "read", DB), "{out}");
}

#[test]
fn a_password_of_any_length_is_compared() {
    // Cloud SQL asks for no length unless a policy is on.
    let db = |p: &str| vec![sql(json!({})), user("app", json!({"password": p}))];
    for (text, sure) in [
        ("pw1".to_string(), true),
        (json!({"p": "pw1"}).to_string(), true),
        ("postgres://app:pw1@db/app".to_string(), true),
        (encoded("pw1"), true),
        ("token-xpw1x".to_string(), false),
    ] {
        let out = with_value(&text, db("pw1"));
        assert_eq!(unlocks(&out), LOGIN, "{text}\n{out}");
        assert_eq!(noted(&out, WAY_OUT), !sure, "{text}\n{out}");
    }
    // The same words for a long one, so that no note says how long a password is.
    let short = with_value("token-xpw1x", db("pw1"));
    let word = "fake-and-much-longer";
    let long = with_value(&format!("token-x{word}x"), db(word));
    assert_eq!(short, long);
    note(
        &short,
        "may hold a password of google_sql_database_instance.orders",
    );
}

#[test]
fn a_payload_given_in_base64_is_decoded() {
    let of = |data: &str| {
        let v = version(
            "v",
            json!({"secret_data": data, "is_secret_data_base64": true}),
        );
        with([vec![on_secret(ACCESSOR), secret(), v], known()].concat())
    };
    let out = of(&encoded(PASSWORD));
    assert_eq!(unlocks(&out), LOGIN, "{out}");
    let out = of(&encoded("x-fake"));
    assert_eq!(unlocks(&out), "", "{out}");
    // Bytes that are no text, and a text that is no base64.
    for data in ["/////w==", "%%%%"] {
        let out = of(data);
        assert_eq!(unlocks(&out), LOGIN, "{data}\n{out}");
        note(&out, "its value is binary");
        note(&out, WAY_OUT);
    }
}

#[test]
fn a_value_that_names_an_address_of_the_database_unlocks_it() {
    let at = |address: &str| {
        let text = json!({"host": address, "password": "fake-unknown-one"}).to_string();
        let db = sql(json!({"dns_name": "abc.fake00.asia-northeast1.sql.goog.",
            "dns_names": [{"name": "orders.corp.example."}], "private_ip_address": "10.9.9.9",
            "psc_service_attachment_link": "projects/x/regions/asia-northeast1/serviceAttachments/a",
            "replication_cluster": [{"psa_write_endpoint": "write.fake00.sql-psa.goog."}],
            "blue_green_deployment": [{"target_instance_connection_name": "shop-prod:asia-northeast1:green",
                "target_instance_ip_addresses": [{"ip_address": "10.7.7.7"}]}],
            "settings": [{"availability_type": "ZONAL",
                "location_preference": [{"zone": "asia-northeast1-a"}],
                "ip_configuration": [{"psc_config": [{"psc_auto_connections": [{"ip_address": "10.8.8.8"}]}]}]}]}));
        let record = res(
            "google_dns_record_set.db",
            json!({"name": "db.shop.internal.", "type": "A",
            "rrdatas": [ADDRESS]}),
        );
        let alias = res(
            "google_dns_record_set.alias",
            json!({"name": "alias.shop.internal.", "type": "CNAME",
            "rrdatas": ["db.shop.internal."]}),
        );
        let rule = res(
            "google_compute_forwarding_rule.psc",
            json!({"name": "psc", "project": P,
            "region": "asia-northeast1", "ip_address": "10.6.6.6", "load_balancing_scheme": "",
            "target": "https://www.googleapis.com/compute/v1/projects/x/regions/asia-northeast1/serviceAttachments/a"}),
        );
        let user = user("app", json!({"password": PASSWORD}));
        with_value(&text, vec![db, user, record, alias, rule])
    };
    for address in [
        ADDRESS,
        "10.20.30.40:5432",
        CONNECTION,
        "/cloudsql/shop-prod:asia-northeast1:orders",
        "abc.fake00.asia-northeast1.sql.goog",
        "orders.corp.example",
        "10.9.9.9",
        "10.8.8.8",
        "write.fake00.sql-psa.goog",
        "shop-prod:asia-northeast1:green",
        "10.7.7.7",
        "db.shop.internal",
        "alias.shop.internal",
        "10.6.6.6",
    ] {
        let out = at(address);
        assert_eq!(unlocks(&out), LOGIN, "{address}\n{out}");
        assert!(!noted(&out, WAY_OUT), "{address}\n{out}");
    }
    for address in [
        "10.20.30.4",
        "110.20.30.40",
        "10.20.30.401",
        "shop-prod:asia-northeast1:orders2",
    ] {
        // The password beside it is nobody's of the state, so it may be this one's.
        note(&at(address), WAY_OUT);
    }
}

#[test]
fn an_instance_with_no_address_is_named_by_its_connection_name() {
    let db = |more: Value| {
        let base = json!({"connection_name": null, "ip_address": []});
        vec![
            sql(over(base, more)),
            user("app", json!({"password": PASSWORD})),
        ]
    };
    let text = json!({"socket": format!("/cloudsql/{CONNECTION}")}).to_string();
    assert_eq!(unlocks(&with_value(&text, db(json!({})))), LOGIN);
    // The project is not known.
    assert_eq!(
        unlocks(&with_value(&text, db(json!({"project": null})))),
        LOGIN
    );
    let other = text.replace("orders", "orders-2");
    assert_eq!(
        unlocks(&with_value(&other, db(json!({"project": null})))),
        ""
    );
}

#[test]
fn what_the_state_does_not_show_of_a_secret_is_read_as_every_open_login() {
    let of = |more: Vec<Value>, secret: Value| {
        with([vec![on_secret(ACCESSOR), secret], more, known()].concat())
    };
    let rotated = json!({"rotation": [{"rotation_period": "3600s"}]});
    for (versions, secret, why) in [
        (vec![], secret(), "the state has no version of it"),
        (
            vec![version("v", json!({"secret_data": null}))],
            secret(),
            "the state does not give its value",
        ),
        (
            vec![version(
                "v",
                json!({"secret_data": null, "secret_data_wo_version": 1}),
            )],
            secret(),
            "the state does not give its value",
        ),
        (
            vec![value("{\"password\": \"x")],
            secret(),
            "its value looks like JSON and is not",
        ),
        (
            vec![value("nothing-here")],
            secret_with(rotated),
            "it is rotated",
        ),
        (
            vec![value("password=fake-elsewhere")],
            secret(),
            "a password in it is none the state gives",
        ),
        (
            vec![version(
                "v",
                json!({"secret_data": "nothing-here", "destroy_time": "2026-01-01T00:00:00Z"}),
            )],
            secret(),
            "the state has no version of it",
        ),
    ] {
        let out = of(versions, secret);
        assert_eq!(unlocks(&out), LOGIN, "{why}\n{out}");
        assert!(reaches(&out, ATK, "read", DB), "{why}\n{out}");
        note(&out, why);
        note(&out, WAY_OUT);
    }
}

#[test]
fn a_version_that_names_no_secret_may_be_of_each() {
    let v = version(
        "v",
        json!({"id": "v", "secret": null, "secret_data": PASSWORD}),
    );
    let out = with([vec![on_secret(ACCESSOR), secret(), v], known()].concat());
    assert!(reaches(&out, ATK, "read", DB), "{out}");
    // A disabled version is one that may be enabled again.
    let v = version("v", json!({"secret_data": PASSWORD, "enabled": false}));
    let out = with([vec![on_secret(ACCESSOR), secret(), v], known()].concat());
    assert_eq!(unlocks(&out), LOGIN, "{out}");
}

#[test]
fn a_password_the_state_does_not_give_may_be_any_text() {
    let open = |users: Vec<Value>, more: Value| with_value("x1", [vec![sql(more)], users].concat());
    for (what, users, more) in [
        (
            "write-only",
            vec![user("app", json!({"password_wo_version": 1}))],
            json!({}),
        ),
        ("no user", vec![], json!({})),
        (
            "one of two",
            vec![
                user("app", json!({"password": PASSWORD})),
                user("adm", json!({})),
            ],
            json!({}),
        ),
        (
            "two passwords",
            vec![user(
                "app",
                json!({"password": PASSWORD,
            "password_policy": [{"status": [{"locked": false}]}], "dual_password_type": "DUAL_PASSWORD"}),
            )],
            json!({}),
        ),
        (
            "write-only root",
            vec![user("app", json!({"password": PASSWORD}))],
            json!({"root_password_wo_version": 1}),
        ),
        (
            "root of SQL Server",
            vec![user("app", json!({"password": PASSWORD}))],
            json!({"database_version": "SQLSERVER_2022_STANDARD"}),
        ),
        (
            "only IAM users",
            vec![user("iam", json!({"type": "CLOUD_IAM_USER"}))],
            json!({}),
        ),
    ] {
        let out = open(users, more);
        assert_eq!(unlocks(&out), LOGIN, "{what}\n{out}");
        note(
            &out,
            "a password of google_sql_database_instance.orders is not in the state",
        );
    }
    let iam = user("iam", json!({"type": "CLOUD_IAM_SERVICE_ACCOUNT"}));
    let out = open(
        vec![user("app", json!({"password": PASSWORD})), iam],
        json!({}),
    );
    assert_eq!(unlocks(&out), "", "{out}");
}

#[test]
fn the_root_password_and_each_users_open_the_instance() {
    let db = || {
        vec![
            sql(json!({"root_password": "fake-root-one"})),
            user("app", json!({"password": PASSWORD})),
            user("adm", json!({"password": "fake-adm-one"})),
        ]
    };
    for text in ["fake-root-one", "fake-adm-one", PASSWORD] {
        assert_eq!(unlocks(&with_value(text, db())), LOGIN, "{text}");
    }
    // One user's place says nothing of the other's: a second secret may hold it.
    let second = |values: &[&str]| {
        let mut all = vec![on_secret(ACCESSOR), secret()];
        for (n, text) in values.iter().enumerate() {
            let name = format!("s{n}");
            let id = format!("projects/shop-prod/secrets/{name}");
            all.push(res(
                &format!("google_secret_manager_secret.{name}"),
                json!({"id": id, "secret_id": name, "project": P}),
            ));
            all.push(res(
                &format!("google_secret_manager_secret_version.{name}"),
                json!({"secret": id, "secret_data": text}),
            ));
        }
        all.extend(db());
        with(all)
    };
    assert_eq!(unlocks(&second(&[PASSWORD])), LOGIN);
    assert_eq!(
        unlocks(&second(&[PASSWORD, "fake-root-one", "fake-adm-one"])),
        ""
    );
}

#[test]
fn a_replica_and_a_copy_have_the_logins_of_their_source() {
    let replica = |master: &str| {
        sql_with(
            "replica",
            json!({"master_instance_name": master, "ip_address": [{"ip_address": "10.1.1.1"}]}),
        )
    };
    let text = json!({"host": "10.1.1.1", "password": "fake-unknown-one"}).to_string();
    for master in ["orders", "shop-prod:orders"] {
        let out = with_value(&text, [known(), vec![replica(master)]].concat());
        assert_eq!(unlocks(&out), LOGIN, "{out}");
    }
    let copies = [
        json!({"clone": [{"source_instance_name": "orders"}]}),
        json!({"restore_backup_context": [{"instance_id": "orders", "project": P}]}),
    ];
    for more in copies {
        let copy = sql_with("copy", more);
        let own = res(
            "google_sql_user.copy",
            json!({"name": "own", "instance": "copy", "project": P,
            "password": "fake-own-one"}),
        );
        let out = with_value(PASSWORD, [known(), vec![copy, own]].concat());
        assert!(reaches(&out, ATK, "read", DB), "{out}");
        assert!(
            reaches(&out, ATK, "read", "SqlDatabaseInstanceCopy"),
            "{out}"
        );
        note(
            &out,
            "google_sql_database_instance.copy was restored or replicated from",
        );
    }
}

#[test]
fn a_user_of_an_instance_of_that_name_in_another_project_is_not_its_user() {
    let other = user("app", json!({"password": PASSWORD, "project": "shop-dev"}));
    let mine = user("own", json!({"password": "fake-own-one"}));
    let out = with_value(PASSWORD, vec![sql(json!({})), other, mine]);
    assert_eq!(unlocks(&out), "", "{out}");
    let nobody = user("app", json!({"password": PASSWORD, "project": null}));
    let out = with_value(PASSWORD, vec![sql(json!({})), nobody]);
    assert_eq!(unlocks(&out), LOGIN, "{out}");
    let nowhere = user("app", json!({"password": PASSWORD, "instance": null}));
    let out = with_value(PASSWORD, vec![sql(json!({})), nowhere]);
    assert!(reaches(&out, ATK, "read", DB), "{out}");
}

fn rotation(more: Value) -> Value {
    let base = json!({"secret_id": "db", "location": "asia-northeast1", "project": P,
        "cloud_sql_single_user_credentials": [{"instance_id": "orders", "username": "app"}]});
    res(
        "google_secret_manager_regional_secret_managed_rotation.r",
        over(base, more),
    )
}

#[test]
fn a_regional_secret_is_read_as_a_global_one() {
    let on = json!({"project": P, "secret_id": "db", "location": "asia-northeast1"});
    let regional_grant = grant("secret_manager_regional_secret", "a", ACCESSOR, on.clone());
    let v = res(
        "google_secret_manager_regional_secret_version.v",
        json!({"secret": "projects/shop-prod/locations/asia-northeast1/secrets/db", "secret_data": PASSWORD}),
    );
    let base = [vec![regional(json!({})), v], known()].concat();
    let name = "SecretManagerRegionalSecretDb";
    for g in [regional_grant, on_project(ACCESSOR)] {
        let out = with([base.clone(), vec![g]].concat());
        assert_eq!(deeds(&out, name), "r", "{out}");
        assert!(decl(&out, name).contains("in: AsiaNortheast1"), "{out}");
        assert!(reaches(&out, ATK, "read", DB), "{out}");
    }
    // Another location, and the global secret of that name.
    let far = grant(
        "secret_manager_regional_secret",
        "a",
        ACCESSOR,
        over(on, json!({"location": "us-east1"})),
    );
    for g in [far, on_secret(ACCESSOR)] {
        let out = with([base.clone(), vec![g]].concat());
        assert_eq!(deeds(&out, name), "", "{out}");
    }
}

#[test]
fn a_secret_that_google_rotates_holds_a_login_of_its_instance() {
    let typed = || regional(json!({"secret_type": "CLOUD_SQL_DB_CREDENTIALS"}));
    let name = "SecretManagerRegionalSecretDb";
    let two = || {
        let other = sql_with("other", json!({}));
        let u = res(
            "google_sql_user.other",
            json!({"name": "o", "instance": "other", "project": P,
            "password": "fake-other-one"}),
        );
        [known(), vec![other, u, on_project(ACCESSOR)]].concat()
    };
    let out = with([vec![typed(), rotation(json!({}))], two()].concat());
    assert_eq!(
        field(&out, name, "unlocks").as_deref(),
        Some(LOGIN),
        "{out}"
    );
    assert!(!noted(&out, "what it unlocks is not proved"), "{out}");
    // Nothing says of which instance.
    let out = with([vec![typed()], two()].concat());
    for db in [DB, "SqlDatabaseInstanceOther"] {
        assert!(reaches(&out, ATK, "read", db), "{db}\n{out}");
    }
    note(&out, "it holds a login of some Cloud SQL instance");
}

fn key_file(of: &str, id: &str, pem: &str) -> String {
    json!({"type": "service_account", "project_id": P, "private_key_id": id, "private_key": pem,
           "client_email": email(of), "client_id": "1"})
    .to_string()
}

const PEM: &str = "-----BEGIN PRIVATE KEY-----\nZmFrZS1rZXktb2YtYWRtaW4tZm9yLXRlc3Rz\n-----END PRIVATE KEY-----\n";

fn sa_key(name: &str, file: Option<&str>, more: Value) -> Value {
    let base = json!({"service_account_id": format!("projects/{P}/serviceAccounts/{}", email(name)),
        "private_key": file.map(encoded)});
    res(
        &format!("google_service_account_key.{name}"),
        over(base, more),
    )
}

/// An account that may delete the database.
fn admin() -> Vec<Value> {
    vec![
        sa("admin"),
        grant(
            "project",
            "admin",
            "roles/cloudsql.admin",
            json!({"project": P, "member": member("admin")}),
        ),
        sql(json!({})),
        user("app", json!({"password": PASSWORD})),
    ]
}

#[test]
fn a_key_of_a_service_account_in_a_secret_is_the_account() {
    let file = key_file("admin", "0123", PEM);
    for id in [
        json!({}),
        json!({"service_account_id": email("admin")}),
        json!({"service_account_id": format!("projects/-/serviceAccounts/{}", email("admin"))}),
    ] {
        let k = sa_key("admin", Some(&file), id);
        for text in [
            file.clone(),
            encoded(&file),
            PEM.to_string(),
            json!({"k": encoded(&file)}).to_string(),
            // The line breaks as an env file writes them, in a value that is no JSON, and left out.
            format!("CLIENT=1\nKEY=\"{}\"\n", PEM.replace('\n', "\\n")),
            format!("KEY='{}'", PEM.replace('\n', " ")),
        ] {
            let out = with_value(&text, [admin(), vec![k.clone()]].concat());
            assert_eq!(unlocks(&out), "[ServiceAccountAdmin]", "{text}\n{out}");
            assert!(reaches(&out, ATK, "delete", DB), "{text}\n{out}");
            assert!(!noted(&out, WAY_OUT), "{text}\n{out}");
        }
    }
    let out = with_value(
        "nothing-here",
        [admin(), vec![sa_key("admin", Some(&file), json!({}))]].concat(),
    );
    assert_eq!(unlocks(&out), "", "{out}");
}

#[test]
fn a_key_the_state_does_not_give_is_read_as_the_account_it_names() {
    // Made elsewhere: the file says whose it is.
    let out = with_value(&key_file("admin", "0123", PEM), admin());
    assert_eq!(unlocks(&out), "[ServiceAccountAdmin]", "{out}");
    note(
        &out,
        "it holds a key of google_service_account.admin that is no google_service_account_key",
    );
    // The state does not give the key, or the secret.
    let out = with_value(
        &"x".repeat(60),
        [admin(), vec![sa_key("admin", None, json!({}))]].concat(),
    );
    assert_eq!(unlocks(&out), "[ServiceAccountAdmin]", "{out}");
    note(
        &out,
        "a key of google_service_account.admin is not in the state",
    );
    let k = sa_key("admin", Some(&key_file("admin", "0123", PEM)), json!({}));
    let out = with([vec![on_secret(ACCESSOR), secret(), k], admin()].concat());
    assert!(unlocks(&out).contains("ServiceAccountAdmin"), "{out}");
    // An account of no resource of the state, which a grant names.
    let out = with_value(
        &key_file("ops", "0123", PEM),
        vec![
            sql(json!({})),
            user("app", json!({"password": PASSWORD})),
            grant(
                "project",
                "ops",
                "roles/cloudsql.admin",
                json!({"project": P, "member": member("ops")}),
            ),
        ],
    );
    assert!(reaches(&out, ATK, "delete", DB), "{out}");
    note(
        &out,
        "it holds a key of serviceAccount:ops@shop-prod.iam.gserviceaccount.com",
    );
    // One that the state gives nothing.
    let out = with_value(&key_file("stranger", "0123", PEM), known());
    assert_eq!(unlocks(&out), "", "{out}");
    assert!(!out.contains("stranger"), "{out}");
}

fn hmac(more: Value) -> Value {
    let base = json!({"id": "projects/shop-prod/hmacKeys/GOOG1EFAKEFAKEFAKEFAKE", "project": P,
        "service_account_email": email("admin"), "access_id": "GOOG1EFAKEFAKEFAKEFAKE",
        "secret": "ZmFrZS1obWFjLXNlY3JldC1mb3ItdGVzdHMhISEh", "state": "ACTIVE"});
    res("google_storage_hmac_key.k", over(base, more))
}

#[test]
fn a_signing_key_in_a_secret_acts_on_buckets_only() {
    let base = || {
        let on = json!({"project": P, "member": member("admin")});
        [
            admin(),
            vec![
                bucket(json!({})),
                grant("project", "s", "roles/storage.objectAdmin", on),
            ],
        ]
        .concat()
    };
    let secret = "ZmFrZS1obWFjLXNlY3JldC1mb3ItdGVzdHMhISEh";
    for text in [
        secret.to_string(),
        json!({"access_id": "GOOG1EFAKEFAKEFAKEFAKE", "secret": secret}).to_string(),
    ] {
        let out = with_value(&text, [base(), vec![hmac(json!({}))]].concat());
        assert_eq!(unlocks(&out), "[ServiceAccountAdminHmac]", "{text}\n{out}");
        assert!(
            reaches(&out, ATK, "delete", "StorageBucketData"),
            "{text}\n{out}"
        );
        assert!(!reaches(&out, ATK, "delete", DB), "{text}\n{out}");
    }
    // A key of no resource of the state is one of some account.
    let text = json!({"id": "GOOG1EOTHEROTHEROTHERO", "secret": "fake-other-secret"}).to_string();
    let out = with_value(&text, base());
    assert_eq!(unlocks(&out), "[ServiceAccountAdminHmac]", "{out}");
    note(
        &out,
        "it holds a signing key that is no google_storage_hmac_key of the state",
    );
    let unknown = hmac(json!({"secret": null}));
    let out = with_value(&"fake-other-".repeat(4), [base(), vec![unknown]].concat());
    note(
        &out,
        "(a signing key of google_service_account.admin is not in the state",
    );
    // One of an account that does nothing to a bucket opens nothing.
    let out = with_value(secret, [admin(), vec![hmac(json!({}))]].concat());
    assert_eq!(unlocks(&out), "", "{out}");
}

// ---- secrets the state proves ----------------------------------------------------------------------

#[test]
fn a_secret_that_only_a_version_or_a_grant_names_is_a_component() {
    let data = res(
        "data.google_secret_manager_secret_version.v",
        json!({"secret": "ext", "project": "shop-dev",
        "secret_data": PASSWORD}),
    );
    let access = res(
        "data.google_secret_manager_secret_version_access.v",
        json!({"secret": "ext",
        "project": "shop-dev", "secret_data": PASSWORD}),
    );
    let on_dev = grant("project", "dev", ACCESSOR, json!({"project": "shop-dev"}));
    for v in [data, access] {
        let out = with([known(), vec![v.clone(), on_dev.clone()]].concat());
        assert!(reaches(&out, ATK, "read", DB), "{out}");
        let out = with([known(), vec![v, on_project(ACCESSOR)]].concat());
        assert!(!reaches(&out, ATK, "read", DB), "{out}");
    }
    // A grant on it proves that it exists, and nothing of what it holds.
    let on = json!({"secret_id": "projects/shop-dev/secrets/ext"});
    let out = with(
        [
            known(),
            vec![grant("secret_manager_secret", "a", ACCESSOR, on.clone())],
        ]
        .concat(),
    );
    assert!(reaches(&out, ATK, "read", DB), "{out}");
    note(&out, "the state has no version of it");
    // Two that name it name one.
    let v = res(
        "google_secret_manager_secret_version.v",
        json!({"secret": "projects/shop-dev/secrets/ext", "secret_data": "nothing-here"}),
    );
    let out = with(
        [
            known(),
            vec![grant("secret_manager_secret", "a", ACCESSOR, on), v],
        ]
        .concat(),
    );
    assert!(!reaches(&out, ATK, "read", DB), "{out}");
}

// ---- both clouds in one state ------------------------------------------------------------------------

fn aws_reader() -> Vec<Value> {
    let arn = "arn:aws:secretsmanager:ap-northeast-1:111111111111:secret:db-AbCdEf";
    let doc = |s: Value| json!({"Version": "2012-10-17", "Statement": s}).to_string();
    let allow =
        json!([{"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": arn}]);
    vec![
        res(
            "aws_iam_role.atk",
            json!({"name": "atk", "arn": "arn:aws:iam::111111111111:role/atk",
            "assume_role_policy": doc(json!([]))}),
        ),
        res(
            "aws_iam_role_policy.atk",
            json!({"name": "atk", "role": "atk", "policy": doc(allow)}),
        ),
        res(
            "aws_secretsmanager_secret.db",
            json!({"arn": arn, "id": arn, "name": "db"}),
        ),
    ]
}

fn aws_version(text: &str) -> Value {
    let arn = "arn:aws:secretsmanager:ap-northeast-1:111111111111:secret:db-AbCdEf";
    res(
        "aws_secretsmanager_secret_version.v",
        json!({"secret_id": arn, "arn": arn, "secret_string": text}),
    )
}

fn aws_db(password: Value) -> Value {
    res(
        "aws_db_instance.ledger",
        json!({"arn": "arn:aws:rds:ap-northeast-1:111111111111:db:ledger",
        "id": "ledger", "identifier": "ledger", "region": "ap-northeast-1",
        "availability_zone": "ap-northeast-1a", "engine": "postgres", "username": "app",
        "password": password}),
    )
}

#[test]
fn a_secret_of_one_cloud_opens_a_database_of_the_other() {
    let aws = "fake-word-of-ledger";
    let out = with_value(aws, [known(), vec![aws_db(json!(aws))]].concat());
    assert_eq!(unlocks(&out), "[DbInstanceLedgerLogin]", "{out}");
    assert!(reaches(&out, ATK, "read", "DbInstanceLedger"), "{out}");
    let out = import(&[aws_reader(), vec![aws_version(PASSWORD)], known()].concat());
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    // Both write a login, and there is one home of them.
    let all = [
        aws_reader(),
        vec![aws_version(PASSWORD), aws_db(json!(aws))],
        known(),
        vec![sa("atk"), on_secret(ACCESSOR), secret(), value(aws)],
    ]
    .concat();
    let out = import(&all);
    assert_eq!(out.matches("const Derived: ").count(), 1, "{out}");
    assert_eq!(
        out.matches("const SqlDatabaseInstanceOrdersLogin: ")
            .count(),
        1,
        "{out}"
    );
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    assert!(
        !reaches(&out, "IamRoleAtk", "read", "DbInstanceLedger"),
        "{out}"
    );
    assert!(reaches(&out, ATK, "read", "DbInstanceLedger"), "{out}");
    assert!(!reaches(&out, ATK, "read", DB), "{out}");
}

#[test]
fn what_is_not_known_of_one_cloud_is_open_to_the_secrets_of_the_other() {
    // A secret of unknown value, a database of a known password.
    let aws = "fake-word-of-ledger";
    let out = with([vec![on_secret(ACCESSOR), secret(), aws_db(json!(aws))]].concat());
    assert!(reaches(&out, ATK, "read", "DbInstanceLedger"), "{out}");
    let out = import(&[aws_reader(), known()].concat());
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    // A secret of a known value, a database of an unknown password.
    let out = with_value("some-longer-text", vec![aws_db(json!(null))]);
    assert!(reaches(&out, ATK, "read", "DbInstanceLedger"), "{out}");
    let open = vec![sql(json!({})), user("app", json!({}))];
    let out = import(&[aws_reader(), vec![aws_version("some-longer-text")], open].concat());
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
    // The place of a login in one cloud says nothing of the secrets of the other.
    let all = [
        aws_reader(),
        known(),
        vec![sa("atk"), on_secret(ACCESSOR), secret(), value(PASSWORD)],
    ];
    let out = import(&all.concat());
    assert!(reaches(&out, "IamRoleAtk", "read", DB), "{out}");
}

// ---- no value leaves the import --------------------------------------------------------------------

/// A state whose every secret attribute of Google holds a mark, in the clear and encoded, and the marks.
fn planted() -> (Value, Vec<String>) {
    let mark = |n: &str| format!("ZQXJ-planted-{n}");
    let raw = [
        "password",
        "root",
        "short",
        "json",
        "nested",
        "broken",
        "email",
        "keyid",
        "pem",
        "hmacsecret",
        "hmacid",
        "raw",
        "object",
        "ciphertext",
        "dual",
        "data",
        "access",
        "regional",
        "rotation",
        "disk",
        "replica",
        "replicakey",
        "binary",
        "template",
        "kms",
        "parameter",
        "annotation",
    ];
    let mut marks: Vec<String> = raw.iter().map(|n| mark(n)).collect();
    let mut all = vec![
        sa("atk"),
        sa("admin"),
        on_project(ACCESSOR),
        bucket(json!({})),
        key(),
    ];
    all.push(grant(
        "project",
        "s",
        "roles/storage.objectAdmin",
        json!({"project": P, "member": member("admin")}),
    ));
    let file = json!({"type": "service_account", "private_key_id": mark("keyid"), "private_key": mark("pem"),
        "client_email": format!("{}@{P}.iam.gserviceaccount.com", mark("email"))}).to_string();
    let coded = encoded(&mark("binary"));
    let texts = [
        mark("password"),
        json!({"password": mark("json"), "in": json!({"password": mark("nested")}).to_string()})
            .to_string(),
        format!("{{\"password\": \"{}", mark("broken")),
        file.clone(),
        encoded(&file),
        json!({"access_id": format!("GOOG1E{}", mark("hmacid")), "secret": mark("hmacsecret")})
            .to_string(),
        "ab".to_string(),
    ];
    for (n, text) in texts.iter().enumerate() {
        let id = format!("projects/shop-prod/secrets/s{n}");
        all.push(res(
            &format!("google_secret_manager_secret.s{n}"),
            json!({"id": id, "secret_id": format!("s{n}"), "project": P}),
        ));
        all.push(res(
            &format!("google_secret_manager_secret_version.s{n}"),
            json!({"secret": id, "secret_data": text}),
        ));
    }
    for (n, data) in [coded.clone(), format!("%{}", mark("binary"))]
        .iter()
        .enumerate()
    {
        let id = format!("projects/shop-prod/secrets/b{n}");
        all.push(res(
            &format!("google_secret_manager_secret.b{n}"),
            json!({"id": id, "secret_id": format!("b{n}"), "project": P}),
        ));
        all.push(res(
            &format!("google_secret_manager_secret_version.b{n}"),
            json!({"secret": id, "secret_data": data, "is_secret_data_base64": true}),
        ));
    }
    for (address, name) in [
        ("data.google_secret_manager_secret_version.d", "data"),
        (
            "data.google_secret_manager_secret_version_access.d",
            "access",
        ),
        (
            "google_secret_manager_regional_secret_version.d",
            "regional",
        ),
    ] {
        all.push(res(
            address,
            json!({"secret": format!("x{name}"), "project": P,
            "location": "asia-northeast1", "secret_data": mark(name)}),
        ));
    }
    all.push(regional(json!({"secret_type": "CLOUD_SQL_DB_CREDENTIALS"})));
    all.push(rotation(json!({"cloud_sql_single_user_credentials":
        [{"instance_id": "orders", "username": "app", "password": mark("rotation")}]})));
    all.push(sql(
        json!({"root_password": mark("root"), "replica_configuration":
        [{"password": mark("replica"), "client_key": mark("replicakey")}]}),
    ));
    all.push(user("app", json!({"password": mark("password")})));
    all.push(user(
        "adm",
        json!({"password": mark("short"), "dual_password_type": "DUAL_PASSWORD"}),
    ));
    all.push(user("dual", json!({"password": mark("dual")})));
    all.push(sa_key("admin", Some(&file), json!({})));
    all.push(hmac(
        json!({"secret": mark("hmacsecret"), "access_id": format!("GOOG1E{}", mark("hmacid"))}),
    ));
    all.push(instance(
        json!({"boot_disk": [{"disk_encryption_key_raw": mark("raw")}],
        "metadata_startup_script": mark("template")}),
    ));
    all.push(res(
        "google_compute_disk.d",
        json!({"name": "d", "disk_encryption_key": [{"raw_key": mark("disk")}]}),
    ));
    all.push(res(
        "google_storage_bucket_object.o",
        json!({"bucket": "data", "name": "o",
        "customer_encryption": [{"encryption_key": mark("object")}]}),
    ));
    all.push(res(
        "google_kms_secret_ciphertext.c",
        json!({"crypto_key": KEY, "plaintext": mark("ciphertext")}),
    ));
    for ty in ["google_kms_secret", "google_kms_secret_asymmetric"] {
        let attrs = json!({"crypto_key": KEY, "plaintext": mark("kms")});
        all.push(res(&format!("data.{ty}.x"), attrs));
    }
    let noted = json!({"annotations": {"password": mark("annotation")}, "secret_id": "listed", "project": P});
    for ty in [
        "google_secret_manager_secret",
        "google_secret_manager_regional_secret",
    ] {
        all.push(res(&format!("data.{ty}.x"), noted.clone()));
        all.push(res(
            &format!("data.{ty}s.x"),
            json!({"secrets": [noted.clone()]}),
        ));
    }
    all.push(res(
        "google_parameter_manager_parameter_version.v",
        json!({"parameter_data": mark("parameter")}),
    ));
    marks.push(coded);
    marks.push(encoded(&file));
    (state(&all), marks)
}

fn silent(run: &Run, marks: &[String], what: &str) {
    for text in [&run.stdout, &run.stderr] {
        for m in marks.iter().map(String::as_str).chain(["ZQXJ", "planted"]) {
            assert!(!text.contains(m), "{what} prints {m}:\n{text}");
        }
    }
}

#[test]
fn no_value_of_a_secret_is_printed() {
    let (state, marks) = planted();
    let text = state.to_string();
    for m in &marks {
        assert!(text.contains(m.as_str()), "{m} is not planted");
    }
    let (_dir, path) = state_file(&state);
    let run = infracle(&["import", "terraform", &path]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    silent(&run, &marks, "import");
    let out = run.stdout.clone();
    assert!(out.contains("unlocks: ["), "{out}");
    let target = format!("cannot({ATK}, \"read\", {DB})");
    // A model that differs in what the values prove, so that drift has something to say.
    let stale: String = out
        .lines()
        .filter(|l| !l.contains("Login: PermissionSet"))
        // The metadata of the machine is planted too (docs/compute-roles.md, P51e).
        .map(|l| match l.contains("runsAs: [") {
            true => l
                .replace("uncertain(SqlDatabaseInstanceOrdersLogin)", "")
                .replace("SqlDatabaseInstanceOrdersLogin", "")
                .replace("[, ", "[")
                .replace(", ]", "]"),
            false => l.to_string(),
        })
        .map(|l| {
            let at = l.find(", unlocks: [");
            at.map_or(l.to_string(), |at| {
                let end = l[at..].find(']').unwrap() + at + 1;
                format!("{}{}", &l[..at], &l[end..])
            }) + "\n"
        })
        .collect();
    assert_ne!(stale, out);
    for (name, text) in [("the same", &out), ("a stale", &stale)] {
        let (_model_dir, model) = fixture(&format!("{text}\n{target}\n"));
        for args in [
            vec!["check", &model],
            vec!["verify", &model],
            vec!["compromise", &model],
            vec!["drift", &model, &path],
        ] {
            let run = infracle(&args);
            assert!(!run.stderr.contains("Usage:"), "{args:?}: {}", run.stderr);
            silent(&run, &marks, &format!("{args:?} of {name} model"));
            if args[0] == "drift" {
                let differs = run.stdout.contains("unlocks:") || run.stderr.contains("unlocks:");
                assert_eq!(differs, name == "a stale", "{}{}", run.stdout, run.stderr);
            }
        }
        let (_file_dir, file) = fixture(text);
        let run = infracle(&["import", "terraform", &path, "-o", &file, "--check"]);
        assert_eq!(
            run.code,
            i32::from(name == "a stale"),
            "{}{}",
            run.stdout,
            run.stderr
        );
        silent(&run, &marks, &format!("import --check of {name} file"));
    }
}

#[test]
fn a_state_that_cannot_be_read_prints_no_value() {
    let (state, marks) = planted();
    let with_key = |key: &str, value: Option<Value>| {
        let mut s = state.clone();
        for r in s["values"]["root_module"]["resources"]
            .as_array_mut()
            .unwrap()
        {
            match &value {
                Some(v) => r[key] = v.clone(),
                None => {
                    r.as_object_mut().unwrap().remove(key);
                }
            }
        }
        s
    };
    for broken in [
        with_key("address", None),
        with_key("type", None),
        with_key("index", Some(json!({"ZQXJ": "planted"}))),
        with_key("values", Some(json!("ZQXJ-planted"))),
    ] {
        let (_dir, path) = state_file(&broken);
        silent(&infracle(&["import", "terraform", &path]), &marks, "import");
    }
    // Each attribute of another type than the provider writes.
    let mut s = state.clone();
    for r in s["values"]["root_module"]["resources"]
        .as_array_mut()
        .unwrap()
    {
        let secret = r["type"].as_str().unwrap().contains("secret_version")
            || r["mode"] == "data"
            || r["type"] == "google_sql_user"
            || r["type"] == "google_service_account_key";
        if secret {
            for v in r["values"].as_object_mut().unwrap().values_mut() {
                *v = json!([v.clone(), {"ZQXJ": v.clone()}]);
            }
        }
    }
    let (_dir, path) = state_file(&s);
    silent(
        &infracle(&["import", "terraform", &path]),
        &marks,
        "import of odd types",
    );
    let text = state.to_string();
    for cut in [text.len() / 3, text.len() / 2, text.len() - 9] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        std::fs::write(&path, &text[..cut]).unwrap();
        let run = infracle(&["import", "terraform", &path.display().to_string()]);
        assert_ne!(run.code, 0);
        silent(&run, &marks, "import of a cut file");
    }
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

#[test]
fn drift_compares_what_a_secret_unlocks() {
    let all = [
        vec![
            sa("atk"),
            bucket(json!({})),
            on_secret(ACCESSOR),
            secret(),
            value(PASSWORD),
        ],
        known(),
    ]
    .concat();
    let out = import(&all);
    assert!(
        !drift(&out, &all).contains("unlocks"),
        "{}",
        drift(&out, &all)
    );
    let none = out.replace(&format!("unlocks: {LOGIN}"), "unlocks: []");
    assert_ne!(none, out);
    let text = drift(&none, &all);
    assert!(text.contains("unlocks: model"), "{text}");
    // What is only assumed may be ruled out by the model.
    let open = [
        vec![sa("atk"), bucket(json!({})), on_secret(ACCESSOR), secret()],
        known(),
    ]
    .concat();
    let ruled = import(&open).replace(&format!("unlocks: {LOGIN}"), "unlocks: []");
    assert!(
        !drift(&ruled, &open).contains("unlocks"),
        "{}",
        drift(&ruled, &open)
    );
}

#[test]
fn a_secret_that_only_a_data_source_names_may_hold_every_login() {
    let global = json!({"id": "projects/shop-prod/secrets/db", "secret_id": "db", "project": P});
    let regional = over(global.clone(), json!({"location": "asia-northeast1"}));
    let base = || vec![sql(json!({})), user("app", json!({"password": PASSWORD}))];
    for (ty, attrs) in [
        ("google_secret_manager_secret", global),
        ("google_secret_manager_regional_secret", regional),
    ] {
        let data = res(&format!("data.{ty}.db"), attrs);
        let out = with([base(), vec![data.clone(), on_project(ACCESSOR)]].concat());
        assert!(reaches(&out, ATK, "read", DB), "{ty}\n{out}");
        note(&out, "the state has no version of it");
        assert!(out.contains("SecretDb: Component = "), "{out}");
    }
    // One that is a resource too is one secret.
    let data = res(
        "data.google_secret_manager_secret.db",
        json!({"id": "projects/shop-prod/secrets/db", "secret_id": "db", "project": P}),
    );
    let out = with([base(), vec![secret(), data]].concat());
    assert_eq!(out.matches("type: \"secret\"").count(), 1, "{out}");
}

#[test]
fn a_data_source_that_holds_a_secret_and_is_not_read_is_listed() {
    let hidden = "fake-plain-text";
    for ty in [
        "google_secret_manager_secrets",
        "google_secret_manager_regional_secrets",
        "google_kms_secret",
        "google_kms_secret_asymmetric",
    ] {
        let out = with(vec![res(
            &format!("data.{ty}.x"),
            json!({"plaintext": hidden}),
        )]);
        let line = format!("// not modeled: data.{ty}.x (data.{ty})");
        assert!(out.contains(&line), "{out}");
        assert!(!out.contains(hidden), "{out}");
    }
}

// ---- where the state does not say what lies above -----------------------------------------------------

fn project(more: Value) -> Value {
    let base = json!({"id": format!("projects/{P}"), "project_id": P, "number": NUMBER,
        "folder_id": null, "org_id": null});
    res("google_project.p", over(base, more))
}

fn on_org(role: &str) -> Value {
    grant("organization", "o", role, json!({"org_id": "999"}))
}

fn on_folder(role: &str) -> Value {
    grant("folder", "f", role, json!({"folder": "folders/77"}))
}

fn folder_in(id: &str, parent: &str) -> Value {
    let name = format!("folders/{id}");
    let attrs = json!({"id": name, "name": name, "folder_id": id, "parent": parent});
    res(&format!("google_folder.f{id}"), attrs)
}

#[test]
fn an_organization_is_over_a_folder_whose_parent_the_state_does_not_give() {
    let under = || project(json!({"folder_id": "77"}));
    let out = with(vec![secret(), under(), on_org(ACCESSOR)]);
    assert!(reaches(&out, ATK, "read", SECRET), "{out}");
    note(
        &out,
        "no google_folder of the state gives where folders/77 lies; organizations/999",
    );
    // The state says of which organization it is.
    let known = folder_in("77", "organizations/888");
    let out = with(vec![secret(), under(), known, on_org(ACCESSOR)]);
    assert!(!reaches(&out, ATK, "read", SECRET), "{out}");
}

#[test]
fn a_folder_and_an_organization_are_both_over_a_project_the_state_does_not_hold() {
    let org = || folder_in("77", "organizations/999");
    for grants in [
        vec![on_org("roles/viewer"), on_folder(ACCESSOR)],
        vec![on_folder(ACCESSOR), on_org("roles/viewer")],
        vec![on_org(ACCESSOR), on_folder("roles/viewer")],
    ] {
        let mut all = vec![secret(), org()];
        all.extend(grants);
        let out = with(all);
        assert!(reaches(&out, ATK, "read", SECRET), "{out}");
    }
    // Who sets the policy of a folder sets it for each project that may lie in it.
    let out = with(vec![
        secret(),
        on_org("roles/viewer"),
        on_folder("roles/resourcemanager.folderAdmin"),
    ]);
    assert!(reaches(&out, ATK, "read", SECRET), "{out}");
}

#[test]
fn a_deny_of_a_folder_does_not_close_a_project_that_may_lie_elsewhere() {
    let shut = || {
        let mut d = deny("d", &["secretmanager.googleapis.com/*.*"], json!({}));
        d["values"]["parent"] = json!("cloudresourcemanager.googleapis.com%2Ffolders%2F77");
        d
    };
    let admin = || on_project("roles/secretmanager.admin");
    // The grant on the folder makes no proof of what lies in it.
    let other = || {
        grant(
            "folder",
            "v",
            "roles/viewer",
            json!({"folder": "folders/77"}),
        )
    };
    let out = with(vec![secret(), admin(), other(), shut()]);
    for deed in ["read", "write", "delete"] {
        assert!(reaches(&out, ATK, deed, SECRET), "{deed} {out}");
    }
    let part = "the state does not give whether the project shop-prod lies in folders/77; the deny";
    note(&out, part);
    let inside = project(json!({"folder_id": "77"}));
    let out = with(vec![secret(), admin(), other(), shut(), inside]);
    for deed in ["read", "write", "delete"] {
        assert!(!reaches(&out, ATK, deed, SECRET), "{deed} {out}");
    }
}

#[test]
fn who_a_deny_leaves_out_and_who_sets_the_policy_reads_the_secret() {
    let shut = |left_out: Value| {
        let all = [
            "secretmanager.googleapis.com/versions.access",
            "secretmanager.googleapis.com/secrets.backup",
            "secretmanager.googleapis.com/backups.restore",
        ];
        deny("d", &all, json!({"exception_principals": left_out}))
    };
    let atk = format!(
        "principal://iam.googleapis.com/projects/-/serviceAccounts/{}",
        email("atk")
    );
    let everyone = |role: &str| {
        let on = json!({"project": P, "secret_id": "db", "member": "allUsers"});
        grant("secret_manager_secret", "all", role, on)
    };
    let (role, id) = custom("p", &["secretmanager.secrets.setIamPolicy"]);
    let some = || vec![secret(), sa("other"), role.clone()];
    // The attacker gives itself the access, by its own grant or by one to everybody.
    for grants in [
        vec![
            on_secret(&id),
            everyone("roles/secretmanager.secretVersionAdder"),
        ],
        vec![everyone(&id)],
    ] {
        let out = with([some(), grants, vec![shut(json!([atk]))]].concat());
        assert!(reaches(&out, ATK, "read", SECRET), "{out}");
        note(
            &out,
            "it is read as not binding who holds only what is granted to everybody",
        );
    }
    // Nobody sets the policy: whom the rule leaves out reads the open secret, and no other does.
    let out = with([some(), vec![everyone(ACCESSOR), shut(json!([atk]))]].concat());
    assert!(reaches(&out, ATK, "read", SECRET), "{out}");
    assert!(
        !reaches(&out, "ServiceAccountOther", "read", SECRET),
        "{out}"
    );
    // Whom it binds gives nobody the access.
    let out = with([some(), vec![everyone(&id), shut(json!([]))]].concat());
    assert!(!reaches(&out, ATK, "read", SECRET), "{out}");
}

#[test]
fn an_exception_may_hold_the_service_accounts_of_a_project_that_may_lie_in_the_folder() {
    let folder =
        "principalSet://cloudresourcemanager.googleapis.com/folders/77/type/ServiceAccount";
    let every = ["secretmanager.googleapis.com/*.*"];
    let shut = || deny("d", &every, json!({"exception_principals": [folder]}));
    let base = || {
        vec![
            secret(),
            on_secret(ACCESSOR),
            shut(),
            on_folder("roles/viewer"),
        ]
    };
    let out = with(base());
    assert!(reaches(&out, ATK, "read", SECRET), "{out}");
    let elsewhere = project(json!({"org_id": "999"}));
    let out = with([base(), vec![elsewhere]].concat());
    assert!(!reaches(&out, ATK, "read", SECRET), "{out}");
}

#[test]
fn the_deny_admin_of_an_organization_that_may_be_above_lifts_the_deny() {
    let shut = || {
        let mut d = deny("d", &["secretmanager.googleapis.com/*.*"], json!({}));
        d["values"]["parent"] = json!("cloudresourcemanager.googleapis.com%2Ffolders%2F77");
        d
    };
    let inside = || project(json!({"folder_id": "77"}));
    let admin = || on_org("roles/iam.denyAdmin");
    let base = || vec![secret(), on_secret(ACCESSOR), shut(), inside(), admin()];
    let out = with(base());
    assert!(reaches(&out, ATK, "read", SECRET), "{out}");
    let known = folder_in("77", "organizations/888");
    let out = with([base(), vec![known]].concat());
    assert!(!reaches(&out, ATK, "read", SECRET), "{out}");
}

#[test]
fn whom_a_deny_names_opens_the_project_to_somebody_else() {
    let named = |permissions: &[&str], left_out: Value| {
        let atk = format!(
            "principal://iam.googleapis.com/projects/-/serviceAccounts/{}",
            email("atk")
        );
        let more = json!({"denied_principals": [atk], "exception_principals": left_out});
        deny("d", permissions, more)
    };
    let every = "secretmanager.googleapis.com/*.*";
    let access = [every, "storage.googleapis.com/objects.get"];
    let set = "cloudresourcemanager.googleapis.com/projects.setIamPolicy";
    let admin = || on_project("roles/resourcemanager.projectIamAdmin");
    let stores = || vec![secret(), bucket(json!({}))];
    let out = with([stores(), vec![admin(), named(&access, json!([]))]].concat());
    for target in [SECRET, "StorageBucketData"] {
        assert!(reaches(&out, ATK, "read", target), "{target}\n{out}");
    }
    // One that is denied the setting too opens it to nobody.
    let all = [access[0], access[1], set];
    let out = with([stores(), vec![admin(), named(&all, json!([]))]].concat());
    for target in [SECRET, "StorageBucketData"] {
        assert!(!reaches(&out, ATK, "read", target), "{target}\n{out}");
    }
    // Nor does a rule that binds everybody but a person let in whom it was opened to.
    let person = "principal://goog/subject/x@e.example";
    let but = deny("e", &[every], json!({"exception_principals": [person]}));
    let on = json!({"project": P, "member": "user:x@e.example"});
    let known = grant("project", "x", "roles/viewer", on);
    let some = vec![known, admin(), named(&access, json!([])), but];
    let out = with([stores(), some].concat());
    assert!(!reaches(&out, ATK, "read", SECRET), "{out}");
    assert!(reaches(&out, ATK, "read", "StorageBucketData"), "{out}");
    // Without a rule that names somebody nothing is added.
    let out = with([stores(), vec![admin()]].concat());
    assert!(!out.contains("is opened to"), "{out}");
}

#[test]
fn a_folder_grant_reaches_a_project_in_a_folder_the_state_does_not_place() {
    let base = || {
        vec![
            secret(),
            project(json!({"folder_id": "456"})),
            on_folder(ACCESSOR),
        ]
    };
    // Decision O2 (docs/grant-scope.md), case gcp-13c.
    let out = with(base());
    assert!(reaches(&out, ATK, "read", SECRET), "{out}");
    note(&out, "no google_folder of the state gives where folders/456 lies; folders/77 is read as above it");
    // The state places the folder elsewhere, or the one of the grant below it.
    for known in [
        folder_in("456", "organizations/999"),
        folder_in("77", "folders/456"),
    ] {
        let out = with([base(), vec![known]].concat());
        assert!(!reaches(&out, ATK, "read", SECRET), "{out}");
        assert!(!noted(&out, "folders/77 is read as above it"), "{out}");
    }
}

#[test]
fn an_exception_may_hold_the_accounts_of_a_folder_the_state_does_not_place() {
    let of = "principalSet://cloudresourcemanager.googleapis.com/folders/77/type/ServiceAccount";
    let every = ["secretmanager.googleapis.com/*.*"];
    let shut = || deny("d", &every, json!({"exception_principals": [of]}));
    let base = || vec![secret(), on_secret(ACCESSOR), shut()];
    // No grant names the folder.
    for place in [vec![], vec![project(json!({"folder_id": "456"}))]] {
        let out = with([base(), place].concat());
        assert!(reaches(&out, ATK, "read", SECRET), "{out}");
    }
    let place = vec![
        project(json!({"folder_id": "456"})),
        folder_in("456", "organizations/999"),
    ];
    let out = with([base(), place].concat());
    assert!(!reaches(&out, ATK, "read", SECRET), "{out}");
}

#[test]
fn an_exception_may_hold_the_accounts_of_a_project_whose_number_the_state_does_not_give() {
    let of = "principalSet://cloudresourcemanager.googleapis.com/projects/555/type/ServiceAccount";
    let every = ["secretmanager.googleapis.com/*.*"];
    let shut = || deny("d", &every, json!({"exception_principals": [of]}));
    let plain = || secret_with(json!({"name": null}));
    let base = || vec![plain(), on_secret(ACCESSOR), shut()];
    let out = with(base());
    assert!(reaches(&out, ATK, "read", SECRET), "{out}");
    let out = with([base(), vec![number(P, NUMBER)]].concat());
    assert!(!reaches(&out, ATK, "read", SECRET), "{out}");
}

#[test]
fn what_is_made_outside_terraform_and_may_be_in_a_secret_has_a_note() {
    let later = "a version added to it outside Terraform is in no state";
    let made = "a key made outside Terraform is in no state";
    let out = with_value("nothing", known());
    note(&out, later);
    assert!(!noted(&out, made), "{out}");
    let out = with(vec![on_secret(ACCESSOR), secret()]);
    note(&out, made);
    assert!(!noted(&out, later), "{out}");
}

#[test]
fn an_hsm_proposal_is_of_the_project_and_not_of_a_ring() {
    let (role, id) = custom("p", &["cloudkms.singleTenantHsmInstanceProposals.execute"]);
    let ring = grant("kms_key_ring", "r", &id, json!({"key_ring_id": RING}));
    let hsm = key_with(json!({"version_template": [{"protection_level": "HSM_SINGLE_TENANT"}]}));
    let out = with(vec![hsm, role, ring]);
    assert!(!reaches(&out, ATK, "delete", K), "{out}");
}
