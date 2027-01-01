//! Completion, rename and files that change on disk, over `infracle lsp` (docs/lsp.md,
//! "stage 2").

mod lsp_client;

use infracle_core::types::Root;
use lsp_client::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A temporary directory with a path that has no symbolic link in it.
fn temp() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(tmp.path()).unwrap();
    (tmp, dir)
}

/// `text` with the cursor marker `§` taken out, and the position it stood at.
fn cursor(text: &str) -> (String, usize, usize) {
    let at = text.find('§').expect("a cursor marker");
    let before = &text[..at];
    let line = before.matches('\n').count();
    let start = before.rfind('\n').map_or(0, |i| i + 1);
    let character = before[start..].encode_utf16().count();
    (text.replacen('§', "", 1), line, character)
}

/// The completion items at the marker, after the document is set to the text without it.
fn items_at(server: &mut Client, path: &Path, marked: &str) -> Vec<Value> {
    let (text, line, character) = cursor(marked);
    server.change(path, &text);
    server.settle();
    let result = server.request(
        "textDocument/completion",
        json!({ "textDocument": { "uri": uri(path) },
                "position": { "line": line, "character": character },
                "context": { "triggerKind": 1 } }),
    );
    result.as_array().cloned().unwrap_or_default()
}

fn labels(items: &[Value]) -> Vec<String> {
    items
        .iter()
        .map(|i| i["label"].as_str().unwrap().to_string())
        .collect()
}

fn label_set(items: &[Value]) -> BTreeSet<String> {
    labels(items).into_iter().collect()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// A model with a name of each kind a relation can ask for, held as the last good resolution
/// while the text is edited.
const MODEL: &str = "import { Ec2Instance } from \"aws\"\n\
interface Vm extends Component { type = \"vm\"  estimate = 99.9 }\n\
const Tokyo: Region = { label: \"t\" }\n\
const Az1: Zone = { label: \"az1\", in: Tokyo }\n\
const Web: Vm = { label: \"web\", in: Az1, fulfils: Tier }\n\
const Tier: Role = { label: \"tier\" }\n\
const Net: Network = { label: \"net\" }\n\
const Fw: Firewall = { label: \"fw\" }\n\
const Db: Ec2Instance = { label: \"db\", in: Az1 }\n";

fn open_model() -> (Client, tempfile::TempDir, PathBuf) {
    let (tmp, dir) = temp();
    let path = dir.join("a.infra");
    let (mut server, _) = Client::start(&[]);
    server.open(&path, MODEL);
    server.settle();
    (server, tmp, path)
}

#[test]
fn a_type_annotation_offers_the_types_of_the_scope_and_the_built_in_kinds() {
    let (mut server, _tmp, path) = open_model();
    let items = items_at(&mut server, &path, &format!("{MODEL}const X: §"));
    let names = label_set(&items);
    for expected in [
        "Vm",
        "Ec2Instance",
        "Zone",
        "Region",
        "Component",
        "Role",
        "Service",
        "Scenario",
        "Property",
        "Network",
        "Link",
        "Flow",
        "Firewall",
        "Domain",
    ] {
        assert!(names.contains(expected), "{expected} in {names:?}");
    }
    // The local interface comes before the built-in kinds.
    let rank = |name: &str| {
        items.iter().find(|i| i["label"] == name).unwrap()["sortText"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert!(rank("Vm") < rank("Component"));
    // Not after the `:` of a field, nor in a comment or a string.
    assert!(items_at(&mut server, &path, &format!("{MODEL}const X §")).is_empty());
    assert!(items_at(&mut server, &path, &format!("{MODEL}// const X: §")).is_empty());
    assert!(items_at(
        &mut server,
        &path,
        &format!("{MODEL}const X: Component = {{ label: \"§")
    )
    .is_empty());
}

#[test]
fn field_names_are_the_unwritten_fields_of_the_root_kind_required_ones_first() {
    let (mut server, _tmp, path) = open_model();
    let roots = [
        (Root::Domain, "Domain"),
        (Root::Component, "Component"),
        (Root::Role, "Role"),
        (Root::Service, "Service"),
        (Root::Scenario, "Scenario"),
        (Root::Property, "Property"),
        (Root::Network, "Network"),
        (Root::Link, "Link"),
        (Root::Flow, "Flow"),
        (Root::Firewall, "Firewall"),
        (Root::PermissionSet, "PermissionSet"),
        (Root::Account, "Account"),
        (Root::Policy, "Policy"),
        (Root::Guardrail, "Guardrail"),
    ];
    assert_eq!(roots.len(), Root::ALL.len());
    for (root, ty) in roots {
        let items = items_at(&mut server, &path, &format!("{MODEL}const X: {ty} = {{ §"));
        let expected: BTreeSet<String> = root
            .fields()
            .iter()
            .filter(|f| !f.interface_only)
            .map(|f| f.name.to_string())
            .collect();
        assert_eq!(label_set(&items), expected, "{ty}");
        // The required ones are the first in the list's order.
        let order: Vec<_> = {
            let mut sorted: Vec<_> = items.iter().collect();
            sorted.sort_by_key(|i| i["sortText"].as_str().unwrap().to_string());
            sorted
                .iter()
                .map(|i| i["label"].as_str().unwrap().to_string())
                .collect()
        };
        let required: Vec<_> = root
            .fields()
            .iter()
            .filter(|f| f.required)
            .map(|f| f.name.to_string())
            .collect();
        assert_eq!(&order[..required.len()], required.as_slice(), "{ty}");
        assert!(required.contains(&"label".to_string()), "{ty}");
    }
    // The tables hold what the resolver's messages say: spot checks against the notation.
    let component = label_set(&items_at(
        &mut server,
        &path,
        &format!("{MODEL}const X: Component = {{ §"),
    ));
    assert!(component.contains("fulfils") && component.contains("guardedBy"));
    assert!(!component.contains("holds") && !component.contains("level"));
    let link = items_at(&mut server, &path, &format!("{MODEL}const X: Link = {{ §"));
    assert_eq!(labels(&link).iter().filter(|l| *l == "between").count(), 1);
    let between = link.iter().find(|i| i["label"] == "between").unwrap();
    assert_eq!(between["insertText"], "between: ");
    // A Transit Gateway attachment is `partOf` its gateway (docs/tgw-route-tables.md).
    assert!(label_set(&link).contains("partOf") && label_set(&link).contains("entersAt"));
    let part_of = label_set(&items_at(
        &mut server,
        &path,
        &format!("{MODEL}const X: Link = {{ label: \"x\", partOf: §"),
    ));
    assert_eq!(part_of, set(&["Net"]));
    // A guardrail names the accounts that administer it (docs/guardrail-import.md, Decision 4).
    let with_account = format!("{MODEL}const Org: Account = {{ label: \"org\" }}\n");
    // The account becomes part of the last good resolution, which completion reads.
    items_at(&mut server, &path, &format!("{with_account}§"));
    let guardrail = label_set(&items_at(
        &mut server,
        &path,
        &format!("{with_account}const X: Guardrail = {{ label: \"x\", §"),
    ));
    assert!(guardrail.contains("managedFrom"), "{guardrail:?}");
    let managed = label_set(&items_at(
        &mut server,
        &path,
        &format!("{with_account}const X: Guardrail = {{ label: \"x\", managedFrom: [§"),
    ));
    assert_eq!(managed, set(&["Org"]));
}

#[test]
fn written_fields_are_left_out_and_a_default_is_shown_in_the_detail() {
    let (mut server, _tmp, path) = open_model();
    let items = items_at(
        &mut server,
        &path,
        &format!("{MODEL}const X: Vm = {{ label: \"x\", §\n  in: Az1 }}\n"),
    );
    let names = label_set(&items);
    assert!(
        !names.contains("label") && !names.contains("in"),
        "{names:?}"
    );
    assert!(names.contains("fulfils") && names.contains("mtbf"));
    // `Vm` fixes `type` and defaults `estimate`: the detail says so and where from.
    let detail = |name: &str| {
        items.iter().find(|i| i["label"] == name).unwrap()["detail"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert!(detail("estimate").contains("99.9") && detail("estimate").contains("Vm"));
    assert!(detail("type").contains("\"vm\""));
    assert!(detail("mtbf").contains("Duration"));
    // After a field on its own line, with no comma between: still the field names.
    let items = items_at(
        &mut server,
        &path,
        &format!("{MODEL}const X: Role = {{\n  label: \"x\"\n  §\n}}\n"),
    );
    assert!(label_set(&items).contains("needs"));
    assert!(!label_set(&items).contains("label"));
    // A value that is not a name has no candidates.
    assert!(items_at(
        &mut server,
        &path,
        &format!("{MODEL}const X: Role = {{ label: §")
    )
    .is_empty());
}

#[test]
fn a_relation_field_offers_the_declarations_of_the_kinds_it_accepts() {
    let (mut server, _tmp, path) = open_model();
    let at = |server: &mut Client, body: &str| {
        let items = items_at(
            server,
            &path,
            &format!("{MODEL}const X: Component = {{ label: \"x\", {body}"),
        );
        label_set(&items)
    };
    assert_eq!(at(&mut server, "in: §"), set(&["Tokyo", "Az1"]));
    assert_eq!(at(&mut server, "in: oneOf(§"), set(&["Tokyo", "Az1"]));
    assert_eq!(at(&mut server, "in: oneOf(Az1, §"), set(&["Tokyo", "Az1"]));
    assert_eq!(at(&mut server, "fulfils: §"), set(&["Tier"]));
    assert_eq!(at(&mut server, "fulfils: [Tier, §"), set(&["Tier"]));
    assert_eq!(at(&mut server, "fulfils: [§"), set(&["Tier"]));
    assert_eq!(at(&mut server, "fulfils: primary(§"), set(&["Tier"]));
    assert_eq!(at(&mut server, "fulfils: [share(§"), set(&["Tier"]));
    assert_eq!(at(&mut server, "requires: [soft(§"), set(&["Tier"]));
    assert_eq!(at(&mut server, "requires: soft(§"), set(&["Tier"]));
    assert_eq!(at(&mut server, "attaches: [§"), set(&["Net"]));
    assert_eq!(at(&mut server, "guardedBy: [§"), set(&["Fw"]));
    assert_eq!(at(&mut server, "senders: [§"), set(&["Db", "Tier", "Web"]));
    // `soft(` is the wrapper of `requires`, not of `fulfils`; a flag has no names.
    assert!(at(&mut server, "fulfils: soft(§").is_empty());
    assert!(at(&mut server, "compromisable: §").is_empty());
    assert!(at(&mut server, "label: §").is_empty());
    // A flow's ends are components or networks.
    let flow = items_at(
        &mut server,
        &path,
        &format!("{MODEL}const F: Flow = {{ label: \"f\", from: §"),
    );
    assert_eq!(label_set(&flow), set(&["Db", "Net", "Web"]));
}

/// In a variant of `MODEL`, the body of `override X {` completes as a body of the type of `X`,
/// and `override const X: T = {` as one of `T`.
#[test]
fn an_override_body_completes_like_a_body_of_its_type() {
    let (_tmp, dir) = temp();
    let base = dir.join("a.infra");
    fs::write(&base, MODEL).unwrap();
    let path = dir.join("v.infra");
    let variant = "extends \"./a.infra\"\noverride Web { estimate: 99 }\n";
    let (mut server, _) = Client::start(&[]);
    server.open(&path, variant);
    server.settle();
    let mut at = |body: &str| items_at(&mut server, &path, &format!("{variant}{body}"));
    // Against the same body written as a new declaration of the type: the fields, their order
    // and their details. `Db` is of a type the base imports.
    for (name, ty) in [("Web", "Vm"), ("Db", "Ec2Instance")] {
        let declared = at(&format!("const New: {ty} = {{ §"));
        assert!(!declared.is_empty(), "{ty}");
        assert_eq!(at(&format!("override {name} {{ §")), declared, "{name}");
        assert_eq!(
            at(&format!("override const {name}: {ty} = {{ §")),
            declared,
            "{name}"
        );
    }
    // A field the base writes may be written again; one this body writes is left out.
    // A field a component may carry besides its figures: whether a policy of its own may be
    // rewritten (docs/data-policies.md, Decision 5).
    let web = label_set(&at("override Web { §"));
    // Whom that policy lets in, and the keys its data is under (Decisions 6 and 7), and where its code
    // is from (docs/compute-roles.md, Decision 7).
    for field in [
        "shareable",
        "admits",
        "encryptedWith",
        "unlocks",
        "codeFrom",
        "marked",
    ] {
        assert!(web.contains(field), "{field}: {web:?}");
    }
    let components = label_set(&at("override Web { encryptedWith: [§"));
    assert!(
        components.contains("Db") && !components.contains("Tier"),
        "{components:?}"
    );
    assert_eq!(
        label_set(&at("override Web { encryptedWith: [caller(§")),
        components
    );
    assert!(label_set(&at("override Web { encryptedWith: [soft(§")).is_empty());
    // A mark (docs/permission-questions.md, Decision 2) goes around a name, or around `caller(K)`.
    assert_eq!(
        label_set(&at("override Web { codeFrom: [uncertain(§")),
        components
    );
    assert_eq!(
        label_set(&at("override Web { encryptedWith: [Db, uncertain(caller(§")),
        components
    );
    assert!(label_set(&at("override Web { encryptedWith: [uncertain(§")).is_empty());
    let networks = label_set(&at("override Web { attaches: [§"));
    assert_eq!(
        label_set(&at("override Web { attaches: [uncertain(§")),
        networks
    );
    assert!(label_set(&at("override Web { encryptedWith: [soft(caller(§")).is_empty());
    assert_eq!(label_set(&at("override Web { codeFrom: [§")), components);
    let fields = label_set(&at("override Tier { needs: 2, §"));
    assert!(fields.contains("label"), "{fields:?}");
    assert!(!fields.contains("needs"), "{fields:?}");
    assert_eq!(label_set(&at("override Web { fulfils: [§")), set(&["Tier"]));
    assert_eq!(
        label_set(&at("override const Web: Vm = { in: §")),
        set(&["Tokyo", "Az1"])
    );
    assert!(label_set(&at("override const Web: §")).contains("Vm"));
}

#[test]
fn a_relation_field_offers_only_the_type_its_constraint_names() {
    // The completion reads the last good resolution, so the constrained types are in it.
    let model = format!(
        "{MODEL}interface Zonal extends Component {{ in: Zone }}\n\
         interface Tiered extends Role {{ }}\n\
         interface OnTiered extends Component {{ fulfils: Tiered }}\n\
         const Tier2: Tiered = {{ label: \"tier2\" }}\n"
    );
    let (tmp, dir) = temp();
    let path = dir.join("a.infra");
    let (mut server, _) = Client::start(&[]);
    server.open(&path, &model);
    server.settle();
    let mut at = |body: &str| label_set(&items_at(&mut server, &path, &format!("{model}{body}")));
    // `Tokyo` is a Region: `in: Zone` turns it away, as `check` would.
    assert_eq!(at("const X: Zonal = { label: \"x\", in: §"), set(&["Az1"]));
    assert_eq!(
        at("const X: OnTiered = { label: \"x\", fulfils: §"),
        set(&["Tier2"])
    );
    // With no constraint, every role.
    assert_eq!(
        at("const X: Component = { label: \"x\", fulfils: §"),
        set(&["Tier", "Tier2"])
    );
    drop(tmp);
}

#[test]
fn import_names_are_the_exports_of_the_module_not_yet_imported() {
    let (mut server, _tmp, path) = open_model();
    let aws = label_set(&items_at(&mut server, &path, "import { § } from \"aws\"\n"));
    assert!(
        aws.contains("Ec2Instance") && aws.contains("NatGateway"),
        "{aws:?}"
    );
    assert!(!aws.contains("Zone"));
    let rest = label_set(&items_at(
        &mut server,
        &path,
        "import { Ec2Instance, §, NatGateway } from \"aws\"\n",
    ));
    assert!(rest.contains("Lambda"));
    assert!(
        !rest.contains("Ec2Instance") && !rest.contains("NatGateway"),
        "{rest:?}"
    );
    // A module that does not exist offers nothing.
    assert!(items_at(&mut server, &path, "import { § } from \"nowhere\"\n").is_empty());
    // The names of a library come from its file.
    let (_tmp2, dir) = temp();
    fs::write(
        dir.join("lib.infra"),
        "export interface Big extends Component { type = \"vm\" }\nexport interface Small extends Component { type = \"vm\" }\n",
    )
    .unwrap();
    let model = dir.join("m.infra");
    let (mut server, _) = Client::start(&[]);
    server.open(&model, "");
    let items = items_at(&mut server, &model, "import { § } from \"./lib.infra\"\n");
    assert_eq!(label_set(&items), set(&["Big", "Small"]));
}

#[test]
fn an_import_path_offers_libraries_and_directories_next_to_the_file() {
    let (_tmp, dir) = temp();
    fs::create_dir_all(dir.join("lib")).unwrap();
    fs::write(
        dir.join("shared.infra"),
        "export interface S extends Component { type = \"vm\" }\n",
    )
    .unwrap();
    fs::write(
        dir.join("member.infra"),
        "const Z: Zone = { label: \"z\" }\n",
    )
    .unwrap();
    fs::write(
        dir.join("lib/web.infra"),
        "export interface W extends Component { type = \"vm\" }\n",
    )
    .unwrap();
    fs::write(dir.join("lib/data.txt"), "").unwrap();
    let model = dir.join("a.infra");
    let (mut server, _) = Client::start(&[]);
    server.open(&model, "");
    let here = items_at(&mut server, &model, "import { X } from \"./§\n");
    assert_eq!(label_set(&here), set(&["lib", "shared.infra"]), "{here:?}");
    let lib = items_at(&mut server, &model, "import { X } from \"./lib/§\"\n");
    assert_eq!(label_set(&lib), set(&["web.infra"]));
    let dir_item = here.iter().find(|i| i["label"] == "lib").unwrap();
    assert_eq!(dir_item["textEdit"]["newText"], "lib/");
    // The edit replaces what is typed after the last slash.
    let typed = items_at(&mut server, &model, "import { X } from \"./sh§\n");
    assert_eq!(label_set(&typed), set(&["shared.infra"]));
    assert_eq!(typed[0]["textEdit"]["range"]["start"]["character"], 21);
    assert_eq!(typed[0]["textEdit"]["range"]["end"]["character"], 23);
    // Only the paths of a relative import.
    assert!(items_at(&mut server, &model, "import { X } from \"§\n").is_empty());
    assert!(items_at(&mut server, &model, "const A: Zone = { label: \"./§\" }\n").is_empty());
}

#[test]
fn completion_reads_the_last_good_resolution_not_the_text_being_typed() {
    let (mut server, _tmp, path) = open_model();
    // The text is cut off in the middle of a relation: it does not parse, and the names come
    // from before.
    let items = items_at(
        &mut server,
        &path,
        "const X: Component = { label: \"x\", in: §",
    );
    assert_eq!(label_set(&items), set(&["Tokyo", "Az1"]));
    // A text that parses replaces the good resolution: `Tokyo` is renamed in the text, and the
    // cursor is in front of a name that is there already.
    let renamed = MODEL.replace("Tokyo", "Osaka");
    let items = items_at(
        &mut server,
        &path,
        &format!("{renamed}const X: Component = {{ label: \"x\", in: §Az1 }}\n"),
    );
    assert_eq!(label_set(&items), set(&["Osaka", "Az1"]));
}

#[test]
fn a_file_that_changes_on_disk_is_picked_up_after_the_watch_notification() {
    let (_tmp, dir) = temp();
    fs::write(dir.join("MODEL"), "").unwrap();
    fs::write(
        dir.join("zones.infra"),
        "const Tokyo: Region = { label: \"t\" }\n",
    )
    .unwrap();
    let user = dir.join("user.infra");
    let text = "const B: Zone = { label: \"b\", in: Tokyo }\n";
    // `initialized` is sent once, by `start_with`: the registration follows it.
    let (mut server, _) = Client::start_with(&[], &[&dir], true);
    server.open(&user, text);
    let published = server.settle();
    let unknown = |published: &BTreeMap<String, Vec<Value>>| {
        published[&uri(&user)]
            .iter()
            .any(|d| d["code"] == "UnknownReference")
    };
    assert!(!unknown(&published), "{published:?}");
    // The client was asked to watch `.infra` and `MODEL` files.
    let registration = server
        .requests
        .iter()
        .find(|r| r["method"] == "client/registerCapability")
        .expect("a registration");
    let register = &registration["params"]["registrations"][0];
    assert_eq!(register["method"], "workspace/didChangeWatchedFiles");
    let globs: BTreeSet<_> = register["registerOptions"]["watchers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["globPattern"].as_str().unwrap())
        .collect();
    assert_eq!(globs, BTreeSet::from(["**/*.infra", "**/MODEL"]));
    // The unopened file changes on disk; nothing happens until the client says so.
    fs::write(
        dir.join("zones.infra"),
        "const Osaka: Region = { label: \"o\" }\n",
    )
    .unwrap();
    server.notify(
        "workspace/didChangeWatchedFiles",
        json!({ "changes": [{ "uri": uri(&dir.join("zones.infra")), "type": 2 }] }),
    );
    let published = server.settle();
    assert!(unknown(&published), "{published:?}");
    // The file is fixed again.
    fs::write(
        dir.join("zones.infra"),
        "const Tokyo: Region = { label: \"t\" }\n",
    )
    .unwrap();
    server.notify(
        "workspace/didChangeWatchedFiles",
        json!({ "changes": [{ "uri": uri(&dir.join("zones.infra")), "type": 2 }] }),
    );
    assert!(!unknown(&server.settle()));
    // A `MODEL` that goes away changes the model of the open file.
    fs::remove_file(dir.join("MODEL")).unwrap();
    server.notify(
        "workspace/didChangeWatchedFiles",
        json!({ "changes": [{ "uri": uri(&dir.join("MODEL")), "type": 3 }] }),
    );
    assert!(unknown(&server.settle()));
    fs::write(dir.join("MODEL"), "").unwrap();
    server.notify(
        "workspace/didChangeWatchedFiles",
        json!({ "changes": [{ "uri": uri(&dir.join("MODEL")), "type": 1 }] }),
    );
    assert!(!unknown(&server.settle()));
}

#[test]
fn a_client_that_cannot_register_watchers_is_not_asked_to() {
    let (mut server, _) = Client::start_with(&[], &[], false);
    server.settle();
    assert!(server.requests.is_empty(), "{:?}", server.requests);
}

// ---- rename --------------------------------------------------------------------------------

#[test]
fn a_name_of_the_model_is_renamed_at_its_declaration_and_every_use() {
    let (mut server, _tmp, path) = open_model();
    let (line, col) = position(MODEL, "Az1:");
    let prepared = server.at("textDocument/prepareRename", &path, line, col);
    assert_eq!(prepared["placeholder"], "Az1");
    assert_eq!(prepared["range"]["start"]["character"], col);
    // From a use instead of the declaration: the same edits.
    let (use_line, use_col) = position(MODEL, "Az1,");
    let from_decl = rename(&mut server, &path, line, col, "Zone1");
    let from_use = rename(&mut server, &path, use_line, use_col, "Zone1");
    assert!(from_decl.get("error").is_none(), "{from_decl}");
    assert_eq!(from_decl["result"], from_use["result"]);
    let edits = from_decl["result"]["changes"][uri(&path)]
        .as_array()
        .unwrap()
        .clone();
    // `Az1` is written 3 times: its declaration, and `in: Az1` of `Web` and of `Db`.
    assert_eq!(apply(MODEL, &edits), MODEL.replace("Az1", "Zone1"));
    assert_eq!(edits.len(), 3);
    // A type name renames the interface and its uses.
    let (line, col) = position(MODEL, "Vm extends");
    let result = rename(&mut server, &path, line, col, "Machine");
    let edits = result["result"]["changes"][uri(&path)]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(apply(MODEL, &edits), MODEL.replace("Vm", "Machine"));
    // The same name is accepted as a no-op.
    let same = rename(&mut server, &path, line, col, "Vm");
    assert!(same.get("error").is_none());
}

/// The names in `admits`, `encryptedWith`, `unlocks` and `codeFrom` are uses like any other: renamed with their
/// declaration, and hovered over.
#[test]
fn the_names_of_a_component_s_own_policy_and_keys_are_renamed_and_hovered() {
    let model = r#"const Prod: Account = { label: "prod" }
const App: PermissionSet = { label: "app", account: Prod }
const Key: Component = { label: "key", type: "key", scope: "global", account: Prod, admits: [read(App), delete(Prod, App)] }
const Data: Component = { label: "data", type: "s3", scope: "global", account: Prod, encryptedWith: [caller(Key)], unlocks: [User] }
const User: PermissionSet = { label: "user" }
const Fn: Component = { label: "fn", type: "function", scope: "global", codeFrom: [Data] }
"#;
    let (_tmp, dir) = temp();
    let path = dir.join("a.infra");
    let (mut server, _) = Client::start(&[]);
    server.open(&path, model);
    server.settle();
    for (from, needle, to) in [
        ("App", "App: ", "Web"),
        ("Prod", "Prod, App", "Live"),
        ("Key", "Key)", "Root"),
        ("User", "User] }", "Login"),
        ("Data", "Data] }", "Code"),
    ] {
        let (line, col) = position(model, needle);
        let result = rename(&mut server, &path, line, col, to);
        let edits = result["result"]["changes"][uri(&path)]
            .as_array()
            .unwrap_or_else(|| panic!("{from}: {result}"))
            .clone();
        let want = rename_words(model, from, to);
        assert_eq!(apply(model, &edits), want, "{from}");
        let hover = server.at("textDocument/hover", &path, line, col);
        let shown = hover["contents"]["value"].as_str().unwrap_or_default();
        assert!(
            shown.contains(&format!("const {from}: ")),
            "{from}: {hover}"
        );
    }
    let (line, col) = position(model, "Data: ");
    let hover = server.at("textDocument/hover", &path, line, col);
    let shown = hover["contents"]["value"].as_str().unwrap();
    for field in ["encryptedWith: [caller(Key)]", "unlocks: [User]"] {
        assert!(shown.contains(field), "{shown}");
    }
    let (line, col) = position(model, "Fn: ");
    let hover = server.at("textDocument/hover", &path, line, col);
    let shown = hover["contents"]["value"].as_str().unwrap();
    assert!(shown.contains("codeFrom: [Data]"), "{shown}");
}

/// What a permission set requires, and the scenario of a `can(...).during(S)`: completed, renamed, hovered, and
/// found from the declaration.
#[test]
fn what_a_set_requires_and_the_scenario_of_a_can_are_names_like_others() {
    let model = r#"const Az: Zone = { label: "z" }
const Idp: Role = { label: "i" }
const Vm: Component = { label: "v", type: "vm", in: Az, fulfils: Idp }
const Net: Network = { label: "n" }
const Office: Network = { label: "o", partOf: Net }
const Line: Flow = { label: "l", from: Office, to: Net }
const Lose: Scenario = { label: "s", fails: [Az] }
const Op: PermissionSet = { label: "o", allow: [delete(Vm)], trusts: [], requires: [Idp, Line] }
can(Op, "delete", Vm).from(Office).during(Lose)
"#;
    let (_tmp, dir) = temp();
    let path = dir.join("a.infra");
    let (mut server, _) = Client::start(&[]);
    server.open(&path, model);
    server.settle();
    for (from, needle, to) in [
        ("Idp", "Idp, Line", "Provider"),
        ("Line", "Line] }", "Cable"),
        ("Lose", "Lose)", "Outage"),
        ("Office", "Office).d", "Branch"),
    ] {
        let (line, col) = position(model, needle);
        let hover = server.at("textDocument/hover", &path, line, col);
        let shown = hover["contents"]["value"].as_str().unwrap_or_default();
        assert!(shown.contains(&format!("const {from}: ")), "{hover}");
        let (at, start) = position(model, &format!("{from}: "));
        let found = server.request(
            "textDocument/references",
            json!({ "textDocument": { "uri": uri(&path) },
                    "position": { "line": at, "character": start },
                    "context": { "includeDeclaration": false } }),
        );
        let here = json!({ "line": line, "character": col });
        let found = found.as_array().unwrap();
        assert!(found.iter().any(|r| r["range"]["start"] == here), "{from}");
        let result = rename(&mut server, &path, line, col, to);
        let edits = result["result"]["changes"][uri(&path)].as_array().unwrap();
        assert_eq!(apply(model, edits), rename_words(model, from, to), "{from}");
    }
    let mut at = |body: &str| {
        let text = format!("{model}const X: PermissionSet = {{ label: \"x\", {body}");
        label_set(&items_at(&mut server, &path, &text))
    };
    assert!(at("§").contains("requires"));
    assert_eq!(at("requires: [§"), set(&["Idp", "Line"]));
    assert!(at("requires: [soft(§").is_empty());
}

/// The names inside marks, those of a marked deny among them, which no check reads.
#[test]
fn the_names_inside_marks_are_renamed_and_hovered() {
    let model = r#"const Prod: Account = { label: "prod" }
const App: PermissionSet = { label: "app", account: Prod, allow: [read(Data).uncertain()], trusts: [uncertain(User)] }
const Key: Component = { label: "key", type: "key", scope: "global", account: Prod, admits: [read(App).uncertain()] }
const Data: Component = { label: "data", type: "s3", scope: "global", encryptedWith: [uncertain(caller(Key))], unlocks: [uncertain(User)] }
const User: PermissionSet = { label: "user", deny: [delete(Data).uncertain()] }
const Scp: Guardrail = { label: "scp", marked: true, deny: [any("*").uncertain()], bounds: [App, Prod] }
const Fn: Component = { label: "fn", type: "function", scope: "global", codeFrom: [uncertain(Data)], runsAs: [uncertain(App)] }
const Lan: Network = { label: "lan", routes: { default: [Fn, uncertain(Gw)] } }
const Gw: Component = { label: "gw", type: "nat", scope: "global", attaches: [Lan] }
"#;
    let (_tmp, dir) = temp();
    let path = dir.join("a.infra");
    let (mut server, _) = Client::start(&[]);
    server.open(&path, model);
    server.settle();
    for (from, needle, to) in [
        ("App", "App)]", "Web"),
        ("Prod", "Prod] }", "Live"),
        ("Key", "Key))", "Root"),
        ("User", "User)] }", "Login"),
        ("Data", "Data).uncertain()] }", "Code"),
        ("Scp", "Scp: ", "Org"),
        ("Gw", "Gw)] } }", "Way"),
    ] {
        let (line, col) = position(model, needle);
        let result = rename(&mut server, &path, line, col, to);
        let edits = result["result"]["changes"][uri(&path)]
            .as_array()
            .unwrap_or_else(|| panic!("{from}: {result}"))
            .clone();
        assert_eq!(
            apply(model, &edits),
            rename_words(model, from, to),
            "{from}"
        );
        let hover = server.at("textDocument/hover", &path, line, col);
        let shown = hover["contents"]["value"].as_str().unwrap_or_default();
        assert!(
            shown.contains(&format!("const {from}: ")),
            "{from}: {hover}"
        );
    }
}

/// `text` with every whole word `from` replaced.
fn rename_words(text: &str, from: &str, to: &str) -> String {
    let mut out = String::new();
    let mut word = String::new();
    for c in text.chars().chain(['\n']) {
        if c.is_ascii_alphanumeric() {
            word.push(c);
            continue;
        }
        out.push_str(if word == from { to } else { &word });
        word.clear();
        out.push(c);
    }
    out.pop();
    out
}

#[test]
fn a_rename_that_collides_or_is_no_identifier_is_refused() {
    let (mut server, _tmp, path) = open_model();
    let (line, col) = position(MODEL, "Az1:");
    for (name, why) in [
        ("Tokyo", "already written"),
        ("Zone", "already written"),
        ("Ec2Instance", "already written"),
    ] {
        let response = rename(&mut server, &path, line, col, name);
        let error = response["error"]["message"].as_str().unwrap_or_else(|| {
            panic!("{name} is refused: {response}");
        });
        assert!(error.contains(why), "{name}: {error}");
    }
    for name in ["", "1a", "a-b", "a b", "日本語"] {
        let response = rename(&mut server, &path, line, col, name);
        assert!(
            response["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("not an identifier")),
            "{name:?}: {response}"
        );
    }
}

#[test]
fn built_in_kinds_and_the_names_of_a_built_in_module_cannot_be_renamed() {
    let (mut server, _tmp, path) = open_model();
    for (needle, what) in [
        ("Zone = { label: \"az1\"", "built-in kind"),
        ("Network = {", "built-in kind"),
        ("Ec2Instance }", "built-in module"),
        ("Ec2Instance = {", "built-in module"),
    ] {
        let (line, col) = position(MODEL, needle);
        let prepared = server.request_raw(
            "textDocument/prepareRename",
            json!({ "textDocument": { "uri": uri(&path) },
                    "position": { "line": line, "character": col } }),
        );
        let message = prepared["error"]["message"].as_str().unwrap_or_else(|| {
            panic!("{needle}: {prepared}");
        });
        assert!(message.contains(what), "{needle}: {message}");
        let response = rename(&mut server, &path, line, col, "Other");
        assert!(response.get("error").is_some(), "{needle}: {response}");
    }
    // Nothing to rename on punctuation.
    let result = server.request_raw(
        "textDocument/prepareRename",
        json!({ "textDocument": { "uri": uri(&path) }, "position": { "line": 2, "character": 0 } }),
    );
    assert!(result["error"].is_null() || result["result"].is_null());
}

#[test]
fn a_library_name_is_renamed_in_models_that_are_not_open() {
    let tmp = copy_sample("library");
    let dir = fs::canonicalize(tmp.path()).unwrap();
    let web = dir.join("lib/web.infra");
    let web_text = fs::read_to_string(&web).unwrap();
    let shop = dir.join("shop.infra");
    let shop_text = fs::read_to_string(&shop).unwrap();
    let (mut server, _) = Client::start_with(&[], &[&dir], false);
    // Only the library is open; the model that imports it is not.
    server.open(&web, &web_text);
    server.settle();
    let (line, col) = position(&web_text, "WebVm extends");
    let refs = server.at("textDocument/references", &web, line, col);
    let files: BTreeSet<_> = refs
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["uri"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(files, BTreeSet::from([uri(&web), uri(&shop)]), "{refs}");
    // The import and the type of `App1` in the model, and the declaration.
    assert_eq!(refs.as_array().unwrap().len(), 3);
    let response = rename(&mut server, &web, line, col, "Frontend");
    assert!(response.get("error").is_none(), "{response}");
    let changes = response["result"]["changes"].as_object().unwrap();
    assert_eq!(changes.len(), 2);
    let new_web = apply(&web_text, changes[&uri(&web)].as_array().unwrap());
    let new_shop = apply(&shop_text, changes[&uri(&shop)].as_array().unwrap());
    // Names only: the comment that mentions `WebVm` stays.
    assert_eq!(
        new_web,
        web_text.replace("export interface WebVm", "export interface Frontend")
    );
    assert_eq!(
        new_shop,
        shop_text
            .replace("import { WebVm, ApiVm }", "import { Frontend, ApiVm }")
            .replace("App1: WebVm", "App1: Frontend")
    );
    // The same rename from the model, where the name is only used.
    let (line, col) = position(&shop_text, "WebVm =");
    server.open(&shop, &shop_text);
    server.settle();
    let from_model = rename(&mut server, &shop, line, col, "Frontend");
    assert_eq!(from_model["result"], response["result"]);
    // Written to disk, the model checks as before.
    fs::write(&web, new_web).unwrap();
    fs::write(&shop, new_shop).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_infracle"))
        .arg("check")
        .arg(&dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    // Taking a name another export of the library has is refused, in the library's own model.
    let collide = rename(&mut server, &shop, line, col, "ApiVm");
    assert!(
        collide["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("already written")),
        "{collide}"
    );
}

#[test]
fn a_name_only_a_library_or_a_built_in_module_writes_can_be_taken() {
    let tmp = copy_sample("library");
    let dir = fs::canonicalize(tmp.path()).unwrap();
    let shop = dir.join("shop.infra");
    let shop_text = fs::read_to_string(&shop).unwrap();
    let (mut server, _) = Client::start_with(&[], &[&dir], false);
    server.open(&shop, &shop_text);
    server.settle();
    // `AppVm` is declared in `lib/app.infra`, which `shop.infra` does not import from;
    // `Ec2Instance` and `RdsSingleAz` are names of `aws` that `shop.infra` does not import.
    let (line, col) = position(&shop_text, "Tokyo:");
    for name in ["AppVm", "Ec2Instance", "RdsSingleAz"] {
        let response = rename(&mut server, &shop, line, col, name);
        assert!(response.get("error").is_none(), "{name}: {response}");
    }
    // A name `shop.infra` imports, or one the library a rename edits writes, is taken.
    for name in ["NatGateway", "OrderDb"] {
        let response = rename(&mut server, &shop, line, col, name);
        assert!(response["error"].is_object(), "{name}: {response}");
    }
    let (line, col) = position(&shop_text, "WebVm, ApiVm");
    let response = rename(&mut server, &shop, line, col, "AppVm");
    assert!(
        response["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("lib/app.infra") || m.contains("lib/web.infra")),
        "{response}"
    );
}

/// A model where `Web` is declared once and used, `Db` too, and `Cache` is used but declared
/// nowhere; the second text declares `Az1` twice.
const CAPTURE: &str = "const Tokyo: Region = { label: \"r\" }\n\
const Az1: Zone = { label: \"z\", in: Tokyo }\n\
const Az2: Zone = { label: \"z2\", in: Tokyo }\n\
const A1: Component = { label: \"a1\", estimate: 99.9, in: Az1, fulfils: Web }\n\
const D1: Component = { label: \"d1\", estimate: 99.9, in: Az2, fulfils: Db }\n\
const Web: Role = { label: \"web\", requires: [Db] }\n\
const Db: Role = { label: \"db\" }\n\
const Svc: Service = { label: \"svc\", slo: 99, requires: [Web, Cache] }\n";

#[test]
fn a_rename_that_would_capture_a_use_merge_declarations_or_miss_unparsed_text_is_refused() {
    let (tmp, dir) = temp();
    let path = dir.join("a.infra");
    let (mut server, _) = Client::start(&[]);
    let refused = |server: &mut Client, text: &str, needle: &str, name: &str, why: &str| {
        server.open(&path, text);
        server.settle();
        let (line, col) = position(text, needle);
        let response = rename(server, &path, line, col, name);
        let error = response["error"]["message"].as_str().unwrap_or_else(|| {
            panic!("{needle} -> {name} is refused: {response}");
        });
        assert!(error.contains(why), "{name}: {error}");
    };
    // `Cache` is used and undeclared: renaming `Db` to it would make that use mean `Db`.
    refused(&mut server, CAPTURE, "Db: Role", "Cache", "already written");
    // `Az1` is declared twice: renaming the first to `Az2` moves the duplicate, it does not
    // add one, and `Az2` would stand for two zones.
    let twice = format!("{CAPTURE}const Az1: Zone = {{ label: \"dup\", in: Tokyo }}\n");
    refused(&mut server, &twice, "Az1: Zone", "Az2", "already written");
    // A use inside text that does not parse is in no reference: it would keep the old name.
    let broken = CAPTURE.replace("requires: [Web, Cache] }", "requires: [Web, Cache] ");
    refused(&mut server, &broken, "Web: Role", "Front", "syntax error");
    // A fresh name is still taken.
    server.open(&path, CAPTURE);
    server.settle();
    let (line, col) = position(CAPTURE, "Db: Role");
    let response = rename(&mut server, &path, line, col, "Store");
    assert!(response.get("error").is_none(), "{response}");
    drop(tmp);
}

// ---- the sweep -----------------------------------------------------------------------------

fn copy_tree(from: &Path, to: &Path) {
    for entry in walkdir::WalkDir::new(from) {
        let entry = entry.unwrap();
        let target = to.join(entry.path().strip_prefix(from).unwrap());
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target).unwrap();
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// `scripts/snap.sh`'s targets under `samples`.
fn targets(samples: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                if p.join("MODEL").exists() {
                    out.push(p.clone());
                }
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "infra")
                && !p.parent().unwrap().join("MODEL").exists()
            {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    walk(samples, &mut out);
    out
}

fn infra_in(target: &Path) -> Vec<PathBuf> {
    if target.is_file() {
        return vec![target.to_path_buf()];
    }
    walkdir::WalkDir::new(target)
        .into_iter()
        .map(|e| e.unwrap().into_path())
        .filter(|p| p.extension().is_some_and(|x| x == "infra"))
        .collect()
}

/// What `infracle check` prints for a target, with the directory taken off the paths, the
/// columns dropped, and `from` written as `to`.
fn check_output(root: &Path, target: &Path, from: &str, to: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_infracle"))
        .arg("check")
        .arg(target)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap()
        + &String::from_utf8(out.stderr).unwrap()
        + &format!("exit {}", out.status.code().unwrap());
    let text = text.replace(&format!("{}/", root.display()), "");
    let text = if from.is_empty() {
        text
    } else {
        text.replace(from, to)
    };
    let mut out = String::new();
    for line in text.lines() {
        // `path:line:col: severity[Code]: message`
        let mut parts = line.splitn(4, ':');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(p), Some(l), Some(c), Some(rest))
                if l.parse::<u32>().is_ok() && c.parse::<u32>().is_ok() =>
            {
                out.push_str(&format!("{p}:{l}:{rest}\n"));
            }
            _ => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    out
}

/// The names every file declares, with where the name starts.
fn declarations(text: &str) -> Vec<(usize, usize, String)> {
    let mut out = Vec::new();
    for (line, content) in text.lines().enumerate() {
        let rest = content
            .strip_prefix("export interface ")
            .map(|r| ("export interface ".len(), r))
            .or_else(|| {
                content
                    .strip_prefix("interface ")
                    .map(|r| ("interface ".len(), r))
            })
            .or_else(|| content.strip_prefix("const ").map(|r| ("const ".len(), r)));
        if let Some((skip, rest)) = rest {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                out.push((line, skip, name));
            }
        }
    }
    out
}

#[test]
fn renaming_every_declaration_of_every_sample_keeps_the_model_and_is_undone_by_renaming_back() {
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let samples = root.join("samples");
    copy_tree(&repo().join("samples"), &samples);
    let targets = targets(&samples);
    let originals: BTreeMap<PathBuf, String> = targets
        .iter()
        .flat_map(|t| infra_in(t))
        .map(|p| {
            let text = fs::read_to_string(&p).unwrap();
            (p, text)
        })
        .collect();
    let baseline: BTreeMap<&PathBuf, String> = targets
        .iter()
        .map(|t| (t, check_output(&root, t, "", "")))
        .collect();
    let (mut server, _) = Client::start_with(&[], &[&samples], false);
    let mut renames = 0;
    let mut refused = 0;
    let mut library_names = 0;
    for (file, original) in &originals {
        for (line, col, name) in declarations(original) {
            let new = format!("{name}Renamed");
            server.open(file, original);
            server.settle();
            let forward = rename(&mut server, file, line, col, &new);
            if name == "Internet" && forward.get("error").is_some() {
                // The name the attacker's origin has when `.from` is left out: a rename loses
                // that, and the server says so.
                let message = forward["error"]["message"].as_str().unwrap();
                assert!(message.contains("NoAttackerOrigin"), "{message}");
                refused += 1;
                server.notify(
                    "textDocument/didClose",
                    json!({ "textDocument": { "uri": uri(file) } }),
                );
                continue;
            }
            assert!(
                forward.get("error").is_none(),
                "{} {name}: {forward}",
                file.display()
            );
            let changes = forward["result"]["changes"].as_object().unwrap();
            let mut edited = Vec::new();
            for (target_uri, edits) in changes {
                let path = PathBuf::from(target_uri.strip_prefix("file://").unwrap());
                let text = fs::read_to_string(&path).unwrap();
                fs::write(&path, apply(&text, edits.as_array().unwrap())).unwrap();
                edited.push(path);
            }
            assert!(edited.contains(file));
            if edited.len() > 1 {
                library_names += 1;
            }
            // Every model that reads an edited file prints what it printed.
            for target in &targets {
                if infra_in(target).iter().any(|f| edited.contains(f)) {
                    assert_eq!(
                        check_output(&root, target, &new, &name),
                        baseline[target],
                        "{} after {name} to {new}",
                        target.display()
                    );
                }
            }
            // Back: the server holds the renamed text of the open file.
            server.change(file, &fs::read_to_string(file).unwrap());
            server.settle();
            let back = rename(&mut server, file, line, col, &name);
            assert!(
                back.get("error").is_none(),
                "{} {new} back: {back}",
                file.display()
            );
            for (target_uri, edits) in back["result"]["changes"].as_object().unwrap() {
                let path = PathBuf::from(target_uri.strip_prefix("file://").unwrap());
                let text = fs::read_to_string(&path).unwrap();
                fs::write(&path, apply(&text, edits.as_array().unwrap())).unwrap();
            }
            for path in &edited {
                assert_eq!(
                    &fs::read_to_string(path).unwrap(),
                    &originals[path],
                    "{} is not as it was after {name} and back",
                    path.display()
                );
            }
            server.notify(
                "textDocument/didClose",
                json!({ "textDocument": { "uri": uri(file) } }),
            );
            server.settle();
            renames += 1;
        }
    }
    eprintln!(
        "sweep: {renames} declarations renamed and back, {library_names} of them libraries' names, {refused} refused"
    );
    assert!(renames > 300, "{renames} declarations");
    assert!(
        refused >= 1,
        "`Internet` is refused where a check relies on it"
    );
    assert!(library_names >= 5, "{library_names} names of libraries");
}
