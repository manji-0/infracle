//! `infracle lsp` and model variants: what a variant's base reports, and a base's names in the
//! variants that extend it (docs/variants.md, docs/lsp.md).

mod lsp_client;

use lsp_client::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const BASE: &str = "module t.base
const Az1: Zone = { label: \"az1\" }
const Az2: Zone = { label: \"az2\" }
const Tier: Role = { label: \"tier\", needs: 1 }
const Backup: Role = { label: \"backup\", needs: 1 }
const App1: Component = { label: \"a1\", type: \"vm\", sla: 99.5, in: Az1, fulfils: Tier }
const App2: Component = { label: \"a2\", type: \"vm\", sla: 99.5, in: Az2, fulfils: Backup }
const Stray: Component = { label: \"stray\", type: \"vm\", sla: 99.5, in: Az1 }
const Shop: Service = { label: \"shop\", slo: 99.9, window: 30d, requires: [Tier] }
const LoseAz1: Scenario = { label: \"lose az1\", fails: [Az1] }
survives(Shop, LoseAz1)
";

/// Deletes `Backup`, which `App2` of the base still fulfils: `App2` is left fulfilling no role,
/// a warning the base's own model does not have.
const ORPHANING: &str = "module t.orphaning
extends \"./base.infra\"
override const App1: Component = { label: \"a1b\", type: \"vm\", sla: 99.9, in: Az1, fulfils: Tier }
delete Backup
";

/// Overrides `Backup`, uses `Az1`, and deletes a check by the names it writes.
const REPLACING: &str = "module t.replacing
extends \"./base.infra\"
override const Backup: Role = { label: \"backup\", needs: 2 }
override const App1: Component = { label: \"a1b\", type: \"vm\", sla: 99.9, in: Az1, fulfils: [Tier, Backup] }
const Extra: Component = { label: \"x\", type: \"vm\", sla: 99.5, in: Az1, fulfils: Tier }
delete survives(Shop, LoseAz1)
delete LoseAz1
";

/// Deletes `Backup` and re-points what used it.
const DELETING: &str = "module t.deleting
extends \"./base.infra\"
override const App2: Component = { label: \"a2b\", type: \"vm\", sla: 99.5, in: Az2, fulfils: Tier }
delete Backup
";

struct Tree {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Tree {
    fn new(files: &[(&str, &str)]) -> Tree {
        let tmp = tempfile::tempdir().unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap();
        for (name, text) in files {
            fs::write(dir.join(name), text).unwrap();
        }
        Tree { _tmp: tmp, dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

fn texts(published: &BTreeMap<String, Vec<Value>>, path: &Path) -> Vec<String> {
    published[&uri(path)]
        .iter()
        .map(|d| format!("{} {}", d["code"].as_str().unwrap(), d["message"]))
        .collect()
}

fn files_of(refs: &Value) -> BTreeSet<String> {
    refs.as_array()
        .unwrap()
        .iter()
        .map(|l| l["uri"].as_str().unwrap().to_string())
        .collect()
}

// ---- diagnostics ---------------------------------------------------------------------------

#[test]
fn what_a_variant_changes_in_its_base_is_shown_on_the_extends_string() {
    let tree = Tree::new(&[("base.infra", BASE), ("orphaning.infra", ORPHANING)]);
    let (mut server, _) = Client::start(&[]);
    let (base, variant) = (tree.path("base.infra"), tree.path("orphaning.infra"));
    server.open(&base, BASE);
    server.open(&variant, ORPHANING);
    let published = server.settle();
    // The base's own warning stays in the base's buffer, and nothing of the variant comes in.
    let base_codes: Vec<_> = published[&uri(&base)]
        .iter()
        .map(|d| d["code"].as_str().unwrap())
        .collect();
    assert_eq!(base_codes, ["OrphanComponent"], "{published:?}");
    // The variant has its own error, and the warning the deletion causes in the base, on the
    // `extends` string. The base's `Stray` warning is not repeated there.
    let shown = &published[&uri(&variant)];
    let on_extends: Vec<_> = shown
        .iter()
        .filter(|d| d["range"]["start"]["line"] == 1)
        .collect();
    assert_eq!(on_extends.len(), 1, "{shown:?}");
    let d = on_extends[0];
    assert_eq!(d["code"], "OrphanComponent");
    assert_eq!(d["severity"], 2);
    assert_eq!(
        d["message"],
        format!(
            "in {}:7:7: component `App2` fulfils no role",
            base.display()
        )
    );
    // `extends "./base.infra"`: the string, quotes included.
    let (line, col) = position_of(ORPHANING, "\"./base.infra\"", 0, "utf-16");
    assert_eq!(
        d["range"],
        json!({ "start": { "line": line, "character": col },
                "end": { "line": line, "character": col + 14 } })
    );
    assert!(
        !texts(&published, &variant)
            .iter()
            .any(|t| t.contains("Stray")),
        "{shown:?}"
    );
    assert!(
        texts(&published, &variant)
            .iter()
            .any(|t| t.starts_with("DeletedInUse")),
        "the variant's own error stays where it is: {shown:?}"
    );
    // Open alone, the variant gets the same.
    let (mut alone, _) = Client::start(&[]);
    alone.open(&variant, ORPHANING);
    let published = alone.settle();
    assert_eq!(
        texts(&published, &variant)
            .iter()
            .filter(|t| t.starts_with("OrphanComponent"))
            .count(),
        1
    );
}

/// The audit's A8: a variant whose base has an error of its own, the base not open. Nobody
/// publishes the base's model then, so the error is shown on the variant's `extends`; the
/// base's own warning (`Stray`) still is not. Once the base is open, its buffer shows the
/// error and the variant no longer repeats it.
#[test]
fn an_error_of_an_unopened_base_is_shown_on_the_extends_string() {
    let broken = BASE.replace("in: Az2, fulfils: Backup", "in: Nowhere, fulfils: Backup");
    assert_ne!(broken, BASE);
    let tree = Tree::new(&[("base.infra", &broken), ("orphaning.infra", ORPHANING)]);
    let (mut server, _) = Client::start(&[]);
    let (base, variant) = (tree.path("base.infra"), tree.path("orphaning.infra"));
    server.open(&variant, ORPHANING);
    let published = server.settle();
    let shown = texts(&published, &variant);
    assert!(
        shown
            .iter()
            .any(|t| t.starts_with("UnknownReference") && t.contains("Nowhere")),
        "{shown:?}"
    );
    assert!(!shown.iter().any(|t| t.contains("Stray")), "{shown:?}");
    server.open(&base, &broken);
    let published = server.settle();
    assert!(
        texts(&published, &base)
            .iter()
            .any(|t| t.starts_with("UnknownReference")),
        "{published:?}"
    );
    assert!(
        !texts(&published, &variant)
            .iter()
            .any(|t| t.starts_with("UnknownReference")),
        "{published:?}"
    );
}

#[test]
fn editing_the_open_base_republishes_the_open_variant() {
    let tree = Tree::new(&[("base.infra", BASE), ("orphaning.infra", ORPHANING)]);
    let (mut server, _) = Client::start(&[]);
    let (base, variant) = (tree.path("base.infra"), tree.path("orphaning.infra"));
    server.open(&base, BASE);
    server.open(&variant, ORPHANING);
    server.settle();
    // `App2` also fulfils `Tier`: the variant no longer orphans it. A second stray is the base's
    // own warning: shown in the base, not on the variant's `extends`.
    let edited = BASE
        .replace("fulfils: Backup }", "fulfils: [Backup, Tier] }")
        .replace(
            "const Stray:",
            "const Stray2: Component = { label: \"s\", type: \"vm\", sla: 99.5, in: Az1 }\nconst Stray:",
        );
    server.change(&base, &edited);
    let published = server.settle();
    let in_variant = texts(&published, &variant);
    assert!(
        !in_variant.iter().any(|t| t.starts_with("OrphanComponent")),
        "{in_variant:?}"
    );
    assert!(
        in_variant.iter().any(|t| t.starts_with("DeletedInUse")),
        "the variant was resolved again: {in_variant:?}"
    );
    let in_base = texts(&published, &base);
    assert_eq!(in_base.len(), 2, "{in_base:?}");
    assert!(in_base.iter().all(|t| t.starts_with("OrphanComponent")));
    // And back: the warning is on the `extends` string again.
    server.change(&base, BASE);
    let published = server.settle();
    assert!(texts(&published, &variant)
        .iter()
        .any(|t| t.starts_with("OrphanComponent") && t.contains("App2")));
}

#[test]
fn an_override_chain_forwards_to_the_variant_at_the_end_of_it() {
    let chain =
        "module t.chain\nextends \"./orphaning.infra\"\nconst Own: Zone = { label: \"o\" }\n";
    let tree = Tree::new(&[
        ("base.infra", BASE),
        ("orphaning.infra", ORPHANING),
        ("chain.infra", chain),
    ]);
    let (mut server, _) = Client::start(&[]);
    let (variant, end) = (tree.path("orphaning.infra"), tree.path("chain.infra"));
    server.open(&variant, ORPHANING);
    server.open(&end, chain);
    let published = server.settle();
    // `orphaning.infra` reports its own errors and what it did to the base in its own buffer.
    // The one that extends it reports the same warning of the base once, and not the error
    // `orphaning.infra` has in its own file.
    let at_end = texts(&published, &end);
    assert_eq!(
        at_end
            .iter()
            .filter(|t| t.starts_with("OrphanComponent"))
            .count(),
        1,
        "{at_end:?}"
    );
    assert!(
        !at_end.iter().any(|t| t.starts_with("DeletedInUse")),
        "{at_end:?}"
    );
}

// ---- references and rename -----------------------------------------------------------------

fn rename_tree() -> Tree {
    Tree::new(&[
        ("base.infra", BASE),
        ("replacing.infra", REPLACING),
        ("deleting.infra", DELETING),
    ])
}

#[test]
fn references_of_a_base_name_include_its_variants_open_or_not() {
    let tree = rename_tree();
    let (mut server, _) = Client::start_with(&[], &[&tree.dir], false);
    let (base, replacing, deleting) = (
        tree.path("base.infra"),
        tree.path("replacing.infra"),
        tree.path("deleting.infra"),
    );
    // Only the base is open: the variants are found under the workspace folder.
    server.open(&base, BASE);
    server.settle();
    let (line, col) = position(BASE, "Backup:");
    let refs = server.at("textDocument/references", &base, line, col);
    assert_eq!(
        files_of(&refs),
        BTreeSet::from([uri(&base), uri(&replacing), uri(&deleting)]),
        "{refs}"
    );
    let at = |path: &Path| -> Vec<(u64, u64)> {
        let mut v: Vec<_> = refs
            .as_array()
            .unwrap()
            .iter()
            .filter(|l| l["uri"] == uri(path))
            .map(|l| {
                (
                    l["range"]["start"]["line"].as_u64().unwrap(),
                    l["range"]["start"]["character"].as_u64().unwrap(),
                )
            })
            .collect();
        v.sort();
        v
    };
    // The declaration and `App2`'s `fulfils`.
    assert_eq!(at(&base).len(), 2);
    // `override const Backup`, and the use in `App1`'s replacement.
    let over = position(REPLACING, "Backup:");
    let used = position(REPLACING, "Backup]");
    assert_eq!(
        at(&replacing),
        vec![
            (over.0 as u64, over.1 as u64),
            (used.0 as u64, used.1 as u64)
        ]
    );
    // `delete Backup`.
    let del = position(DELETING, "Backup");
    assert_eq!(at(&deleting), vec![(del.0 as u64, del.1 as u64)]);
    // Without the declaration, the base's own position goes.
    let refs = server.request(
        "textDocument/references",
        json!({ "textDocument": { "uri": uri(&base) },
                "position": { "line": line, "character": col },
                "context": { "includeDeclaration": false } }),
    );
    assert_eq!(refs.as_array().unwrap().len(), 5 - 1);
}

#[test]
fn renaming_a_base_declaration_is_the_same_from_the_base_and_from_a_variant() {
    let tree = rename_tree();
    let (mut server, _) = Client::start_with(&[], &[&tree.dir], false);
    let (base, replacing, deleting) = (
        tree.path("base.infra"),
        tree.path("replacing.infra"),
        tree.path("deleting.infra"),
    );
    // The base and one variant are open; the other variant is only on disk.
    server.open(&base, BASE);
    server.open(&deleting, DELETING);
    server.settle();
    let (line, col) = position(BASE, "Backup:");
    let from_base = rename(&mut server, &base, line, col, "Spare");
    assert!(from_base.get("error").is_none(), "{from_base}");
    let changes = from_base["result"]["changes"].as_object().unwrap();
    assert_eq!(
        changes.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([uri(&base), uri(&replacing), uri(&deleting)])
    );
    assert_eq!(
        apply(BASE, changes[&uri(&base)].as_array().unwrap()),
        BASE.replace("Backup", "Spare")
    );
    assert_eq!(
        apply(REPLACING, changes[&uri(&replacing)].as_array().unwrap()),
        REPLACING.replace("Backup", "Spare")
    );
    assert_eq!(
        apply(DELETING, changes[&uri(&deleting)].as_array().unwrap()),
        DELETING.replace("Backup", "Spare")
    );
    // From `delete Backup` of the open variant.
    let (line, col) = position(DELETING, "delete Backup");
    let from_delete = rename(&mut server, &deleting, line, col + 7, "Spare");
    assert_eq!(from_delete["result"], from_base["result"], "{from_delete}");
    // From `override const Backup` of the other, once it is open.
    server.open(&replacing, REPLACING);
    server.settle();
    let (line, col) = position(REPLACING, "override const Backup");
    let from_override = rename(&mut server, &replacing, line, col + 15, "Spare");
    assert_eq!(
        from_override["result"], from_base["result"],
        "{from_override}"
    );
    // From a plain use in a variant, too.
    let (line, col) = position(REPLACING, "Backup]");
    let from_use = rename(&mut server, &replacing, line, col, "Spare");
    assert_eq!(from_use["result"], from_base["result"], "{from_use}");
    // Written out, every model checks as it did.
    let before = check_all(&tree);
    for (path, text) in [
        (&base, BASE),
        (&replacing, REPLACING),
        (&deleting, DELETING),
    ] {
        let edits = changes[&uri(path)].as_array().unwrap();
        fs::write(path, apply(text, edits)).unwrap();
    }
    let after = check_all(&tree);
    assert_eq!(
        before.replace("Backup", "Spare"),
        after,
        "the renamed models print what they printed"
    );
}

/// What `infracle check` prints for the base and each variant of a tree, columns dropped.
fn check_all(tree: &Tree) -> String {
    let mut out = String::new();
    for name in ["base.infra", "replacing.infra", "deleting.infra"] {
        let run = std::process::Command::new(env!("CARGO_BIN_EXE_infracle"))
            .arg("check")
            .arg(tree.path(name))
            .output()
            .unwrap();
        let text = String::from_utf8(run.stdout).unwrap() + &String::from_utf8(run.stderr).unwrap();
        out.push_str(&text.replace(&format!("{}/", tree.dir.display()), ""));
    }
    out
}

#[test]
fn the_names_a_deleted_check_writes_are_renamed_with_the_base() {
    let tree = rename_tree();
    let (mut server, _) = Client::start_with(&[], &[&tree.dir], false);
    let (base, replacing) = (tree.path("base.infra"), tree.path("replacing.infra"));
    server.open(&replacing, REPLACING);
    server.settle();
    // `LoseAz1` is declared in the base, deleted by name, and written in the deleted check.
    let (line, col) = position(REPLACING, "LoseAz1)");
    let from_check = rename(&mut server, &replacing, line, col, "LoseZone");
    assert!(from_check.get("error").is_none(), "{from_check}");
    let changes = from_check["result"]["changes"].as_object().unwrap();
    let new_variant = apply(REPLACING, changes[&uri(&replacing)].as_array().unwrap());
    assert_eq!(new_variant, REPLACING.replace("LoseAz1", "LoseZone"));
    let new_base = apply(BASE, changes[&uri(&base)].as_array().unwrap());
    assert_eq!(new_base, BASE.replace("LoseAz1", "LoseZone"));
    // The same from the base.
    server.open(&base, BASE);
    server.settle();
    let (line, col) = position(BASE, "LoseAz1:");
    let from_base = rename(&mut server, &base, line, col, "LoseZone");
    assert_eq!(from_base["result"], from_check["result"]);
    // The deleted check still matches the base's: the variant checks as before.
    fs::write(&base, new_base).unwrap();
    fs::write(&replacing, new_variant).unwrap();
    let run = std::process::Command::new(env!("CARGO_BIN_EXE_infracle"))
        .arg("check")
        .arg(&replacing)
        .output()
        .unwrap();
    assert!(run.status.success(), "{run:?}");
}

/// The names in `both(...)`, `.except` and `.besides`, and those of a `can`, in the check and where a variant deletes it.
#[test]
fn the_names_in_a_check_are_renamed_there_and_in_its_deletion() {
    for check in [
        "cannot(\"*\", both(write(Db), hold(\"*\"), hold(Dev))).except(Dev).besides(Dev)\n",
        "can(Dev, \"write\", Db)\n",
        "can(Dev, \"write\", Db).during(Lose)\n",
    ] {
        renamed_with(check);
    }
}

fn renamed_with(check: &str) {
    let base = format!(
        "const Db: Component = {{ label: \"d\", type: \"s3\", scope: \"global\" }}\nconst Dev: PermissionSet = {{ label: \"d\", trusts: [] }}\nconst Lose: Scenario = {{ label: \"l\", fails: [Db] }}\n{check}"
    );
    let variant = format!("extends \"./base.infra\"\ndelete {check}");
    let tree = Tree::new(&[("base.infra", &base), ("variant.infra", &variant)]);
    let (mut server, _) = Client::start_with(&[], &[&tree.dir], false);
    let (base_path, variant_path) = (tree.path("base.infra"), tree.path("variant.infra"));
    server.open(&base_path, &base);
    server.settle();
    let names = [("Dev", "Developer"), ("Db", "Ledger"), ("Lose", "Outage")];
    for (from, to) in names.into_iter().filter(|(from, _)| check.contains(from)) {
        let (line, col) = position(&base, &format!("{from}:"));
        let answer = rename(&mut server, &base_path, line, col, to);
        let changes = answer["result"]["changes"].as_object().unwrap();
        let new = |path: &Path, text: &str| apply(text, changes[&uri(path)].as_array().unwrap());
        assert_eq!(new(&base_path, &base), base.replace(from, to));
        assert_eq!(new(&variant_path, &variant), variant.replace(from, to));
    }
}

#[test]
fn a_rename_that_collides_in_a_variant_is_refused() {
    let tree = rename_tree();
    let (mut server, _) = Client::start_with(&[], &[&tree.dir], false);
    let base = tree.path("base.infra");
    // Only the base is open. `replacing.infra` declares `Extra`; the base does not.
    server.open(&base, BASE);
    server.settle();
    let (line, col) = position(BASE, "Backup:");
    let refused = rename(&mut server, &base, line, col, "Extra");
    let message = refused["error"]["message"].as_str().unwrap_or_else(|| {
        panic!("a name the variant declares is refused: {refused}");
    });
    assert!(
        message.contains("already written") && message.contains("replacing.infra"),
        "{message}"
    );
    // A name nothing declares is fine, and so is the base's own.
    let fine = rename(&mut server, &base, line, col, "Spare");
    assert!(fine.get("error").is_none(), "{fine}");
    // The same rename started from the variant is refused too.
    let replacing = tree.path("replacing.infra");
    server.open(&replacing, REPLACING);
    server.settle();
    let (line, col) = position(REPLACING, "override const Backup");
    let refused = rename(&mut server, &replacing, line, col + 15, "Extra");
    assert!(refused["error"].is_object(), "{refused}");
}

#[test]
fn a_name_only_a_variant_declares_is_renamed_in_it_and_in_the_variants_of_it() {
    let inner = "module t.inner\nextends \"./base.infra\"\nconst Own: Component = { label: \"o\", type: \"vm\", sla: 99.5, in: Az1, fulfils: Tier }\n";
    let outer = "module t.outer\nextends \"./inner.infra\"\noverride const Own: Component = { label: \"o2\", type: \"vm\", sla: 99.9, in: Az2, fulfils: Tier }\ndelete Stray\n";
    let tree = Tree::new(&[
        ("base.infra", BASE),
        ("inner.infra", inner),
        ("outer.infra", outer),
    ]);
    let (mut server, _) = Client::start_with(&[], &[&tree.dir], false);
    let (base, inner_path, outer_path) = (
        tree.path("base.infra"),
        tree.path("inner.infra"),
        tree.path("outer.infra"),
    );
    server.open(&inner_path, inner);
    server.settle();
    let (line, col) = position(inner, "Own:");
    let renamed = rename(&mut server, &inner_path, line, col, "Mine");
    assert!(renamed.get("error").is_none(), "{renamed}");
    let changes = renamed["result"]["changes"].as_object().unwrap();
    assert_eq!(
        changes.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([uri(&inner_path), uri(&outer_path)]),
        "the base does not know the name"
    );
    assert_eq!(
        apply(outer, changes[&uri(&outer_path)].as_array().unwrap()),
        outer.replace("Own", "Mine")
    );
    // From the end of the chain, the same.
    server.open(&outer_path, outer);
    server.settle();
    let (line, col) = position(outer, "Own:");
    let from_outer = rename(&mut server, &outer_path, line, col, "Mine");
    assert_eq!(from_outer["result"], renamed["result"]);
    // `Stray` is the base's, deleted by the end of the chain: renaming it reaches all three.
    let (line, col) = position(outer, "Stray");
    let stray = rename(&mut server, &outer_path, line, col, "Lonely");
    let files: BTreeSet<_> = stray["result"]["changes"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(files, BTreeSet::from([uri(&base), uri(&outer_path)]));
}

#[test]
fn definition_from_an_override_in_a_chain_reaches_the_replaced_declaration() {
    let inner =
        "module t.inner\nextends \"./base.infra\"\noverride const Az1: Zone = { label: \"i\" }\n";
    let outer = "module t.outer\nextends \"./inner.infra\"\noverride const Az1: Zone = { label: \"o\" }\ndelete Az2\n";
    let tree = Tree::new(&[
        ("base.infra", BASE),
        ("inner.infra", inner),
        ("outer.infra", outer),
    ]);
    let (mut server, _) = Client::start(&[]);
    let (inner_path, outer_path) = (tree.path("inner.infra"), tree.path("outer.infra"));
    server.open(&outer_path, outer);
    server.settle();
    // The replaced declaration is the one the base of the variant has: the inner override.
    let (line, col) = position(outer, "Az1:");
    let at = server.at("textDocument/definition", &outer_path, line, col);
    assert_eq!(at["uri"], uri(&inner_path));
    // And the rename from it reaches the first declaration, in the base.
    let (line, col) = position(outer, "Az1:");
    let (mut with_folder, _) = Client::start_with(&[], &[&tree.dir], false);
    with_folder.open(&outer_path, outer);
    with_folder.settle();
    let renamed = rename(&mut with_folder, &outer_path, line, col, "Zone1");
    let files: BTreeSet<_> = renamed["result"]["changes"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        files,
        BTreeSet::from([
            uri(&tree.path("base.infra")),
            uri(&inner_path),
            uri(&outer_path)
        ])
    );
}

/// Changes fields of `App1` and `Backup` without replacing them.
const PATCHING: &str = "module t.patching
extends \"./base.infra\"
override App1 { sla: 99.9, estimate: 99.9, fulfils: [Tier, Backup] }
override Backup { needs: 2 }
";

#[test]
fn definition_from_the_name_of_a_field_override_reaches_the_base_declaration() {
    let tree = Tree::new(&[("base.infra", BASE), ("patching.infra", PATCHING)]);
    let (mut server, _) = Client::start(&[]);
    let (base, patching) = (tree.path("base.infra"), tree.path("patching.infra"));
    server.open(&patching, PATCHING);
    let published = server.settle();
    assert!(
        texts(&published, &patching).is_empty(),
        "{:?}",
        texts(&published, &patching)
    );
    let (line, col) = position(PATCHING, "App1");
    let at = server.at("textDocument/definition", &patching, line, col);
    assert_eq!(at["uri"], uri(&base), "{at}");
    let (base_line, base_col) = position(BASE, "App1:");
    assert_eq!(
        at["range"]["start"],
        json!({ "line": base_line, "character": base_col })
    );
    // A name the body writes goes to its declaration as well.
    let (line, col) = position(PATCHING, "Backup]");
    let at = server.at("textDocument/definition", &patching, line, col);
    assert_eq!(at["uri"], uri(&base), "{at}");
}

#[test]
fn renaming_a_base_declaration_rewrites_the_name_of_its_field_override() {
    let tree = Tree::new(&[("base.infra", BASE), ("patching.infra", PATCHING)]);
    let (mut server, _) = Client::start_with(&[], &[&tree.dir], false);
    let (base, patching) = (tree.path("base.infra"), tree.path("patching.infra"));
    server.open(&base, BASE);
    server.settle();
    let (line, col) = position(BASE, "Backup:");
    let renamed = rename(&mut server, &base, line, col, "Spare");
    assert!(renamed.get("error").is_none(), "{renamed}");
    let changes = renamed["result"]["changes"].as_object().unwrap();
    assert_eq!(
        changes.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([uri(&base), uri(&patching)])
    );
    assert_eq!(
        apply(PATCHING, changes[&uri(&patching)].as_array().unwrap()),
        PATCHING.replace("Backup", "Spare"),
        "the name after `override` and the use in `fulfils`"
    );
    // The same from the name in the override.
    server.open(&patching, PATCHING);
    server.settle();
    let (line, col) = position(PATCHING, "Backup {");
    let from_patch = rename(&mut server, &patching, line, col, "Spare");
    assert_eq!(from_patch["result"], renamed["result"], "{from_patch}");
}

/// A base whose `App1` takes `sla` and `type` from an interface default.
const TYPED: &str = "module t.typed
interface Vm extends Component {
  type = \"vm\"
  sla = 99.5
}
const Az1: Zone = { label: \"az1\" }
const Tier: Role = { label: \"tier\", needs: 1 }
const Backup: Role = { label: \"backup\", needs: 1 }
const App1: Vm = { label: \"a1\", in: Az1, fulfils: Tier }
const Shop: Service = { label: \"shop\", slo: 99.9, window: 30d, requires: [Tier, Backup] }
";

/// The middle of a chain: replaces the default `sla` of `App1`.
const PINNED: &str = "module t.pinned
extends \"./typed.infra\"
override App1 { sla: 99.99 }
";

/// The top of the chain: replaces the `fulfils` of the base and adds an `estimate`.
const SPREAD: &str = "module t.spread
extends \"./pinned.infra\"
override App1 { fulfils: [Tier, Backup], estimate: 99.9 }
const L: Scenario = { label: \"l\", fails: [App1] }
";

/// Hover on a field-overridden declaration shows the fields the model reads: every override of
/// the chain applied, and a default no longer shown once an override writes its field.
#[test]
fn hover_on_a_field_overridden_declaration_shows_the_overridden_fields() {
    let tree = Tree::new(&[
        ("typed.infra", TYPED),
        ("pinned.infra", PINNED),
        ("spread.infra", SPREAD),
    ]);
    let (mut server, _) = Client::start(&[]);
    let spread = tree.path("spread.infra");
    server.open(&spread, SPREAD);
    let published = server.settle();
    assert!(
        texts(&published, &spread).is_empty(),
        "{:?}",
        texts(&published, &spread)
    );
    let expected = "```infra
const App1: Vm = {
  label: \"a1\",
  in: Az1,
  fulfils: [Tier, Backup],
  sla: 99.99,
  estimate: 99.9,
  type: \"vm\",  // from Vm
}
```";
    for needle in ["App1 {", "App1]"] {
        let (line, col) = position(SPREAD, needle);
        let hover = server.at("textDocument/hover", &spread, line, col);
        assert_eq!(hover["contents"]["value"], expected, "on {needle}");
    }
    // The base by itself has none of them.
    let typed = tree.path("typed.infra");
    server.open(&typed, TYPED);
    server.settle();
    let (line, col) = position(TYPED, "App1:");
    let hover = server.at("textDocument/hover", &typed, line, col);
    let shown = hover["contents"]["value"].as_str().unwrap();
    assert!(shown.contains("fulfils: Tier,"), "{shown}");
    assert!(shown.contains("sla: 99.5,  // from Vm"), "{shown}");
}

#[test]
fn hover_on_the_name_of_an_override_const_shows_the_replacing_declaration() {
    let tree = Tree::new(&[("base.infra", BASE), ("replacing.infra", REPLACING)]);
    let (mut server, _) = Client::start(&[]);
    let path = tree.path("replacing.infra");
    server.open(&path, REPLACING);
    server.settle();
    let expected = "```infra
const Backup: Role = {
  label: \"backup\",
  needs: 2,
}
```";
    // On the declaration's own name and on a use of it alike.
    for needle in ["Backup: Role", "Backup] }"] {
        let (line, col) = position(REPLACING, needle);
        let hover = server.at("textDocument/hover", &path, line, col);
        assert_eq!(hover["contents"]["value"], expected, "on {needle}");
    }
}

// ---- the samples ---------------------------------------------------------------------------

#[test]
fn renaming_every_name_of_the_variants_and_their_bases_is_undone_by_renaming_back() {
    // The models of `samples/variants` and the files they extend, laid out as in the repository.
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    for dir in ["variants", "checkout", "failover"] {
        fs::create_dir_all(root.join(dir)).unwrap();
        for entry in fs::read_dir(repo().join("samples").join(dir)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|x| x == "infra") {
                fs::copy(&path, root.join(dir).join(path.file_name().unwrap())).unwrap();
            }
        }
    }
    let variants: Vec<PathBuf> = fs::read_dir(root.join("variants"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "infra"))
        .collect();
    let bases = [
        root.join("checkout/checkout.infra"),
        root.join("failover/failover.infra"),
    ];
    let originals: BTreeMap<PathBuf, String> = variants
        .iter()
        .chain(&bases)
        .map(|p| (p.clone(), fs::read_to_string(p).unwrap()))
        .collect();
    let baseline: BTreeMap<&PathBuf, String> = variants
        .iter()
        .chain(&bases)
        .map(|t| (t, check_one(&root, t, "", "")))
        .collect();
    let (mut server, _) = Client::start_with(&[], &[&root], false);
    let mut renamed = 0;
    let mut from_clause = 0;
    let mut reaching_variants = 0;
    for (file, original) in &originals {
        for (line, col, name, clause) in names(original) {
            let new = format!("{name}Renamed");
            server.open(file, original);
            server.settle();
            let forward = rename(&mut server, file, line, col, &new);
            assert!(
                forward.get("error").is_none(),
                "{} {name}: {forward}",
                file.display()
            );
            let mut edited = Vec::new();
            for (target_uri, edits) in forward["result"]["changes"].as_object().unwrap() {
                let path = PathBuf::from(target_uri.strip_prefix("file://").unwrap());
                let text = fs::read_to_string(&path).unwrap();
                fs::write(&path, apply(&text, edits.as_array().unwrap())).unwrap();
                edited.push(path);
            }
            assert!(edited.contains(file), "{} {name}", file.display());
            if bases.contains(file) && edited.iter().any(|p| variants.contains(p)) {
                reaching_variants += 1;
            }
            // Every model checks as it did.
            for target in variants.iter().chain(&bases) {
                assert_eq!(
                    check_one(&root, target, &new, &name),
                    baseline[target],
                    "{} after {name} to {new}",
                    target.display()
                );
            }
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
            renamed += 1;
            from_clause += usize::from(clause);
        }
    }
    eprintln!(
        "variant sweep: {renamed} names renamed and back, {from_clause} started at an `override const` or `delete`, {reaching_variants} base names that reached a variant"
    );
    assert!(renamed > 60, "{renamed} names");
    assert!(from_clause > 25, "{from_clause} clauses");
    assert!(reaching_variants > 20, "{reaching_variants}");
}

/// `infracle check` of a file: the directory off the paths, the columns dropped, and `from`
/// written as `to`.
fn check_one(root: &Path, file: &Path, from: &str, to: &str) -> String {
    let run = std::process::Command::new(env!("CARGO_BIN_EXE_infracle"))
        .arg("check")
        .arg(file)
        .output()
        .unwrap();
    let text = String::from_utf8(run.stdout).unwrap()
        + &String::from_utf8(run.stderr).unwrap()
        + &format!("exit {}", run.status.code().unwrap());
    let text = text.replace(&format!("{}/", root.display()), "");
    let text = if from.is_empty() {
        text
    } else {
        text.replace(from, to)
    };
    text.lines()
        .map(|line| {
            let mut parts = line.splitn(4, ':');
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some(p), Some(l), Some(c), Some(rest))
                    if l.parse::<u32>().is_ok() && c.parse::<u32>().is_ok() =>
                {
                    format!("{p}:{l}:{rest}\n")
                }
                _ => format!("{line}\n"),
            }
        })
        .collect()
}

/// Every place a name of a declaration is written as a declaration or as a clause: `const`,
/// `override const`, and `delete` of a name, with `true` for the clauses.
fn names(text: &str) -> Vec<(usize, usize, String, bool)> {
    let mut out = Vec::new();
    for (line, content) in text.lines().enumerate() {
        for (prefix, clause) in [
            ("const ", false),
            ("override const ", true),
            ("delete ", true),
        ] {
            let Some(rest) = content.strip_prefix(prefix) else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            // `delete meetsRto(...)` names a check, not a declaration.
            if name.is_empty() || rest[name.len()..].starts_with('(') {
                continue;
            }
            out.push((line, prefix.len(), name, clause));
        }
    }
    out
}

#[cfg(unix)]
#[test]
fn a_base_opened_through_a_symbolic_link_is_one_file_with_the_one_its_variants_extend() {
    let tree = rename_tree();
    let links = tempfile::tempdir().unwrap();
    let alias = links.path().join("alias");
    std::os::unix::fs::symlink(&tree.dir, &alias).unwrap();
    // The folder is the real directory; the base is opened through the link. The variants on
    // disk extend `./base.infra` from the real directory: another path of the open file.
    let (mut server, _) = Client::start_with(&[], &[&tree.dir], false);
    let base = alias.join("base.infra");
    // Unsaved: a line above every name, so that edits made from the disk would be misplaced.
    let edited = format!("// unsaved\n{BASE}");
    server.open(&base, &edited);
    let published = server.settle();
    assert!(
        !published.contains_key(&uri(&tree.path("base.infra"))),
        "nothing goes to the base by its other path: {published:?}"
    );
    let (line, col) = position(&edited, "Backup:");
    let renamed = rename(&mut server, &base, line, col, "Spare");
    assert!(renamed.get("error").is_none(), "{renamed}");
    let changes = renamed["result"]["changes"].as_object().unwrap();
    assert_eq!(
        changes.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            uri(&base),
            uri(&tree.path("replacing.infra")),
            uri(&tree.path("deleting.infra")),
        ]),
        "the variants are found, and the base is edited once, by the path it was opened by"
    );
    // The edits are made against the buffer, not the file on disk.
    assert_eq!(
        apply(&edited, changes[&uri(&base)].as_array().unwrap()),
        edited.replace("Backup", "Spare")
    );
}
