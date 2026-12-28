//! `can(...).during(Scenario)` and `requires` of a permission set (docs/permission-questions.md, Decision 5),
//! through the binary. The random comparison with an evaluator of its own is
//! `prototype/permissions/language/during.py`.

mod common;
use common::*;
use std::fs;

const BASE: &str = r#"const R: Region = { label: "r" }
const Az1: Zone = { label: "zone 1", in: R }
const Az2: Zone = { label: "zone 2", in: R }
const Db: Component = { label: "db", type: "s3", in: R }
const Idp: Role = { label: "identity provider", needs: 1 }
const IdpA: Component = { label: "its instance", type: "vm", in: Az1, fulfils: Idp }
const LoseIdp: Scenario = { label: "the provider is down", fails: [IdpA] }
const LoseAz1: Scenario = { label: "zone 1 is down", fails: [Az1] }
const LoseDb: Scenario = { label: "the database is down", fails: [Db] }
"#;

/// The output of `command` on a model whose `override`s stand in a variant of the rest.
fn run(command: &str, text: &str) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| {
        let path = dir.path().join(name);
        fs::write(&path, text).unwrap();
        path.display().to_string()
    };
    let text = format!("{BASE}{text}\n");
    let is_override = |l: &&str| l.starts_with("override ");
    let is_check = |l: &&str| l.starts_with("can(") || l.starts_with("cannot(");
    let (over, rest): (Vec<&str>, Vec<&str>) = text.lines().partition(is_override);
    if over.is_empty() {
        return infracle(&[command, &write("model.infra", &text)]);
    }
    let (checks, rest): (Vec<&str>, Vec<&str>) = rest.into_iter().partition(is_check);
    write("base.infra", &(rest.join("\n") + "\n"));
    let lines = [&["extends \"./base.infra\""][..], &over, &checks].concat();
    infracle(&[command, &write("model.infra", &(lines.join("\n") + "\n"))])
}

/// The errors and warnings of `check` about the text after [`BASE`], as `code: message`.
fn diagnostics(text: &str) -> Vec<String> {
    let run = run("check", text);
    let of = |l: &str| {
        let at = l.find("error[").or_else(|| l.find("warning["))?;
        let (code, message) = l[at..].split_once("]: ")?;
        Some(format!("{}: {message}", code.split_once('[')?.1))
    };
    let all = run.stdout.lines().filter_map(of);
    all.filter(|l| !l.starts_with("OrphanComponent") && !l.contains("fails nothing any service"))
        .collect()
}

/// What `requires` of a set takes: a role and a flow. A dependency that may be down while the set is used is
/// no answer to what has to be up, and a soft one that was read as up would be a false `met`.
#[test]
fn requires_of_a_set_takes_roles_and_flows_alone() {
    let set = |requires: &str| {
        format!(
            "const N: Network = {{ label: \"n\" }}\nconst M: Network = {{ label: \"m\", partOf: N }}\nconst Way: Flow = {{ label: \"f\", from: N, to: M }}\nconst Op: PermissionSet = {{ label: \"op\", allow: [read(Db)], trusts: [], requires: {requires} }}"
        )
    };
    for fine in ["Idp", "[Idp]", "[Idp, Way]", "[]"] {
        assert_eq!(diagnostics(&set(fine)), [""; 0], "{fine}");
    }
    for word in [
        "soft(Idp)",
        "[soft(Idp, 1h)]",
        "[Way, start(Idp)]",
        "[soft(Way)]",
    ] {
        let got = diagnostics(&set(word));
        assert_eq!(got.len(), 1, "{word}: {got:?}");
        assert!(
            got[0].starts_with("InvalidClause: `requires` of a permission set"),
            "{got:?}"
        );
    }
    for (kind, code) in [
        ("[Db]", "WrongKind"),
        ("[Op]", "WrongKind"),
        ("[N]", "WrongKind"),
        ("[Nobody]", "UnknownReference"),
        ("[Idp, Idp]", "InvalidClause"),
        ("[caller(Idp)]", "InvalidClause"),
        ("\"Idp\"", "InvalidClause"),
    ] {
        let got = diagnostics(&set(kind));
        assert_eq!(got.len(), 1, "{kind}: {got:?}");
        assert!(got[0].starts_with(code), "{kind}: {got:?}");
    }
}
