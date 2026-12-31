//! The marks `.uncertain()`, `uncertain(X)` and `marked: true` (docs/permission-questions.md,
//! Decision 2) through the binary: what they may stand on, and that every command reads the widest
//! world, where a marked right is there and a marked deny is not.

mod common;
use common::*;
use std::fs;
use std::path::Path;

/// The errors and warnings of `check`, as `code: message`.
fn diagnostics(text: &str) -> Vec<String> {
    let (_dir, path) = fixture(text);
    let run = infracle(&["check", &path]);
    let lines = run.stdout.lines().chain(run.stderr.lines());
    lines
        .filter_map(|l| {
            let at = l.find("error[").or_else(|| l.find("warning["))?;
            let (code, message) = l[at..].split_once("]: ")?;
            Some(format!("{}: {message}", code.split_once('[')?.1))
        })
        .filter(|l| !l.starts_with("OrphanComponent"))
        .collect()
}

const NAMES: &str = r#"const Lan: Network = { label: "lan" }
const Prod: Account = { label: "prod" }
const Db: Component = { label: "db", type: "rdbms", scope: "global", account: Prod }
const Key: Component = { label: "key", type: "key", scope: "global", account: Prod }
"#;

fn of(line: &str) -> Vec<String> {
    diagnostics(&format!("{NAMES}{line}\n"))
}

// ---- where a mark means something --------------------------------------------------------------

#[test]
fn every_place_that_takes_a_mark_takes_it() {
    let none: [&str; 0] = [];
    let text = r#"const Other: PermissionSet = { label: "o", trusts: [], account: Prod }
const App: PermissionSet = {
  label: "a", marked: true, account: Prod, policies: [Doc],
  allow: [read(Db).uncertain(), write(Db).from(Lan).uncertain(), delete(Db).uncertain().from(Lan)],
  deny: [delete("*").uncertain()], trusts: [uncertain(Other), uncertain(Prod)]
}
const Doc: Policy = { label: "p", marked: true, allow: [read(Key).uncertain()], deny: [write(Db).uncertain()], account: Prod }
const Wall: Guardrail = {
  label: "g", marked: true, account: Prod, bounds: [App], allow: [any("*").uncertain()], deny: [read(Db).uncertain()]
}
const Repo: Component = { label: "r", type: "registry", scope: "global" }
const Host: Component = {
  label: "h", type: "vm", scope: "global", marked: true, runsAs: [uncertain(App)], unlocks: [uncertain(Other)],
  codeFrom: [uncertain(Repo)], attaches: [uncertain(Lan)], encryptedWith: [uncertain(caller(Key))], admits: [read(App).uncertain()]
}"#;
    assert_eq!(of(text), none);
}

#[test]
fn a_mark_where_it_means_nothing_is_an_error() {
    let set = r#"const App: PermissionSet = { label: "a", trusts: [] }"#;
    for (line, want) in [
        (
            r#"const S: PermissionSet = { label: "s", trusts: [], allow: [read(Db).uncertain(Lan)] }"#,
            "InvalidClause: `.uncertain()` takes nothing",
        ),
        (
            r#"const S: PermissionSet = { label: "s", trusts: [], allow: [read(Db).uncertain().uncertain()] }"#,
            "InvalidClause: `.uncertain()` is given twice",
        ),
        (
            r#"const S: PermissionSet = { label: "s", trusts: [], allow: [read(uncertain(Db))] }"#,
            "InvalidClause: `uncertain(...)` marks a name of `trusts`, `runsAs`, `unlocks`, `codeFrom`, `attaches`, `routes` or `caller(K)`; a statement is marked whole, as in `read(X).uncertain()`",
        ),
        (
            r#"const S: Component = { label: "s", type: "s3", scope: "global", encryptedWith: [uncertain(Key)] }"#,
            "InvalidClause: `uncertain(Key)` says nothing in `encryptedWith`: what may hold is that a reader needs the key itself, written `uncertain(caller(Key))`",
        ),
        (
            r#"const S: Component = { label: "s", type: "s3", scope: "global", encryptedWith: [caller(uncertain(Key))] }"#,
            "InvalidClause: `encryptedWith` takes a name or `caller(Name)` or `uncertain(caller(Name))`, or a list of them, as in `encryptedWith: [A, B]`",
        ),
        (
            r#"const S: Component = { label: "s", type: "vm", scope: "global", runsAs: [uncertain(App, Db)] }"#,
            "InvalidClause: `uncertain` takes one name, as in `uncertain(Name)`",
        ),
        (
            r#"const S: Component = { label: "s", type: "vm", scope: "global", forwardsTo: [uncertain(Lan)] }"#,
            "InvalidClause: `forwardsTo` takes a name, or a list of them, as in `forwardsTo: [A, B]`",
        ),
        (
            r#"const S: PermissionSet = { label: "s", trusts: [], account: uncertain(Prod) }"#,
            "InvalidClause: `account` takes a name, or a list of them, as in `account: [A, B]`",
        ),
        (
            r#"const S: Guardrail = { label: "s", deny: [read(Db)], bounds: [uncertain(App)] }"#,
            "InvalidClause: `bounds` takes permission sets, accounts and patterns such as `\"Ci*\"`, as in `bounds: [Org, \"Ci*\"]`",
        ),
        (
            r#"const S: PermissionSet = { label: "s", trusts: [], marked: "yes" }"#,
            "InvalidClause: `marked` takes true or false",
        ),
        (
            r#"const S: Component = { label: "s", type: "vm", scope: "global", runsAs: [App, uncertain(App)] }"#,
            "InvalidClause: `App` is listed twice in `runsAs`",
        ),
    ] {
        assert_eq!(of(&format!("{set}\n{line}")), [want], "{line}");
    }
    assert!(of(&format!("{set}\ncannot(App, \"read\", Db).uncertain()"))[0].contains("uncertain"));
}

#[test]
fn a_name_only_a_marked_deny_writes_is_read_and_a_pattern_of_it_that_matches_nothing_is_warned_about(
) {
    let set = |deny: &str| {
        of(&format!(
            r#"const S: PermissionSet = {{ label: "s", trusts: [], deny: [{deny}] }}"#
        ))
    };
    assert_eq!(
        set("read(Dbb).uncertain()"),
        ["UnknownReference: `Dbb` is not declared"]
    );
    assert_eq!(
        set(r#"read("Dbb*").uncertain()"#),
        [r#"UnmatchedPattern: pattern "Dbb*" matches no component"#]
    );
    let none: [&str; 0] = [];
    assert_eq!(set(r#"revoke("*").uncertain()"#), none);
}

// ---- the widest world --------------------------------------------------------------------------

const WIDE: &str = r#"const Lan: Network = { label: "lan" }
const Net: Network = { label: "net" }
const Prod: Account = { label: "prod" }
const Out: Account = { label: "out" }
const Data: Role = { label: "data" }
const Db: Component = { label: "db", type: "rdbms", scope: "global", account: Prod, fulfils: [Data] }
const Key: Component = { label: "key", type: "key", scope: "global", account: Prod, fulfils: [Data] }
const Other: Component = { label: "key", type: "key", scope: "global", account: Prod, fulfils: [Data] }
"#;

/// Each case: the declarations with marks, and the same with every mark read as the widest world has
/// it.
const WIDEST: [(&str, &str, &str); 11] = [
    (
        "allow",
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [read(Db).uncertain(), write(Db).from(Lan).uncertain()] }"#,
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [read(Db), write(Db).from(Lan)] }"#,
    ),
    (
        "deny of a set",
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [any("*")], deny: [any("*").uncertain(), delete(Db)] }"#,
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [any("*")], deny: [delete(Db)] }"#,
    ),
    (
        "deny of a policy",
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [any("*")], policies: [Doc] }
const Doc: Policy = { label: "p", allow: [], deny: [any("*").uncertain()] }"#,
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [any("*")], policies: [Doc] }
const Doc: Policy = { label: "p", allow: [], deny: [] }"#,
    ),
    (
        "a policy only revoke reaches",
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [revoke("*")], policies: [Doc] }
const Doc: Policy = { label: "p", marked: true, allow: [read(Db).uncertain()], deny: [read(Db).uncertain()] }"#,
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [revoke("*")], policies: [Doc] }
const Doc: Policy = { label: "p", allow: [read(Db)], deny: [] }"#,
    ),
    (
        "deny and ceiling of a guardrail",
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [any("*")] }
const Wall: Guardrail = { label: "g", account: Prod, bounds: ["*"], allow: [read(Db).uncertain()], deny: [any("*").uncertain()] }"#,
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [any("*")] }
const Wall: Guardrail = { label: "g", account: Prod, bounds: ["*"], allow: [read(Db)], deny: [] }"#,
    ),
    (
        "admits",
        r#"const App: PermissionSet = { label: "a", trusts: [], account: Out, allow: [read("*"), read(Box)] }
const Box: Component = { label: "b", type: "s3", scope: "global", account: Prod, fulfils: [Data], admits: [read(App).from(Lan).uncertain()] }"#,
        r#"const App: PermissionSet = { label: "a", trusts: [], account: Out, allow: [read("*"), read(Box)] }
const Box: Component = { label: "b", type: "s3", scope: "global", account: Prod, fulfils: [Data], admits: [read(App).from(Lan)] }"#,
    ),
    (
        "trusts",
        r#"const App: PermissionSet = { label: "a", trusts: [], account: Prod, allow: [assume("*")] }
const Admin: PermissionSet = { label: "b", trusts: [uncertain(App), uncertain(Out)], account: Prod, allow: [any("*")] }"#,
        r#"const App: PermissionSet = { label: "a", trusts: [], account: Prod, allow: [assume("*")] }
const Admin: PermissionSet = { label: "b", trusts: [App, Out], account: Prod, allow: [any("*")] }"#,
    ),
    (
        "runsAs and codeFrom",
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [write(Repo)] }
const Admin: PermissionSet = { label: "b", trusts: [], allow: [any("*")] }
const Repo: Component = { label: "r", type: "registry", scope: "global", fulfils: [Data] }
const Host: Component = { label: "h", type: "vm", scope: "global", fulfils: [Data], runsAs: [uncertain(Admin)], codeFrom: [uncertain(Repo)] }"#,
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [write(Repo)] }
const Admin: PermissionSet = { label: "b", trusts: [], allow: [any("*")] }
const Repo: Component = { label: "r", type: "registry", scope: "global", fulfils: [Data] }
const Host: Component = { label: "h", type: "vm", scope: "global", fulfils: [Data], runsAs: [Admin], codeFrom: [Repo] }"#,
    ),
    (
        "unlocks",
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [read(Login)] }
const User: PermissionSet = { label: "b", trusts: [], allow: [any(Db)] }
const Login: Component = { label: "r", type: "secret", scope: "global", fulfils: [Data], unlocks: [uncertain(User)] }"#,
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [read(Login)] }
const User: PermissionSet = { label: "b", trusts: [], allow: [any(Db)] }
const Login: Component = { label: "r", type: "secret", scope: "global", fulfils: [Data], unlocks: [User] }"#,
    ),
    (
        "a key the reader may need",
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [read(Box)] }
const Box: Component = { label: "b", type: "s3", scope: "global", fulfils: [Data], encryptedWith: [uncertain(caller(Key)), caller(Other)] }"#,
        r#"const App: PermissionSet = { label: "a", trusts: [], allow: [read(Box)] }
const Box: Component = { label: "b", type: "s3", scope: "global", fulfils: [Data], encryptedWith: [Key, caller(Other)] }"#,
    ),
    (
        "a guardrail nobody has seen",
        r#"const App: PermissionSet = { label: "a", trusts: [], account: Prod, allow: [any("*")] }
const AUnread: Guardrail = { label: "scp", marked: true, deny: [any("*").uncertain()], bounds: [Prod, "*"], account: Prod }
const Wall: Guardrail = { label: "g", account: Prod, bounds: [Prod], deny: [delete(Db)] }"#,
        r#"const App: PermissionSet = { label: "a", trusts: [], account: Prod, allow: [any("*")] }
const Wall: Guardrail = { label: "g", account: Prod, bounds: [Prod], deny: [delete(Db)] }"#,
    ),
];

const ASKS: &str = r#"
cannot(App, "read", Db)
cannot(App, "write", Db)
cannot(App, "delete", Db)
cannot(App, "read", "*")
cannot(App, "read", Db).from(Net)
cannot("*", "write", Db)
cannot(App, "hold", "*")
"#;

/// Every output of the commands that read permissions, with the files of `--smt2`.
fn outputs(dir: &Path, text: &str) -> Vec<(String, String)> {
    let path = dir.join("m.infra");
    fs::write(&path, format!("{WIDE}{text}\n{ASKS}")).unwrap();
    let path = path.to_str().unwrap();
    let smt = dir.join("smt");
    let _ = fs::remove_dir_all(&smt);
    fs::create_dir(&smt).unwrap();
    let mut out = Vec::new();
    for args in [
        vec!["check", path],
        vec!["verify", path],
        vec!["compromise", path],
        vec!["compromise", path, "--smt2", smt.to_str().unwrap()],
        vec!["compromise", path, "--who", "Db"],
        vec!["diagram", path],
        vec!["diagram", path, "--view", "architecture"],
    ] {
        let run = infracle(&args);
        // A diagnostic names its line, and a mark moves the columns.
        let strip = |text: &str| -> String {
            let lines = text.lines().map(|l| match l.find("warning[") {
                Some(at) => &l[at..],
                None => l,
            });
            lines.collect::<Vec<_>>().join("\n")
        };
        out.push((
            args[0..args.len()].join(" "),
            strip(&run.stdout) + &strip(&run.stderr),
        ));
    }
    let mut files: Vec<_> = fs::read_dir(&smt)
        .unwrap()
        .map(|f| f.unwrap().path())
        .collect();
    files.sort();
    assert!(!files.is_empty());
    for f in files {
        let name = f.file_name().unwrap().to_string_lossy().to_string();
        out.push((name, fs::read_to_string(&f).unwrap()));
    }
    out
}

#[test]
fn every_command_reads_the_widest_world() {
    for (what, marked, widest) in WIDEST {
        let dir = tempfile::tempdir().unwrap();
        let (got, want) = (outputs(dir.path(), marked), outputs(dir.path(), widest));
        assert_eq!(got.len(), want.len(), "{what}");
        assert!(!want[0].1.contains("error["), "{what}: {}", want[0].1);
        for (g, w) in got.iter().zip(&want) {
            assert_eq!(g, w, "{what}");
        }
    }
}

// ---- a guardrail nobody has seen ---------------------------------------------------------------

const UNREAD: &str = r#"const App: PermissionSet = { label: "a", trusts: [], account: Prod, allow: [revoke("*")] }
const Unread: Guardrail = { label: "scp", marked: true, deny: [any("*").uncertain()], bounds: [Prod], account: Prod }
"#;

#[test]
fn an_unread_guardrail_is_a_target_of_nothing_and_stays_one_when_its_marks_are_settled() {
    let only = |line: &str| -> Vec<String> {
        let all = of(line).into_iter();
        all.filter(|l| !l.starts_with("UnmatchedReference"))
            .collect()
    };
    // `revoke("*")` matches the set itself.
    let none: [&str; 0] = [];
    assert_eq!(only(UNREAD), none);
    assert_eq!(
        of(&format!(
            "{UNREAD}const S: PermissionSet = {{ label: \"s\", trusts: [], allow: [revoke(Unread)] }}"
        )),
        ["WrongKind: `Unread` stands for guardrails that no state shows, so nothing can be done to it"]
    );
    assert_eq!(
        of(&format!(
            "{UNREAD}const S: PermissionSet = {{ label: \"s\", trusts: [], allow: [revoke(\"Unread\")] }}"
        )),
        [r#"UnmatchedPattern: pattern "Unread" matches no permission set or policy or guardrail"#]
    );
    // `override Unread { deny: [] }` settles the marks, and does not make it a guardrail to lift.
    let (dir, base) = fixture(&format!("{NAMES}{UNREAD}"));
    let base = Path::new(&base)
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let text = |more: &str| {
        let path = dir.path().join("intent.infra");
        fs::write(&path, format!("extends \"./{base}\"\n{more}\n")).unwrap();
        infracle(&["check", path.to_str().unwrap()]).stdout
    };
    let pattern =
        r#"const S: PermissionSet = { label: "s", trusts: [], allow: [revoke("Unread")] }"#;
    let settled = text(&format!("override Unread {{ deny: [] }}\n{pattern}"));
    assert!(
        settled.contains(r#"pattern "Unread" matches no"#),
        "{settled}"
    );
    // A deny that somebody writes there is a guardrail like any other.
    let real = text(&format!(
        "override Unread {{ deny: [delete(Db)] }}\n{pattern}"
    ));
    assert!(!real.contains(r#"pattern "Unread" matches no"#), "{real}");
}

#[test]
fn a_guardrail_of_a_resource_is_there_even_when_all_it_denies_is_marked() {
    let line = r#"const Scp: Guardrail = { label: "scp", marked: true, deny: [any("*").uncertain()], bounds: [Prod], account: Prod, terraform: "aws_organizations_policy_attachment.x" }
const S: PermissionSet = { label: "s", trusts: [], allow: [revoke(Scp), revoke("Sc*")] }"#;
    let none: [&str; 0] = [];
    assert_eq!(of(line), none);
}
