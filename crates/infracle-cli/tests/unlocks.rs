//! `unlocks` through the binary (docs/data-policies.md, Decision 9): who reads a component comes to
//! hold the sets it unlocks. The random comparison with an explicit fixpoint is
//! `prototype/permissions/datastores/oracle.py --p50d`.

mod common;
use common::*;

/// A database, its login, and a secret (`SECRET` stands for the fields after its account).
const BASE: &str = r#"const Prod: Account = { label: "prod" }
const Apart: Account = { label: "apart" }
const Lan: Network = { label: "lan" }
const Db: Component = { label: "db", type: "rds", scope: "global", account: Prod }
const Login: PermissionSet = { label: "login", allow: [read(Db), write(Db)], trusts: [], account: Apart }
const Key: Component = { label: "key", type: "key", scope: "global", account: Prod, shareable: true }
const Secret: Component = { label: "secret", type: "secret", scope: "global", account: Prod, SECRET }
"#;

fn run(command: &str, secret: &str, decls: &str) -> Run {
    let model = BASE.replace(", SECRET", &format!(", {secret}"));
    let (_dir, path) = fixture(&format!("{model}{decls}\n"));
    let run = infracle(&[command, &path]);
    assert!(run.code <= 1, "{}{}", run.stdout, run.stderr);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    run
}

/// Whether the one `cannot` is met, and its chain.
fn ask(secret: &str, decls: &str) -> (bool, Vec<String>) {
    let out = run("verify", secret, decls).stdout;
    let block = out
        .split("\n\n")
        .find(|b| b.starts_with("cannot("))
        .unwrap_or_else(|| panic!("no cannot in\n{out}"));
    let mut lines = block.lines();
    let met = lines.next().unwrap().ends_with(": met");
    (met, lines.map(|l| l.trim().to_string()).collect())
}

fn chain(secret: &str, decls: &str) -> Vec<String> {
    let (met, chain) = ask(secret, decls);
    assert!(!met, "met: {secret}\n{decls}");
    chain
}

fn set(name: &str, fields: &str) -> String {
    format!(r#"const {name}: PermissionSet = {{ label: "{name}", account: Prod, {fields} }}"#)
}

const READ: &str = r#"cannot(S, "read", Db)"#;

#[test]
fn who_reads_a_secret_holds_what_it_unlocks() {
    let reader = set("S", "allow: [read(Secret)], trusts: []");
    assert_eq!(
        chain("unlocks: [Login]", &format!("{reader}\n{READ}")),
        ["S reads Secret", "Secret unlocks Login", "Login reads Db"]
    );
    assert_eq!(
        chain(
            "unlocks: [Login]",
            &format!("{reader}\ncannot(S, \"hold\", Login)")
        ),
        ["S reads Secret", "Secret unlocks Login"]
    );
    // An empty list unlocks nothing, and neither does leaving it out.
    assert!(ask("unlocks: []", &format!("{reader}\n{READ}")).0);
    assert!(ask("shareable: true", &format!("{reader}\n{READ}")).0);
    // Only a read does: who may overwrite or delete the secret learns nothing.
    let writer = set("S", "allow: [write(Secret), delete(Secret)], trusts: []");
    assert!(ask("unlocks: [Login]", &format!("{writer}\n{READ}")).0);
}

#[test]
fn no_pattern_of_an_administrator_matches_a_login_in_an_account_of_its_own() {
    let admin = set(
        "S",
        r#"allow: [any("*")], deny: [read(Secret), revoke("*")], trusts: []"#,
    );
    let hold = r#"cannot(S, "hold", Login)"#;
    assert!(ask("unlocks: [Login]", &format!("{admin}\n{hold}")).0);
}

#[test]
fn a_reader_of_a_sealed_secret_needs_the_key_itself() {
    let sealed = "unlocks: [Login], encryptedWith: [caller(Key)]";
    let bare = set("S", "allow: [read(Secret)], trusts: []");
    assert!(ask(sealed, &format!("{bare}\n{READ}")).0);
    let both = set("S", "allow: [read(Secret), read(Key)], trusts: []");
    assert_eq!(
        chain(sealed, &format!("{both}\n{READ}")),
        [
            "S reads Secret, decrypting with Key",
            "Secret unlocks Login",
            "Login reads Db"
        ]
    );
    // Two hands of one attacker are not one reader.
    let other = set("T", "allow: [read(Key)], trusts: [S]");
    let split = set("S", "allow: [read(Secret), assume(T)], trusts: []");
    assert!(ask(sealed, &format!("{split}\n{other}\n{READ}")).0);
}

#[test]
fn a_condition_of_the_read_is_named_in_the_chain() {
    let reader = set("S", "allow: [read(Secret).from(Lan)], trusts: []");
    assert_eq!(
        chain("unlocks: [Login]", &format!("{reader}\n{READ}")),
        [
            "S reads Secret from Lan",
            "Secret unlocks Login",
            "Login reads Db"
        ]
    );
    let away = r#"const Wan: Network = { label: "wan" }"#;
    assert!(
        ask(
            "unlocks: [Login]",
            &format!("{reader}\n{away}\n{READ}.from(Wan)")
        )
        .0
    );
}

#[test]
fn a_secret_whose_policy_is_rewritten_unlocks_for_whoever_the_attacker_lets_in() {
    let opener = set(
        "S",
        "allow: [grant(Secret)], deny: [read(Secret)], trusts: []",
    );
    let shared = "shareable: true, unlocks: [Login]";
    assert_eq!(
        chain(shared, &format!("{opener}\n{READ}")),
        [
            "S grants Secret",
            "a principal outside reads Secret",
            "Secret unlocks Login",
            "Login reads Db"
        ]
    );
    // Under a key the outsider needs the key as well, whose policy nobody rewrites here.
    let sealed = "shareable: true, unlocks: [Login], encryptedWith: [caller(Key)]";
    assert!(ask(sealed, &format!("{opener}\n{READ}")).0);
    let keys = set(
        "S",
        "allow: [grant(Secret), grant(Key)], deny: [read(Secret), read(Key)], trusts: []",
    );
    assert_eq!(
        chain(sealed, &format!("{keys}\n{READ}")),
        [
            "S grants Key",
            "S grants Secret",
            "a principal outside reads Secret, decrypting with Key",
            "Secret unlocks Login",
            "Login reads Db"
        ]
    );
}

#[test]
fn a_policy_opened_after_the_reader_is_held_still_counts() {
    // `S` is held from the first round and comes to read the secret only once the policy, and
    // later the key's, is rewritten by a set it assumes on the way.
    let decls = [
        set("S", "allow: [assume(A)], trusts: []"),
        set("A", "allow: [assume(B)], trusts: [S]"),
        set("B", "allow: [grant(Key)], trusts: [A]"),
        r#"const Wide: Guardrail = { label: "w", bounds: ["*"], deny: [] }"#.into(),
    ]
    .join("\n");
    let sealed = "admits: [read(S)], unlocks: [Login], encryptedWith: [caller(Key)]";
    let chain = chain(sealed, &format!("{decls}\n{READ}"));
    assert_eq!(chain.last().unwrap(), "Login reads Db");
    assert!(chain.contains(&"B grants Key".to_string()), "{chain:?}");
}

#[test]
fn an_entry_that_names_the_reader_is_in_the_chain() {
    let nobody = set("S", "allow: [], trusts: []");
    assert_eq!(
        chain(
            "admits: [read(S)], unlocks: [Login]",
            &format!("{nobody}\n{READ}")
        ),
        [
            "Secret admits S",
            "S reads Secret",
            "Secret unlocks Login",
            "Login reads Db"
        ]
    );
}

#[test]
fn one_secret_leads_to_the_next() {
    let decls = [
        set("S", "allow: [read(Secret)], trusts: []"),
        r#"const User: PermissionSet = { label: "u", allow: [read(Second)], trusts: [], account: Prod }
const Second: Component = { label: "second", type: "secret", scope: "global", account: Prod, unlocks: [Login] }"#
            .into(),
        READ.into(),
    ]
    .join("\n");
    assert_eq!(
        chain("unlocks: [User]", &decls),
        [
            "S reads Secret",
            "Secret unlocks User",
            "User reads Second",
            "Second unlocks Login",
            "Login reads Db"
        ]
    );
}

#[test]
fn a_secret_that_unlocks_two_names_both() {
    let decls = [
        set("S", "allow: [read(Secret)], trusts: []"),
        r#"const Another: PermissionSet = { label: "a", allow: [], trusts: [], account: Apart }"#
            .into(),
        READ.into(),
    ]
    .join("\n");
    assert_eq!(
        chain("unlocks: [Login, Another]", &decls)[1],
        "Secret unlocks Another, Login"
    );
}

#[test]
fn the_block_of_a_set_shows_what_it_unlocks() {
    let reader = set("S", "allow: [read(Secret)], trusts: []");
    let out = run(
        "compromise",
        "unlocks: [Login]",
        &format!("{reader}\n{READ}"),
    )
    .stdout;
    let (_, block) = out
        .split_once("permission set S ")
        .unwrap_or_else(|| panic!("no block of S in\n{out}"));
    assert!(
        block.contains("holds: Login, S\n  read: Db, Secret\n  write: Db"),
        "{out}"
    );
}

fn check(secret: &str) -> String {
    let reader = set("S", "allow: [], trusts: []");
    let model = BASE.replace(", account: Prod, SECRET", &format!(", {secret}"));
    let (_dir, path) = fixture(&format!("{model}{reader}\n"));
    infracle(&["check", &path]).stdout
}

#[test]
fn unlocks_names_permission_sets() {
    let out = check("unlocks: [Db]");
    assert!(
        out.contains("error[WrongKind]: `Db` is a component, expected a permission set"),
        "{out}"
    );
    let out = check("unlocks: [Nobody]");
    assert!(
        out.contains("error[UnknownReference]: `Nobody` is not declared"),
        "{out}"
    );
    // A secret that unlocks something is there for the permission checks: no orphan.
    let out = check("unlocks: [Login]");
    assert!(!out.contains("`Secret`"), "{out}");
}
