//! `admits` and `encryptedWith` through the binary (docs/data-policies.md, Decisions 6 and 7): a
//! component's own policy takes reach away, so every rule is checked on both sides, where the
//! policy excludes the set and where it lets it in. The random comparison with an explicit
//! fixpoint is `prototype/permissions/datastores/oracle.py --p50c`.

mod common;
use common::*;

/// Two accounts, a key with a policy of its own (`KEY` stands for its `admits`), data under it.
const BASE: &str = r#"const Org: Account = { label: "organization" }
const Prod: Account = { label: "prod", partOf: Org }
const Dev: Account = { label: "dev", partOf: Org }
const Lan: Network = { label: "lan" }
const Wan: Network = { label: "wan" }
const Key: Component = { label: "key", type: "key", scope: "global", account: Prod, shareable: true, admits: [KEY] }
const Sealed: Component = { label: "sealed", type: "secret", scope: "global", account: Prod, encryptedWith: [caller(Key)] }
const Served: Component = { label: "served", type: "s3", scope: "global", account: Prod, encryptedWith: [Key] }
"#;

fn run(command: &str, admits: &str, decls: &str) -> Run {
    let (_dir, path) = fixture(&format!("{}{decls}\n", BASE.replace("KEY", admits)));
    let run = infracle(&[command, &path]);
    assert!(run.code <= 1, "{}{}", run.stdout, run.stderr);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    run
}

/// Whether the one `cannot` is met, and its chain.
fn ask(admits: &str, decls: &str, cannot: &str) -> (bool, Vec<String>) {
    let out = run("verify", admits, &format!("{decls}\n{cannot}")).stdout;
    let block = out
        .split("\n\n")
        .find(|b| b.starts_with("cannot("))
        .unwrap_or_else(|| panic!("no cannot in\n{out}"));
    let mut lines = block.lines();
    let met = lines.next().unwrap().ends_with(": met");
    (met, lines.map(|l| l.trim().to_string()).collect())
}

fn met(admits: &str, decls: &str, cannot: &str) -> bool {
    ask(admits, decls, cannot).0
}

/// The chain of an unmet check.
fn chain(admits: &str, decls: &str, cannot: &str) -> Vec<String> {
    let (met, chain) = ask(admits, decls, cannot);
    assert!(!met, "{cannot} is met with admits: [{admits}]");
    chain
}

/// `const S` of `Prod`, with `fields` after its label.
fn set(fields: &str) -> String {
    format!(r#"const S: PermissionSet = {{ label: "s", account: Prod, {fields} }}"#)
}

const READ: &str = r#"cannot(S, "read", Key)"#;

// ---- Decision 6: `admits` ------------------------------------------------------------------------

#[test]
fn in_one_account_an_entry_that_names_the_set_is_enough() {
    let none = set("allow: []");
    assert_eq!(
        chain("read(S)", &none, READ),
        ["Key admits S", "S reads Key"]
    );
    assert_eq!(
        chain("any(S)", &none, READ),
        ["Key admits S", "S reads Key"]
    );
    // An entry for another action, or for another set, is not one for this.
    assert!(met("delete(S)", &none, READ));
    let other = format!("{none}\nconst T: PermissionSet = {{ label: \"t\", account: Prod }}");
    assert!(met("read(T)", &other, READ));
}

#[test]
fn an_entry_that_names_the_account_lets_the_sets_own_allow_count() {
    for allow in ["read(Key)", "any(Key)", r#"any("*")"#, r#"read("K*")"#] {
        let own = set(&format!("allow: [{allow}]"));
        // The chain says nothing of the policy: the set's own allow is what lets it.
        assert_eq!(chain("read(Prod)", &own, READ), ["S reads Key"], "{allow}");
        // The organization holds the account.
        assert!(!met("read(Org)", &own, READ), "{allow}");
        // A policy that admits no one, another account or another action excludes it, however
        // wide its allow is.
        for admits in ["", "read(Dev)", "delete(Prod)"] {
            assert!(met(admits, &own, READ), "{allow} with [{admits}]");
        }
    }
    // The account alone is not enough.
    assert!(met("any(Prod)", &set("allow: []"), READ));
}

#[test]
fn a_component_without_admits_is_read_as_before() {
    let decls = format!(
        "{}\nconst Old: Component = {{ label: \"old\", type: \"key\", scope: \"global\", account: Prod }}",
        set("allow: [read(Old)]")
    );
    assert_eq!(
        chain("", &decls, r#"cannot(S, "read", Old)"#),
        ["S reads Old"]
    );
}

#[test]
fn a_set_that_is_granted_reaches_the_key_only_where_the_key_admits_it() {
    let grants = set("allow: [grant(S)]");
    assert_eq!(
        chain("any(Prod)", &grants, READ),
        ["S grants S", "S reads Key"]
    );
    assert!(met("", &grants, READ));
    let account = set("allow: [grant(Prod)]");
    assert!(!met("any(Prod)", &account, READ));
    assert!(met("", &account, READ));
    // An entry for `grant` through the account is one the granted allow uses, and from there the
    // rewritten policy admits everyone it likes.
    assert_eq!(
        chain("grant(Prod)", &grants, READ),
        ["S grants S", "S grants Key", "S reads Key"]
    );
}

#[test]
fn denies_and_guardrails_bind_a_set_the_policy_names() {
    let deny = set("allow: [], deny: [read(Key)]");
    assert!(met("read(S)", &deny, READ));
    let policy = format!(
        "const P: Policy = {{ label: \"p\", deny: [read(Key)], account: Prod }}\n{}",
        set("allow: [], policies: [P]")
    );
    assert!(met("read(S)", &policy, READ));
    // Whoever lifts the deny is let in by the entry again.
    assert_eq!(
        chain(
            "read(S)",
            &policy.replace("allow: []", "allow: [revoke(P)]"),
            READ
        ),
        ["S revokes P", "Key admits S", "S reads Key"]
    );
    for rule in [
        "deny: [read(Key)], bounds: [Prod]",
        r#"deny: [read(Key)], bounds: ["*"]"#,
        "allow: [any(Served)], bounds: [Prod]",
    ] {
        let guard = format!(
            "const G: Guardrail = {{ label: \"g\", {rule} }}\n{}",
            set("allow: []")
        );
        assert!(met("read(S)", &guard, READ), "{rule}");
        assert!(
            !met(
                "read(S)",
                &guard
                    .replace("bounds: [Prod]", "bounds: [Dev]")
                    .replace(r#"["*"]"#, "[Dev]"),
                READ
            ),
            "{rule}"
        );
    }
}

#[test]
fn a_condition_on_an_entry_holds_for_the_request() {
    let none = set("allow: []");
    let from = |admits: &str, s: &str, net: &str| {
        met(admits, s, &format!(r#"cannot(S, "read", Key).from({net})"#))
    };
    assert!(!from("read(S).from(Lan)", &none, "Lan"));
    assert!(from("read(S).from(Lan)", &none, "Wan"));
    assert!(from("read(S).notFrom(Lan)", &none, "Lan"));
    // The account's entry and the set's own allow hold for one request: at the same place.
    let lan = set("allow: [read(Key).from(Lan)]");
    assert!(!from("read(Prod).from(Lan)", &lan, "Lan"));
    let apart = ask("read(Prod).from(Wan)", &lan, READ);
    assert!(apart.0, "{:?}", apart.1);
    // A deny elsewhere leaves the place the entry admits.
    let deny = set("allow: [], deny: [read(Key).from(Wan)]");
    assert_eq!(
        chain("read(S).from(Lan)", &deny, READ),
        ["Key admits S", "S reads Key from Lan"]
    );
}

#[test]
fn a_set_of_another_account_needs_both_sides() {
    let far = |allow: &str| {
        format!(r#"const S: PermissionSet = {{ label: "s", account: Dev, allow: [{allow}] }}"#)
    };
    for admits in ["read(S)", "read(Dev)", "any(Org)"] {
        assert_eq!(
            chain(admits, &far("read(Key)"), READ),
            ["S reads Key"],
            "{admits}"
        );
        assert!(met(admits, &far(""), READ), "{admits}");
        // A pattern stops at the set's own account (docs/grant-scope.md, Scope).
        assert!(met(admits, &far(r#"any("*")"#), READ), "{admits}");
    }
    assert!(met("read(Prod)", &far("read(Key)"), READ));
    assert!(met("", &far("read(Key)"), READ));
}

#[test]
fn a_created_set_and_the_anonymous_caller_are_admitted_like_any_other() {
    let decls = format!(
        "{}\nconst New: PermissionSet = {{ label: \"a new role\", createdBy: [S], account: Prod }}",
        set("allow: [grant(New), assume(New)]")
    );
    // The creator grants and assumes it; the key lets it in through the account, or by name.
    assert!(!met("any(Prod)", &decls, READ));
    assert!(!met("read(New)", &decls, READ));
    assert!(met("delete(Prod)", &decls, READ));
    let anyone = format!(
        "{}\nconst Anyone: PermissionSet = {{ label: \"anyone\", anyone: true, trusts: [] }}",
        set("allow: []")
    );
    assert_eq!(
        chain("read(Anyone)", &anyone, READ),
        ["Key admits Anyone", "Anyone reads Key"]
    );
    assert!(met("delete(Anyone)", &anyone, READ));
}

#[test]
fn who_rewrites_the_policy_is_past_what_it_said() {
    // It excludes S from reading, and lets it write the policy.
    let none = set("allow: []");
    assert_eq!(
        chain("grant(S)", &none, READ),
        ["Key admits S", "S grants Key", "S reads Key"]
    );
    // Denied the read, it reads through a principal of its own outside, which needs no entry.
    let denied = set("allow: [], deny: [read(Key)]");
    assert_eq!(
        chain("grant(S)", &denied, READ),
        [
            "Key admits S",
            "S grants Key",
            "a principal outside reads Key"
        ]
    );
    // Its own allow on the policy counts only where the policy admits the account for it.
    let own = set("allow: [grant(Key)]");
    assert!(met("read(Prod)", &own, READ));
    assert_eq!(
        chain("grant(Prod)", &own, READ),
        ["S grants Key", "S reads Key"]
    );
    // A guardrail on every principal binds the one outside as well.
    let guard = format!(
        "{denied}\nconst G: Guardrail = {{ label: \"g\", deny: [read(Key)], bounds: [\"*\"] }}"
    );
    assert!(met("grant(S)", &guard, READ));
}

#[test]
fn a_rewritten_policy_lets_in_a_set_of_another_account_by_its_own_allow() {
    // The guardrail stops every principal but the one of Dev, so only its own request is left.
    let decls = |allow: &str| {
        format!(
            r#"const S: PermissionSet = {{ label: "s", account: Prod, allow: [grant(Key), assume(Far)], deny: [read(Key)] }}
const Far: PermissionSet = {{ label: "far", account: Dev, trusts: [S], allow: [{allow}] }}
const Anon: PermissionSet = {{ label: "anon", anyone: true, trusts: [] }}
const G: Guardrail = {{ label: "g", deny: [read(Key)], bounds: [Anon] }}"#
        )
    };
    assert_eq!(
        chain("grant(Prod)", &decls("read(Key)"), READ),
        ["S assumes Far", "S grants Key", "Far reads Key"]
    );
    assert!(met("grant(Prod)", &decls(""), READ));
    assert!(met("read(Prod)", &decls("read(Key)"), READ));
}

#[test]
fn admits_binds_the_write_that_takes_over_a_component() {
    // `admits` is a field of any component: a function whose policy does not admit S keeps its
    // role to itself.
    let decls = |admits: &str| {
        format!(
            r#"const Fn: Component = {{ label: "f", type: "function", scope: "global", account: Prod, runsAs: [Role1], admits: [{admits}] }}
const Role1: PermissionSet = {{ label: "r", account: Prod, trusts: [], allow: [read(Served)] }}
{}"#,
            set("allow: [write(Fn)]")
        )
    };
    let ask = r#"cannot(S, "read", Served)"#;
    assert!(met("", &decls("read(Prod)"), ask));
    assert_eq!(
        chain("", &decls("write(Prod)"), ask),
        ["S writes Fn", "Fn runs as Role1", "Role1 reads Served"]
    );
    let named = decls("write(S)").replace("allow: [write(Fn)]", "allow: []");
    assert_eq!(
        chain("", &named, ask),
        [
            "Fn admits S",
            "S writes Fn",
            "Fn runs as Role1",
            "Role1 reads Served"
        ]
    );
}

// ---- Decision 7: `encryptedWith` -----------------------------------------------------------------

#[test]
fn a_reader_needs_the_key_only_where_the_caller_uses_it() {
    let data = set("allow: [read(Sealed, Served)]");
    assert!(met("any(Prod)", &data, r#"cannot(S, "read", Sealed)"#));
    assert_eq!(
        chain("any(Prod)", &data, r#"cannot(S, "read", Served)"#),
        ["S reads Served"]
    );
    let both = set("allow: [read(Sealed, Key)]");
    let ask = r#"cannot(S, "read", Sealed)"#;
    assert_eq!(
        chain("any(Prod)", &both, ask),
        ["S reads Sealed, decrypting with Key"]
    );
    // The key's own policy decides who uses it.
    assert!(met("", &both, ask));
    assert_eq!(
        chain("read(S)", &data, ask),
        ["Key admits S", "S reads Sealed, decrypting with Key"]
    );
    // A deny on the key is a deny on what it seals.
    let denied = set("allow: [read(Sealed, Key)], deny: [read(Key)]");
    assert!(met("any(Prod)", &denied, ask));
    // Only a read asks for the key.
    let deletes = set("allow: [write(Sealed)]");
    assert!(!met("", &deletes, r#"cannot(S, "write", Sealed)"#));
}

#[test]
fn one_identity_reads_the_data_and_uses_the_key() {
    let split = r#"const S: PermissionSet = { label: "s", account: Prod, allow: [read(Sealed), assume(T)] }
const T: PermissionSet = { label: "t", account: Prod, trusts: [S], allow: [read(Key)] }"#;
    let ask = r#"cannot(S, "read", Sealed)"#;
    assert!(met("any(Prod)", split, ask));
    // What the second set may write gives the first what it lacks.
    let grants = split.replace("allow: [read(Key)]", "allow: [grant(S)]");
    assert_eq!(
        chain("any(Prod)", &grants, ask),
        [
            "S assumes T",
            "T grants S",
            "S reads Sealed, decrypting with Key"
        ]
    );
    let opens = split.replace("allow: [read(Key)]", "allow: [grant(Key)]");
    assert_eq!(
        chain("any(Prod)", &opens, ask),
        [
            "S assumes T",
            "T grants Key",
            "S reads Sealed, decrypting with Key"
        ]
    );
    // The principal outside reads the key and not the data, which has no policy to rewrite.
    let only_key = set("allow: [grant(Key)]");
    assert!(met("any(Prod)", &only_key, ask));
}

#[test]
fn the_principal_outside_needs_both_policies_open() {
    let decls = |allow: &str| {
        format!(
            r#"const Box: Component = {{ label: "box", type: "s3", scope: "global", account: Prod, shareable: true, encryptedWith: [caller(Key)] }}
{}"#,
            set(&format!("allow: [{allow}], deny: [read(Box, Key)]"))
        )
    };
    let ask = r#"cannot(S, "read", Box)"#;
    assert!(met("any(Prod)", &decls("grant(Box)"), ask));
    assert!(met("any(Prod)", &decls("grant(Key)"), ask));
    assert_eq!(
        chain("any(Prod)", &decls("grant(Box, Key)"), ask),
        [
            "S grants Box",
            "S grants Key",
            "a principal outside reads Box, decrypting with Key"
        ]
    );
}

#[test]
fn who_deletes_the_key_deletes_the_data() {
    let shreds = set("allow: [delete(Key)]");
    for data in ["Sealed", "Served"] {
        assert_eq!(
            chain(
                "any(Prod)",
                &shreds,
                &format!(r#"cannot(S, "delete", {data})"#)
            ),
            [
                "S deletes Key".to_string(),
                format!("{data} is encrypted with Key, so its data is lost")
            ]
        );
    }
    let ask = r#"cannot(S, "delete", Served)"#;
    assert!(met("read(Prod)", &shreds, ask));
    assert!(met(
        "any(Prod)",
        &set("allow: [read(Key), write(Key)]"),
        ask
    ));
    // The data's own policy does not stand in the way of its key's.
    let guarded = format!(
        "const Kept: Component = {{ label: \"kept\", type: \"s3\", scope: \"global\", account: Prod, admits: [], encryptedWith: [Key] }}\n{shreds}"
    );
    assert_eq!(
        chain("delete(Prod)", &guarded, r#"cannot(S, "delete", Kept)"#),
        [
            "S deletes Key",
            "Kept is encrypted with Key, so its data is lost"
        ]
    );
    // `any` is a question about the delete too.
    assert!(!met("any(Prod)", &shreds, r#"cannot(S, "any", Served)"#));
}

#[test]
fn a_key_under_a_key_takes_everything_with_it() {
    let decls = format!(
        r#"const Root: Component = {{ label: "root", type: "key", scope: "global", account: Prod }}
const Mid: Component = {{ label: "mid", type: "key", scope: "global", account: Prod, encryptedWith: [Root, Key] }}
const Data: Component = {{ label: "data", type: "s3", scope: "global", account: Prod, encryptedWith: [caller(Mid)] }}
{}"#,
        set("allow: [delete(Root), read(Data, Mid)]")
    );
    assert_eq!(
        chain("", &decls, r#"cannot(S, "delete", Data)"#),
        [
            "S deletes Root",
            "Mid is encrypted with Root, so its data is lost",
            "Data is encrypted with Mid, so its data is lost"
        ]
    );
    // A reader asks for the key of the data, and not for the keys of that key.
    assert_eq!(
        chain("", &decls, r#"cannot(S, "read", Data)"#),
        ["S reads Data, decrypting with Mid"]
    );
}

#[test]
fn a_key_without_caller_beside_one_with_it_asks_for_none() {
    let decls = format!(
        r#"const K2: Component = {{ label: "k2", type: "key", scope: "global", account: Prod }}
const Two: Component = {{ label: "two", type: "s3", scope: "global", account: Prod, encryptedWith: [FIRST, caller(Key)] }}
{}"#,
        set("allow: [read(Two)]")
    );
    let ask = r#"cannot(S, "read", Two)"#;
    assert!(!met("", &decls.replace("FIRST", "K2"), ask));
    // With both the caller's, one of them is enough.
    let either = decls.replace("FIRST", "caller(K2)");
    assert!(met("", &either, ask));
    assert!(!met("", &either.replace("read(Two)", "read(Two, K2)"), ask));
}

/// A set block reads its answers from a smaller formula, which leaves out what a set does through
/// a policy it opened where the principal outside does it too (docs/data-policies.md, Decision
/// 14). For data under a caller's key the two are not the same: the outsider reads the key and
/// not the data.
#[test]
fn a_block_says_what_the_checks_say() {
    let decls = r#"const S: PermissionSet = { label: "s", account: Prod, allow: [read(Sealed), grant(Key)] }
const T: PermissionSet = { label: "t", account: Prod, allow: [read(Sealed), delete(Key)] }"#;
    let out = run("compromise", "any(Prod)", decls).stdout;
    let block = |set: &str| {
        let at = out
            .split("\n\n")
            .find(|b| b.contains(&format!("permission set {set} ")));
        let lines = at.unwrap_or_else(|| panic!("no {set} in\n{out}")).lines();
        lines
            .skip(2)
            .map(|l| l.trim().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        block("S"),
        [
            "read: Key, Sealed",
            "write: Key",
            "delete: Key, Sealed, Served"
        ]
    );
    assert_eq!(
        block("T"),
        ["read: none", "write: none", "delete: Key, Sealed, Served"]
    );
}

// ---- diagnostics ---------------------------------------------------------------------------------

/// What `check` says of `Key` with this `admits`, and of `Data` with this `encryptedWith`.
fn diagnostics(admits: &str, keys: &str) -> String {
    let decls = format!(
        r#"const Anon: PermissionSet = {{ label: "a", allow: [read("*")] }}
const S: PermissionSet = {{ label: "s", account: Prod }}
const Plain: Component = {{ label: "p", type: "key", scope: "global", account: Prod, admits: {admits} }}
const Data: Component = {{ label: "d", type: "s3", scope: "global", account: Prod, encryptedWith: {keys} }}
"#
    );
    let (_dir, path) = fixture(&format!("{}{decls}", BASE.replace("KEY", "any(S)")));
    infracle(&["check", &path]).stdout
}

#[test]
fn a_malformed_entry_is_an_error() {
    let entry = "an entry of `admits` is `read(X)`, `write(X)`, `delete(X)`, `grant(X)` or `any(X)`, where X is a permission set or an account, optionally followed by `.from(N)` or `.notFrom(N)`";
    for (admits, want) in [
        ("[S]", format!("error[InvalidClause]: `admits` takes statements; {entry}")),
        ("[assume(S)]", format!("error[InvalidClause]: `assume` is not done to a component; {entry}")),
        ("[revoke(S)]", format!("error[InvalidClause]: `revoke` is not done to a component; {entry}")),
        ("[decrypt(S)]", format!("error[InvalidClause]: `decrypt` is no action; {entry}")),
        ("[read()]", "error[InvalidClause]: `read` names whom it admits, as in `read(App)`".into()),
        ("[read(3)]", format!("error[InvalidClause]: `read` takes names; {entry}")),
        (r#"[read("*")]"#, r#"error[InvalidClause]: `admits` takes no pattern ("*"): name each permission set, or the account they are in"#.into()),
        ("[read(Key)]", "error[WrongKind]: `Key` is a component, expected a permission set or an account".into()),
        ("[read(Nobody)]", "error[UnknownReference]: `Nobody` is not declared".into()),
    ] {
        let out = diagnostics(admits, "[]");
        assert!(out.contains(&want), "{admits}: {out}");
        assert_eq!(out.matches("error[").count(), 1, "{admits}: {out}");
    }
}

#[test]
fn a_malformed_key_is_an_error() {
    for (keys, want) in [
        ("[Data]", "error[InvalidClause]: `Data` is encrypted with itself; `encryptedWith` names the key's component"),
        ("[Key, caller(Key)]", "error[InvalidClause]: `Key` is listed twice in `encryptedWith`"),
        ("[S]", "error[WrongKind]: `S` is a permission set, expected a component"),
        ("[soft(Key)]", "error[InvalidClause]: `encryptedWith` takes a name or `caller(Name)` or `uncertain(caller(Name))`, or a list of them, as in `encryptedWith: [A, B]`"),
        ("[caller(Key, 3)]", "error[InvalidClause]: `caller` takes one name, as in `caller(Name)`"),
    ] {
        let out = diagnostics("[]", keys);
        assert!(out.contains(want), "{keys}: {out}");
        assert_eq!(out.matches("error[").count(), 1, "{keys}: {out}");
    }
    let (_dir, path) = fixture(
        r#"const A: Component = { label: "a", type: "key", scope: "global", encryptedWith: [B] }
const B: Component = { label: "b", type: "key", scope: "global", encryptedWith: [A] }
const C: Component = { label: "c", type: "s3", scope: "global", encryptedWith: [A] }
"#,
    );
    let out = infracle(&["check", &path]).stdout;
    assert!(
        out.contains("error[InvalidClause]: `A` is encrypted with `B`, which is encrypted with `A` through a cycle"),
        "{out}"
    );
    assert!(!out.contains("`C` is encrypted"), "{out}");
}

#[test]
fn an_entry_or_a_key_that_says_nothing_is_warned_about() {
    let out = diagnostics("[grant(S), read(Prod)]", "[Key, caller(Plain)]");
    for want in [
        "warning[NotShareable]: component `Plain` is not `shareable`: it has no policy of its own to rewrite, so `grant` in its `admits` admits nobody",
        "warning[AdmitsNoAccount]: `Plain` admits account `Prod`, and set `Anon`, whose allow covers it, has no `account`: the entry does not admit it",
        "warning[KeyNotRequired]: `caller(Plain)` has no effect: `Data` is encrypted with `Key` as well, without `caller`, so a reader is asked for no key",
    ] {
        assert!(out.contains(want), "{want}\n{out}");
    }
    assert_eq!(out.matches("warning[").count(), 3, "{out}");
    // Named, the set with no account is let in, and a component that is a key or has a policy is
    // no orphan.
    let out = diagnostics("[read(Prod, Anon), delete(Prod)]", "[Key]");
    assert_eq!(out.matches("warning[").count(), 0, "{out}");
}
