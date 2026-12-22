//! What a grant gives, guardrails and the scope of a set (docs/grant-scope.md, P47), through the
//! binary: `revoke` and a grant that only adds; `Policy` documents; `Guardrail` with `bounds`,
//! a ceiling and `over`; `Account` with `partOf` and the scope of a pattern; `grant` on an
//! account; trust by account and a same-account trust alone; `anyone` and created sets; the
//! chain steps; and each diagnostic the memo lists. Each rule is checked with a variant of the
//! model that changes its answer, so a mutation of the rule fails a test. The random comparison
//! with an explicit fixpoint is `prototype/permissions/p47/oracle.py`.

mod common;
use common::*;

/// Two accounts under one organization and one outside; data in each.
const BASE: &str = r#"const Org: Account = { label: "organization" }
const Prod: Account = { label: "prod", partOf: Org }
const Dev: Account = { label: "dev", partOf: Org }
const Other: Account = { label: "partner" }
const Data: Role = { label: "data" }
const Db: Component = { label: "db", type: "rdbms", scope: "global", fulfils: [Data], account: Prod }
const Log: Component = { label: "log", type: "rdbms", scope: "global", fulfils: [Data], account: Prod }
const Box: Component = { label: "box", type: "s3", scope: "global", fulfils: [Data], account: Dev }
const Far: Component = { label: "far", type: "s3", scope: "global", fulfils: [Data], account: Other }
"#;

/// The verdict of the one `cannot` in the model and its chain.
fn check(decls: &str, cannot: &str) -> (String, Vec<String>) {
    let (_dir, path) = fixture(&format!("{BASE}{decls}\n{cannot}\n"));
    let run = infracle(&["verify", &path]);
    assert!(run.code <= 1, "{}{}", run.stdout, run.stderr);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    let block = run
        .stdout
        .split("\n\n")
        .find(|b| b.starts_with("cannot("))
        .unwrap_or_else(|| panic!("no cannot in\n{}", run.stdout));
    let mut lines = block.lines();
    let head = lines.next().unwrap().to_string();
    (head, lines.map(|l| l.trim().to_string()).collect())
}

fn verdict(decls: &str, cannot: &str) -> &'static str {
    let (head, _) = check(decls, cannot);
    if head.ends_with(": met") {
        "met"
    } else {
        "unmet"
    }
}

fn diagnostics_of(text: &str) -> String {
    let (_dir, path) = fixture(&format!("{BASE}{text}"));
    infracle(&["check", &path]).stdout
}

fn lines(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|x| x.to_string()).collect()
}

// ---- revoke and grant ------------------------------------------------------------------------

#[test]
fn revoke_lifts_a_sets_own_deny_and_adds_nothing() {
    let remover = r#"const S: PermissionSet = { label: "s", allow: [read(Db), revoke(S)], deny: [read(Db), delete(Db)], account: Prod }"#;
    assert_eq!(
        check(remover, r#"cannot(S, "read", Db)"#),
        (
            r#"cannot(S, "read", Db): unmet"#.to_string(),
            lines(&["S revokes S", "S reads Db"])
        )
    );
    // Revoking adds no allow.
    assert_eq!(verdict(remover, r#"cannot(S, "delete", Db)"#), "met");
    // Without the revoke the deny holds.
    let kept = remover.replace(", revoke(S)", "");
    assert_eq!(verdict(&kept, r#"cannot(S, "read", Db)"#), "met");
}

#[test]
fn a_revoked_policy_goes_with_its_allows_and_a_kept_one_still_allows() {
    // One document allows and denies the delete: removing it removes the allow too (aws-93c).
    let both = r#"const P: Policy = { label: "p", allow: [delete(Db), read(Log)], deny: [delete(Db)], account: Prod }
const S: PermissionSet = { label: "s", allow: [revoke(P)], policies: [P], account: Prod }"#;
    assert_eq!(verdict(both, r#"cannot(S, "delete", Db)"#), "met");
    // What it allows and does not deny stays: the holder keeps it attached.
    assert_eq!(verdict(both, r#"cannot(S, "read", Log)"#), "unmet");
    // The allow in the set's own document, the deny in the policy: the revoke lifts it.
    let split = r#"const P: Policy = { label: "p", deny: [delete(Db)], account: Prod }
const S: PermissionSet = { label: "s", allow: [delete(Db), revoke(P)], policies: [P], account: Prod }"#;
    assert_eq!(
        check(split, r#"cannot(S, "delete", Db)"#),
        (
            r#"cannot(S, "delete", Db): unmet"#.to_string(),
            lines(&["S revokes P", "S deletes Db"])
        )
    );
    assert_eq!(
        verdict(
            &split.replace(", revoke(P)", ""),
            r#"cannot(S, "delete", Db)"#
        ),
        "met"
    );
}

#[test]
fn a_grant_lifts_a_deny_only_through_the_revoke_it_includes() {
    let ops = r#"const S: PermissionSet = { label: "s", allow: [grant(S)], deny: [delete(Log)], account: Prod }"#;
    assert_eq!(
        check(ops, r#"cannot(S, "delete", Log)"#),
        (
            r#"cannot(S, "delete", Log): unmet"#.to_string(),
            lines(&["S grants S", "S revokes S", "S deletes Log"])
        )
    );
    let locked = ops.replace("deny: [delete(Log)]", r#"deny: [delete(Log), revoke("*")]"#);
    assert_eq!(verdict(&locked, r#"cannot(S, "delete", Log)"#), "met");
    // The granted any("*") still reaches what the deny does not cover.
    assert_eq!(verdict(&locked, r#"cannot(S, "delete", Db)"#), "unmet");
}

// ---- guardrails --------------------------------------------------------------------------------

#[test]
fn a_guardrail_binds_by_account_and_no_grant_or_pattern_lifts_it() {
    let scp = r#"const Scp: Guardrail = { label: "scp", deny: [delete(Db)], bounds: [Org] }
const Admin: PermissionSet = { label: "admin", allow: [any("*")], account: Prod }
const Dev2: PermissionSet = { label: "dev", allow: [grant(Dev2), read(Db)], account: Prod }"#;
    assert_eq!(verdict(scp, r#"cannot(Admin, "delete", Db)"#), "met");
    assert_eq!(verdict(scp, r#"cannot(Dev2, "delete", Db)"#), "met");
    // Bounding another set only, it leaves Admin free.
    let free = scp.replace("bounds: [Org]", "bounds: [Dev2]");
    assert_eq!(verdict(&free, r#"cannot(Admin, "delete", Db)"#), "unmet");
    // Revoked by name, it no longer binds.
    let named = scp.replace(r#"allow: [any("*")]"#, r#"allow: [any("*"), revoke(Scp)]"#);
    assert_eq!(
        check(&named, r#"cannot(Admin, "delete", Db)"#),
        (
            r#"cannot(Admin, "delete", Db): unmet"#.to_string(),
            lines(&["Admin revokes Scp", "Admin deletes Db"])
        )
    );
    // A guardrail with an account is in the scope of that account's patterns.
    let boundary = scp.replace("bounds: [Org] }", "bounds: [Org], account: Prod }");
    assert_eq!(
        verdict(&boundary, r#"cannot(Admin, "delete", Db)"#),
        "unmet"
    );
}

#[test]
fn a_guardrail_ceiling_blocks_what_it_does_not_allow() {
    let boundary = r#"const B: Guardrail = { label: "boundary", allow: [read("*")], bounds: [S] }
const S: PermissionSet = { label: "s", allow: [any("*")], account: Prod }"#;
    assert_eq!(verdict(boundary, r#"cannot(S, "read", Db)"#), "unmet");
    assert_eq!(verdict(boundary, r#"cannot(S, "delete", Db)"#), "met");
    let none = boundary.replace(r#"allow: [read("*")], "#, "");
    assert_eq!(verdict(&none, r#"cannot(S, "delete", Db)"#), "unmet");
}

#[test]
fn a_guardrail_with_over_binds_only_targets_under_its_accounts() {
    let deny = r#"const D: Guardrail = { label: "deny policy", deny: [delete("*")], bounds: [Eve], over: [Prod] }
const Eve: PermissionSet = { label: "user:eve", allow: [delete(Db, Far)], account: Other }"#;
    assert_eq!(verdict(deny, r#"cannot(Eve, "delete", Db)"#), "met");
    assert_eq!(verdict(deny, r#"cannot(Eve, "delete", Far)"#), "unmet");
    let everywhere = deny.replace(", over: [Prod]", "");
    assert_eq!(verdict(&everywhere, r#"cannot(Eve, "delete", Far)"#), "met");
}

// ---- scope and accounts ----------------------------------------------------------------------

#[test]
fn a_pattern_stops_at_the_holders_account_and_a_name_does_not() {
    let admin = r#"const Admin: PermissionSet = { label: "admin", allow: [delete("*"), assume("*")], account: Prod }
const Partner: PermissionSet = { label: "partner", allow: [delete(Far)], trusts: [], account: Other }"#;
    assert_eq!(verdict(admin, r#"cannot(Admin, "delete", Far)"#), "met");
    assert_eq!(verdict(admin, r#"cannot(Admin, "delete", Box)"#), "met");
    assert_eq!(verdict(admin, r#"cannot(Admin, "delete", Db)"#), "unmet");
    assert_eq!(verdict(admin, r#"cannot(Admin, "hold", Partner)"#), "met");
    // In Org, the patterns reach every account below it.
    let org = admin.replace(
        r#"assume("*")], account: Prod"#,
        r#"assume("*")], account: Org"#,
    );
    assert_eq!(verdict(&org, r#"cannot(Admin, "delete", Box)"#), "unmet");
    // A name always covers.
    let named = admin.replace(r#"delete("*")"#, "delete(Far)");
    assert_eq!(verdict(&named, r#"cannot(Admin, "delete", Far)"#), "unmet");
}

#[test]
fn a_trust_admits_another_accounts_pattern_and_names_an_account() {
    let cross = r#"const Me: PermissionSet = { label: "me", allow: [assume("*")], account: Prod }
const Target: PermissionSet = { label: "role", allow: [delete(Far)], trusts: [Prod], account: Other }"#;
    assert_eq!(verdict(cross, r#"cannot(Me, "delete", Far)"#), "unmet");
    let refused = cross.replace("trusts: [Prod]", "trusts: [Dev]");
    assert_eq!(verdict(&refused, r#"cannot(Me, "delete", Far)"#), "met");
    // Across accounts, the trust alone is not enough: the caller's allow is needed.
    let no_allow = cross.replace(r#"allow: [assume("*")]"#, "allow: []");
    assert_eq!(verdict(&no_allow, r#"cannot(Me, "delete", Far)"#), "met");
}

#[test]
fn a_same_account_trust_that_names_the_caller_is_enough() {
    let trust = r#"const Me: PermissionSet = { label: "me", allow: [], account: Prod }
const Target: PermissionSet = { label: "role", allow: [delete(Db)], trusts: [Me], account: Prod }"#;
    assert_eq!(
        check(trust, r#"cannot(Me, "delete", Db)"#),
        (
            r#"cannot(Me, "delete", Db): unmet"#.to_string(),
            lines(&["Me assumes Target", "Target deletes Db"])
        )
    );
    // A deny of the caller still blocks it.
    let denied = trust.replace(
        "allow: [], account: Prod",
        r#"allow: [], deny: [assume("*")], account: Prod"#,
    );
    assert_eq!(verdict(&denied, r#"cannot(Me, "delete", Db)"#), "met");
    // In another account the allow is needed as well.
    let far = trust.replace(
        r#"trusts: [Me], account: Prod"#,
        "trusts: [Me], account: Other",
    );
    assert_eq!(verdict(&far, r#"cannot(Me, "delete", Db)"#), "met");
}

#[test]
fn grant_on_an_account_gives_any_within_it() {
    let eve = r#"const Eve: PermissionSet = { label: "user:eve", allow: [grant(Prod)], account: Other }
const Worker: PermissionSet = { label: "worker", allow: [delete(Box)], trusts: [], account: Dev }"#;
    assert_eq!(
        check(eve, r#"cannot(Eve, "delete", Db)"#),
        (
            r#"cannot(Eve, "delete", Db): unmet"#.to_string(),
            lines(&["Eve grants Prod", "Eve deletes Db"])
        )
    );
    assert_eq!(verdict(eve, r#"cannot(Eve, "delete", Box)"#), "met");
    let org = eve.replace("grant(Prod)", "grant(Org)");
    assert_eq!(verdict(&org, r#"cannot(Eve, "delete", Box)"#), "unmet");
}

// ---- outsiders and created sets ----------------------------------------------------------------

#[test]
fn every_attacker_holds_an_anyone_set() {
    let open = r#"const Anyone: PermissionSet = { label: "anyone", allow: [read(Log)], anyone: true }
const Me: PermissionSet = { label: "me", allow: [], account: Prod }"#;
    assert_eq!(
        check(open, r#"cannot(Me, "read", Log)"#),
        (
            r#"cannot(Me, "read", Log): unmet"#.to_string(),
            lines(&["Anyone reads Log"])
        )
    );
    let closed = open.replace(", anyone: true", "");
    assert_eq!(verdict(&closed, r#"cannot(Me, "read", Log)"#), "met");
    // No pattern matches it.
    let pattern = r#"const Anyone: PermissionSet = { label: "anyone", allow: [], anyone: true }
const Me: PermissionSet = { label: "me", allow: [grant("*")], account: Prod }"#;
    let (_dir, path) = fixture(&format!("{BASE}{pattern}\n"));
    let run = infracle(&["compromise", &path]);
    assert!(
        run.stdout
            .contains("permission set Me \"me\"\n  holds: Anyone, Me\n"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_created_set_is_trusted_by_its_creator_and_not_bound_by_its_deny() {
    let created = r#"const Creator: PermissionSet = { label: "creator", allow: [grant(Made)], deny: [delete(Box), revoke("*")], account: Dev }
const Made: PermissionSet = { label: "made", createdBy: [Creator], trusts: [Creator], account: Dev }
const Scp: Guardrail = { label: "scp", deny: [delete(Db)], bounds: [Org] }"#;
    assert_eq!(
        check(created, r#"cannot(Creator, "delete", Box)"#),
        (
            r#"cannot(Creator, "delete", Box): unmet"#.to_string(),
            lines(&[
                "Creator creates Made",
                "Creator assumes Made",
                "Creator grants Made",
                "Made deletes Box"
            ])
        )
    );
    // `creates` comes before the first step that names the created set, here a grant that sorts
    // before the pass that holds it (docs/grant-scope.md, Output).
    let user = created
        .replace("allow: [grant(Made)]", "allow: [grant(Made), pass(Made)]")
        .replace("trusts: [Creator]", "trusts: []");
    assert_eq!(
        check(&user, r#"cannot(Creator, "delete", Box)"#).1,
        lines(&[
            "Creator creates Made",
            "Creator grants Made",
            "Creator passes Made",
            "Made deletes Box"
        ])
    );
    // The account's guardrail binds it.
    assert_eq!(verdict(created, r#"cannot(Creator, "delete", Db)"#), "met");
    // A pattern does not reach a created set.
    let pattern = created.replace("allow: [grant(Made)]", r#"allow: [grant("*")]"#);
    assert_eq!(
        verdict(&pattern, r#"cannot(Creator, "delete", Box)"#),
        "met"
    );
}

// ---- hold by pattern --------------------------------------------------------------------------

#[test]
fn a_hold_pattern_asks_about_sets_not_held_from_the_start() {
    let sets = r#"const S: PermissionSet = { label: "s", allow: [], account: Prod }
const Anyone: PermissionSet = { label: "anyone", allow: [], anyone: true }
const T: PermissionSet = { label: "t", allow: [], account: Prod }"#;
    assert_eq!(verdict(sets, r#"cannot(S, "hold", "*")"#), "met");
    let reach = sets.replace(
        r#"const S: PermissionSet = { label: "s", allow: []"#,
        r#"const S: PermissionSet = { label: "s", allow: [assume(T)]"#,
    );
    assert_eq!(verdict(&reach, r#"cannot(S, "hold", "*")"#), "unmet");
}

// ---- diagnostics -------------------------------------------------------------------------------

#[test]
fn each_new_construct_has_its_diagnostics() {
    let out = diagnostics_of(
        r#"const S: PermissionSet = { label: "s", allow: [revoke(Db), grant(Db)], account: Db, policies: [P], createdBy: [S] }
const T: PermissionSet = { label: "t", policies: [P], account: Prod }
const P: Policy = { label: "p", deny: [delete(Db)], account: Prod }
const Q: Policy = { label: "q", deny: [delete(Db)], account: Dev }
const U: PermissionSet = { label: "u", policies: [Q], account: Prod }
const G: Guardrail = { label: "g", deny: [], bounds: [Db, "Zz*"] }
const A1: Account = { label: "a1", partOf: A2 }
const A2: Account = { label: "a2", partOf: A1 }
const A3: Account = { label: "a3", partOf: Db }
"#,
    );
    for want in [
        "10:55: error[WrongKind]: `Db` is a component, expected a permission set or a policy or a guardrail",
        "10:60: warning[NotShareable]: component `Db` is not `shareable`",
        "10:81: error[WrongKind]: `Db` is a component, expected an account",
        "15:55: error[WrongKind]: `Db` is a component, expected a permission set or an account",
        "18:44: error[WrongKind]: `Db` is a component, expected an account",
        "error[InvalidClause]: `S` cannot be created by itself",
        "error[InvalidClause]: `P` is attached to `S` and to `T`",
        "error[PolicyAccount]: `Q` lives in `Dev`, and the set `U` it is attached to lives in `Prod`",
        "error[InvalidClause]: account `A1` is `partOf` itself through a cycle",
        "warning[UnmatchedPattern]: pattern \"Zz*\" matches no permission set",
    ] {
        assert!(out.contains(want), "{want}\n{out}");
    }
}

#[test]
fn a_policy_with_no_account_lives_in_its_sets_account() {
    let out = diagnostics_of(
        r#"const P: Policy = { label: "p", deny: [delete(Db)] }
const S: PermissionSet = { label: "s", policies: [P], account: Prod }
const Q: Policy = { label: "q", deny: [delete(Db)], account: Prod }
const T: PermissionSet = { label: "t", policies: [Q] }
"#,
    );
    assert!(!out.contains("PolicyAccount"), "{out}");
    // Its patterns are scoped by that account: Box lies in Dev.
    let scoped = r#"const P: Policy = { label: "p", allow: [delete("*")] }
const S: PermissionSet = { label: "s", policies: [P], account: Prod }"#;
    assert_eq!(verdict(scoped, r#"cannot(S, "delete", Box)"#), "met");
    assert_eq!(verdict(scoped, r#"cannot(S, "delete", Db)"#), "unmet");
}

// ---- `grant` on a component (docs/data-policies.md, Decision 5) ---------------------------------

/// A component with a resource policy in `Prod`, and one of the same kind without.
const STORE: &str = r#"const Shop: Component = { label: "shop", type: "s3", scope: "global", fulfils: [Data], account: Prod, shareable: true }
const Plain: Component = { label: "plain", type: "s3", scope: "global", fulfils: [Data], account: Prod }
"#;

fn store(decls: &str, cannot: &str) -> (String, Vec<String>) {
    check(&format!("{STORE}{decls}"), cannot)
}

fn store_verdict(decls: &str, cannot: &str) -> &'static str {
    verdict(&format!("{STORE}{decls}"), cannot)
}

#[test]
fn who_rewrites_a_policy_acts_through_a_principal_of_its_own() {
    // Its own deny binds the caller, not the principal the new policy names.
    let editor = r#"const Editor: PermissionSet = { label: "e", allow: [grant(Shop)], deny: [read(Shop)], account: Prod }"#;
    let (head, chain) = store(editor, r#"cannot(Editor, "read", Shop)"#);
    assert!(head.ends_with(": unmet"), "{head}");
    assert_eq!(
        chain,
        lines(&["Editor grants Shop", "a principal outside reads Shop"])
    );
    // Without a deny the caller itself is let in by the new policy, and is named first.
    let editor =
        r#"const Editor: PermissionSet = { label: "e", allow: [grant(Shop)], account: Prod }"#;
    let (_, chain) = store(editor, r#"cannot(Editor, "read", Shop)"#);
    assert_eq!(chain, lines(&["Editor grants Shop", "Editor reads Shop"]));
    // Of another account it is let in through the outsider only.
    let far = r#"const Editor: PermissionSet = { label: "e", allow: [grant(Shop)], account: Dev }"#;
    let (_, chain) = store(far, r#"cannot(Editor, "read", Shop)"#);
    assert_eq!(
        chain,
        lines(&["Editor grants Shop", "a principal outside reads Shop"])
    );
    // No grant, no way in.
    let none =
        r#"const Editor: PermissionSet = { label: "e", allow: [write(Shop)], account: Prod }"#;
    assert_eq!(
        store_verdict(none, r#"cannot(Editor, "read", Shop)"#),
        "met"
    );
}

#[test]
fn a_guardrail_on_everyone_binds_the_principal_outside() {
    let with = |guard: &str| {
        store_verdict(
            &format!(
                r#"const Editor: PermissionSet = {{ label: "e", allow: [grant(Shop)], deny: [read(Shop)], account: Prod }}
const Fence: Guardrail = {{ label: "f", deny: [read(Shop)], {guard} }}"#
            ),
            r#"cannot(Editor, "read", Shop)"#,
        )
    };
    assert_eq!(with(r#"bounds: ["*"]"#), "met");
    assert_eq!(with(r#"bounds: ["*"], over: [Prod]"#), "met");
    // It covers the targets of another account, or binds the sets of this one only.
    assert_eq!(with(r#"bounds: ["*"], over: [Dev]"#), "unmet");
    assert_eq!(with("bounds: [Prod]"), "unmet");
    // A guardrail on the anonymous caller binds every principal outside.
    let anyone = r#"const Editor: PermissionSet = { label: "e", allow: [grant(Shop)], deny: [read(Shop)], account: Prod }
const Anon: PermissionSet = { label: "a", anyone: true, trusts: [] }
const Block: Guardrail = { label: "b", deny: [read(Shop)], bounds: [Anon], account: Prod }"#;
    assert_eq!(
        store_verdict(anyone, r#"cannot(Editor, "read", Shop)"#),
        "met"
    );
    // Whoever lifts it is past it. A set is named before the principal outside.
    let lift = anyone.replace(
        "allow: [grant(Shop)]",
        "allow: [grant(Shop), revoke(Block)]",
    );
    let (_, chain) = store(&lift, r#"cannot(Editor, "read", Shop)"#);
    assert_eq!(
        chain,
        lines(&[
            "Editor grants Shop",
            "Editor revokes Block",
            "Anon reads Shop"
        ])
    );
}

/// A block leaves out the terms of a set that the principal outside gives too
/// (docs/data-policies.md, Decision 14); where a guardrail binds only the principal outside, or
/// binds the set by another position, the set's own term decides.
#[test]
fn a_block_reads_what_a_set_does_through_the_policy_it_rewrites() {
    let (_dir, path) = fixture(&format!(
        r#"{BASE}{STORE}const Anon: PermissionSet = {{ label: "a", anyone: true, trusts: [] }}
const Block: Guardrail = {{ label: "b", deny: [read(Shop)], bounds: [Anon], account: Prod }}
const Fence: Guardrail = {{ label: "f", deny: [delete(Shop)], bounds: ["*"] }}
const Editor: PermissionSet = {{ label: "e", allow: [grant(Shop)], account: Prod }}
const Denied: PermissionSet = {{ label: "d", allow: [grant(Shop)], deny: [read(Shop)], account: Prod }}
"#
    ));
    let out = infracle(&["compromise", &path]).stdout;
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
        block("Editor"),
        lines(&["read: Shop", "write: Shop", "delete: none"])
    );
    assert_eq!(
        block("Denied"),
        lines(&["read: none", "write: Shop", "delete: none"])
    );
}

#[test]
fn a_guardrail_with_a_condition_binds_the_principal_outside_where_it_holds() {
    let with = |from: &str| {
        store_verdict(
            r#"const Lan: Network = { label: "lan" }
const Wan: Network = { label: "wan" }
const Editor: PermissionSet = { label: "e", allow: [grant(Shop)], deny: [read(Shop)], account: Prod }
const Fence: Guardrail = { label: "f", deny: [read(Shop).notFrom(Lan)], bounds: ["*"] }"#,
            &format!(r#"cannot(Editor, "read", Shop).from({from})"#),
        )
    };
    assert_eq!(with("Lan"), "unmet");
    assert_eq!(with("Wan"), "met");
}

#[test]
fn any_covers_grant_only_where_there_is_a_policy_to_rewrite() {
    let own_deny = |target: &str| {
        store_verdict(
            &format!(
                r#"const Admin: PermissionSet = {{ label: "a", allow: [any({target})], deny: [read(Shop, Plain)], account: Prod }}"#
            ),
            &format!(r#"cannot(Admin, "read", {target})"#),
        )
    };
    assert_eq!(own_deny("Shop"), "unmet");
    assert_eq!(own_deny("Plain"), "met");
    // By pattern, and through a role: in scope only.
    for (target, account, want) in [
        (r#""Sh*""#, "Prod", "unmet"),
        (r#""Sh*""#, "Dev", "met"),
        ("Data", "Prod", "unmet"),
    ] {
        let set = format!(
            r#"const Admin: PermissionSet = {{ label: "a", allow: [grant({target})], deny: [read(Shop)], account: {account} }}"#
        );
        assert_eq!(
            store_verdict(&set, r#"cannot(Admin, "read", Shop)"#),
            want,
            "{target} {account}"
        );
    }
    // The `any("*")` a grant on a set gives covers it too.
    let granted = r#"const Boss: PermissionSet = { label: "b", allow: [grant(Boss)], deny: [read(Shop)], account: Prod }"#;
    assert_eq!(
        store_verdict(granted, r#"cannot(Boss, "read", Shop)"#),
        "unmet"
    );
}

#[test]
fn a_function_rewritten_from_outside_gives_its_role() {
    let decls = r#"const Login: PermissionSet = { label: "l", allow: [read(Db)], trusts: [], account: Prod }
const Fn: Component = { label: "fn", type: "function", scope: "global", fulfils: [Data], account: Prod, shareable: true, runsAs: [Login] }
const Editor: PermissionSet = { label: "e", allow: [grant(Fn)], deny: [write(Fn)], account: Prod }"#;
    let (head, chain) = check(decls, r#"cannot(Editor, "read", Db)"#);
    assert!(head.ends_with(": unmet"), "{head}");
    assert_eq!(
        chain,
        lines(&[
            "Editor grants Fn",
            "a principal outside writes Fn",
            "Fn runs as Login",
            "Login reads Db"
        ])
    );
}

#[test]
fn a_grant_on_a_component_without_a_policy_is_warned_about() {
    let out = diagnostics_of(&format!(
        "{STORE}const Editor: PermissionSet = {{ label: \"e\", allow: [grant(Plain)] }}\n"
    ));
    assert!(
        out.contains("warning[NotShareable]: component `Plain` is not `shareable`"),
        "{out}"
    );
    let out = diagnostics_of(&format!(
        "{STORE}const Editor: PermissionSet = {{ label: \"e\", allow: [grant(Shop, Data)] }}\n"
    ));
    assert!(!out.contains("NotShareable"), "{out}");
}
