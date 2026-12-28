//! The P47 rules of the permission checks (docs/grant-scope.md), through the library: each test
//! loads a model, asks its `cannot` checks, and then changes the one thing its rule reads to show
//! the verdict moves with it (a mutation the rule must catch).

use infracle_core::permissions::{analyse, CannotVerdict};
use infracle_core::stop::Stop;
use infracle_core::{load, Severity};

const BASE: &str = r#"const Tokyo: Region = { label: "tokyo" }
const Org: Account = { label: "org" }
const Prod: Account = { label: "prod", partOf: Org }
const Dev: Account = { label: "dev", partOf: Org }
const Db: Component = { label: "db", in: Tokyo, account: Prod }
const Box: Component = { label: "box", in: Tokyo, account: Dev }
"#;

/// The verdicts of the model's `cannot` checks, in order: `true` when met.
fn verdicts(body: &str, checks: &[&str]) -> Vec<bool> {
    let text = format!("{BASE}{body}\n{}\n", checks.join("\n"));
    let (model, diags) = load(vec![("m.infra".to_string(), text.clone())]);
    let errors: Vec<_> = diags
        .iter()
        .filter(|d| d.severity() == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}\n{text}");
    analyse(&model, false, false, &Stop::never())
        .checks
        .iter()
        .map(|c| match &c.verdict {
            CannotVerdict::Met => true,
            CannotVerdict::Unmet { .. } => false,
            CannotVerdict::NotDecided(why) => panic!("not decided without footholds: {why}"),
            CannotVerdict::Stopped => panic!("a run with no stop was stopped"),
        })
        .collect()
}

fn met(body: &str, check: &str) -> bool {
    verdicts(body, &[check])[0]
}

#[test]
fn a_grant_adds_and_only_a_revoke_lifts_a_deny() {
    let body = r#"const Me: PermissionSet = { label: "me", allow: [grant(Me), delete(Db)], deny: [delete(Db), revoke(Me)], account: Prod }"#;
    // P44 Decision 4 read a grant as lifting the deny; P47 Decision 1 does not.
    assert!(met(body, r#"cannot(Me, "delete", Db)"#));
    // What a grant adds is `any("*")`, a revoke of the set's own deny among it.
    let unguarded = body.replace("deny: [delete(Db), revoke(Me)]", "deny: [delete(Db)]");
    assert!(!met(&unguarded, r#"cannot(Me, "delete", Db)"#));
    let revokes = unguarded.replace("allow: [grant(Me),", "allow: [revoke(Me),");
    assert!(!met(&revokes, r#"cannot(Me, "delete", Db)"#));
}

#[test]
fn a_revoked_policy_takes_its_allows_with_it() {
    let body = r#"const Doc: Policy = { label: "doc", allow: [delete(Db), revoke(Doc)], deny: [delete(Db)] }
const Me: PermissionSet = { label: "me", policies: [Doc], account: Prod }"#;
    // Decision 2 (c): the document's allow goes with its deny.
    assert!(met(body, r#"cannot(Me, "delete", Db)"#));
    // The allow kept in the set itself survives the revoke.
    let kept = body.replace(
        r#"policies: [Doc], account"#,
        r#"allow: [delete(Db)], policies: [Doc], account"#,
    );
    assert!(!met(&kept, r#"cannot(Me, "delete", Db)"#));
}

#[test]
fn a_guardrail_binds_what_it_bounds_until_it_is_revoked() {
    let body = r#"const Me: PermissionSet = { label: "me", allow: [delete(Db)], account: Prod }
const Scp: Guardrail = { label: "scp", deny: [delete(Db)], bounds: [Org] }"#;
    assert!(met(body, r#"cannot(Me, "delete", Db)"#));
    let unbound = body.replace("bounds: [Org]", "bounds: [Dev]");
    assert!(!met(&unbound, r#"cannot(Me, "delete", Db)"#));
    let revoked = body.replace("allow: [delete(Db)]", "allow: [delete(Db), revoke(Scp)]");
    assert!(!met(&revoked, r#"cannot(Me, "delete", Db)"#));
}

#[test]
fn a_pattern_stops_at_its_account_and_a_name_does_not() {
    let body = r#"const Me: PermissionSet = { label: "me", allow: [delete("*")], account: Prod }"#;
    assert!(met(body, r#"cannot(Me, "delete", Box)"#));
    assert!(!met(body, r#"cannot(Me, "delete", Db)"#));
    let named = body.replace(r#"delete("*")"#, "delete(Box)");
    assert!(!met(&named, r#"cannot(Me, "delete", Box)"#));
}

#[test]
fn grant_on_an_account_covers_what_lies_below_it() {
    let body = r#"const Me: PermissionSet = { label: "me", allow: [grant(Dev)], account: Prod }"#;
    assert!(!met(body, r#"cannot(Me, "delete", Box)"#));
    assert!(met(body, r#"cannot(Me, "delete", Db)"#));
    let org = body.replace("grant(Dev)", "grant(Org)");
    assert!(!met(&org, r#"cannot(Me, "delete", Db)"#));
}

#[test]
fn a_same_account_trust_is_enough_and_a_cross_account_one_needs_the_allow() {
    let body = r#"const Me: PermissionSet = { label: "me", allow: [], account: Prod }
const Ops: PermissionSet = { label: "ops", allow: [delete(Db)], trusts: [Me], account: Prod }"#;
    assert!(!met(body, r#"cannot(Me, "delete", Db)"#));
    let across = body.replace(
        r#"trusts: [Me], account: Prod"#,
        r#"trusts: [Me], account: Dev"#,
    );
    assert!(met(&across, r#"cannot(Me, "delete", Db)"#));
    let allowed = across.replace(
        r#"allow: [], account: Prod"#,
        r#"allow: [assume(Ops)], account: Prod"#,
    );
    assert!(!met(&allowed, r#"cannot(Me, "delete", Db)"#));
}

#[test]
fn every_attacker_holds_an_anyone_set() {
    let body = r#"const Me: PermissionSet = { label: "me", allow: [], account: Prod }
const Anyone: PermissionSet = { label: "*", allow: [delete(Db)], anyone: true }"#;
    assert!(!met(body, r#"cannot(Me, "delete", Db)"#));
    let plain = body.replace(", anyone: true", "");
    assert!(met(&plain, r#"cannot(Me, "delete", Db)"#));
}

#[test]
fn a_created_set_escapes_its_creators_deny() {
    let body = r#"const Me: PermissionSet = { label: "me", allow: [grant(Made)], deny: [delete(Db), revoke("*")], account: Prod }
const Made: PermissionSet = { label: "made", createdBy: [Me], trusts: [Me], account: Prod }"#;
    assert!(!met(body, r#"cannot(Me, "delete", Db)"#));
    // Without the created set, the creator's own deny binds it.
    let alone = r#"const Me: PermissionSet = { label: "me", allow: [grant(Me)], deny: [delete(Db), revoke("*")], account: Prod }"#;
    assert!(met(alone, r#"cannot(Me, "delete", Db)"#));
}

#[test]
fn hold_by_pattern_leaves_out_the_sets_held_from_the_start() {
    let body = r#"const Me: PermissionSet = { label: "me", allow: [], account: Prod }
const Anyone: PermissionSet = { label: "*", allow: [], anyone: true }
const Other: PermissionSet = { label: "other", allow: [], account: Prod }"#;
    assert!(met(body, r#"cannot(Me, "hold", "*")"#));
    let reach = body.replace(
        r#"label: "me", allow: []"#,
        r#"label: "me", allow: [assume(Other)]"#,
    );
    assert!(!met(&reach, r#"cannot(Me, "hold", "*")"#));
}

#[test]
fn a_policy_in_another_account_than_its_set_is_an_error() {
    let text = format!(
        "{BASE}{}\n",
        r#"const Doc: Policy = { label: "doc", allow: [], account: Dev }
const Me: PermissionSet = { label: "me", policies: [Doc], account: Prod }"#
    );
    let (_, diags) = load(vec![("m.infra".to_string(), text.clone())]);
    assert!(
        diags.iter().any(|d| d.code.to_string() == "PolicyAccount"),
        "{diags:?}"
    );
    let same = text.replace(r#"allow: [], account: Dev"#, r#"allow: []"#);
    let (_, diags) = load(vec![("m.infra".to_string(), same)]);
    assert!(
        !diags.iter().any(|d| d.code.to_string() == "PolicyAccount"),
        "{diags:?}"
    );
}

#[test]
fn a_guardrail_managed_from_an_account_is_reached_by_the_patterns_of_that_account() {
    // docs/guardrail-import.md, Decision 4: an SCP has no `account` (its patterns would then match
    // only the management account's declarations), and the sets of the accounts that administer
    // it may lift it.
    let body = r#"const Me: PermissionSet = { label: "me", allow: [delete(Db), revoke("*")], account: Dev }
const Scp: Guardrail = { label: "scp", deny: [delete(Db)], bounds: ["*"], managedFrom: [Dev] }"#;
    assert!(!met(body, r#"cannot(Me, "delete", Db)"#));
    // Without the field, P47's rule stands: no pattern matches a guardrail with no account.
    let without = body.replace(", managedFrom: [Dev]", "");
    assert!(met(&without, r#"cannot(Me, "delete", Db)"#));
    // A set whose scope holds none of the accounts does not reach it.
    let elsewhere = body.replace("managedFrom: [Dev]", "managedFrom: [Prod]");
    assert!(met(&elsewhere, r#"cannot(Me, "delete", Db)"#));
    // An account below the holder's scope is within it.
    let above = body.replace("account: Dev }", "account: Org }");
    assert!(!met(&above, r#"cannot(Me, "delete", Db)"#));
    // A holder with no account matches it, as it matches any declaration.
    let nowhere = body.replace(", account: Dev }", " }");
    assert!(!met(&nowhere, r#"cannot(Me, "delete", Db)"#));
    // An empty list is no field.
    let empty = body.replace("managedFrom: [Dev]", "managedFrom: []");
    assert!(met(&empty, r#"cannot(Me, "delete", Db)"#));
}

#[test]
fn a_grant_reaches_a_guardrail_managed_from_the_granted_scope() {
    // docs/guardrail-import.md, Decision 13: a deny policy is managed from the organization above
    // its parent; a grant on the organization reaches it, a grant on the project does not.
    let body = r#"const Me: PermissionSet = { label: "me", allow: [delete(Db), grant(Org)], account: Prod }
const Deny: Guardrail = { label: "deny", deny: [delete(Db)], bounds: ["*"], over: [Prod], managedFrom: [Org] }"#;
    assert!(!met(body, r#"cannot(Me, "delete", Db)"#));
    let project = body.replace("grant(Org)", "grant(Prod)");
    assert!(met(&project, r#"cannot(Me, "delete", Db)"#));
}

#[test]
fn managed_from_takes_accounts_only_and_a_revoke_pattern_that_reaches_it_is_matched() {
    let text = format!(
        "{BASE}{}\n",
        r#"const Me: PermissionSet = { label: "me", allow: [revoke("Scp*")], account: Dev }
const Scp: Guardrail = { label: "scp", deny: [delete(Db)], bounds: [Me], managedFrom: [Me] }"#
    );
    let (_, diags) = load(vec![("m.infra".to_string(), text.clone())]);
    assert!(
        diags.iter().any(|d| d.code.to_string() == "WrongKind"),
        "{diags:?}"
    );
    // A guardrail with `managedFrom` is a target a pattern can match: no `UnmatchedPattern`.
    let right = text.replace("managedFrom: [Me]", "managedFrom: [Dev]");
    let (_, diags) = load(vec![("m.infra".to_string(), right.clone())]);
    assert!(diags.is_empty(), "{diags:?}");
    let (model, _) = load(vec![("m.infra".to_string(), right)]);
    let unmatched = infracle_core::permissions::unmatched(&model);
    assert!(unmatched.is_empty(), "{unmatched:?}");
}

#[test]
fn guardrails_may_share_a_terraform_address_and_other_declarations_may_not() {
    // An SCP's guardrails carry its attachment's address, one per account; a boundary's guardrail
    // its role's (docs/guardrail-import.md, Decision 15).
    let body = r#"const Me: PermissionSet = { label: "me", allow: [delete(Db)], account: Prod, terraform: "aws_iam_role.me" }
const BoundaryMe: Guardrail = { label: "the permissions boundary of aws_iam_role.me", allow: [read(Db)], bounds: [Me], account: Prod, terraform: "aws_iam_role.me" }
const ScpProd: Guardrail = { label: "scp on prod", deny: [delete(Db)], bounds: [Prod], terraform: "aws_organizations_policy_attachment.g" }
const ScpDev: Guardrail = { label: "scp on dev", deny: [delete(Db)], bounds: [Dev], terraform: "aws_organizations_policy_attachment.g" }"#;
    assert_eq!(verdicts(body, &[r#"cannot(Me, "delete", Db)"#]), [true]);
    let (model, _) = load(vec![("m.infra".to_string(), format!("{BASE}{body}\n"))]);
    assert!(model.guardrails.iter().all(|g| g.terraform.is_some()));
    // Two sets still may not.
    let twice = format!(
        "{BASE}{}\n",
        r#"const A: PermissionSet = { label: "a", allow: [], terraform: "aws_iam_role.me" }
const B: PermissionSet = { label: "b", allow: [], terraform: "aws_iam_role.me" }"#
    );
    let (_, diags) = load(vec![("m.infra".to_string(), twice)]);
    assert!(
        diags.iter().any(|d| d.code.to_string() == "InvalidClause"),
        "{diags:?}"
    );
}
