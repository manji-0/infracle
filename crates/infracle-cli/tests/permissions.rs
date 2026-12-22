//! Permission sets and the damage of a stolen credential (docs/permissions.md), through the
//! binary: the two samples' set blocks, verdicts and chains; what `verify` prints; the escalations
//! one by one (assume and trust, pass, grant, write on compute); conditions; rounds and cycles;
//! the SMT-LIB files; and each diagnostic of the memo's table. The random comparison with an
//! explicit fixpoint is `prototype/permissions/p47/oracle.py` (P47; it replaced P44's oracle).

mod common;
use common::*;

const BOUNDS: &str = "bounds: minimal compromise sets up to size 3; routes and firewalls only, no port, egress rule or credential is read; every element is up; permissions: every escalation, conditions on the source network only\n";

fn compromise_of(text: &str) -> Run {
    let (_dir, path) = fixture(text);
    infracle(&["compromise", &path])
}

/// Two networks and four components: `Db` and `Log` data, `Fn` a function, `Vm` a VM.
const BASE: &str = r#"const Internet: Network = { label: "internet" }
const Corp: Network = { label: "corp" }
const Lan: Network = { label: "lan", partOf: Corp }
const Data: Role = { label: "data" }
const Db: Component = { label: "db", type: "rdbms", scope: "global", fulfils: [Data] }
const Log: Component = { label: "log", type: "rdbms", scope: "global", fulfils: [Data] }
"#;

/// The verdict line of the one `cannot` in `stdout`, and the chain under it.
fn verdict(stdout: &str) -> (String, Vec<String>) {
    let block = stdout
        .split("\n\n")
        .find(|b| b.starts_with("cannot("))
        .unwrap_or_else(|| panic!("no cannot in\n{stdout}"));
    let mut lines = block.lines();
    let head = lines.next().unwrap().to_string();
    (head, lines.map(|l| l.trim().to_string()).collect())
}

fn run_check(sets: &str, more: &str, check: &str) -> (String, Vec<String>) {
    let run = compromise_of(&format!("{BASE}{sets}\n{more}\n{check}\n"));
    assert!(run.code <= 1, "{}{}", run.stdout, run.stderr);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    verdict(&run.stdout)
}

// ---- the samples ------------------------------------------------------------------------------

#[test]
fn the_escalation_sample_lists_each_set_and_each_verdict_with_its_chain() {
    let run = infracle(&["compromise", &sample("permissions/escalation.infra")]);
    let all = "AppA, AppC, Audit, Jobs, OrdersA, OrdersC";
    let block = |name: &str, label: &str, holds: &str| {
        format!("\npermission set {name} \"{label}\"\n  holds: {holds}\n  read: {all}\n  write: {all}\n  delete: {all}\n")
    };
    let want = format!(
        "{BOUNDS}{}{}{}{}
permission set Reader \"read only\"
  holds: Reader
  read: AppA, AppC, Jobs, OrdersA, OrdersC
  write: none
  delete: none

cannot(App, \"delete\", OrdersA): unmet
  App assumes Deployer
  Deployer passes Admin from CorpLan
  Admin deletes OrdersA

cannot(Ci, \"hold\", Admin) from Internet: met

cannot(Reader, \"write\", \"*\"): met

cannot(AppA, \"read\", Audit): unmet
  AppA runs as App
  App assumes Deployer
  Deployer passes Admin from CorpLan
  Admin reads Audit
",
        block("App", "app role", "Admin, App, Deployer"),
        block("Deployer", "deploy role", "Admin, App, Deployer"),
        block("Admin", "admin", "Admin, App, Deployer"),
        block("Ci", "CI", "Admin, App, Ci, Deployer"),
    );
    assert_eq!(run.stdout, want);
    assert_eq!(run.code, 1);
}

#[test]
fn the_guardrails_sample_keeps_a_deny_a_grant_cannot_revoke_and_reads_a_condition() {
    let run = infracle(&["compromise", &sample("permissions/guardrails.infra")]);
    let want = format!(
        "{BOUNDS}
permission set Batch \"batch\"
  holds: Batch
  read: Jobs
  write: none
  delete: none

permission set Builder \"builder\"
  holds: Batch, Builder
  read: Jobs
  write: BatchFn
  delete: none

permission set Ops \"ops\"
  holds: Ops
  read: DbAudit, DbOrders
  write: none
  delete: none

permission set Ops2 \"ops with pass\"
  holds: Batch, Ops2
  read: BatchFn, DbAudit, DbOrders, Jobs
  write: BatchFn, DbAudit, DbOrders, Jobs
  delete: BatchFn, DbAudit, Jobs

cannot(Builder, \"delete\", DbAudit): met

cannot(Ops, \"delete\", DbOrders): met

cannot(Ops2, \"delete\", DbAudit): unmet
  Ops2 grants Batch
  Ops2 passes Batch
  Batch deletes DbAudit

cannot(Ops2, \"delete\", DbOrders): met

cannot(Ops, \"read\", DbAudit) from Internet: met

cannot(Ops, \"read\", DbAudit): unmet
  Ops reads DbAudit from Office
"
    );
    assert_eq!(run.stdout, want);
    assert_eq!(run.code, 1);
}

#[test]
fn verify_prints_the_verdicts_and_chains_but_no_set_block() {
    let run = infracle(&["verify", &sample("permissions/escalation.infra")]);
    assert!(!run.stdout.contains("permission set"), "{}", run.stdout);
    assert!(run
        .stdout
        .lines()
        .next()
        .unwrap()
        .ends_with("; permissions: every escalation, conditions on the source network only"));
    assert!(run.stdout.contains(
        "cannot(App, \"delete\", OrdersA): unmet\n  App assumes Deployer\n  Deployer passes Admin from CorpLan\n  Admin deletes OrdersA\ncannot(Ci, \"hold\", Admin) from Internet: met\n"
    ), "{}", run.stdout);
    assert_eq!(run.code, 1);
}

#[test]
fn a_model_with_no_permission_set_keeps_its_bounds_line() {
    let run = infracle(&["compromise", &sample("compromise/shop.infra")]);
    assert!(run.stdout.starts_with(
        "bounds: minimal compromise sets up to size 3; routes and firewalls only, no port, egress rule or credential is read; every element is up\n"
    ));
    let run = compromise_of(&format!(
        "{BASE}const S: PermissionSet = {{ label: \"s\" }}\n"
    ));
    assert_eq!(
        run.stdout,
        format!("{BOUNDS}\npermission set S \"s\"\n  holds: S\n  read: none\n  write: none\n  delete: none\n")
    );
    assert_eq!(run.code, 0, "a set block alone is no verdict");
}

#[test]
fn every_met_check_exits_zero() {
    let (head, chain) = run_check(
        r#"const S: PermissionSet = { label: "s", allow: [read(Db)] }"#,
        "",
        r#"cannot(S, "write", Db)"#,
    );
    assert_eq!(head, r#"cannot(S, "write", Db): met"#);
    assert!(chain.is_empty());
    let run = compromise_of(&format!(
        "{BASE}const S: PermissionSet = {{ label: \"s\", allow: [read(Db)] }}\ncannot(S, \"write\", Db)\n"
    ));
    assert_eq!(run.code, 0);
}

// ---- evaluation -------------------------------------------------------------------------------

#[test]
fn a_deny_wins_over_an_allow_of_the_same_set_only() {
    let sets = r#"const S: PermissionSet = { label: "s", allow: [any(Db)], deny: [delete("*")] }
const T: PermissionSet = { label: "t", allow: [delete(Db)] }
const Both: Component = { label: "both", type: "vm", scope: "global", runsAs: [S, T] }"#;
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "delete", Db)"#).0,
        r#"cannot(S, "delete", Db): met"#
    );
    // A component that runs as both acts as each: S's deny does not bind T.
    assert_eq!(
        run_check(sets, "", r#"cannot(Both, "delete", Db)"#),
        (
            r#"cannot(Both, "delete", Db): unmet"#.to_string(),
            vec!["Both runs as T".to_string(), "T deletes Db".to_string()]
        )
    );
}

#[test]
fn a_pattern_matches_declaration_names_and_a_role_stands_for_its_members() {
    let sets = r#"const S: PermissionSet = { label: "s", allow: [read("L?g"), write(Data)] }"#;
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "read", Log)"#).0,
        r#"cannot(S, "read", Log): unmet"#
    );
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "read", Db)"#).0,
        r#"cannot(S, "read", Db): met"#
    );
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "write", Db)"#).0,
        r#"cannot(S, "write", Db): unmet"#
    );
    // A pattern is matched against names, not labels.
    let sets = r#"const S: PermissionSet = { label: "s", allow: [read("db")] }"#;
    let run = compromise_of(&format!("{BASE}{sets}\ncannot(S, \"read\", Db)\n"));
    assert!(
        run.stdout.contains("cannot(S, \"read\", Db): met"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_condition_is_read_at_the_networks_the_attacker_sends_from() {
    let sets = r#"const S: PermissionSet = { label: "s", allow: [read(Db).from(Corp)], deny: [read(Db).from(Lan)] }"#;
    // From anywhere: Corp itself admits the read, and Lan (part of Corp) is denied.
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "read", Db)"#),
        (
            r#"cannot(S, "read", Db): unmet"#.to_string(),
            vec!["S reads Db from Corp".to_string()]
        )
    );
    // On Lan only: denied.
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "read", Db).from(Lan)"#).0,
        r#"cannot(S, "read", Db) from Lan: met"#
    );
    // On Corp, which holds Lan: Corp itself is a position.
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "read", Db).from(Corp)"#).0,
        r#"cannot(S, "read", Db) from Corp: unmet"#
    );
    // `notFrom` holds elsewhere too.
    let sets =
        r#"const S: PermissionSet = { label: "s", allow: [read(Db).notFrom(Internet, Corp)] }"#;
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "read", Db)"#).1,
        vec!["S reads Db from elsewhere".to_string()]
    );
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "read", Db).from(Lan)"#).0,
        r#"cannot(S, "read", Db) from Lan: met"#
    );
}

// ---- escalation -------------------------------------------------------------------------------

#[test]
fn assume_needs_the_target_to_trust_the_caller_and_pass_does_not() {
    let sets = |trusts: &str, verb: &str| {
        format!(
            r#"const S: PermissionSet = {{ label: "s", allow: [{verb}(T)] }}
const T: PermissionSet = {{ label: "t", allow: [delete(Db)]{trusts} }}
const U: PermissionSet = {{ label: "u" }}"#
        )
    };
    let check = r#"cannot(S, "delete", Db)"#;
    let unmet = r#"cannot(S, "delete", Db): unmet"#;
    let met = r#"cannot(S, "delete", Db): met"#;
    assert_eq!(run_check(&sets("", "assume"), "", check).0, unmet);
    assert_eq!(
        run_check(&sets(", trusts: [S]", "assume"), "", check).0,
        unmet
    );
    assert_eq!(
        run_check(&sets(", trusts: [U]", "assume"), "", check).0,
        met
    );
    assert_eq!(run_check(&sets(", trusts: []", "assume"), "", check).0, met);
    assert_eq!(
        run_check(&sets(", trusts: []", "pass"), "", check),
        (
            unmet.to_string(),
            vec!["S passes T".to_string(), "T deletes Db".to_string()]
        )
    );
}

#[test]
fn a_grant_adds_an_allow_and_a_deny_goes_only_by_revoke() {
    // A grant adds `any("*")` and lifts nothing; the granted `any` includes `revoke`, so the
    // grantee lifts its own deny one round later, unless that deny covers `revoke` too
    // (docs/grant-scope.md, Adds and removes; Decision 1).
    let sets = r#"const S: PermissionSet = { label: "s", allow: [grant(T)] }
const T: PermissionSet = { label: "t", deny: [delete(Log), grant("*")] }
const R: PermissionSet = { label: "r", allow: [grant(T), assume(T)] }"#;
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "delete", Db)"#).0,
        r#"cannot(S, "delete", Db): met"#
    );
    assert_eq!(
        run_check(sets, "", r#"cannot(R, "delete", Db)"#),
        (
            r#"cannot(R, "delete", Db): unmet"#.to_string(),
            vec![
                "R assumes T".to_string(),
                "R grants T".to_string(),
                "T deletes Db".to_string()
            ]
        )
    );
    assert_eq!(
        run_check(sets, "", r#"cannot(R, "delete", Log)"#),
        (
            r#"cannot(R, "delete", Log): unmet"#.to_string(),
            vec![
                "R assumes T".to_string(),
                "R grants T".to_string(),
                "T revokes T".to_string(),
                "T deletes Log".to_string()
            ]
        )
    );
    // Mutation of P44 Decision 4: a deny that also covers `revoke` stays, granted or not.
    let locked = sets.replace(r#"grant("*")]"#, r#"grant("*"), revoke("*")]"#);
    assert_eq!(
        run_check(&locked, "", r#"cannot(R, "delete", Log)"#).0,
        r#"cannot(R, "delete", Log): met"#
    );
    assert_eq!(
        run_check(&locked, "", r#"cannot(R, "delete", Db)"#).0,
        r#"cannot(R, "delete", Db): unmet"#
    );
    // Held but never granted, T's deny still holds.
    let held = sets.replace("allow: [grant(T), assume(T)]", "allow: [assume(T)]");
    assert_eq!(
        run_check(&held, "", r#"cannot(R, "delete", Log)"#).0,
        r#"cannot(R, "delete", Log): met"#
    );
}

#[test]
fn writing_compute_takes_over_the_sets_it_runs_as() {
    let sets = r#"const S: PermissionSet = { label: "s", allow: [write("*")] }
const T: PermissionSet = { label: "t", allow: [delete(Db)] }
const U: PermissionSet = { label: "u", allow: [delete(Log)] }
const Fn: Component = { label: "fn", type: "function", scope: "global", runsAs: [T, U] }
const Store: Component = { label: "store", type: "s3", scope: "global", runsAs: [U] }"#;
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "delete", Db)"#),
        (
            r#"cannot(S, "delete", Db): unmet"#.to_string(),
            vec![
                "S writes Fn".to_string(),
                "Fn runs as T, U".to_string(),
                "T deletes Db".to_string()
            ]
        )
    );
    // A store runs no code: writing it takes nothing over, unless it says it can be taken over.
    let store_only = sets.edit(r#"type: "function""#, r#"type: "s3""#);
    assert_eq!(
        run_check(&store_only, "", r#"cannot(S, "delete", Log)"#).0,
        r#"cannot(S, "delete", Log): met"#
    );
    let flagged = store_only.edit(
        r#"type: "s3", scope: "global", runsAs: [U]"#,
        r#"type: "s3", compromisable: true, scope: "global", runsAs: [U]"#,
    );
    assert_eq!(
        run_check(&flagged, "", r#"cannot(S, "delete", Log)"#).0,
        r#"cannot(S, "delete", Log): unmet"#
    );
}

#[test]
fn a_long_chain_is_followed_and_a_cycle_no_one_enters_holds_nothing() {
    let sets = r#"const S: PermissionSet = { label: "s", allow: [assume(A)] }
const A: PermissionSet = { label: "a", allow: [assume(B)] }
const B: PermissionSet = { label: "b", allow: [assume(C)] }
const C: PermissionSet = { label: "c", allow: [assume(D)] }
const D: PermissionSet = { label: "d", allow: [delete(Db)] }
const X: PermissionSet = { label: "x", allow: [assume(Y), delete(Log)], trusts: [Y] }
const Y: PermissionSet = { label: "y", allow: [assume(X)], trusts: [X] }"#;
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "delete", Db)"#).1,
        vec![
            "S assumes A",
            "A assumes B",
            "B assumes C",
            "C assumes D",
            "D deletes Db"
        ]
    );
    // X and Y trust each other and only each other: from S, neither is ever held.
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "delete", Log)"#).0,
        r#"cannot(S, "delete", Log): met"#
    );
    assert_eq!(
        run_check(sets, "", r#"cannot(Y, "delete", Log)"#).1,
        vec!["Y assumes X", "X deletes Log"]
    );
}

#[test]
fn hold_asks_whether_a_set_is_ever_held() {
    let sets = r#"const S: PermissionSet = { label: "s", allow: [pass("Ad*")] }
const Admin: PermissionSet = { label: "admin", allow: [any("*")] }
const Vm: Component = { label: "vm", type: "vm", scope: "global", runsAs: [S] }"#;
    assert_eq!(
        run_check(sets, "", r#"cannot(Vm, "hold", Admin)"#).1,
        vec!["Vm runs as S", "S passes Admin"]
    );
    assert_eq!(
        run_check(sets, "", r#"cannot(S, "hold", S)"#),
        (r#"cannot(S, "hold", S): unmet"#.to_string(), vec![])
    );
    assert_eq!(
        run_check(sets, "", r#"cannot(Admin, "hold", "S*")"#).0,
        r#"cannot(Admin, "hold", "S*"): unmet"#
    );
}

// ---- SMT-LIB ------------------------------------------------------------------------------------

#[test]
fn smt2_writes_the_queries_of_each_set_and_each_check() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().display().to_string();
    let run = infracle(&[
        "compromise",
        "--smt2",
        &out,
        &sample("permissions/escalation.infra"),
    ]);
    assert_eq!(run.code, 1, "{}", run.stderr);
    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "Admin.smt2",
            "App.smt2",
            "Ci.smt2",
            "Deployer.smt2",
            "Reader.smt2",
            "cannot-1.smt2",
            "cannot-2.smt2",
            "cannot-3.smt2",
            "cannot-4.smt2"
        ]
    );
    let text = std::fs::read_to_string(dir.path().join("cannot-1.smt2")).unwrap();
    assert!(text.contains("(declare-const "), "{text}");
    assert_eq!(text.matches("(check-sat)").count(), 1, "{text}");
    // A set's file is the formula the CLI solved (docs/sat-performance.md, Decision 4): the
    // query that stops the rounds, the disjunctions of the open goals, and then one query per
    // goal with the answer the block prints, read from a model or settled by a disjunction.
    let reader = std::fs::read_to_string(dir.path().join("Reader.smt2")).unwrap();
    let notes: Vec<&str> = reader.lines().filter(|l| l.starts_with("; ")).collect();
    let answers = |prefix: &str| -> Vec<&str> {
        notes
            .iter()
            .filter(|l| l.starts_with(prefix))
            .map(|l| l.rsplit(": ").next().unwrap())
            .collect()
    };
    // Reader's rounds are constants: the literal test stops them, with no solve.
    let rounds = answers("; round ");
    assert!(rounds.iter().all(|&a| a == "sat"), "{reader}");
    let open = answers("; some of ");
    assert!(!open.is_empty(), "{reader}");
    let goals = ["; hold ", "; read ", "; write ", "; delete "];
    let per_goal: usize = goals.iter().map(|g| answers(g).len()).sum();
    // one per held set candidate and per action on each component, as before
    assert_eq!(per_goal, 5 + 3 * 6, "{reader}");
    assert_eq!(
        reader.matches("(check-sat)").count(),
        rounds.len() + open.len() + per_goal,
        "{reader}"
    );
    // The answers in the file are the lines `compromise` prints.
    let run = infracle(&["compromise", &sample("permissions/escalation.infra")]);
    let block = run
        .stdout
        .split("\n\n")
        .find(|b| b.starts_with("permission set Reader "))
        .unwrap();
    let holds: Vec<&str> = answers("; hold ")
        .iter()
        .zip(notes.iter().filter(|l| l.starts_with("; hold ")))
        .filter(|(&a, _)| a == "sat")
        .map(|(_, l)| l["; hold ".len()..].rsplit_once(": ").unwrap().0)
        .collect();
    assert!(
        block.contains(&format!("  holds: {}\n", holds.join(", "))),
        "{block}\n{reader}"
    );
}

/// Two sets that assume each other from different networks, reached from `S0` from either: each
/// round rebuilds their rows as new gates over the positions, so the literal test does not
/// hold where the rounds stop changing, and the solve per round finds it.
const POSITIONED_CYCLE: &str = r#"const S0: PermissionSet = { label: "s0", allow: [assume(S1).from(Lan), assume(S2).from(Internet)] }
const S1: PermissionSet = { label: "s1", allow: [assume(S2).from(Corp)] }
const S2: PermissionSet = { label: "s2", allow: [assume(S1).from(Lan), delete(Db)] }
"#;

#[test]
fn smt2_shows_the_solve_that_stops_the_rounds_of_a_block() {
    let (_model_dir, path) = fixture(&format!("{BASE}{POSITIONED_CYCLE}"));
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().display().to_string();
    let run = infracle(&["compromise", "--smt2", &out, &path]);
    assert_eq!(run.code, 0, "{}{}", run.stdout, run.stderr);
    assert!(
        run.stdout.contains(
            "permission set S0 \"s0\"\n  holds: S0, S1, S2\n  read: none\n  write: none\n  delete: Db\n"
        ),
        "{}",
        run.stdout
    );
    let s0 = std::fs::read_to_string(dir.path().join("S0.smt2")).unwrap();
    let rounds: Vec<&str> = s0
        .lines()
        .filter(|l| l.starts_with("; round "))
        .map(|l| l.rsplit(": ").next().unwrap())
        .collect();
    // Rounds 1 and 2 turn a bit on for some position; round 3 equals round 2 for every one.
    assert_eq!(rounds, ["sat", "sat", "unsat"], "{s0}");
}

#[test]
fn smt2_leaves_what_compromise_prints_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().display().to_string();
    for model in [
        "permissions/escalation.infra",
        "permissions/guardrails.infra",
    ] {
        let plain = infracle(&["compromise", &sample(model)]);
        let written = infracle(&["compromise", "--smt2", &out, &sample(model)]);
        assert_eq!(plain.stdout, written.stdout, "{model}");
        assert_eq!(plain.code, written.code, "{model}");
    }
}

// ---- diagnostics ------------------------------------------------------------------------------

fn diagnostics_of(text: &str) -> String {
    let (_dir, path) = fixture(text);
    infracle(&["check", &path]).stdout
}

#[test]
fn each_wrong_kind_is_reported_where_it_is_written() {
    let out = diagnostics_of(&format!(
        r#"{BASE}const S: PermissionSet = {{ label: "s", allow: [read(S), assume(Db), read(Db).from(Db)], trusts: [Db] }}
const Vm: Component = {{ label: "vm", type: "vm", scope: "global", runsAs: [Db] }}
cannot(Internet, "read", Db)
cannot(S, "read", S)
cannot(S, "hold", Db)
"#
    ));
    assert_eq!(out.matches("error[WrongKind]").count(), 8, "{out}");
}

#[test]
fn each_malformed_statement_or_check_is_an_invalid_clause() {
    let out = diagnostics_of(&format!(
        r#"{BASE}const S: PermissionSet = {{ label: "s", allow: [frobnicate(Db), read(), Db, read(Db).when(Corp), read(Db).from()] }}
cannot(S, "steal", Db)
cannot(S, "read", Db).from(Corp).from(Lan)
"#
    ));
    assert_eq!(out.matches("error[InvalidClause]").count(), 7, "{out}");
}

#[test]
fn a_pattern_that_matches_nothing_is_a_warning() {
    let out = diagnostics_of(&format!(
        r#"{BASE}const S: PermissionSet = {{ label: "s", allow: [read("Zz*"), assume("Db*"), read("D*")], deny: [delete("Nope")] }}
cannot(S, "read", "Qq*")
"#
    ));
    assert_eq!(out.matches("warning[UnmatchedPattern]").count(), 4, "{out}");
    assert!(out.ends_with("\nok\n"), "{out}");
}

/// P46: a `cannot` on a component that runs as no set is met with nothing to escalate from, so
/// it does not pass silently. The verdict does not change.
#[test]
fn a_cannot_on_a_component_with_no_runs_as_is_a_warning() {
    let text = format!(
        r#"{BASE}const S: PermissionSet = {{ label: "s", allow: [delete(Db)] }}
const Vm: Component = {{ label: "vm", type: "vm", scope: "global", runsAs: [S] }}
const Bare: Component = {{ label: "bare", type: "vm", scope: "global" }}
const Empty: Component = {{ label: "empty", type: "vm", scope: "global", runsAs: [] }}
cannot(Vm, "delete", Db)
cannot(Bare, "delete", Db)
cannot(Empty, "delete", Db)
cannot(S, "delete", Db)
"#
    );
    let out = diagnostics_of(&text);
    assert_eq!(out.matches("warning[VacuousSubject]").count(), 2, "{out}");
    assert!(out.contains("`Bare`"), "{out}");
    assert!(out.contains("`Empty`"), "{out}");
    let (_dir, path) = fixture(&text);
    let run = infracle(&["verify", &path]);
    assert!(
        run.stdout.contains("cannot(Bare, \"delete\", Db): met"),
        "{}",
        run.stdout
    );
}

/// P46: a `"hold"` whose target names a set the attacker holds from the start (the subject, a
/// set of a component subject's `runsAs`, or an `anyone` set) is always unmet; the warning says
/// so. A pattern leaves those sets out (docs/grant-scope.md, Decision 14), so it is not warned
/// about, and `cannot(S, "hold", "*")` asks whether S comes to hold any other set.
#[test]
fn a_hold_of_a_set_held_from_the_start_is_a_warning() {
    let text = format!(
        r#"{BASE}const S: PermissionSet = {{ label: "s", allow: [read(Db)] }}
const T: PermissionSet = {{ label: "t" }}
const Vm: Component = {{ label: "vm", type: "vm", scope: "global", runsAs: [T] }}
cannot(S, "hold", "*")
cannot(S, "hold", S)
cannot(Vm, "hold", "T*")
cannot(S, "hold", T)
cannot(S, "hold", "T*")
"#
    );
    let out = diagnostics_of(&text);
    assert_eq!(out.matches("warning[HeldFromStart]").count(), 1, "{out}");
    assert!(out.contains("set `S` is held from the start"), "{out}");
    let (_dir, path) = fixture(&text);
    let run = infracle(&["verify", &path]);
    for line in [
        "cannot(S, \"hold\", \"*\"): met",
        "cannot(S, \"hold\", S): unmet",
        "cannot(Vm, \"hold\", \"T*\"): met",
        "cannot(S, \"hold\", \"T*\"): met",
    ] {
        assert!(run.stdout.contains(line), "{line}\n{}", run.stdout);
    }
    // Mutation of Decision 14 (b): an `anyone` set is held from the start, by name, and a
    // pattern leaves it out too.
    let anyone = text.replace(
        r#"const T: PermissionSet = { label: "t" }"#,
        r#"const T: PermissionSet = { label: "t", anyone: true }"#,
    );
    let out = diagnostics_of(&anyone);
    assert_eq!(out.matches("warning[HeldFromStart]").count(), 2, "{out}");
    let (_dir, path) = fixture(&anyone);
    let run = infracle(&["verify", &path]);
    assert!(
        run.stdout.contains("cannot(S, \"hold\", T): unmet"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout.contains("cannot(S, \"hold\", \"T*\"): met"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_component_that_runs_as_a_set_is_no_orphan() {
    let out = diagnostics_of(&format!(
        r#"{BASE}const S: PermissionSet = {{ label: "s" }}
const Vm: Component = {{ label: "vm", type: "vm", scope: "global", runsAs: [S] }}
const Lone: Component = {{ label: "lone", type: "vm", scope: "global" }}
"#
    ));
    assert!(!out.contains("`Vm` fulfils no role"), "{out}");
    assert!(out.contains("`Lone` fulfils no role"), "{out}");
}
