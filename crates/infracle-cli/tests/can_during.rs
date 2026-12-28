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

// ---- `.during` --------------------------------------------------------------------------------------

/// Each `can` of the output of `verify` with its lines, joined by ` / `.
fn verdicts(text: &str) -> Vec<String> {
    let run = run("verify", text);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    let mut out: Vec<String> = Vec::new();
    let mut inside = false;
    for line in run.stdout.lines() {
        if line.starts_with("can(") {
            out.push(line.to_string());
            inside = true;
        } else if inside && line.starts_with("  ") {
            *out.last_mut().unwrap() += &format!(" / {}", line.trim());
        } else {
            inside = false;
        }
    }
    out
}

const SETS: &str = r#"const Sso: PermissionSet = { label: "signs in by the provider", allow: [delete(Db)], trusts: [], requires: [Idp] }
const Key: PermissionSet = { label: "signs in by a hardware key", allow: [delete(Db)], trusts: [], requires: [] }
const Start: PermissionSet = { label: "an operator", allow: [], trusts: [], requires: [] }
const Short: PermissionSet = { label: "the short way", allow: [delete(Db)], trusts: [Start], requires: [Idp] }
const One: PermissionSet = { label: "the long way", allow: [], trusts: [Start], requires: [] }
const Two: PermissionSet = { label: "its end", allow: [delete(Db)], trusts: [One], requires: [] }
"#;

#[test]
fn an_unmet_says_what_is_down_and_the_way_without_it() {
    let got = verdicts(&format!(
        "{SETS}can(Sso, \"delete\", Db).during(LoseAz1)\ncan(Key, \"delete\", Db).during(LoseAz1)\ncan(Start, \"hold\", Short).during(LoseIdp)\ncan(Sso, \"read\", Db).during(LoseIdp)\ncan(Sso, \"delete\", Db)"
    ));
    assert_eq!(
        got,
        [
            "can(Sso, \"delete\", Db) during LoseAz1: unmet / Sso does not delete Db while Az1 is down / with that up: / Sso deletes Db",
            "can(Key, \"delete\", Db) during LoseAz1: met / Key deletes Db",
            "can(Start, \"hold\", Short) during LoseIdp: unmet / Start does not come to hold Short while IdpA is down / with that up: / Start assumes Short",
            // Not the outage: he may not do it with everything up either.
            "can(Sso, \"read\", Db) during LoseIdp: unmet / Sso does not read Db",
            "can(Sso, \"delete\", Db): met / Sso deletes Db",
        ]
    );
}

/// The chain that is printed is the one that works, though a shorter one would without the outage.
#[test]
fn a_met_prints_a_way_of_which_each_set_is_usable() {
    let got = verdicts(&format!(
        "{SETS}can(Start, \"delete\", Db)\ncan(Start, \"delete\", Db).during(LoseIdp)"
    ));
    assert_eq!(
        got,
        [
            "can(Start, \"delete\", Db): met / Start assumes Short / Short deletes Db",
            "can(Start, \"delete\", Db) during LoseIdp: met / Start assumes One / One assumes Two / Two deletes Db",
        ]
    );
}

/// `.during` is written once, names a scenario, and stands before or after `.from`.
#[test]
fn during_takes_one_scenario() {
    let with = |check: &str| {
        format!("const N: Network = {{ label: \"n\" }}\n{SETS}can(Sso, \"delete\", Db){check}")
    };
    for fine in [
        ".during(LoseIdp)",
        ".from(N).during(LoseIdp)",
        ".during(LoseIdp).from(N)",
    ] {
        assert_eq!(diagnostics(&with(fine)), [""; 0], "{fine}");
        let from = if fine.contains("from") { " from N" } else { "" };
        let got = verdicts(&with(fine));
        let line = format!("can(Sso, \"delete\", Db){from} during LoseIdp: unmet");
        assert!(got[0].starts_with(&line), "{got:?}");
    }
    for (wrong, code) in [
        (
            ".during(LoseIdp).during(LoseAz1)",
            "InvalidClause: `.during` is given twice",
        ),
        (".during(IdpA)", "WrongKind"),
        (".during()", "BadArity"),
        (".during(LoseIdp, LoseAz1)", "BadArity"),
        (".during(Nothing)", "UnknownReference"),
        (".during(\"Lose*\")", "WrongKind"),
    ] {
        let got = diagnostics(&with(wrong));
        assert_eq!(got.len(), 1, "{wrong}: {got:?}");
        assert!(got[0].starts_with(code), "{wrong}: {got:?}");
    }
    let got = diagnostics(
        &with("")
            .replace("can(", "cannot(")
            .replace("Db)", "Db).during(LoseIdp)"),
    );
    assert!(
        got.iter().any(|d| d.starts_with("UnknownMethod")),
        "{got:?}"
    );
}

/// A set on the way that does not say what it needs is a warning, once, and one that is not on it is none.
#[test]
fn a_set_on_the_way_without_requires_is_a_warning() {
    let model = "const Silent: PermissionSet = { label: \"s\", allow: [delete(Db)], trusts: [Start] }\nconst Beside: PermissionSet = { label: \"leads nowhere\", allow: [], trusts: [Start] }\nconst Far: PermissionSet = { label: \"nobody assumes it\", allow: [delete(Db)], trusts: [] }\nconst Start: PermissionSet = { label: \"s\", allow: [], trusts: [], requires: [] }\nconst Sso: PermissionSet = { label: \"another way in\", allow: [], trusts: [], requires: [Idp] }\n";
    let two =
        "can(Start, \"delete\", Db).during(LoseIdp)\ncan(Start, \"delete\", Db).during(LoseAz1)";
    let got = diagnostics(&format!("{model}{two}"));
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(
        got[0].starts_with("RequiresMissing: permission set `Silent` does not say"),
        "{got:?}"
    );
    assert_eq!(
        diagnostics(&format!("{model}can(Start, \"delete\", Db)")),
        [""; 0]
    );
    assert_eq!(
        diagnostics(&format!("{model}cannot(Start, \"delete\", Db)")),
        [""; 0]
    );
}

/// A scenario that touches nothing that such a check reads is no silent plain `can`.
#[test]
fn a_scenario_without_an_effect_is_a_warning() {
    let model = "const Other: Component = { label: \"o\", type: \"vm\", in: R }\nconst LoseOther: Scenario = { label: \"o\", fails: [Other] }\nconst Key: PermissionSet = { label: \"k\", allow: [delete(Db), read(Db)], trusts: [], requires: [] }\nconst Sso: PermissionSet = { label: \"s\", allow: [], trusts: [], requires: [Idp] }\n";
    let got = diagnostics(&format!(
        "{model}can(Key, \"delete\", Db).during(LoseOther)"
    ));
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(
        got[0].starts_with("VacuousScenario: scenario `LoseOther` stops nothing that this check"),
        "{got:?}"
    );
    // The scenario stops what another set needs: that this one goes on is what the check says. And what it is
    // about is down.
    for scenario in ["LoseIdp", "LoseDb"] {
        let check = format!("{model}can(Key, \"delete\", Db).during({scenario})");
        assert_eq!(diagnostics(&check), [""; 0], "{scenario}");
    }
}

/// Where nobody said what a part on the way needs, the outage may touch it: the check does not answer as without
/// `.during`, and no warning says so. An `override` that says it brings the warning back.
#[test]
fn a_check_that_rests_on_what_is_unsaid_is_not_vacuous() {
    let sets = "const Op: PermissionSet = { label: \"op\", allow: [delete(Db)], trusts: [], marked: true }\ncan(Op, \"delete\", Db).during(LoseIdp)";
    assert_eq!(diagnostics(sets), Vec::<String>::new());
    let said = format!("override Op {{ requires: [] }}\n{sets}");
    let got = diagnostics(&said);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].starts_with("VacuousScenario: "), "{got:?}");

    let part = "const Mfa: Role = { label: \"mfa\", needs: 1 }\nconst MfaA: Component = { label: \"m\", type: \"vm\", in: Az2, fulfils: Mfa, marked: true }\nconst Op: PermissionSet = { label: \"op\", allow: [delete(Db)], trusts: [], requires: [Mfa] }\ncan(Op, \"delete\", Db).during(LoseIdp)";
    assert_eq!(diagnostics(part), Vec::<String>::new());
    let said = format!("override MfaA {{ requires: [] }}\n{part}");
    let got = diagnostics(&said);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got[0].starts_with("VacuousScenario: "), "{got:?}");
}

/// The kinds of way that the random models do not draw: two NATs side by side, whose addresses the firewall
/// admits, and each kind of link. What is left of the way has to be one that the firewall lets in.
#[test]
fn a_login_through_a_nat_or_an_edge_link() {
    let model = |office: &str, hops: &str, allows: &str| {
        format!(
            r#"const Office: Network = {{ label: "o", routes: {{ Data: {office} }} }}
const Data: Network = {{ label: "d" }}
{hops}
const Fw: Firewall = {{ label: "f", allows: [{allows}] }}
const Sql: Component = {{ label: "s", type: "rdbms", in: Az2, attaches: Data, guardedBy: Fw }}
const Login: Component = {{ label: "l", type: "secret", in: Az2, unlocks: [SqlUser] }}
const Op: PermissionSet = {{ label: "op", allow: [read(Login)], trusts: [], requires: [] }}
const SqlUser: PermissionSet = {{ label: "u", allow: [read(Sql)], trusts: [], requires: [] }}
"#
        )
    };
    let ask = |model: &str, scenario: &str| {
        let check = format!("can(Op, \"read\", Sql).from(Office).during({scenario})");
        let got = verdicts(&format!("{model}{check}"))[0].clone();
        let (_, verdict) = got.split_once(": ").unwrap();
        verdict.split(" / ").next().unwrap().to_string()
    };
    let nats = r#"const NatA: Component = { label: "a", type: "nat", in: Az1, attaches: [Office, Data] }
const NatB: Component = { label: "b", type: "nat", in: Az2, attaches: [Office, Data] }
const LoseBoth: Scenario = { label: "both", fails: [NatA, NatB] }"#;
    let both = model("[NatA, NatB]", nats, "NatA, NatB");
    assert_eq!(ask(&both, "LoseAz1"), "met");
    assert_eq!(ask(&both, "LoseBoth"), "unmet");
    // With NatA down the one way left shows an address that the firewall keeps out.
    let one = model("[NatA, NatB]", nats, "NatA");
    assert_eq!(ask(&one, "LoseAz1"), "not decided");
    assert_eq!(ask(&one, "LoseBoth"), "unmet");
    for kind in ["vpn", "directconnect", "peering"] {
        let link = format!("const Line: Link = {{ label: \"l\", type: \"{kind}\", between: [Office, Data], estimate: 99.9 }}\nconst LoseLine: Scenario = {{ label: \"l\", fails: [Line] }}");
        let line = model("Line", &link, "Office");
        assert_eq!(ask(&line, "LoseIdp"), "met", "{kind}");
        assert_eq!(ask(&line, "LoseLine"), "unmet", "{kind}");
    }
}

/// `cannot`, `resistsCompromise` and a plain `can` do not read `requires`: no output but the warnings changes.
#[test]
fn nothing_else_reads_requires() {
    let plain = SETS
        .replace(", requires: [Idp]", "")
        .replace(", requires: []", "");
    let checks = "const Internet: Network = { label: \"i\" }\nconst Web: Component = { label: \"w\", type: \"vm\", in: R, attaches: [Internet], runsAs: [Start] }\ncannot(Start, \"delete\", Db)\ncannot(Sso, \"hold\", \"*\")\ncan(Start, \"delete\", Db)\ncan(Web, \"delete\", Db)\nresistsCompromise(Web, 0)";
    let out = |command: &str, text: &str| {
        let all = run(command, text).stdout;
        // Each run has a folder of its own.
        let lines = all.lines().map(|l| l.rsplit("model.infra").next().unwrap());
        lines.map(String::from).collect::<Vec<_>>()
    };
    for command in [
        "verify",
        "compromise",
        "avail",
        "cuts",
        "impact",
        "check",
        "diagram",
    ] {
        assert_eq!(
            out(command, &format!("{SETS}{checks}")),
            out(command, &format!("{plain}{checks}")),
            "{command}"
        );
    }
}

// ---- the target ---------------------------------------------------------------------------------

/// A target that is down: a login has nothing to log in to, a stopped thing can be deleted and its set be held,
/// and whether its data can still be read or written is not known.
#[test]
fn a_target_that_is_down() {
    let model = r#"const Corp: Network = { label: "c" }
const Wall: Firewall = { label: "w", allows: [Corp] }
const Sql: Component = { label: "a database with a login of its own", type: "rdbms", in: R, attaches: [Corp], guardedBy: [Wall] }
const LoseSql: Scenario = { label: "s", fails: [Sql] }
const Root: PermissionSet = { label: "its login", allow: [read(Sql), write(Sql), delete(Sql)], trusts: [], requires: [] }
const Pass: Component = { label: "p", type: "secret", in: R, unlocks: [Root] }
const Op: PermissionSet = { label: "o", allow: [read(Db, Pass), write(Db), delete(Db)], trusts: [], requires: [] }
"#;
    let deeds = ["read", "write", "delete"];
    let ask = |target: &str, more: &str| {
        let line = |d: &&str| format!("can(Op, \"{d}\", {target}).from(Corp).during({more})");
        let checks: Vec<String> = deeds.iter().map(line).collect();
        let of = verdicts(&format!("{model}{}", checks.join("\n")));
        let end = |v: &String| v.split_once(&format!("{more}: ")).unwrap().1.to_string();
        of.iter().map(end).collect::<Vec<String>>()
    };
    let unknown = "not decided / rests on whether the data of Db can be reached while it is down, which the model does not say";
    assert_eq!(
        ask("Db", "LoseDb"),
        [unknown, unknown, "met / Op deletes Db"]
    );
    for (deed, got) in deeds.iter().zip(ask("Sql", "LoseSql")) {
        let want = format!("unmet / Op does not {deed} Sql while Sql is down / with that up: / Op reads Pass / Pass unlocks Root / Root {deed}s Sql");
        assert_eq!(got, want);
    }
}

// ---- what the import wrote -----------------------------------------------------------------------

/// A set of the import has no `requires`, since no state shows how its holder signs in. It is not decided, the
/// verdict says what settles it, and an `override` does. No warning besides.
#[test]
fn a_set_of_the_import_rests_on_what_it_requires() {
    let set = "const Gen: PermissionSet = { label: \"g\", terraform: \"aws_iam_role.g\", marked: true, account: Acc, allow: [delete(Db)], trusts: [] }\nconst Acc: Account = { label: \"a\" }\nconst Other: PermissionSet = { label: \"o\", trusts: [], requires: [Idp] }\n";
    let check = "can(Gen, \"delete\", Db).during(LoseIdp)";
    let ask = |over: &str| verdicts(&format!("{set}{over}{check}"));
    assert_eq!(
        ask(""),
        ["can(Gen, \"delete\", Db) during LoseIdp: not decided / rests on what has to be up to use Gen, which the state does not show; write it as `requires` in an `override`"]
    );
    assert_eq!(diagnostics(&format!("{set}{check}")), [""; 0]);
    let fine = ask("override Gen { requires: [] }\n");
    assert_eq!(
        fine,
        ["can(Gen, \"delete\", Db) during LoseIdp: met / Gen deletes Db"]
    );
    let down = ask("override Gen { requires: [Idp] }\n");
    assert!(
        down[0].contains("unmet / Gen does not delete Db while IdpA is down"),
        "{down:?}"
    );
    let plain = verdicts(&format!("{set}can(Gen, \"delete\", Db)"));
    assert_eq!(plain, ["can(Gen, \"delete\", Db): met / Gen deletes Db"]);
}

/// The same for a component of the import that is needed: a member of a role that a set requires, and a secret.
#[test]
fn a_component_of_the_import_on_the_way_rests_on_what_it_requires() {
    let model = r#"const Acc: Account = { label: "a" }
const Sso: Role = { label: "the sign-in", needs: 1 }
const Vm: Component = { label: "of the state", type: "vm", in: Az2, terraform: "aws_instance.vm", marked: true, account: Acc, fulfils: Sso }
const Op: PermissionSet = { label: "o", allow: [delete(Db)], trusts: [], requires: [Sso, Idp] }
"#;
    let check = "can(Op, \"delete\", Db).during(LoseDb)";
    let ask = |over: &str| verdicts(&format!("{model}{over}{check}"));
    assert_eq!(
        ask(""),
        ["can(Op, \"delete\", Db) during LoseDb: not decided / rests on what Vm requires, which the state does not show in full; write it as `requires` in an `override`"]
    );
    for said in ["[]", "[Idp]"] {
        let got = ask(&format!("override Vm {{ requires: {said} }}\n"));
        assert_eq!(
            got,
            ["can(Op, \"delete\", Db) during LoseDb: met / Op deletes Db"],
            "{said}"
        );
    }
    // Written in the file itself, some is no word on the rest, and none is one.
    let with = |requires: &str| {
        let model = model.replace(
            "account: Acc, f",
            &format!("account: Acc, requires: {requires}, f"),
        );
        verdicts(&format!("{model}{check}"))[0].clone()
    };
    assert!(with("[Idp]").contains("not decided"));
    assert!(with("[]").contains("met / Op"));
}

// ---- the outputs ---------------------------------------------------------------------------------

/// `compromise` says what `verify` does, the exit code follows the verdict, the bounds name where the reading is
/// generous, and `--smt2` writes the questions of the check with the answers taken.
#[test]
fn every_output_knows_the_scenario() {
    for (check, exit) in [
        ("can(Key, \"delete\", Db).during(LoseIdp)", 0),
        ("can(Sso, \"delete\", Db).during(LoseIdp)", 1),
    ] {
        let model = format!("{SETS}{check}");
        let (verify, compromise) = (run("verify", &model), run("compromise", &model));
        for run in [&verify, &compromise] {
            assert_eq!(run.code, exit, "{}", run.stdout);
            assert!(run
                .stdout
                .contains("; during: what is degraded counts as up"));
        }
        let block = |r: &Run| r.stdout[r.stdout.find("can(").unwrap()..].to_string();
        assert_eq!(block(&verify), block(&compromise));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.infra");
        fs::write(&path, format!("{BASE}{model}\n")).unwrap();
        let (path, out) = (path.display().to_string(), dir.path().join("smt"));
        infracle(&["compromise", &path, "--smt2", &out.display().to_string()]);
        let smt = fs::read_to_string(out.join("can-1.smt2")).unwrap();
        let first = smt
            .lines()
            .find(|l| l.starts_with("; some place or target fails"));
        assert_eq!(first.unwrap().ends_with(": unsat"), exit == 0, "{smt}");
    }
    let plain = run("verify", &format!("{SETS}can(Sso, \"delete\", Db)"));
    assert!(!plain.stdout.contains("during"), "{}", plain.stdout);
}

/// The last step is one that is done as well: a login that is nearer has nothing to log in to.
#[test]
fn a_met_does_not_print_a_login_to_what_is_down() {
    let model = r#"const Corp: Network = { label: "c" }
const Wall: Firewall = { label: "w", allows: [Corp] }
const Sql: Component = { label: "s", type: "rdbms", in: R, attaches: [Corp], guardedBy: [Wall] }
const LoseSql: Scenario = { label: "s", fails: [Sql] }
const Root: PermissionSet = { label: "its login", allow: [delete(Sql)], trusts: [], requires: [] }
const Pass: Component = { label: "p", type: "secret", in: R, unlocks: [Root] }
const Op: PermissionSet = { label: "o", allow: [read(Pass)], trusts: [], requires: [] }
const Near: PermissionSet = { label: "n", allow: [], trusts: [Op], requires: [] }
const Far: PermissionSet = { label: "f", allow: [delete(Sql)], trusts: [Near], requires: [] }
"#;
    let check = "can(Op, \"delete\", Sql).from(Corp)";
    let got = verdicts(&format!("{model}{check}\n{check}.during(LoseSql)"));
    assert_eq!(
        got,
        [
            "can(Op, \"delete\", Sql) from Corp: met / Op reads Pass / Pass unlocks Root / Root deletes Sql",
            "can(Op, \"delete\", Sql) from Corp during LoseSql: met / Op assumes Near / Near assumes Far / Far deletes Sql",
        ]
    );
}

/// Nor is a set that the subject does not come to hold on the way, though the check names it; and a scenario that
/// a `can` names is judged by what that check reads, not by the services.
#[test]
fn no_warning_where_nothing_is_wrong() {
    let nobody = "const Nobody: PermissionSet = { label: \"n\", allow: [], trusts: [] }\n";
    let hold = format!("{SETS}{nobody}can(Start, \"hold\", Nobody).during(LoseIdp)");
    assert_eq!(diagnostics(&hold), [""; 0]);
    let whole = run(
        "check",
        &format!("{SETS}can(Sso, \"delete\", Db).during(LoseIdp)"),
    );
    let vacuous = |s: &str| {
        whole
            .stdout
            .contains(&format!("scenario `{s}` fails nothing"))
    };
    assert!(!vacuous("LoseIdp"), "{}", whole.stdout);
    assert!(vacuous("LoseAz1"), "{}", whole.stdout);
}
