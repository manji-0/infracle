//! The checks that join the permissions with the network (docs/permission-questions.md, Decisions 9 and 10,
//! Implemented (P52e)), through the binary: `resistsCompromise(...).withPermissions()` and
//! `cannot(...).withFootholds(n)`. The verdicts by hand are in `prototype/permissions/language/join.infra`, and the
//! random comparison with every set of holes is `prototype/permissions/language/joined.py`.

mod common;
use common::*;
use std::fs;

/// A server on the internet writes the code of a function, which deletes the database from the inside.
const SHOP: &str = r#"const Internet: Network = { label: "internet" }
const Vpc: Network = { label: "vpc" }
const Open: Firewall = { label: "open", allowsAll: true }
const Shut: Firewall = { label: "shut", allows: [] }
const Data: Role = { label: "data" }
const Web: Component = { label: "web", type: "vm", scope: "global", attaches: [Internet], guardedBy: [Open], runsAs: [Deploy], fulfils: [Data] }
const Fn: Component = { label: "fn", type: "function", scope: "global", attaches: [Vpc], guardedBy: [Shut], runsAs: [Inside], fulfils: [Data] }
const Db: Component = { label: "db", type: "s3", scope: "global", fulfils: [Data] }
const Deploy: PermissionSet = { label: "d", allow: [write(Fn)], trusts: [] }
const Inside: PermissionSet = { label: "i", allow: [delete(Db).from(Vpc)], trusts: [] }
const Nobody: PermissionSet = { label: "n", trusts: [] }
"#;

fn run(command: &str, text: &str) -> Run {
    let (_dir, path) = fixture(&format!("{SHOP}{text}\n"));
    infracle(&[command, &path])
}

/// The checks of the output, each with its lines.
fn checks(run: &Run) -> String {
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    let mut inside = false;
    let lines = run.stdout.lines().filter(|l| {
        let head = l.starts_with("cannot(") || l.starts_with("resistsCompromise(");
        inside = head || inside && l.starts_with("  ");
        inside
    });
    lines.map(|l| format!("{l}\n")).collect()
}

/// The lines of `check` with `code`, without where they are.
fn diagnosed(text: &str, code: &str) -> Vec<String> {
    let run = run("check", text);
    // A model with another error is not asked for its warnings.
    let mut errors = run.stdout.lines().filter(|l| l.contains("error["));
    assert!(
        errors.all(|l| l.contains(&format!("[{code}]"))),
        "{}",
        run.stdout
    );
    let lines = run.stdout.lines();
    lines
        .filter_map(|l| Some(l.split_once(&format!("[{code}]: "))?.1.to_string()))
        .collect()
}

#[test]
fn an_unmet_check_prints_the_holes_what_is_taken_over_without_one_and_each_step() {
    let text = "resistsCompromise(Db, 1).withPermissions()\n\
                cannot(Nobody, \"delete\", Db).from(Internet).withFootholds(1)\n\
                cannot(Deploy, \"delete\", Db).from(Internet).withFootholds(0)";
    let run = run("verify", text);
    assert_eq!(run.code, 1);
    assert_eq!(
        checks(&run),
        "\
resistsCompromise(Db, 1) from Internet with permissions: unmet
  minimal compromise sets (size <= 3): 1
    {Web}
  exploited: Web
  runs the attacker's code without a hole: Fn
  Internet connects to Web, which is exploited
  Web runs as Deploy
  Deploy writes Fn
  Fn runs as Inside
  Inside deletes Db from Vpc (Fn)
cannot(Nobody, \"delete\", Db) from Internet with footholds 1: unmet
  exploited: Web
  runs the attacker's code without a hole: Fn
  Internet connects to Web, which is exploited
  Web runs as Deploy
  Deploy writes Fn
  Fn runs as Inside
  Inside deletes Db from Vpc (Fn)
cannot(Deploy, \"delete\", Db) from Internet with footholds 0: unmet
  exploited: none
  runs the attacker's code without a hole: Fn
  Deploy writes Fn
  Fn runs as Inside
  Inside deletes Db from Vpc (Fn)
"
    );
}

/// Every verdict that `join.infra` derives by hand.
#[test]
fn the_cases_of_the_join_have_the_verdicts_derived_by_hand() {
    let path = repo_root().join("prototype/permissions/language/join.infra");
    let text = fs::read_to_string(&path).unwrap();
    let run = infracle(&["verify", path.to_str().unwrap()]);
    let got = checks(&run);
    let mut asked = 0;
    for (check, verdict) in text.lines().filter_map(|l| l.split_once(" // ")) {
        if !check.starts_with("cannot(") && !check.starts_with("resistsCompromise(") {
            continue;
        }
        let mut printed = check.to_string();
        if check.starts_with("resists") && !check.contains(").from(") {
            printed = printed.replacen(')', ").from(Internet)", 1);
        }
        for (method, word) in [
            (").from(", ") from "),
            (").except(", ") except "),
            (").besides(", ") besides "),
            (").withFootholds(", ") with footholds "),
            (").withPermissions(", ") with permissions"),
        ] {
            printed = printed.replacen(method, word, 1);
        }
        // Each method has left its closing parenthesis behind.
        let (call, methods) = printed.split_once(") ").unwrap_or((&printed, ""));
        let printed = match methods {
            "" => call.to_string(),
            _ => format!("{call}) {}", methods.replace(')', "")),
        };
        assert!(
            got.lines().any(|l| l == format!("{printed}: {verdict}")
                || l.starts_with(&format!("{printed}: {verdict} ("))),
            "{check}: {verdict}"
        );
        asked += 1;
    }
    assert!(asked > 60, "{asked}");
}

#[test]
fn a_check_without_the_method_answers_as_before() {
    let run = run(
        "verify",
        "resistsCompromise(Db, 1)\ncannot(Deploy, \"delete\", Db).from(Internet)",
    );
    assert_eq!(
        checks(&run),
        "resistsCompromise(Db, 1) from Internet: not decided (the target attaches to no network)\n\
         cannot(Deploy, \"delete\", Db) from Internet: met\n"
    );
}

#[test]
fn compromise_lists_the_sets_up_to_its_flag_and_the_exit_code_is_that_of_the_worst_check() {
    let text = "resistsCompromise(Db, 0).withPermissions()";
    let (_dir, path) = fixture(&format!("{SHOP}{text}\n"));
    let run = infracle(&["compromise", "--max-set", "0", &path]);
    assert_eq!(run.code, 0);
    assert!(
        run.stdout.contains(
            "resistsCompromise(Db, 0) from Internet with permissions: met\n  minimal compromise sets (size <= 0): 0\n"
        ),
        "{}",
        run.stdout
    );
    let loose = "const Job: Component = { label: \"j\", type: \"vm\", scope: \"global\", runsAs: [Purge], fulfils: [Data] }\n\
                 const Purge: PermissionSet = { label: \"p\", allow: [delete(Db)], trusts: [] }\n";
    let run = self::run(
        "verify",
        &format!("{loose}{text}\nresistsCompromise(Db, 0).from(Vpc).withPermissions()"),
    );
    assert_eq!(run.code, 0, "{}", run.stdout);
    let run = self::run(
        "verify",
        &format!("{loose}cannot(Nobody, \"delete\", Db).from(Vpc).withFootholds(1)"),
    );
    assert_eq!(run.code, 2);
    assert_eq!(
        checks(&run),
        "cannot(Nobody, \"delete\", Db) from Vpc with footholds 1: not decided (Job attaches to no network)\n"
    );
}

#[test]
fn a_method_that_is_given_twice_or_on_the_wrong_check_or_without_a_whole_number_is_an_error() {
    for (text, code, message) in [
        (
            "cannot(Nobody, \"delete\", Db).withFootholds(1).withFootholds(1)",
            "InvalidClause",
            "`.withFootholds` is given twice",
        ),
        (
            "resistsCompromise(Db, 1).withPermissions().withPermissions()",
            "InvalidClause",
            "`.withPermissions` is given twice",
        ),
        (
            "cannot(Nobody, \"delete\", Db).withFootholds(1.5)",
            "WrongKind",
            "`.withFootholds` takes a whole number of compromised components",
        ),
        (
            "cannot(Nobody, \"delete\", Db).withFootholds(Db)",
            "WrongKind",
            "`.withFootholds` takes a whole number of compromised components",
        ),
        (
            "cannot(Nobody, \"delete\", Db).withPermissions()",
            "UnknownMethod",
            "`cannot` has no method `.withPermissions`. It reads the permissions already; `.withFootholds(n)` lets the attacker take over `n` components as well",
        ),
        (
            "resistsCompromise(Db, 1).withFootholds(1)",
            "UnknownMethod",
            "`resistsCompromise` has no method `.withFootholds`. Its second argument is the number of components; `.withPermissions()` adds what their permissions let the attacker do",
        ),
    ] {
        assert_eq!(diagnosed(text, code), [message], "{text}");
    }
    for text in [
        "cannot(Nobody, \"delete\", Db).withFootholds()",
        "cannot(Nobody, \"delete\", Db).withFootholds(-1)",
        "resistsCompromise(Db, 1).withPermissions(1)",
    ] {
        let run = run("check", text);
        assert_eq!(run.code, 1, "{text}");
        assert!(run.stdout.contains("error["), "{text}");
    }
}

#[test]
fn the_bounds_line_says_what_the_checks_read() {
    let bounds = |command: &str, text: &str| {
        let out = run(command, text).stdout;
        out.lines().next().unwrap().to_string()
    };
    const CREDENTIAL: &str = "no port, egress rule or credential is read";
    const FOOTHOLDS: &str = "; with footholds: connections by routes and firewalls, no port or egress rule is read; every element is up";
    let plain = "resistsCompromise(Db, 1)";
    let joined = "resistsCompromise(Db, 1).withPermissions()";
    let footholds = "cannot(Nobody, \"delete\", Db).withFootholds(1)";
    assert!(bounds("compromise", plain).contains(CREDENTIAL));
    for command in ["compromise", "verify"] {
        let line = bounds(command, joined);
        assert!(!line.contains(CREDENTIAL), "{line}");
        assert!(line.contains("routes and firewalls, and in a check with permissions what they allow; no port or egress rule is read"));
        assert!(!line.ends_with(FOOTHOLDS));
        assert!(bounds(command, footholds).ends_with(FOOTHOLDS));
    }
}

#[test]
fn a_warning_is_true_of_every_check_of_the_model() {
    let footholds = "cannot(Nobody, \"delete\", Db).from(Internet).withFootholds(1)\n";
    let bare = "const Bare: Component = { label: \"b\", type: \"vm\", scope: \"global\", attaches: [Internet], fulfils: [Data] }\n\
                const Odd: Component = { label: \"o\", scope: \"global\", attaches: [Internet], fulfils: [Data] }\n";
    // Only a check that reads the network needs them.
    let plain = "cannot(Nobody, \"delete\", Db)\n";
    assert!(diagnosed(&format!("{bare}{plain}"), "Unguarded").is_empty());
    let found = diagnosed(&format!("{bare}{footholds}"), "Unguarded");
    assert_eq!(
        found,
        ["`Bare` has no `guardedBy`: anyone the routes carry can connect to it"]
    );
    assert_eq!(diagnosed(&format!("{bare}{footholds}"), "Untyped").len(), 1);

    // What a permission opens is met too: the inside of the network is reached only through `Fn`.
    let inner = "const Inner: Component = { label: \"b\", type: \"vm\", scope: \"global\", attaches: [Vpc], fulfils: [Data] }\n";
    assert!(diagnosed(&format!("{inner}resistsCompromise(Web, 1)"), "Unguarded").is_empty());
    assert_eq!(
        diagnosed(
            &format!("{inner}resistsCompromise(Web, 1).withPermissions()"),
            "Unguarded"
        )
        .len(),
        1
    );

    // Out of reach is what a plain check reads, and a store is no doubt of a joined one.
    let lone = "const Lb: Component = { label: \"l\", type: \"alb\", scope: \"global\", forwardsTo: [Data] }\n";
    let old = diagnosed(&format!("{lone}resistsCompromise(Web, 1)"), "Unattached");
    assert!(old.contains(&"`Lb` attaches no network, so nothing connects to it or through it and the compromise checks read it as out of reach; write `attaches`".to_string()));
    let new = diagnosed(
        &format!("{lone}resistsCompromise(Web, 1).withPermissions()"),
        "Unattached",
    );
    assert!(new.contains(&"`Lb` attaches no network, so no check knows who connects to it or through it: one that reads permissions as well is not decided where that matters, and any other counts it as out of reach; write `attaches`".to_string()), "{new:?}");
    assert!(diagnosed("resistsCompromise(Db, 1).withPermissions()", "Unattached").is_empty());

    // The subject of a check connects and sends, whatever its kind.
    let flow = "const Steps: Component = { label: \"f\", type: \"workflow\", scope: \"global\", attaches: [Vpc], fulfils: [Data] }\n\
                const OfSteps: Firewall = { label: \"o\", allows: [Steps] }\n\
                const Jobs: Component = { label: \"j\", type: \"queue\", scope: \"global\", senders: [Steps], deliversTo: [Data], fulfils: [Data] }\n";
    assert_eq!(
        diagnosed(&format!("{flow}{footholds}"), "NeverConnects").len(),
        2
    );
    let subject = "cannot(Steps, \"delete\", Db).from(Internet).withFootholds(1)";
    assert!(diagnosed(&format!("{flow}{subject}"), "NeverConnects").is_empty());
    let alone = |check: &str| diagnosed(&format!("{flow}{check}"), "VacuousSubject").len();
    assert_eq!(alone(subject), 0);
    assert_eq!(alone("cannot(Steps, \"delete\", Db).from(Internet)"), 1);
}

#[test]
fn each_question_of_a_check_has_an_smt_lib_file() {
    let text = "const Job: Component = { label: \"j\", type: \"vm\", scope: \"global\", fulfils: [Data] }\n\
                resistsCompromise(Db, 0).withPermissions()\n\
                cannot(Nobody, \"delete\", Db).from(Internet).withFootholds(1)\n\
                cannot(\"N*\", \"delete\", Db).from(Internet).withFootholds(0)";
    let (dir, path) = fixture(&format!("{SHOP}{text}\n"));
    let out = dir.path().join("smt");
    infracle(&["compromise", &path, "--smt2", out.to_str().unwrap()]);
    let read =
        |name: &str| fs::read_to_string(out.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert!(read("resists-1.smt2").contains("; the goal with at most 0 holes: unsat"));
    assert!(read("resists-1-unattached.smt2").contains("; the goal with at most 0 holes: unsat"));
    assert!(read("cannot-1.smt2").contains("; the goal with at most 1 holes: sat"));
    assert!(read("cannot-1.smt2").contains("a hole in Web"));
    assert!(read("cannot-2-Nobody.smt2").contains("; the goal with at most 0 holes: unsat"));
    assert!(!out.join("cannot-1-unattached.smt2").exists());
}

/// Import, an intent with both forms, `verify`, `drift`: a model that asks with footholds alone is compared on its
/// firewalls too.
#[test]
fn an_import_answers_both_forms_and_drift_compares_the_network_and_the_permissions() {
    let state = repo_root().join("prototype/terraform/qsecure.tfstate.json");
    let state = state.to_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let generated = dir.path().join("generated.infra");
    let text = infracle(&["import", "terraform", state]).stdout;
    let path = dir.path().join("intent.infra");
    let path = path.to_str().unwrap();
    let intent = |checks: &str| {
        let head = "extends \"./generated.infra\"\n\
                    const Stranger: PermissionSet = { label: \"s\", allow: [], trusts: [] }\n";
        fs::write(path, format!("{head}{checks}\n")).unwrap();
    };
    fs::write(&generated, &text).unwrap();
    let footholds =
        "cannot(\"IamRoleApp\", \"delete\", SqsQueueAudit).from(Internet).withFootholds(1)";
    intent(&format!(
        "resistsCompromise(SqsQueueResults, 2).withPermissions()\n\
         cannot(Stranger, \"delete\", SqsQueueAudit).from(Internet).withFootholds(1)\n{footholds}"
    ));
    let got = checks(&infracle(&["verify", path]));
    assert!(got
        .contains("resistsCompromise(SqsQueueResults, 2) from Internet with permissions: unmet\n"));
    assert!(got.contains("    {InstanceAppA, LambdaFunctionWorker}\n"));
    // The function reads a queue. Whether others call it as well is not in the state.
    assert!(got.contains(
        "cannot(Stranger, \"delete\", SqsQueueAudit) from Internet with footholds 1: not decided (LambdaFunctionReporter may have callers that the model does not name)\n"
    ));
    // The role may write the queue that the function reads.
    assert!(
        got.contains(
            "  exploited: LambdaFunctionWorker\n  IamRoleApp writes SqsQueueJobs\n  SqsQueueJobs delivers to LambdaFunctionWorker, which is exploited\n"
        ),
        "{got}"
    );
    let same = infracle(&["drift", path, state]);
    assert_eq!(same.code, 0, "{}", same.stdout);
    // Said by hand: nobody else calls the functions of the account. What the queue brings still gets there.
    // The role `ci` may send, and the state does not show who takes it: that is settled channel by channel.
    let settled: String = [
        "SnsTopicOrders",
        "SqsQueueAudit",
        "SqsQueueJobs",
        "SqsQueuePartnerIn",
        "SqsQueueResults",
    ]
    .iter()
    .map(|c| format!("override {c} {{ sendersUnread: false }}\n"))
    .collect();
    let stranger = "cannot(Stranger, \"delete\", SqsQueueAudit) from Internet with footholds 1: ";
    let claim = "override AwsAccount111122223333 { noUnseenCallers: true }\n\
                 cannot(Stranger, \"delete\", SqsQueueAudit).from(Internet).withFootholds(1)\n";
    intent(claim);
    let got = checks(&infracle(&["verify", path]));
    assert!(
        got.contains(&format!("{stranger}not decided (the senders of ")),
        "{got}"
    );
    intent(&format!(
        "{settled}override AwsAccount111122223333 {{ noUnseenCallers: true }}\n\
         cannot(Stranger, \"delete\", SqsQueueAudit).from(Internet).withFootholds(1)\n\
         resistsCompromise(LambdaFunctionReporter, 2).withPermissions()"
    ));
    let got = checks(&infracle(&["verify", path]));
    assert!(got.contains(
        "cannot(Stranger, \"delete\", SqsQueueAudit) from Internet with footholds 1: met\n"
    ));
    assert!(
        got.contains(
            "resistsCompromise(LambdaFunctionReporter, 2) from Internet with permissions: unmet\n"
        ),
        "{got}"
    );
    let same = infracle(&["drift", path, state]);
    assert_eq!(same.code, 0, "{}", same.stdout);

    let other = text.replace(
        "guardedBy: [SecurityGroupWorker]",
        "guardedBy: [SecurityGroupReports]",
    );
    assert_ne!(other, text);
    fs::write(&generated, other).unwrap();
    intent("cannot(\"IamRoleApp\", \"delete\", SqsQueueAudit)");
    assert_eq!(infracle(&["drift", path, state]).code, 0);
    intent(footholds);
    let drift = infracle(&["drift", path, state]);
    assert_eq!(drift.code, 1);
    assert!(
        drift.stdout.contains("`LambdaFunctionWorker` differs"),
        "{}",
        drift.stdout
    );
    // The permissions are compared for a `resistsCompromise` that reads them.
    let other = text.replace("allow: [write(SnsTopicOrders)]", "allow: []");
    assert_ne!(other, text);
    fs::write(&generated, other).unwrap();
    intent("resistsCompromise(SqsQueueResults, 0)");
    assert_eq!(infracle(&["drift", path, state]).code, 0);
    intent("resistsCompromise(SqsQueueResults, 0).withPermissions()");
    let drift = infracle(&["drift", path, state]);
    assert!(
        drift.stdout.contains("`IamRoleBatch` differs"),
        "{}",
        drift.stdout
    );
}

/// A plain `resistsCompromise` beside compute that runs as a set says that it reads none, unless the same question is
/// asked with permissions.
#[test]
fn a_plain_check_says_that_it_reads_no_permissions_where_compute_has_some() {
    let model = "const Region1: Region = { label: \"r\" }\n\
                 const Internet: Network = { label: \"i\" }\n\
                 const Vpc: Network = { label: \"v\" }\n\
                 const Shut: Firewall = { label: \"s\", allows: [] }\n\
                 const Data: Role = { label: \"d\", needs: 1 }\n\
                 const Db: Component = { label: \"db\", type: \"rdbms\", in: Region1, fulfils: [Data], attaches: [Vpc], guardedBy: [Shut] }\n\
                 const Purge: PermissionSet = { label: \"p\", allow: [delete(Db)], trusts: [] }\n";
    let web = |fields: &str| {
        format!("{model}const Web: Component = {{ label: \"w\", type: \"vm\", in: Region1, fulfils: [Data], attaches: [Internet], guardedBy: [Shut]{fields} }}\n")
    };
    let told = |fields: &str, checks: &str| {
        let (_dir, path) = fixture(&format!("{}{checks}\n", web(fields)));
        let run = infracle(&["verify", &path]);
        assert!(!run.stdout.contains("error["), "{}", run.stdout);
        run.stdout.matches("warning[PermissionsNotRead]").count()
    };
    let runs = ", runsAs: [Purge]";
    assert_eq!(told(runs, "resistsCompromise(Db, 1)"), 1);
    assert_eq!(told("", "resistsCompromise(Db, 1)"), 0);
    // What cannot be taken over uses no set for the attacker.
    let never = ", runsAs: [Purge], compromisable: false";
    assert_eq!(told(never, "resistsCompromise(Db, 1)"), 0);
    let joined = "resistsCompromise(Db, 1)\nresistsCompromise(Db, 1).withPermissions()";
    assert_eq!(told(runs, joined), 0);
    let more = "resistsCompromise(Db, 1)\nresistsCompromise(Db, 2).withPermissions()";
    assert_eq!(told(runs, more), 0);
    // Fewer holes, another origin or another target answer another question.
    for other in ["(Db, 0)", "(Db, 1).from(Vpc)", "(Web, 1)"] {
        let checks =
            format!("resistsCompromise(Db, 1)\nresistsCompromise{other}.withPermissions()");
        assert_eq!(told(runs, &checks), 1, "{other}");
    }
}

/// A place that the model does not name is one from which nobody without `.from` is kept, and one where compute can be
/// started.
#[test]
fn a_request_can_come_from_a_place_that_no_network_of_the_model_is() {
    let model = "const Lan: Network = { label: \"l\" }\n\
                 const Abroad: PermissionSet = { label: \"a\", allow: [delete(Db).notFrom(Internet, Vpc, Lan)], trusts: [] }\n\
                 const Starter: PermissionSet = { label: \"s\", allow: [pass(Abroad)], trusts: [] }\n";
    let text = "cannot(Abroad, \"delete\", Db).withFootholds(0)\n\
                cannot(Abroad, \"delete\", Db).from(Internet).withFootholds(0)\n\
                cannot(Starter, \"delete\", Db).from(Internet).withFootholds(0)";
    assert_eq!(
        checks(&run("verify", &format!("{model}{text}"))),
        "cannot(Abroad, \"delete\", Db) with footholds 0: unmet\n  exploited: none\n  Abroad deletes Db from elsewhere\n\
         cannot(Abroad, \"delete\", Db) from Internet with footholds 0: met\n\
         cannot(Starter, \"delete\", Db) from Internet with footholds 0: unmet\n  exploited: none\n  Starter passes Abroad\n  Abroad deletes Db from elsewhere (compute that is started)\n"
    );
}

/// What a set grants itself holds in its own account, where every set and store is in one.
#[test]
fn a_grant_gives_what_is_in_the_account_of_the_set() {
    let text = r#"const Internet: Network = { label: "i" }
const Open: Firewall = { label: "o", allowsAll: true }
const Home: Account = { label: "home" }
const Away: Account = { label: "away" }
const Near: Component = { label: "n", type: "s3", scope: "global", account: Away }
const Far: Component = { label: "f", type: "s3", scope: "global", account: Home }
const Web: Component = { label: "w", type: "vm", scope: "global", attaches: [Internet], guardedBy: [Open], runsAs: [Self], account: Away }
const Self: PermissionSet = { label: "s", allow: [grant(Self)], trusts: [], account: Away }
resistsCompromise(Near, 1).withPermissions()
resistsCompromise(Far, 1).withPermissions()
"#;
    let (_dir, path) = fixture(text);
    let got = checks(&infracle(&["verify", &path]));
    assert!(
        got.contains("resistsCompromise(Near, 1) from Internet with permissions: unmet\n"),
        "{got}"
    );
    assert!(got.contains("  Self grants Self\n"), "{got}");
    assert!(
        got.contains("resistsCompromise(Far, 1) from Internet with permissions: met\n"),
        "{got}"
    );
}
