//! The check `can` of docs/permission-questions.md (Decisions 1 to 4), through the binary. The random
//! comparison with every settling of the unknown is `prototype/permissions/language/oracle.py --can`, and the
//! one with the rules of the providers `sound.py`.

mod common;
use common::*;
use std::fs;

const BASE: &str = r#"const Internet: Network = { label: "internet" }
const Corp: Network = { label: "corp" }
const Desk: Network = { label: "desk", partOf: Corp }
const Home: Account = { label: "home" }
const Away: Account = { label: "away" }
const Db: Component = { label: "db", type: "s3", scope: "global" }
const Log: Component = { label: "log", type: "s3", scope: "global" }
"#;

/// The output of `command` on a model whose `override`s stand in a variant of the rest.
fn run(command: &str, text: &str) -> Run {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| {
        let path = dir.path().join(name);
        fs::write(&path, text).unwrap();
        path.display().to_string()
    };
    let is_override = |l: &&str| l.starts_with("override ");
    let is_check = |l: &&str| l.starts_with("can(") || l.starts_with("cannot(");
    let (over, rest): (Vec<&str>, Vec<&str>) = text.lines().partition(is_override);
    if over.is_empty() {
        return infracle(&[command, &write("model.infra", text)]);
    }
    let (checks, rest): (Vec<&str>, Vec<&str>) = rest.into_iter().partition(is_check);
    write("base.infra", &(rest.join("\n") + "\n"));
    let lines = [&["extends \"./base.infra\""][..], &over, &checks].concat();
    infracle(&[command, &write("model.infra", &(lines.join("\n") + "\n"))])
}

/// Each `can` and `cannot` of the output with its lines, joined by ` / `.
fn verdicts(run: &Run) -> Vec<String> {
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    let mut out: Vec<String> = Vec::new();
    let mut inside = false;
    for line in run.stdout.lines() {
        if line.starts_with("can(") || line.starts_with("cannot(") {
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

fn verdict(text: &str) -> String {
    let all = verdicts(&run("verify", &format!("{BASE}{text}\n")));
    assert_eq!(all.len(), 1, "{all:?}");
    all.into_iter().next().unwrap()
}

/// The errors and warnings of `check` about the text after [`BASE`], as `code: message`.
fn diagnostics(text: &str) -> Vec<String> {
    let run = run("check", &format!("{BASE}{text}\n"));
    let of = |l: &str| {
        let at = l.find("error[").or_else(|| l.find("warning["))?;
        let (code, message) = l[at..].split_once("]: ")?;
        Some(format!("{}: {message}", code.split_once('[')?.1))
    };
    let all = run.stdout.lines().filter_map(of);
    all.filter(|l| !l.starts_with("UnreferencedNetwork"))
        .filter(|l| !l.starts_with("OrphanComponent"))
        .collect()
}

/// Every verdict that `core.infra` derives by hand, but for the forms of later stages.
#[test]
fn the_core_cases_have_the_verdicts_derived_by_hand() {
    let path = repo_root().join("prototype/permissions/language/core.infra");
    let text = fs::read_to_string(path).unwrap();
    let later = [".withFootholds(", ".withPermissions("];
    let mut model = String::new();
    let mut want = Vec::new();
    for line in text.lines() {
        match line.split_once(" // ") {
            Some((_, _)) if later.iter().any(|x| line.contains(x)) => {}
            Some((check, verdict)) if line.starts_with("can(") => {
                want.push(format!("{check}: {}", verdict.split(':').next().unwrap()));
                model += &format!("{check}\n");
            }
            _ if line.starts_with("cannot(") || line.starts_with("resists") => {}
            _ => model += &format!("{line}\n"),
        }
    }
    let printed = |check: &str| {
        let (check, verdict) = check.split_once("): ").unwrap();
        let (call, methods) = check.split_once(").").unwrap();
        let methods = methods.replace(").", " ").replace('(', " ");
        format!("{call}) {methods}: {verdict}")
    };
    let got: Vec<String> = verdicts(&run("verify", &model))
        .iter()
        .map(|v| v.split(" / ").next().unwrap().to_string())
        .collect();
    assert!(want.len() > 40, "{}", want.len());
    // The letter of Decision 5, which the next two commits depart from: the target need not be up, and a set
    // without `requires` needs nothing.
    let to_come = [
        "OpStop, \"read\"",
        "OpStop, \"write\"",
        "NetDb).from(Corp).during(LoseNetDb)",
        "GenOp",
        "GenBox",
        "OpGenIdp",
    ];
    for (want, got) in want.iter().zip(&got) {
        if to_come.iter().any(|x| want.contains(x)) {
            continue;
        }
        let want = match want.contains(").") {
            true => printed(want),
            false => want.clone(),
        };
        assert_eq!(*got, want);
    }
    assert_eq!(got.len(), want.len());
}

// ---- what is printed ------------------------------------------------------------------------------

#[test]
fn a_met_prints_the_way() {
    let sets = r#"const Glass: PermissionSet = { label: "g", allow: [delete(Db), read(Db, Log)], trusts: [Op] }
const Op: PermissionSet = { label: "o", trusts: [] }
const Box: Component = { label: "b", type: "vm", scope: "global", runsAs: [Op] }
"#;
    let all = verdicts(&run(
        "verify",
        &format!("{BASE}{sets}can(Op, \"delete\", Db)\ncan(Box, \"hold\", Glass)\ncan(Op, \"hold\", Op)\ncan(Glass, \"read\", \"??*\")\n"),
    ));
    assert_eq!(
        all[..3],
        [
            "can(Op, \"delete\", Db): met / Op assumes Glass / Glass deletes Db",
            "can(Box, \"hold\", Glass): met / Box runs as Op / Op assumes Glass",
            "can(Op, \"hold\", Op): met / held from the start",
        ]
    );
    // `Box` is a target too, and nobody may read it.
    assert_eq!(
        all[3],
        "can(Glass, \"read\", \"??*\"): unmet / Glass does not read Box"
    );
}

#[test]
fn a_way_that_differs_by_place_is_printed_for_each() {
    let text = r#"const Near: PermissionSet = { label: "n", allow: [read(Db)], trusts: [Op] }
const Op: PermissionSet = { label: "o", allow: [read(Db).from(Corp)], trusts: [] }
can(Op, "read", Db)"#;
    assert_eq!(
        verdict(text),
        "can(Op, \"read\", Db): met / from Internet, elsewhere: / Op assumes Near / Near reads Db / from Corp: / Op reads Db"
    );
}

#[test]
fn an_unmet_says_from_where_on_what_and_that_an_attacker_gets_there() {
    let sets = r#"const Op: PermissionSet = { label: "o", allow: [read(Db).from(Desk), read(Log)], trusts: [] }
const Wide: PermissionSet = { label: "w", allow: [grant(Wide), read(Log)], trusts: [] }
"#;
    let ask = |check: &str| verdict(&format!("{sets}{check}"));
    assert_eq!(
        ask("can(Op, \"read\", \"*\").from(Corp)"),
        "can(Op, \"read\", \"*\") from Corp: unmet / Op does not read Db from Corp itself"
    );
    assert_eq!(
        ask("can(Op, \"read\", \"*\")"),
        "can(Op, \"read\", \"*\"): unmet / Op does not read Db from Internet, Corp itself, elsewhere"
    );
    assert_eq!(
        ask("can(Wide, \"read\", \"*\")"),
        "can(Wide, \"read\", \"*\"): unmet / Wide does not read Db / an attacker reaches it, as `cannot` reads the model: / Wide grants Wide / Wide reads Db"
    );
}

/// None of what a verdict rests on can be left out, and nothing that decides nothing is named.
#[test]
fn a_not_decided_names_what_it_rests_on() {
    let text = r#"const Op: PermissionSet = { label: "o", allow: [read(Db).uncertain(), read(Log), write(Db).uncertain()], deny: [any("*").uncertain()], trusts: [] }
const Org: Guardrail = { label: "g", deny: [delete("*").uncertain()], bounds: ["*"] }
can(Op, "read", Db)"#;
    assert_eq!(
        verdict(text),
        "can(Op, \"read\", Db): not decided / rests on Op.allow: read(Db) / rests on Op.deny: any(\"*\")"
    );
    // One of two ways is enough, and only that one is named.
    let two = r#"const Op: PermissionSet = { label: "o", allow: [read(Db).uncertain(), read("D*").uncertain()], trusts: [] }
can(Op, "read", Db)"#;
    assert_eq!(verdict(two).matches("rests on").count(), 1);
}

#[test]
fn exit_codes_and_bounds() {
    let op = "const Op: PermissionSet = { label: \"o\", allow: [read(Db), write(Db).uncertain()], trusts: [] }\n";
    for (checks, code) in [
        ("can(Op, \"read\", Db)", 0),
        ("can(Op, \"read\", Db)\ncan(Op, \"write\", Db)", 2),
        ("can(Op, \"write\", Db)\ncan(Op, \"delete\", Db)", 1),
        ("can(Op, \"write\", Db)\ncannot(Op, \"read\", Db)", 1),
    ] {
        for command in ["verify", "compromise"] {
            let run = run(command, &format!("{BASE}{op}{checks}\n"));
            assert_eq!(run.code, code, "{command} {checks}: {}", run.stdout);
            let bounds = run.stdout.lines().next().unwrap();
            let says = "; can: by the rights the model writes, not that the call succeeds";
            assert!(bounds.contains(says), "{bounds}");
        }
    }
    // A model without a `can` prints what it did.
    let plain = run("verify", &format!("{BASE}{op}cannot(Op, \"delete\", Db)\n"));
    assert!(!plain.stdout.contains("; can:"), "{}", plain.stdout);
}

#[test]
fn smt2_writes_each_question_with_its_answer() {
    let text = r#"const Op: PermissionSet = { label: "o", allow: [read(Db).from(Corp), write(Db).uncertain()], trusts: [] }
can(Op, "read", Db).from(Corp)
can(Op, "read", Db)
can(Op, "write", Db)
"#;
    let (_dir, path) = fixture(&format!("{BASE}{text}"));
    let out = tempfile::tempdir().unwrap();
    let dir = out.path().join("smt");
    infracle(&["compromise", &path, "--smt2", &dir.display().to_string()]);
    let read = |i: usize| fs::read_to_string(dir.join(format!("can-{i}.smt2"))).unwrap();
    let fails = "; some place or target fails, for some settling of what is not known: ";
    let works = "; every place and target works, with every doubt in the subject's favour: ";
    for (i, fail, work) in [
        (1, "unsat", None),
        (2, "sat", Some("unsat")),
        (3, "sat", Some("sat")),
    ] {
        let text = read(i);
        assert!(text.contains(&format!("{fails}{fail}\n")), "{i}: {text}");
        match work {
            Some(work) => assert!(text.contains(&format!("{works}{work}\n")), "{i}: {text}"),
            None => assert!(!text.contains(works), "{i}: {text}"),
        }
    }
    let third = read(3);
    assert!(
        third.contains("(declare-const x2 Bool) ; Op.allow: write(Db)\n"),
        "{third}"
    );
}

// ---- how it is written ----------------------------------------------------------------------------

#[test]
fn each_form_written_wrongly_is_one_error() {
    let op = "const Op: PermissionSet = { label: \"o\", allow: [read(\"*\")], trusts: [] }\n";
    for (check, want) in [
        ("can(Op, \"any\", Db)", "InvalidClause: `can` asks about one deed, and \"any\""),
        ("can(Op, \"grant\", Db)", "InvalidClause: `can` asks about \"read\", \"write\", \"delete\" or \"hold\", not \"grant\""),
        ("can(\"O*\", \"read\", Db)", "InvalidClause: `can` has one subject, a permission set or a component, and \"O*\" is a pattern"),
        ("can(Op, read, Db)", "InvalidClause: `can` takes the deed in quotes"),
        ("can(Op, both(read(Db), write(Db)))", "InvalidClause: `can` asks about one deed; write one check for each"),
        ("can(Op, read(Db))", "InvalidClause: `can` asks about one deed; write one check for each"),
        ("can(Op, \"read\")", "BadArity: `can` takes 3 argument(s), found 2"),
        ("can(Op, \"read\", Db).from()", "BadArity: `from` takes 1 argument(s), found 0"),
        ("can(Op, \"read\", Db).from(Db)", "WrongKind: `Db` is a component, expected a network"),
        ("can(Op, \"read\", Db).from(Corp).from(Desk)", "InvalidClause: `.from` is given twice"),
        ("can(Op, \"hold\", Db)", "WrongKind: `Db` is a component, expected a permission set"),
        ("can(Op, \"read\", Op)", "WrongKind: `Op` is a permission set, expected a component or a role"),
        ("can(Db, \"read\", Nowhere)", "UnknownReference: `Nowhere` is not declared"),
        ("can(Op, \"read\", Db).during(Db)", "WrongKind: `Db` is a component, expected a scenario"),
        ("can(Op, \"read\", Db).except(Op)", "UnknownMethod: `can` has no method `.except`. It takes `.from(N)` and `.during(S)`, and has one subject"),
        ("can(Op, \"hold\", \"*\").besides(Op)", "UnknownMethod: `can` has no method `.besides`. It takes `.from(N)` and `.during(S)`"),
        ("can(Op, \"read\", Db).withFootholds(1)", "UnknownMethod: `can` has no method `.withFootholds`. It takes `.from(N)` and `.during(S)`"),
    ] {
        let got = diagnostics(&format!("{op}{check}"));
        assert!(got.len() == 1 && got[0].starts_with(want), "{check}: {got:?}");
    }
    let one = format!("{op}can(Op, \"read\", Db).from(Corp)\ncan(Db, \"hold\", \"*\")");
    assert_eq!(diagnostics(&one), Vec::<String>::new());
}

#[test]
fn a_target_that_names_nothing_is_a_warning_and_not_decided() {
    let op = "const Op: PermissionSet = { label: \"o\", trusts: [] }\n";
    for (check, kind) in [
        ("can(Op, \"read\", \"Zz*\")", "component"),
        ("can(Op, \"hold\", \"Zz*\")", "permission set"),
    ] {
        let text = format!("{op}{check}");
        let want = format!("UnmatchedPattern: pattern \"Zz*\" matches no {kind}");
        assert_eq!(diagnostics(&text), [want]);
        let got = verdict(&text);
        assert_eq!(
            got,
            format!("{check}: not decided / rests on a target: the check names none")
        );
    }
}

#[test]
fn a_store_that_a_can_names_is_no_orphan() {
    let op = "const Op: PermissionSet = { label: \"o\", trusts: [] }\n";
    let orphans = |check: &str| {
        let run = run("check", &format!("{BASE}{op}{check}\n"));
        run.stdout.matches("[OrphanComponent]").count()
    };
    assert_eq!(orphans("can(Op, \"read\", Db)"), 1);
    assert_eq!(orphans("can(Op, \"read\", \"*\")"), 2);
}

// ---- accounts ---------------------------------------------------------------------------------------

/// The bucket of a state that does not show its account, and a set of another account whose own document
/// allows the read. The owner has to let it in too, whoever says in which account the bucket is.
#[test]
fn an_account_that_the_user_gives_does_not_say_that_the_owner_lets_others_in() {
    let bucket = "const Lost: Component = { label: \"b\", type: \"s3\", scope: \"global\", marked: true, terraform: \"aws_s3_bucket.b\" }\n";
    let op = |account: &str| {
        format!("const Op: PermissionSet = {{ label: \"o\", allow: [read(Lost)], trusts: [], account: {account} }}\n")
    };
    let ask = "can(Op, \"read\", Lost)";
    let nobody = verdict(&format!("{bucket}{}{ask}", op("Home")));
    assert_eq!(
        nobody,
        format!("{ask}: not decided / rests on the account of Lost, which the model does not give")
    );
    let given = "override Lost { account: Home }\n";
    let replaced = format!(
        "override {}",
        bucket.replace("marked", "account: Home, marked")
    );
    for given in [given, replaced.as_str()] {
        let mine = verdict(&format!("{bucket}{}{given}{ask}", op("Home")));
        assert_eq!(mine, format!("{ask}: met / Op reads Lost"), "{given}");
        let other = verdict(&format!("{bucket}{}{given}{ask}", op("Away")));
        assert_eq!(
            other,
            format!("{ask}: not decided / rests on whether the owner of Lost lets in a set of another account"),
            "{given}"
        );
    }
    // What the state shows is no doubt, and neither is what somebody wrote.
    let shown = bucket.replace("marked", "account: Home, marked");
    let shown = verdict(&format!("{shown}{}{ask}", op("Away")));
    assert_eq!(shown, format!("{ask}: met / Op reads Lost"));
}

/// The trust of another account opens the way to an `assume` of a pattern, and to no other statement
/// (docs/grant-scope.md, Scope): `any("*")` stays in the account of its set.
#[test]
fn a_pattern_reaches_a_set_that_trusts_it_by_assume_alone() {
    let model = |allow: &str| {
        format!(
            r#"const Op: PermissionSet = {{ label: "o", allow: [{allow}], trusts: [], account: Away }}
const Glass: PermissionSet = {{ label: "g", allow: [read(Db)], trusts: [Op], account: Home }}
can(Op, "hold", Glass)"#
        )
    };
    assert!(verdict(&model("assume(\"*\")")).contains(": met"));
    assert!(verdict(&model("any(\"*\")")).contains(": unmet"));
}

/// A trust in an account, under a condition that is not read.
#[test]
fn an_assumed_trust_of_an_account_is_not_proven() {
    let model = |trust: &str| {
        format!(
            r#"const Op: PermissionSet = {{ label: "o", allow: [assume(Glass)], trusts: [], account: Home }}
const Glass: PermissionSet = {{ label: "g", allow: [read(Db)], trusts: [{trust}], account: Home }}
can(Op, "read", Db)"#
        )
    };
    let ask = "can(Op, \"read\", Db)";
    let met = format!("{ask}: met / Op assumes Glass / Glass reads Db");
    assert_eq!(verdict(&model("Home")), met);
    let open = format!("{ask}: not decided / rests on Glass.trusts: Home");
    assert_eq!(verdict(&model("uncertain(Home)")), open);
}

/// A `Policy` without an account lives in that of its set, so its patterns stop there (docs/grant-scope.md, Scope).
#[test]
fn the_pattern_of_a_policy_stops_at_the_account_of_its_set() {
    let model = |account: &str| {
        format!(
            r#"const Pol: Policy = {{ label: "p", deny: [any("*")] }}
const There: Component = {{ label: "t", type: "s3", scope: "global", account: {account} }}
const Op: PermissionSet = {{ label: "o", allow: [read(There)], trusts: [], account: Home, policies: [Pol] }}
can(Op, "read", There)"#
        )
    };
    assert!(verdict(&model("Away")).contains(": met"));
    assert!(verdict(&model("Home")).contains(": unmet"));
}

// ---- the route of a login ---------------------------------------------------------------------------

const LOGIN: &str = r#"const Secret: Component = { label: "s", type: "secret", scope: "global", unlocks: [Login] }
const Op: PermissionSet = { label: "o", allow: [read(Secret)], trusts: [] }
const Login: PermissionSet = { label: "l", allow: [read(Orders)], trusts: [] }
"#;

/// What an attacker may do through a hole in what the import reads, an operator is not promised.
#[test]
fn a_login_needs_a_route_that_somebody_wrote() {
    let model = |hub: &str, inner: &str, firewall: &str| {
        format!(
            r#"{LOGIN}const Hub: Network = {{ label: "hub"{hub}, routes: {{ Inner: Gate2 }} }}
const Inner: Network = {{ label: "inner"{inner} }}
const Gate: Component = {{ label: "g", type: "router", scope: "global", attaches: [Hub] }}
const Gate2: Component = {{ label: "h", type: "router", scope: "global", attaches: [Inner] }}
const Office: Network = {{ label: "office", routes: {{ default: Gate }} }}
const Fw: Firewall = {{ label: "f", allows: [Office]{firewall} }}
const Orders: Component = {{ label: "d", type: "rdbms", scope: "global", attaches: [Inner], guardedBy: [Fw] }}
can(Op, "read", Orders).from(Office)"#
        )
    };
    let imported = ", terraform: \"x.y\"";
    let met = "can(Op, \"read\", Orders) from Office: met / Op reads Secret / Secret unlocks Login / Login reads Orders";
    let open = "can(Op, \"read\", Orders) from Office: not decided / rests on the route to Orders from Office, which the model does not prove";
    assert_eq!(verdict(&model("", "", "")), met);
    assert_eq!(verdict(&model("", "", imported)), open);
    assert_eq!(verdict(&model("", imported, "")), open);
    // Nor is one that the packet only passes.
    assert_eq!(verdict(&model(imported, "", "")), open);
    // Nor is a hop, whether it is a component or a link.
    for by in [", marked: true, terraform: \"x.y\"", ", marked: true"] {
        let hop = "label: \"h\"";
        let hop = model("", "", "").replace(hop, &format!("{hop}{by}"));
        assert_eq!(verdict(&hop), open);
    }
    let gate = "const Gate2: Component = { label: \"h\", type: \"router\", scope: \"global\", attaches: [Inner] }";
    let link = model("", "", "").replace(
        gate,
        "const Gate2: Link = { label: \"h\", type: \"vpn\", between: [Hub, Inner] }",
    );
    assert_eq!(verdict(&link), met);
    let link = link.replace("type: \"vpn\"", "type: \"vpn\", terraform: \"x.y\"");
    assert_eq!(verdict(&link), open);
    // Of two hops that may carry it, each has to be one that somebody wrote.
    let both = |address: &str| {
        let more = format!("\nconst Gate3: Component = {{ label: \"i\", type: \"router\", scope: \"global\", attaches: [Hub, Inner]{address} }}");
        model("", "", "").replace("Inner: Gate2 }", "Inner: [Gate2, Gate3] }") + &more
    };
    assert_eq!(verdict(&both("")), met);
    assert_eq!(verdict(&both(", marked: true")), open);
    // A network of the state beside the way is no matter.
    let beside = model(", partOf: Outer", ", partOf: Outer", "")
        + "\nconst Outer: Network = { label: \"o\" }\nconst Beside: Network = { label: \"b\", partOf: Outer, terraform: \"x.z\" }";
    assert_eq!(verdict(&beside), met);
    // Nor one that the target's is a part of, which the packet does not even pass.
    let vpc = format!("const Vpc: Network = {{ label: \"v\"{imported} }}\n");
    let part = model("", ", partOf: Vpc", "");
    assert_eq!(verdict(&format!("{vpc}{part}")), open);
    let hand = vpc.replace(imported, "");
    assert_eq!(verdict(&format!("{hand}{part}")), met);
}

/// No condition tells the places apart, and the route does: the first place alone would say `met`.
#[test]
fn a_login_has_to_get_there_from_every_place() {
    let orders = "const Orders: Component = { label: \"d\", type: \"rdbms\", scope: \"global\", attaches: [Internet], guardedBy: [Fw] }\nconst Fw: Firewall = { label: \"f\", allows: [Internet] }\n";
    let ask = "can(Op, \"read\", Orders)";
    assert_eq!(
        verdict(&format!("{LOGIN}{orders}{ask}")),
        format!("{ask}: not decided / rests on the route to Orders from Corp, elsewhere, which the model does not prove")
    );
    let there = verdict(&format!("{LOGIN}{orders}{ask}.from(Internet)"));
    assert!(there.contains(": met"), "{there}");
    // A database that no firewall is written for is not known to be open.
    let bare = orders.replace(", guardedBy: [Fw]", "");
    let there = verdict(&format!("{LOGIN}{bare}{ask}.from(Internet)"));
    assert!(there.contains(": not decided"), "{there}");
}

/// Behind a NAT the target sees the NAT, and the firewall has to admit that.
#[test]
fn a_login_through_a_nat_has_to_be_admitted_as_the_nat() {
    let model = |allows: &str| {
        format!(
            r#"{LOGIN}const Out: Component = {{ label: "n", type: "nat", scope: "global", attaches: [Edge] }}
const Outer: Network = {{ label: "outer" }}
const Edge: Network = {{ label: "edge", partOf: Outer }}
const Far: Network = {{ label: "far", partOf: Outer }}
const Office: Network = {{ label: "office", routes: {{ default: Out }} }}
const Fw: Firewall = {{ label: "f", allows: [{allows}] }}
const Orders: Component = {{ label: "d", type: "rdbms", scope: "global", attaches: [Far], guardedBy: [Fw] }}
can(Op, "read", Orders).from(Office)"#
        )
    };
    assert!(verdict(&model("Out")).contains(": met"));
    let by_network = verdict(&model("Office"));
    assert!(by_network.contains(": not decided"), "{by_network}");
}

// ---- no denial is missing (Decision 12) -------------------------------------------------------------

const UNSEEN: &str = r#"const Org: Account = { label: "org" }
const Prod: Account = { label: "prod", partOf: Org }
const Lab: Account = { label: "lab" }
const Op: PermissionSet = { label: "o", allow: [read(Db), write(Log)], trusts: [], account: Prod }
const ProdScp: Guardrail = { label: "scp", deny: [any("*").uncertain()], bounds: [Prod], unseenIn: [Prod], marked: true }
"#;

#[test]
fn a_claim_of_an_account_settles_what_the_import_says_is_unseen_there() {
    let ask = "can(Op, \"read\", Db)";
    let open = verdict(&format!("{UNSEEN}{ask}"));
    assert_eq!(
        open,
        format!("{ask}: not decided / rests on ProdScp.deny: any(\"*\")")
    );
    // Of the account, or of one above it. The verdict says whose word it takes.
    for by in ["Prod", "Org"] {
        let met = verdict(&format!(
            "{UNSEEN}override {by} {{ noUnseenDenials: true }}\n{ask}"
        ));
        assert_eq!(met, format!("{ask}: met / Op reads Db / takes ProdScp as denying nothing, as `noUnseenDenials` of {by} says"));
    }
    let other = verdict(&format!(
        "{UNSEEN}override Lab {{ noUnseenDenials: true }}\n{ask}"
    ));
    assert_eq!(other, open);
}

#[test]
fn a_claim_leaves_every_other_guardrail_as_it_is() {
    let claim = "override Prod { noUnseenDenials: true }\n";
    let ask = "can(Op, \"read\", Db)";
    // By the field, and not by a name or a label: this one has both of what the import writes.
    let named = r#"const UnreadGuardrails: Guardrail = { label: "service control policies of 111111111111, not in the state", deny: [any("*").uncertain()], bounds: [Prod], marked: true }
"#;
    let got = verdict(&format!("{UNSEEN}{named}{claim}{ask}"));
    let want = "not decided / rests on UnreadGuardrails.deny: any(\"*\") / takes ProdScp as denying nothing, as `noUnseenDenials` of Prod says";
    assert_eq!(got, format!("{ask}: {want}"));
    // One that two accounts share needs the word of both.
    let shared = "const Both: Guardrail = { label: \"b\", deny: [read(Db).uncertain()], bounds: [\"*\"], unseenIn: [Prod, Lab] }\n";
    let got = verdict(&format!("{UNSEEN}{shared}{claim}{ask}"));
    assert!(got.contains("rests on Both.deny: read(Db)"), "{got}");
    let lab = "override Lab { noUnseenDenials: true }\n";
    let got = verdict(&format!("{UNSEEN}{shared}{claim}{lab}{ask}"));
    assert!(
        got.contains(": met") && got.contains("`noUnseenDenials` of Prod, Lab says"),
        "{got}"
    );
    // What an `override` writes itself is the later word.
    for (deny, want) in [
        ("read(Db)", "unmet"),
        ("read(Db).uncertain()", "not decided"),
        ("", "met"),
    ] {
        let own = format!("override ProdScp {{ deny: [{deny}] }}\n");
        let got = verdict(&format!("{UNSEEN}{own}{claim}{ask}"));
        assert!(got.starts_with(&format!("{ask}: {want}")), "{deny}: {got}");
        assert!(!got.contains("takes"), "{deny}: {got}");
    }
}

/// A verdict names what it needs of the claims, and nothing else.
#[test]
fn a_verdict_names_only_the_claims_it_needs() {
    let text = r#"const Fn: Guardrail = { label: "f", deny: [write(Log).uncertain()], bounds: ["*"], unseenIn: [Prod] }
override Prod { noUnseenDenials: true }
can(Op, "read", Db)
can(Op, "write", Log)
can(Op, "delete", Log)
"#;
    let all = verdicts(&run("verify", &format!("{BASE}{UNSEEN}{text}")));
    let takes = |v: &str, name: &str| v.contains(&format!("takes {name} as denying nothing"));
    assert!(
        takes(&all[0], "ProdScp") && !takes(&all[0], "Fn"),
        "{all:?}"
    );
    assert!(takes(&all[1], "ProdScp") && takes(&all[1], "Fn"), "{all:?}");
    assert_eq!(
        all[2],
        "can(Op, \"delete\", Log): unmet / Op does not delete Log"
    );
    // Another way is there, whatever the guardrail denies.
    let two = r#"const Other: PermissionSet = { label: "x", allow: [read(Db)], account: Prod }
const Me: PermissionSet = { label: "m", allow: [read(Db), assume(Other)], trusts: [], account: Prod }
const Own: Guardrail = { label: "f", deny: [read(Db).uncertain()], bounds: [Me], unseenIn: [Lab] }
override Lab { noUnseenDenials: true }
can(Me, "read", Db)"#;
    let head = UNSEEN.lines().filter(|l| !l.contains("Guardrail"));
    let head: Vec<&str> = head.collect();
    let got = verdict(&format!("{}\n{two}", head.join("\n")));
    assert!(got.contains(": met") && !got.contains("takes Own"), "{got}");
}

#[test]
fn a_claim_that_settles_nothing_is_a_warning() {
    let got = diagnostics(&format!(
        "{UNSEEN}override Lab {{ noUnseenDenials: true }}\ncan(Op, \"read\", Db)"
    ));
    assert!(
        got.len() == 1 && got[0].starts_with("VacuousClaim: `noUnseenDenials` of account `Lab`"),
        "{got:?}"
    );
    let real = "const Real: Guardrail = { label: \"r\", deny: [read(Db)], bounds: [\"*\"], unseenIn: [Prod] }\n";
    let got = diagnostics(&format!("{UNSEEN}{real}"));
    assert!(
        got.len() == 1 && got[0].starts_with("InvalidClause: `unseenIn` is for what stands for"),
        "{got:?}"
    );
}
