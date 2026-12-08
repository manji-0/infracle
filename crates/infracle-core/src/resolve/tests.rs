use super::*;
use crate::check::check;
use crate::diag::has_errors;

const BASE: &str = r#"
const Az1: Zone = { label: "a" }
const Az2: Zone = { label: "b" }
const Db1: Component = { label: "db1", type: "vm", in: Az1, fulfils: [primary(Db), Plain] }
const Db2: Component = { label: "db2", type: "vm", in: Az2, fulfils: Db }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s, fencing: true }
const Plain: Role = { label: "plain", needs: 1 }
const S: Service = { label: "s", requires: [Db] }
"#;

/// `code@line` of every error and the model, for a source made of `BASE` and `extra`.
fn errors(extra: &str) -> (Model, Vec<String>) {
    let (model, mut diags) = load(vec![("t.infra".into(), format!("{BASE}{extra}"))]);
    diags.extend(check(&model));
    let base_lines = BASE.lines().count();
    let out = diags
        .iter()
        .filter(|d| d.severity() == crate::diag::Severity::Error)
        .map(|d| {
            let at = model.sources.location(d.span);
            format!("{}@{}", d.code, at.line.saturating_sub(base_lines))
        })
        .collect();
    (model, out)
}

#[test]
fn the_three_forms_resolve_with_their_chains() {
    let (model, errs) = errors(
        r#"
const A: Property = { label: "a", holds: singleActive(Db) }
const B: Property = { label: "b", holds: always(up(S) and not down(Db1) or up(Az1)) }
const C: Property = { label: "c", holds: recovers(S).over("zone").faults(2) }
const D: Property = { label: "d", holds: singleActive(Db).over("partition") }
"#,
    );
    assert!(errs.is_empty(), "{errs:?}");
    let p = &model.properties;
    assert_eq!(p.len(), 4);
    assert!(matches!(p[0].form, Form::SingleActive(_)));
    assert!(matches!(p[1].form, Form::Always(Cond::Or(..))));
    assert!(matches!(p[2].form, Form::Recovers(Node::Service(_))));
    assert_eq!(p[2].faults, Some(2));
    assert_eq!(p[2].over, Some(Over::Level("zone".into())));
    assert_eq!(p[3].over, Some(Over::Partition));
    assert!(model.role(RoleId(0)).fencing && !model.role(RoleId(1)).fencing);
}

#[test]
fn bad_properties_get_one_error_each() {
    let cases = [
        (r#"const P: Property = { label: "p", holds: never(Db) }"#, "UnknownPredicate@1"),
        (r#"const P: Property = { label: "p", holds: singleActive(Plain) }"#, "WrongKind@1"),
        (r#"const P: Property = { label: "p", holds: singleActive(Db1) }"#, "WrongKind@1"),
        (r#"const P: Property = { label: "p", holds: singleActive(Nope) }"#, "UnknownReference@1"),
        (r#"const P: Property = { label: "p", holds: singleActive(Db, Db) }"#, "BadArity@1"),
        (r#"const P: Property = { label: "p", holds: singleActive(Db).without(repair) }"#, "UnknownMethod@1"),
        (r#"const P: Property = { label: "p", holds: recovers(S).faults(1).faults(2) }"#, "InvalidClause@1"),
        (r#"const P: Property = { label: "p", holds: recovers(S).faults(one) }"#, "WrongKind@1"),
        (r#"const P: Property = { label: "p", holds: recovers(S).over("region") }"#, "UnknownReference@1"),
        (r#"const P: Property = { label: "p", holds: recovers(S).without(repair) }"#, "UnknownMethod@1"),
        (r#"const P: Property = { label: "p", holds: always(up(S) and up(Nope)) }"#, "UnknownReference@1"),
        (
            "const P: Property = { label: \"p\", holds: always(up(Scn)) }\nconst Scn: Scenario = { label: \"x\" }\n",
            "WrongKind@1",
        ),
        (r#"const S: Property = { label: "p", holds: recovers(S) }"#, "DuplicateDeclaration@1"),
        (r#"const P: Property = { label: "p" }"#, "MissingField@1"),
        (r#"const P: Property = { label: "p", holds: Db }"#, "InvalidClause@1"),
        ("singleActive(Db)", "UnknownPredicate@1"),
    ];
    for (extra, want) in cases {
        let (_, errs) = errors(&format!("{extra}\n"));
        assert_eq!(errs, [want], "{extra}");
    }
}

#[test]
fn a_failover_role_needs_one_member() {
    let (_, errs) = errors(
        r#"const Two: Role = { label: "two", needs: 2, mode: "failover", switchover: 1m }
const T1: Component = { label: "t", type: "vm", fulfils: primary(Two) }
const T2: Component = { label: "t", type: "vm", fulfils: Two }
"#,
    );
    assert_eq!(errs, ["FailoverNeedsOne@1"]);
}

#[test]
fn fencing_is_a_failover_field_with_two_values() {
    let (_, errs) = errors(
        r#"const P2: Role = { label: "p", needs: 1, fencing: true }
const P2c: Component = { label: "p", type: "vm", fulfils: P2 }
"#,
    );
    assert_eq!(errs, ["InvalidClause@1"]);
    for bad in [r#""maybe""#, "on"] {
        let (_, errs) = errors(&format!(
            r#"const F: Role = {{ label: "f", needs: 1, mode: "failover", switchover: 1m, fencing: {bad} }}
const Fc: Component = {{ label: "f", type: "vm", fulfils: primary(F) }}
"#
        ));
        assert_eq!(errs, ["InvalidClause@1"], "{bad}");
    }
}

#[test]
fn the_old_role_field_name_is_an_unknown_field() {
    let (_, errs) = errors(
        r#"const Old: Role = { label: "o", needs: 1, mode: "failover", rto: 1m }
const Oc: Component = { label: "o", type: "vm", fulfils: primary(Old) }
"#,
    );
    assert!(
        errs.iter().any(|e| e.starts_with("UnknownClause@")),
        "{errs:?}"
    );
}

#[test]
fn a_quoted_duration_is_one_error_at_the_value() {
    let text = "const A: Component = { label: \"a\", type: \"vm\", mtbf: \"720h\" }\n";
    let (model, diags) = load(vec![("t.infra".into(), text.into())]);
    let errors: Vec<_> = diags
        .iter()
        .filter(|d| d.severity() == crate::diag::Severity::Error)
        .collect();
    assert_eq!(errors.len(), 1, "{diags:?}");
    assert_eq!(errors[0].code, Code::InvalidClause);
    assert!(
        errors[0].message.contains("takes a duration"),
        "{}",
        errors[0].message
    );
    assert_eq!(
        model.sources.location(errors[0].span).col,
        text.find("\"720h\"").unwrap() + 1
    );
}

#[test]
fn durations_are_written_with_the_unit_attached() {
    let (_, errs) = errors("const D: Zone = { label: \"d\", mtbf: 1.5h, mttr: 30s }\n");
    assert!(errs.is_empty(), "{errs:?}");
    for bad in ["mtbf: 45min", "mtbf: 45", "mtbf: 45 m", "mtbf: 1h30m"] {
        let (_, errs) = errors(&format!("const D: Zone = {{ label: \"d\", {bad} }}\n"));
        assert!(!errs.is_empty(), "{bad}");
    }
}

#[test]
fn relation_fields_fill_the_model_in_declaration_order() {
    let (model, errs) = errors(
        r#"const Reg: Region = { label: "r" }
const Far: Component = { label: "f", type: "vm", in: [Reg, Az2], fulfils: [Plain, Db],
  requires: [soft(Net)] }
const Nw: Component = { label: "n", type: "vm", in: Az1, fulfils: [Net, Needy] }
const Dm: Component = { label: "d", type: "db", in: Az1, fulfils: Data }
const Nas: Component = { label: "n", type: "s3", backupInterval: 1h, in: Az1, backsUp: Data }
const Net: Role = { label: "n" }
const Data: Role = { label: "d", replication: "none" }
const Needy: Role = { label: "n", requires: [Db, soft(Plain)] }
const Web: Service = { label: "w", requires: [Needy] }
const Gone: Scenario = { label: "g", fails: [Az1], destroys: [Far, Db1] }
"#,
    );
    assert!(errs.is_empty(), "{errs:?}");
    let id = |name: &str| model.lookup(name).unwrap();
    let (Node::Component(far), Node::Component(nas)) = (id("Far"), id("Nas")) else {
        panic!()
    };
    let (Node::Role(db), Node::Role(plain), Node::Role(data), Node::Role(net)) =
        (id("Db"), id("Plain"), id("Data"), id("Net"))
    else {
        panic!()
    };
    assert_eq!(model.component(far).placed.len(), 2);
    // `Db1` is the primary, and `Far` joins `Db` after it and `Db2`.
    let members = |r: RoleId| {
        model
            .role(r)
            .members
            .iter()
            .map(|&c| model.component(c).name.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(members(db), ["Db1", "Db2", "Far"]);
    assert_eq!(members(plain), ["Db1", "Far"]);
    assert_eq!(model.role(db).primaries, [ComponentId(0)]);
    assert_eq!(model.role(data).backups, [nas]);
    let dep = &model.component(far).requires[0];
    assert!(dep.soft() && dep.target == Target::Role(net));
    let Node::Role(needy) = id("Needy") else {
        panic!()
    };
    let softs: Vec<_> = model
        .role(needy)
        .requires
        .iter()
        .map(|d| d.soft())
        .collect();
    assert_eq!(softs, [false, true]);
    let Node::Scenario(gone) = id("Gone") else {
        panic!()
    };
    let scenario = model.scenario(gone);
    assert_eq!(scenario.fails.len(), 3);
    assert_eq!(scenario.destroys.len(), 2);
}

#[test]
fn a_bad_relation_field_gets_one_error_each() {
    let cases = [
        (
            "a name that is not declared",
            "const X: Component = { label: \"x\", type: \"vm\", fulfils: Nope }\n",
            "UnknownReference@1",
        ),
        (
            "a name of the wrong kind",
            "const X: Component = { label: \"x\", type: \"vm\", in: Db }\n",
            "WrongKind@1",
        ),
        (
            "a role where a domain or component belongs",
            "const Sc: Scenario = { label: \"s\", fails: [Plain] }\n",
            "WrongKind@1",
        ),
        (
            "a name twice in one list",
            "const X: Component = { label: \"x\", type: \"vm\", in: [Az1, Az1] }\n",
            "InvalidClause@1",
        ),
        (
            "an unknown name and a good one",
            "const X: Component = { label: \"x\", type: \"vm\", in: [Nope, Az1] }\n",
            "UnknownReference@1",
        ),
        (
            "a field twice",
            "const X: Component = { label: \"x\", type: \"vm\", in: Az1, in: Az2 }\n",
            "InvalidClause@1",
        ),
        (
            "a field the type does not take",
            "const X: Role = { label: \"x\", in: Az1 }\n",
            "UnknownClause@1",
        ),
        (
            "a zone with a role field",
            "const X: Zone = { label: \"x\", fulfils: Db }\n",
            "UnknownClause@1",
        ),
        (
            "a list on a value field",
            "const X: Component = { label: \"x\", type: \"vm\", sla: [99, 98] }\n",
            "InvalidClause@1",
        ),
        (
            "the level, which only a type sets",
            "const X: Zone = { label: \"x\", level: \"region\" }\n",
            "InvalidClause@1",
        ),
        (
            "a field with no value",
            "const X: Component = { label: \"x\", type: \"vm\", in: }\n",
            "Syntax@1",
        ),
        (
            "backsUp without a backupInterval",
            "const X: Component = { label: \"x\", type: \"vm\", backsUp: Db }\n",
            "BackupIntervalMissing@1",
        ),
    ];
    for (what, extra, want) in cases {
        let (_, mut errs) = errors(extra);
        // A role declared here has no members, and `Db` has no replication to back up: errors
        // that are not the one a case is about.
        errs.retain(|e| {
            !e.starts_with("RoleUnderfilled")
                && (!e.starts_with("InvalidClause") || want.starts_with("InvalidClause"))
        });
        assert_eq!(errs, [want], "{what}");
    }
}

#[test]
fn a_relation_predicate_is_an_unknown_check() {
    for call in [
        "within(Az1, Az2)",
        "placed(Db1, Az1)",
        "fulfils(Db1, Plain)",
        "requires(S, Plain).soft()",
        "fails(Nope, Az1)",
        "backs_up(Db1, Db)",
    ] {
        let (model, diags) = load(vec![("t.infra".into(), format!("{BASE}{call}\n"))]);
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity() == crate::diag::Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1, "{call}: {diags:?}");
        assert_eq!(errors[0].code, Code::UnknownPredicate, "{call}");
        assert_eq!(model.sources.location(errors[0].span).col, 1);
    }
}

#[test]
fn the_checks_and_properties_stay_predicates() {
    let (_, errs) = errors(
        "survives(S, Gone)\nconst Gone: Scenario = { label: \"g\", fails: [Az1] }\ntolerates(S, 1).over(\"zone\")\nconst P: Property = { label: \"p\", holds: recovers(S) }\n",
    );
    assert!(errs.is_empty(), "{errs:?}");
}

#[test]
fn partition_is_not_a_level_name() {
    let (_, errs) = errors(
        "interface Net extends Domain { level: \"partition\" }\nconst N: Net = { label: \"n\" }\n",
    );
    // The domain that carries the level reports it, naming the type it came from.
    assert_eq!(errs, ["InvalidClause@2"]);
}

#[test]
fn a_clean_model_has_no_errors() {
    let (model, diags) = load(vec![("t.infra".into(), BASE.into())]);
    assert!(!has_errors(&diags) && !has_errors(&check(&model)));
}
