//! What requires a flow requires what stands at both its ends (docs/network.md). The rule on random
//! models is `prototype/flows/ends.py`; here is each case once.

mod common;
use common::*;

/// Two web servers behind a load balancer, on one public network. `more` is added at the end.
fn model(more: &str) -> String {
    format!(
        r#"module t.ends
const Z1: Zone = {{ label: "z1", mtbf: 8760h, mttr: 1h }}
const Z2: Zone = {{ label: "z2", mtbf: 8760h, mttr: 1h }}
const Net: Network = {{ label: "internet" }}
const Lb: Component = {{ label: "lb", type: "lb", mtbf: 8000h, mttr: 1h, scope: "global",
  attaches: [Net], requires: [Web] }}
const W1: Component = {{ label: "w1", type: "vm", mtbf: 800h, mttr: 1h, in: Z1, attaches: [Net], fulfils: [Web] }}
const W2: Component = {{ label: "w2", type: "vm", mtbf: 800h, mttr: 1h, in: Z2, attaches: [Net], fulfils: [Web] }}
const Web: Role = {{ label: "web", needs: 1 }}
const ToLb: Flow = {{ label: "in", from: Net, to: Lb }}
const ToW1: Flow = {{ label: "to one", from: Net, to: W1 }}
const LoseLb: Scenario = {{ label: "lb", fails: [Lb] }}
const LoseW1: Scenario = {{ label: "w1", fails: [W1] }}
const LoseWeb: Scenario = {{ label: "web", fails: [W1, W2] }}
{more}"#
    )
}

fn verify(more: &str) -> String {
    let (_dir, path) = fixture(&model(more));
    let run = infracle(&["verify", &path]);
    format!("{}{}", run.stdout, run.stderr)
}

/// The word after `check: ` in what `verify` prints.
fn says<'a>(out: &'a str, check: &str) -> &'a str {
    let lead = format!("{check}: ");
    let line = out.lines().find_map(|l| l.strip_prefix(&lead));
    line.unwrap_or_else(|| panic!("no {check} in {out}"))
}

#[test]
fn a_service_that_requires_only_the_flow_stops_with_the_end_and_with_what_the_end_needs() {
    let out = verify(
        r#"const S: Service = { label: "s", slo: 99, requires: [ToLb] }
survives(S, LoseLb)
survives(S, LoseW1)
survives(S, LoseWeb)
survives(ToLb, LoseLb)
"#,
    );
    assert!(says(&out, "survives(S, LoseLb)").starts_with("unmet"));
    assert!(says(&out, "survives(S, LoseW1)").starts_with("met"));
    assert!(says(&out, "survives(S, LoseWeb)").starts_with("unmet"));
    // Asked about itself, a flow is the pipe.
    assert!(says(&out, "survives(ToLb, LoseLb)").starts_with("met"));
    // Every reading has it: the cut sets, and which events the service rests on.
    for cut in ["{Lb}", "{W1, W2}"] {
        assert!(out.contains(&format!("    {cut}\n")), "{cut}: {out}");
    }
    assert!(!out.contains("FlowEndNotCounted"), "{out}");
}

#[test]
fn a_role_that_requires_a_flow_stops_with_its_end() {
    let out = verify(
        r#"const Job: Component = { label: "job", type: "vm", mtbf: 800h, mttr: 1h, in: Z2, attaches: [Net], fulfils: [Jobs] }
const Jobs: Role = { label: "jobs", needs: 1, requires: [ToLb] }
const S: Service = { label: "s", slo: 99, requires: [Jobs] }
survives(S, LoseLb)
survives(S, LoseWeb)
"#,
    );
    assert!(says(&out, "survives(S, LoseLb)").starts_with("unmet"));
    assert!(says(&out, "survives(S, LoseWeb)").starts_with("unmet"));
}

#[test]
fn an_end_that_fulfils_a_role_stands_for_the_role() {
    let out = verify(
        r#"const S: Service = { label: "s", slo: 99, requires: [ToW1] }
survives(S, LoseW1)
survives(S, LoseWeb)
"#,
    );
    assert!(says(&out, "survives(S, LoseW1)").starts_with("met"));
    assert!(says(&out, "survives(S, LoseWeb)").starts_with("unmet"));
}

/// Two servers, a flow from each to a database, and a service that names the flows alone.
const FROM_WEB: &str = r#"const Db: Component = { label: "db", type: "db", mtbf: 800h, mttr: 1h, in: Z1, attaches: [Net] }
const Db1: Flow = { label: "1", from: W1, to: Db }
const Db2: Flow = { label: "2", from: W2, to: Db }
const S: Service = { label: "s", slo: 99, requires: [Db1, Db2] }
survives(S, LoseW1)
survives(S, LoseWeb)
survives(Db1, LoseW1)
"#;

#[test]
fn a_service_that_requires_the_flows_of_its_servers_stops_with_the_servers() {
    let out = verify(FROM_WEB);
    assert!(says(&out, "survives(S, LoseW1)").starts_with("met"));
    assert!(says(&out, "survives(S, LoseWeb)").starts_with("unmet"));
    // Asked about itself, a flow is the pipe.
    assert!(says(&out, "survives(Db1, LoseW1)").starts_with("met"));
}

#[test]
fn an_external_start_is_a_user_and_an_external_end_is_not() {
    let out = verify(
        r#"const User: Component = { label: "user", type: "external", scope: "external", attaches: [Net] }
const Pay: Component = { label: "pay", type: "external", scope: "external", mtbf: 800h, mttr: 1h, attaches: [Net] }
const In: Flow = { label: "in", from: User, to: Lb }
const Out: Flow = { label: "out", from: Lb, to: Pay }
const S: Service = { label: "s", slo: 99, requires: [In] }
const P: Service = { label: "p", slo: 99, requires: [Out] }
const LoseUser: Scenario = { label: "user", fails: [User] }
const LosePay: Scenario = { label: "pay", fails: [Pay] }
survives(S, LoseUser)
survives(S, LoseLb)
survives(P, LosePay)
survives(P, LoseLb)
"#,
    );
    assert!(says(&out, "survives(S, LoseUser)").starts_with("met"));
    // The user has no figure, and none is asked for.
    assert!(!out.contains("no figure for User"), "{out}");
    for check in [
        "survives(S, LoseLb)",
        "survives(P, LosePay)",
        "survives(P, LoseLb)",
    ] {
        assert!(says(&out, check).starts_with("unmet"), "{check}: {out}");
    }
}

/// `scope: "global"` is a part of the model as any other.
#[test]
fn a_global_start_is_required() {
    let out = verify(
        r#"const Out: Flow = { label: "out", from: Lb, to: Net }
const S: Service = { label: "s", slo: 99, requires: [Out] }
survives(S, LoseLb)
"#,
    );
    assert!(says(&out, "survives(S, LoseLb)").starts_with("unmet"));
}

/// The usual form: a server requires the flow from itself.
#[test]
fn a_server_that_requires_its_own_flow_gets_no_warning() {
    let text = model("const Out: Flow = { label: \"out\", from: W1, to: Lb2 }\nconst Lb2: Component = { label: \"lb2\", type: \"lb\", mtbf: 800h, mttr: 1h, in: Z2, attaches: [Net] }\nconst LoseLb2: Scenario = { label: \"lb2\", fails: [Lb2] }\nconst S: Service = { label: \"s\", slo: 99, requires: [Web] }\nsurvives(S, LoseLb2).fullyUp()\nsurvives(S, LoseLb2)\n")
        .edit("in: Z1, attaches: [Net], fulfils: [Web]", "in: Z1, attaches: [Net], fulfils: [Web], requires: [Out]");
    let (_dir, path) = fixture(&text);
    let run = infracle(&["verify", &path]);
    let out = format!("{}{}", run.stdout, run.stderr);
    assert!(
        !out.contains("error[") && !out.contains("FlowEndNotCounted"),
        "{out}"
    );
    assert!(
        says(&out, "survives(S, LoseLb2)").starts_with("met"),
        "{out}"
    );
}

#[test]
fn an_end_without_a_figure_leaves_the_service_without_one() {
    let out = verify(
        r#"const Pay: Component = { label: "payments", type: "external", scope: "external", attaches: [Net] }
const ToPay: Flow = { label: "pay", from: Lb, to: Pay }
const S: Service = { label: "s", slo: 99, requires: [ToPay] }
"#,
    );
    assert!(out.contains("not decided (no figure for Pay)"), "{out}");
}

#[test]
fn the_end_is_held_as_the_flow_is() {
    let out = verify(
        r#"const S: Service = { label: "s", slo: 99, requires: [Web, soft(ToLb)] }
survives(S, LoseLb)
survives(S, LoseLb).fullyUp()
"#,
    );
    assert!(says(&out, "survives(S, LoseLb)").starts_with("met"));
    assert!(says(&out, "survives(S, LoseLb).fullyUp()").starts_with("unmet"));
}

#[test]
fn recovery_and_data_loss_follow_the_flow_to_its_end() {
    let out = verify(
        r#"const Db: Component = { label: "db", type: "db", mtbf: 800h, mttr: 1h, maxRepair: 2h, in: Z1, attaches: [Net],
  fulfils: [Data] }
const Data: Role = { label: "data", needs: 1, replication: "none" }
const Api: Component = { label: "api", type: "vm", mtbf: 800h, mttr: 1h, in: Z2, attaches: [Net], requires: [Data] }
const ToApi: Flow = { label: "api", from: Net, to: Api }
const S: Service = { label: "s", slo: 99, rto: 1h, rpo: 0s, requires: [ToApi] }
const Fail: Scenario = { label: "db down", fails: [Db] }
const Destroy: Scenario = { label: "disk lost", destroys: [Db] }
meetsRto(S, Fail)
meetsRpo(S, Destroy)
"#,
    );
    let rto = says(&out, "meetsRto(S, Fail)");
    assert!(rto.starts_with("unmet") && rto.contains("2h"), "{rto}");
    let rpo = says(&out, "meetsRpo(S, Destroy)");
    assert!(rpo.starts_with("unmet") && rpo.contains("Data"), "{rpo}");
}

/// The dependant is the end: a load balancer that needs the way to itself. Nothing to add, and
/// nothing to say.
#[test]
fn a_component_that_requires_the_flow_to_itself_is_no_cycle() {
    let text = model(
        "const S: Service = { label: \"s\", slo: 99, requires: [ToLb] }\nsurvives(S, LoseLb)\n",
    )
    .edit("requires: [Web] }", "requires: [Web, ToLb] }");
    let (_dir, path) = fixture(&text);
    let run = infracle(&["verify", &path]);
    assert!(says(&run.stdout, "survives(S, LoseLb)").starts_with("unmet"));
    assert!(!format!("{}{}", run.stdout, run.stderr).contains("FlowEndNotCounted"));
}

/// Two parts that need the way to each other: neither end is counted, in either order, and each
/// says so.
#[test]
fn ends_that_need_each_other_are_left_out_with_a_warning() {
    let a = r#"const A: Component = { label: "a", type: "vm", mtbf: 800h, mttr: 1h, in: Z1, attaches: [Net], requires: [ToB] }
const ToB: Flow = { label: "b", from: Net, to: B }
"#;
    let b = r#"const B: Component = { label: "b", type: "vm", mtbf: 800h, mttr: 1h, in: Z1, attaches: [Net], requires: [ToA] }
const ToA: Flow = { label: "a", from: Net, to: A }
"#;
    let rest = r#"const S: Service = { label: "s", slo: 99, requires: [ToA] }
const LoseB: Scenario = { label: "b", fails: [B] }
survives(S, LoseB)
"#;
    for text in [format!("{a}{b}{rest}"), format!("{b}{a}{rest}")] {
        let out = verify(&text);
        assert!(!out.contains("error["), "{out}");
        assert!(says(&out, "survives(S, LoseB)").starts_with("met"));
        for (x, f, y) in [("A", "ToB", "B"), ("B", "ToA", "A")] {
            let warns = format!("warning[FlowEndNotCounted]: `{x}` requires flow `{f}`, whose end `{y}` needs `{x}` itself");
            assert!(out.contains(&warns), "{warns}: {out}");
        }
    }
}

/// A node of one shard stands for the cache: a user is served by their own shard alone.
#[test]
fn an_end_in_a_shard_stands_for_the_whole_cache() {
    let cache = r#"const N1: Component = { label: "n1", type: "cache", mtbf: 800h, mttr: 1h, in: Z1, attaches: [Net], fulfils: [Shard1] }
const N2: Component = { label: "n2", type: "cache", mtbf: 800h, mttr: 1h, in: Z2, attaches: [Net], fulfils: [Shard2] }
const Shard1: Role = { label: "s1", needs: 1, fulfils: [Cache] }
const Shard2: Role = { label: "s2", needs: 1, fulfils: [Cache] }
const Cache: Role = { label: "cache", mode: "shards" }
const ToN1: Flow = { label: "n1", from: Net, to: N1 }
"#;
    let figures = |needs: &str| {
        let out = verify(&format!(
            "{cache}const S: Service = {{ label: \"s\", slo: 99, requires: [{needs}] }}\n"
        ));
        let line = out.lines().find(|l| l.contains("availability (exact)"));
        line.unwrap_or_else(|| panic!("{out}")).to_string()
    };
    assert_eq!(figures("ToN1"), figures("ToN1, Cache"));
    assert_ne!(figures("ToN1"), figures("ToN1, Shard1, Shard2"));
}

/// A permission set that needs a flow (docs/permission-questions.md, Decision 5) needs its end.
#[test]
fn a_permission_set_is_of_no_use_while_the_end_of_its_flow_is_down() {
    let out = verify(
        r#"const Acc: Account = { label: "acc" }
const Bucket: Component = { label: "bucket", type: "storage", in: Z2, account: Acc }
const Ops: PermissionSet = { label: "ops", account: Acc, allow: [read(Bucket)], requires: [ToLb] }
can(Ops, "read", Bucket)
can(Ops, "read", Bucket).during(LoseLb)
"#,
    );
    assert!(
        says(&out, "can(Ops, \"read\", Bucket)").starts_with("met"),
        "{out}"
    );
    let down = says(&out, "can(Ops, \"read\", Bucket) during LoseLb");
    assert!(down.starts_with("unmet"), "{out}");
}

/// The end is drawn by the flow already: the picture has no line that nobody wrote. `W1` is in
/// two roles, so its roles are drawn as their members.
#[test]
fn the_diagram_draws_no_line_for_an_end() {
    let text = model("const Also: Role = { label: \"also\", needs: 1 }\nconst S: Service = { label: \"s\", slo: 99, requires: [ToW1] }\n")
        .edit("in: Z1, attaches: [Net], fulfils: [Web]", "in: Z1, attaches: [Net], fulfils: [Web, Also]");
    let (_dir, path) = fixture(&text);
    let out = infracle(&["diagram", "--view", "architecture", &path]).stdout;
    assert!(out.contains("S --> W1"), "{out}");
    assert!(!out.contains("S --> W2"), "{out}");
}

/// A way that only the end of a required flow needs is served too, so what stops it alone is a
/// weak single point of failure (docs/diagram.md).
#[test]
fn a_flow_behind_the_end_of_a_flow_is_served() {
    let text = model("const Far: Network = { label: \"far\", estimate: 99 }\nconst Out: Flow = { label: \"out\", from: Lb, to: Far }\nconst S: Service = { label: \"s\", slo: 99, requires: [ToLb] }\n")
        .edit("const Net: Network = { label: \"internet\" }", "const Net: Network = { label: \"internet\", routes: { Far: Gw } }\nconst Gw: Component = { label: \"gw\", type: \"router\", estimate: 99, in: Z1, attaches: [Net, Far] }")
        .edit("requires: [Web] }", "requires: [Web, soft(Out)] }");
    let (_dir, path) = fixture(&text);
    let out = infracle(&["diagram", "--view", "architecture", &path]).stdout;
    let weak = out.lines().find(|l| l.contains("of required flows only"));
    assert!(weak.is_some_and(|l| l.contains("Far (Out)")), "{out}");
}

/// Only what closes the cycle is left out: another end counts, and so does what is written.
#[test]
fn a_cycle_takes_out_nothing_else() {
    let out = verify(
        r#"const A: Component = { label: "a", type: "vm", mtbf: 800h, mttr: 1h, in: Z1, attaches: [Net], fulfils: [Ra],
  requires: [ToB, ToLb, Rb] }
const B: Component = { label: "b", type: "vm", mtbf: 800h, mttr: 1h, in: Z1, attaches: [Net], fulfils: [Rb],
  requires: [ToA] }
const Ra: Role = { label: "ra", needs: 1 }
const Rb: Role = { label: "rb", needs: 1 }
const ToA: Flow = { label: "a", from: Net, to: A }
const ToB: Flow = { label: "b", from: Net, to: B }
const S: Service = { label: "s", slo: 99, requires: [Ra] }
const LoseB: Scenario = { label: "b", fails: [B] }
survives(S, LoseLb)
survives(S, LoseB)
"#,
    );
    assert!(
        says(&out, "survives(S, LoseLb)").starts_with("unmet"),
        "{out}"
    );
    assert!(
        says(&out, "survives(S, LoseB)").starts_with("unmet"),
        "{out}"
    );
}

/// A role that requires the way to its own member says nothing new, and nothing is said.
#[test]
fn a_role_that_requires_the_flow_to_its_member_gets_no_warning() {
    let text = model("const S: Service = { label: \"s\", slo: 99, requires: [Web] }\n").edit(
        "label: \"web\", needs: 1",
        "label: \"web\", needs: 1, requires: [ToW1]",
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["check", &path]);
    let out = format!("{}{}", run.stdout, run.stderr);
    assert!(
        !out.contains("error[") && !out.contains("FlowEndNotCounted"),
        "{out}"
    );
}

#[test]
fn a_mistake_in_an_entry_that_names_a_flow_is_reported_once() {
    let text = model("const S: Service = { label: \"s\", slo: 99, requires: [Web] }\n").edit(
        "label: \"web\", needs: 1",
        "label: \"web\", needs: 1, requires: [start(ToLb)]",
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["check", &path]);
    let out = format!("{}{}", run.stdout, run.stderr);
    assert_eq!(out.matches("error[InvalidClause]").count(), 1, "{out}");
}

#[test]
fn a_start_that_needs_the_dependant_is_left_out_with_a_warning() {
    let out = verify(
        r#"const A: Component = { label: "a", type: "vm", mtbf: 800h, mttr: 1h, in: Z1, attaches: [Net], fulfils: [Ra],
  requires: [FromB] }
const Ra: Role = { label: "ra", needs: 1 }
const B: Component = { label: "b", type: "vm", mtbf: 800h, mttr: 1h, in: Z1, attaches: [Net], requires: [Ra] }
const FromB: Flow = { label: "from b", from: B, to: Lb }
const S: Service = { label: "s", slo: 99, requires: [Ra] }
survives(S, LoseLb)
"#,
    );
    let warns =
        "warning[FlowEndNotCounted]: `A` requires flow `FromB`, whose end `B` needs `A` itself";
    assert_eq!(out.matches("FlowEndNotCounted").count(), 1, "{out}");
    assert!(out.contains(warns), "{out}");
    // The other end is no part of the cycle.
    assert!(
        says(&out, "survives(S, LoseLb)").starts_with("unmet"),
        "{out}"
    );
}
