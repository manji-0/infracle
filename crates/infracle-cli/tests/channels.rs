//! Message channels (docs/compromise.md, S3a), through the binary: every S3 variant of the
//! prototype on the shop sample plus two workers and a queue, against the prototype's output
//! (`oracle/compromise.txt`); a channel as a target; a chain; a relay that sends nothing; what
//! `Unguarded` does and does not name; and each diagnostic of the table "S3 diagnostics".

mod common;
use common::*;

const SHOP: &str = "compromise/shop.infra";

/// The shop with the prototype's S3 additions: workers on two private networks that accept no
/// connection (`WorkerSg` allows nothing), and a queue `Queue` in the role `Jobs` that
/// delivers to the workers. `QUEUE` is the line the variants replace.
const WORKERS: &str = r#"
const WorkerSg: Firewall = { label: "worker", allows: [] }
const Workers: Role = { label: "worker", needs: 1 }
const Jobs: Role = { label: "jobs", needs: 1 }
const W1: Component = { label: "w1", type: "vm", in: Az1, attaches: [PrivateA], guardedBy: [WorkerSg], fulfils: [Workers] }
const W2: Component = { label: "w2", type: "vm", in: Az2, attaches: [PrivateC], guardedBy: [WorkerSg], fulfils: [Workers] }
"#;
const QUEUE: &str = r#"const Queue: Component = { label: "queue", type: "queue", in: Tokyo, fulfils: [Jobs], senders: [AppRole], deliversTo: [Workers] }"#;

/// The shop, the workers, `queue` (the declaration of the channel) and `more`.
fn model(queue: &str, more: &str) -> String {
    format!("{}{WORKERS}{queue}\n{more}\n", sample_text(SHOP))
}

fn queue_with(fields: &str) -> String {
    QUEUE.edit(r#"senders: [AppRole], deliversTo: [Workers]"#, fields)
}

fn compromise_of(text: &str) -> Run {
    let (_dir, path) = fixture(text);
    infracle(&["compromise", &path])
}

/// The sets of the check `resistsCompromise(target, 1)` (from `Internet`) in `compromise`
/// output, as the prototype prints them: `{A}, {B, C}` or `none`.
fn sets(stdout: &str, target: &str) -> String {
    let head = format!("resistsCompromise({target}, 1) from Internet: ");
    let block = stdout
        .split("\n\n")
        .find(|b| b.starts_with(&head))
        .unwrap_or_else(|| panic!("no {head} in\n{stdout}"));
    let found: Vec<&str> = block
        .lines()
        .filter(|l| l.starts_with("    {"))
        .map(str::trim)
        .collect();
    if found.is_empty() {
        "none".into()
    } else {
        found.join(", ")
    }
}

/// The sets the prototype prints for the variant whose line starts with `prefix`.
fn oracle(prefix: &str) -> String {
    let text = std::fs::read_to_string(
        repo_root().join("crates/infracle-cli/tests/oracle/compromise.txt"),
    )
    .unwrap();
    text.lines()
        .find_map(|l| l.strip_prefix(prefix))
        .unwrap_or_else(|| panic!("no {prefix} in the oracle"))
        .to_string()
}

/// A variant: the channel's declaration, the extra text, the target, and the prototype's line.
fn check_variant(queue: &str, more: &str, target: &str, line: &str) {
    let run = compromise_of(&model(
        queue,
        &format!("{more}\nresistsCompromise({target}, 1)"),
    ));
    assert!(run.code <= 1, "{}", run.stdout);
    assert_eq!(
        sets(&run.stdout, target),
        oracle(&format!("variant {line}: {target} from Internet: ")),
        "{line}\n{}",
        run.stdout
    );
}

// ---- the prototype's S3 variants -----------------------------------------------------------------

#[test]
fn the_oracle_has_exactly_the_eight_s3_variants() {
    let text = std::fs::read_to_string(
        repo_root().join("crates/infracle-cli/tests/oracle/compromise.txt"),
    )
    .unwrap();
    assert_eq!(
        text.lines()
            .filter(|l| l.starts_with("variant channel"))
            .count(),
        8
    );
}

#[test]
fn a_role_of_senders_reaches_the_workers() {
    check_variant(QUEUE, "", "Workers", "channel");
}

#[test]
fn the_channel_itself_is_a_target() {
    check_variant(QUEUE, "", "Queue", "channel");
}

#[test]
fn a_role_with_the_channel_as_its_member_is_a_target() {
    let run = compromise_of(&model(QUEUE, "resistsCompromise(Jobs, 1)"));
    assert_eq!(
        sets(&run.stdout, "Jobs"),
        "{AppA}, {AppC}",
        "{}",
        run.stdout
    );
}

#[test]
fn senders_named_one_by_one() {
    check_variant(
        &queue_with("senders: [AppA], deliversTo: [Workers]"),
        "",
        "Workers",
        "channel, one sender",
    );
}

#[test]
fn anyone_sends_with_the_empty_set() {
    check_variant(
        &queue_with("sendersAll: true, deliversTo: [Workers]"),
        "",
        "Workers",
        "channel, anyone sends",
    );
}

#[test]
fn nobody_sends() {
    check_variant(
        &queue_with("senders: [], deliversTo: [Workers]"),
        "",
        "Workers",
        "channel, no sender",
    );
}

#[test]
fn a_relay_named_in_senders_gives_nothing() {
    check_variant(
        &queue_with("senders: [Alb], deliversTo: [Workers]"),
        "",
        "Workers",
        "channel, only the relay may send",
    );
}

const TOPIC: &str = r#"const Topic: Component = { label: "topic", type: "topic", in: Tokyo, senders: [AppRole], deliversTo: [Jobs] }"#;

#[test]
fn a_topic_in_front_of_the_queue_is_a_chain() {
    check_variant(
        &queue_with("senders: [], deliversTo: [Workers]"),
        TOPIC,
        "Workers",
        "channel chain",
    );
}

#[test]
fn a_worker_taken_over_sends_on_two_hops() {
    let more = r#"
const Reporting: Role = { label: "reporting", needs: 1 }
const Audit2: Component = { label: "audit2", type: "vm", in: Az2, attaches: [PrivateC], guardedBy: [WorkerSg], fulfils: [Reporting] }
const Results: Component = { label: "results", type: "queue", in: Tokyo, senders: [Workers], deliversTo: [Reporting] }"#;
    check_variant(
        &queue_with("senders: [], deliversTo: [Workers]"),
        &format!("{TOPIC}{more}"),
        "Audit2",
        "channel, two hops",
    );
}

#[test]
fn a_relay_that_is_taken_over_sends_as_the_component_it_became() {
    // The ALB is written `compromisable: true`; named in `senders`, it sends once taken over.
    let text = model(
        &queue_with("senders: [Alb], deliversTo: [Workers]"),
        "resistsCompromise(Workers, 1)",
    )
    .edit(
        r#"guardedBy: [AlbSg], forwardsTo: [AppRole] }"#,
        r#"guardedBy: [AlbSg], forwardsTo: [AppRole], compromisable: true }"#,
    );
    let run = compromise_of(&text);
    assert_eq!(sets(&run.stdout, "Workers"), "{Alb}", "{}", run.stdout);
}

// ---- warnings -----------------------------------------------------------------------------------

fn warnings(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter(|l| l.contains(": warning["))
        .map(String::from)
        .collect()
}

#[test]
fn no_senders_at_all_is_everyone_and_a_warning() {
    let text = model(
        &queue_with("deliversTo: [Workers]"),
        "resistsCompromise(Workers, 1)",
    );
    let run = compromise_of(&text);
    assert_eq!(sets(&run.stdout, "Workers"), "{}", "{}", run.stdout);
    let found: Vec<String> = warnings(&run.stdout)
        .into_iter()
        .filter(|l| l.contains("[UnrestrictedChannel]"))
        .collect();
    assert_eq!(found.len(), 1, "{}", run.stdout);
    assert!(found[0].contains("`Queue`"), "{}", found[0]);
    // The same in `check` and `verify`, and not in `avail`.
    let (_dir, path) = fixture(&text);
    for cmd in ["check", "verify"] {
        let run = infracle(&[cmd, &path]);
        assert!(
            run.stdout.contains("warning[UnrestrictedChannel]"),
            "{cmd}\n{}",
            run.stdout
        );
    }
    let run = infracle(&["avail", &path]);
    assert!(
        !run.stdout.contains("UnrestrictedChannel"),
        "{}",
        run.stdout
    );
}

#[test]
fn the_warning_is_one_per_channel_and_only_for_the_unrestricted() {
    let more = r#"const Other: Component = { label: "other", type: "queue", in: Tokyo, deliversTo: [Workers] }
const Third: Component = { label: "third", type: "queue", in: Tokyo, deliversTo: [Workers] }
const Closed: Component = { label: "closed", type: "queue", in: Tokyo, senders: [], deliversTo: [Workers] }
const Loud: Component = { label: "loud", type: "queue", in: Tokyo, sendersAll: true, deliversTo: [Workers] }"#;
    let run = compromise_of(&model(QUEUE, more));
    let named: Vec<String> = warnings(&run.stdout)
        .into_iter()
        .filter(|l| l.contains("[UnrestrictedChannel]"))
        .map(|l| l.split('`').nth(1).unwrap().to_string())
        .collect();
    assert_eq!(named, ["Other", "Third"], "{}", run.stdout);
}

#[test]
fn sends_all_false_alone_is_written_and_means_nobody() {
    let text = model(
        &queue_with("sendersAll: false, deliversTo: [Workers]"),
        "resistsCompromise(Workers, 1)",
    );
    let run = compromise_of(&text);
    assert_eq!(sets(&run.stdout, "Workers"), "none", "{}", run.stdout);
    assert!(
        !run.stdout.contains("UnrestrictedChannel"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_channel_is_no_orphan_and_nor_is_a_component_named_as_a_sender() {
    let text = model(
        &queue_with("senders: [Sender], deliversTo: [Workers]"),
        r#"const Sender: Component = { label: "sender", type: "vm", in: Az1, attaches: [PrivateA], guardedBy: [AppSg] }"#,
    );
    let run = compromise_of(&text);
    assert!(!run.stdout.contains("OrphanComponent"), "{}", run.stdout);
    assert_eq!(run.code, 1, "{}", run.stdout);
}

#[test]
fn a_delivery_is_not_a_connection_for_unguarded() {
    // A guardless worker no route reaches: only the queue delivers to it, and a message is not
    // a connection. And a channel written `compromisable: true` with no firewall is not
    // connected to either.
    let more = r#"const Isle: Network = { label: "isle", in: Tokyo }
const W3: Component = { label: "w3", type: "vm", in: Az1, attaches: [Isle], fulfils: [Workers] }
resistsCompromise(Workers, 1)"#;
    let text = model(QUEUE, more).edit(
        "type: \"queue\", in: Tokyo, fulfils: [Jobs]",
        "type: \"queue\", compromisable: true, in: Tokyo, fulfils: [Jobs]",
    );
    let run = compromise_of(&text);
    let unguarded: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| l.contains("[Unguarded]"))
        .collect();
    assert_eq!(unguarded.len(), 1, "{}", run.stdout);
    assert!(unguarded[0].contains("`Metrics`"), "{}", run.stdout);
    // W3 is reached by the queue all the same.
    assert_eq!(
        sets(&run.stdout, "Workers"),
        "{AppA}, {AppC}",
        "{}",
        run.stdout
    );
}

#[test]
fn a_delivered_worker_taken_over_connects_onward_and_is_scanned() {
    // A worker with no firewall of its own is reached by the queue only, but once taken over
    // it connects to `Metrics`, which has no firewall either: the same warning as before.
    let run = compromise_of(&model(QUEUE, "resistsCompromise(Metrics, 1)"));
    assert!(
        run.stdout.contains("[Unguarded]: `Metrics`"),
        "{}",
        run.stdout
    );
}

// ---- diagnostics --------------------------------------------------------------------------------

fn errors(run: &Run) -> Vec<String> {
    run.stdout
        .lines()
        .filter_map(|l| l.find(": error[").map(|at| l[at + 2..].to_string()))
        .collect()
}

#[test]
fn deliversto_names_a_role() {
    let run = compromise_of(&model(
        &queue_with("senders: [AppRole], deliversTo: [W1]"),
        "",
    ));
    let e = errors(&run);
    assert_eq!(e.len(), 1, "{}", run.stdout);
    assert!(e[0].starts_with("error[WrongKind]"), "{}", e[0]);
    assert_eq!(run.code, 1);
}

#[test]
fn senders_name_a_component_or_a_role() {
    let run = compromise_of(&model(
        &queue_with("senders: [WorkerSg], deliversTo: [Workers]"),
        "",
    ));
    let e = errors(&run);
    assert_eq!(e.len(), 1, "{}", run.stdout);
    assert!(e[0].starts_with("error[WrongKind]"), "{}", e[0]);
    assert_eq!(run.code, 1);
}

fn invalid(fields: &str, want: &str) {
    let run = compromise_of(&model(&queue_with(fields), ""));
    let e = errors(&run);
    assert_eq!(e.len(), 1, "{fields}\n{}", run.stdout);
    assert!(e[0].starts_with("error[InvalidClause]"), "{}", e[0]);
    assert!(e[0].contains(want), "{}", e[0]);
    assert_eq!(run.code, 1);
}

#[test]
fn senders_with_sendersall_true_is_invalid() {
    invalid(
        "senders: [AppRole], sendersAll: true, deliversTo: [Workers]",
        "`senders` and `sendersAll: true`",
    );
}

#[test]
fn senders_without_deliversto_is_invalid() {
    invalid("senders: [AppRole]", "`senders` and no `deliversTo`");
}

#[test]
fn sendersall_without_deliversto_is_invalid() {
    invalid("sendersAll: true", "`sendersAll` and no `deliversTo`");
}

#[test]
fn a_channel_with_forwardsto_is_invalid() {
    invalid(
        "senders: [AppRole], deliversTo: [Workers], forwardsTo: [AppRole]",
        "`deliversTo` and `forwardsTo`",
    );
}

#[test]
fn a_channel_with_guardedby_is_invalid() {
    invalid(
        "senders: [AppRole], deliversTo: [Workers], guardedBy: [AppSg]",
        "`deliversTo` and `guardedBy`",
    );
}

#[test]
fn the_sample_has_neither_error_nor_warning() {
    let run = infracle(&["check", &sample("compromise/queue.infra")]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(warnings(&run.stdout).is_empty(), "{}", run.stdout);
}
