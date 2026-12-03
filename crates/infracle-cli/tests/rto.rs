//! `meets_rto`: the three verdicts, the clauses it needs, and what each line says.

mod common;
use common::*;

/// Two data-centre racks. `Db` fails over from `Db1` to `Db2` in 60s. `Web` runs on two VMs
/// that the operator repairs in at most 20m and 50m. A zone has no repair bound.
fn model(extra: &str) -> String {
    format!(
        r#"domain Z1 "z1" level zone
domain Z2 "z2" level zone
component Web1 "w1" type vm max_repair "20m"
component Web2 "w2" type vm max_repair "50m"
component Db1 "d1" type db
component Db2 "d2" type db
placed(Web1, Z1)
placed(Web2, Z2)
placed(Db1, Z1)
placed(Db2, Z2)
role Web "web" needs 2
role Db "db" needs 1 mode failover switchover "60s"
fulfils(Web1, Web)
fulfils(Web2, Web)
fulfils(Db1, Db).primary()
fulfils(Db2, Db)
service Shop "shop" rto "30m"
requires(Shop, Web)
requires(Shop, Db)
scenario Vms "both vms"
fails(Vms, Web1)
fails(Vms, Web2)
scenario Zone1 "zone 1"
fails(Zone1, Z1)
scenario Primary "primary"
fails(Primary, Db1)
scenario Both "both dbs"
fails(Both, Db1)
fails(Both, Db2)
{extra}"#
    )
}

fn verify(text: &str) -> (Run, String) {
    let (_dir, path) = fixture(text);
    let run = infracle(&["verify", &path]);
    let out = run.stdout.clone();
    (run, out)
}

fn rto_line<'a>(out: &'a str, head: &str) -> &'a str {
    out.lines()
        .find_map(|l| l.strip_prefix(&format!("meets_rto({head}): ")))
        .unwrap_or_else(|| panic!("no meets_rto({head}) in:\n{out}"))
}

#[test]
fn met_names_the_switchover_that_set_the_time() {
    let (_, out) = verify(&model("meets_rto(Shop, Primary)\n"));
    // Db2 is up, so the role is back one switchover after the primary failed. The primary has
    // no max_repair, so 60s is the latest, not the exact time.
    assert_eq!(
        rto_line(&out, "Shop, Primary"),
        "met  (recovers within 60s by switchover of Db; objective 30m)"
    );
}

#[test]
fn unmet_names_the_repair_and_the_nodes_on_the_way() {
    // The 2-of-2 role waits for the slower VM: 50m, longer than the 30m objective.
    let (run, out) = verify(&model("meets_rto(Shop, Vms)\n"));
    let line = rto_line(&out, "Shop, Vms");
    assert_eq!(
        line,
        "unmet  (recovers at 50m by repair of Web2 via Web; objective 30m)"
    );
    assert!(out.contains("asserted at"), "{out}");
    assert_eq!(run.code, 1, "{out}");
}

#[test]
fn a_k_of_n_role_takes_the_kth_smallest_member() {
    let text = model("meets_rto(Shop, Vms)\n")
        .replace("role Web \"web\" needs 2", "role Web \"web\" needs 1");
    let (_, out) = verify(&text);
    assert_eq!(
        rto_line(&out, "Shop, Vms"),
        "met  (recovers at 20m by repair of Web1 via Web; objective 30m)"
    );
}

#[test]
fn an_event_without_max_repair_that_the_verdict_waits_on_is_named() {
    // Z1 hosts Web1 and Db1. Web needs both VMs, so it waits for Z1 and for nothing else.
    let (run, out) = verify(&model("meets_rto(Shop, Zone1)\n"));
    assert_eq!(
        rto_line(&out, "Shop, Zone1"),
        "not decided (RepairUnbounded: Z1)"
    );
    assert_eq!(run.code, 2, "{out}");
}

#[test]
fn not_decided_adds_the_mean_recovery_when_mttr_gives_one() {
    let text = model("meets_rto(Shop, Zone1)\n").replace(
        "domain Z1 \"z1\" level zone",
        "domain Z1 \"z1\" level zone mttr \"3h\"",
    );
    let (_, out) = verify(&text);
    assert_eq!(
        rto_line(&out, "Shop, Zone1"),
        "not decided (RepairUnbounded: Z1; mean recovery 3h from mttr)"
    );
}

#[test]
fn repair_unbounded_lists_every_event_waited_on_by_name() {
    let text = model("meets_rto(Shop, Both)\n").replace(
        "component Db1 \"d1\" type db",
        "component Db1 \"d1\" type db mttr \"5m\"",
    );
    let (_, out) = verify(&text);
    // Both databases are down, neither has max_repair, and the role needs one of them.
    // Repairing either alone is enough, so the verdict waits on both, in name order. The mean
    // counts Db1 at its mttr and Db2 as never, which already brings the role back.
    assert_eq!(
        rto_line(&out, "Shop, Both"),
        "not decided (RepairUnbounded: Db1, Db2; mean recovery 5m from mttr)"
    );
}

#[test]
fn an_unbounded_event_the_service_does_not_wait_on_is_left_out() {
    // Db1 is unbounded too, but Db2 is up: the switchover covers it.
    let text = model("meets_rto(Shop, Vms)\n")
        .replace("fails(Vms, Web2)\n", "fails(Vms, Web2)\nfails(Vms, Db1)\n");
    let (_, out) = verify(&text);
    assert_eq!(
        rto_line(&out, "Shop, Vms"),
        "unmet  (recovers at 50m by repair of Web2 via Web; objective 30m)"
    );
}

#[test]
fn an_unmet_time_is_a_lower_bound_when_an_unbounded_event_could_add_to_it() {
    // Web2 takes 50m even if Z1 is repaired at once, so the verdict is unmet; Z1 itself has
    // no bound, so 50m is only the earliest.
    let text = model("meets_rto(Shop, Vms)\n")
        .replace("fails(Vms, Web2)\n", "fails(Vms, Web2)\nfails(Vms, Z1)\n");
    let (_, out) = verify(&text);
    assert_eq!(
        rto_line(&out, "Shop, Vms"),
        "unmet  (recovers no earlier than 50m by repair of Web2 via Web; objective 30m)"
    );
}

#[test]
fn a_service_without_rto_cannot_be_asserted() {
    let text = model("meets_rto(Shop, Primary)\n").replace(" rto \"30m\"", "");
    let (_dir, path) = fixture(&text);
    for command in ["check", "verify"] {
        let run = infracle(&[command, &path]);
        assert!(
            run.stdout.contains("error[InvalidClause]")
                && run.stdout.contains("`meets_rto` needs service `Shop`"),
            "{command}: {}",
            run.stdout
        );
        assert_eq!(run.code, 1, "{command}");
        assert!(!run.stdout.contains("meets_rto(Shop"), "{}", run.stdout);
    }
}

#[test]
fn max_repair_belongs_to_domains_and_components_only() {
    let text = model("").replace(
        "role Web \"web\" needs 2",
        "role Web \"web\" needs 2 max_repair \"1h\"",
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["check", &path]);
    assert!(
        run.stdout.contains("error[UnknownClause]"),
        "{}",
        run.stdout
    );
    let text = model("").replace(
        "role Web \"web\" needs 2",
        "role Web \"web\" needs 2 rto \"1h\"",
    );
    let (_dir, path) = fixture(&text);
    let run = infracle(&["check", &path]);
    assert!(
        run.stdout.contains("error[UnknownClause]"),
        "{}",
        run.stdout
    );
}

#[test]
fn soft_dependencies_do_not_delay_recovery() {
    let text = model("requires(Shop, Cache).soft()\nmeets_rto(Shop, Cached)\n").replace(
        "service Shop",
        "component Cx \"c\" type cache\nplaced(Cx, Z1)\nrole Cache \"cache\" needs 1\nfulfils(Cx, Cache)\nscenario Cached \"cache\"\nfails(Cached, Cx)\nservice Shop",
    );
    let (_, out) = verify(&text);
    assert_eq!(
        rto_line(&out, "Shop, Cached"),
        "met  (recovers at 0s; objective 30m)"
    );
}

#[test]
fn the_basis_does_not_change_the_recovery_verdicts() {
    let path = format!("{}.infra", sample("checkout/checkout"));
    let rto_lines = |out: &str| {
        out.lines()
            .filter(|l| l.starts_with("meets_rto("))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let estimate = infracle(&["verify", &path]);
    let sla = infracle(&["verify", &path, "--basis", "sla"]);
    assert_eq!(rto_lines(&sla.stdout), rto_lines(&estimate.stdout));
    assert_eq!(rto_lines(&sla.stdout).len(), 3);
}
