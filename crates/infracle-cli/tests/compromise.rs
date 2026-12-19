//! Compromise resilience (docs/compromise.md), through the binary: the sample's sets and
//! verdicts against the prototype's oracle, its two variants, the prototype's own office model,
//! the `check` block of the doc, every diagnostic of the table "Diagnostics", the empty set, the exit
//! codes, `--max-set`, and each way a firewall admits a source. S2a's additions to S1:
//! `keepsSource` (the prototype's four variants, and chains of relays), the `not decided` of an
//! origin that reaches nothing, and no `OrphanComponent` for a source a firewall names. S2b's
//! `passthrough`: the prototype's three variants, a relay that is never a source itself, chains,
//! and its `InvalidClause`.

mod common;
use common::*;

const SHOP: &str = "compromise/shop.infra";

/// The lines of an oracle file of the prototype.
fn oracle(name: &str) -> Vec<String> {
    std::fs::read_to_string(
        repo_root()
            .join("crates/infracle-cli/tests/oracle")
            .join(name),
    )
    .expect("the oracle exists")
    .lines()
    .map(String::from)
    .collect()
}

/// The `resistsCompromise` blocks of `compromise` output in the prototype's spelling:
/// `resistsCompromise(T, n).from(N): verdict  sets: {A}, {B, C}` or `sets: none`.
fn verdicts(stdout: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut sets: Vec<String> = Vec::new();
    let mut head: Option<String> = None;
    let flush = |head: &mut Option<String>, sets: &mut Vec<String>, out: &mut Vec<String>| {
        if let Some(h) = head.take() {
            let listed = if sets.is_empty() {
                "none".to_string()
            } else {
                sets.join(", ")
            };
            out.push(format!("{h}  sets: {listed}"));
            sets.clear();
        }
    };
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("resistsCompromise(") {
            flush(&mut head, &mut sets, &mut out);
            let (call, tail) = rest.split_once(") from ").expect("`) from ` in the head");
            let (origin, verdict) = tail.split_once(": ").expect("a verdict");
            head = Some(format!(
                "resistsCompromise({call}).from({origin}): {verdict}"
            ));
        } else if let Some(set) = line.strip_prefix("    {") {
            sets.push(format!("{{{set}"));
        }
    }
    flush(&mut head, &mut sets, &mut out);
    // The count line agrees with the sets listed under it.
    for block in stdout.split("resistsCompromise(").skip(1) {
        if block.lines().next().unwrap().contains(": not decided (") {
            // Nothing was searched: no count line, no set.
            assert_eq!(
                block.lines().filter(|l| !l.is_empty()).count(),
                1,
                "{block}"
            );
            continue;
        }
        let count: usize = block
            .lines()
            .find_map(|l| l.strip_prefix("  minimal compromise sets (size <= "))
            .and_then(|l| l.rsplit_once(": "))
            .map(|(_, n)| n.parse().unwrap())
            .expect("a count line");
        let listed = block.lines().filter(|l| l.starts_with("    {")).count();
        assert_eq!(count, listed, "{block}");
    }
    out
}

/// The components `Unguarded` names, sorted, as the prototype's `unguarded:` line.
fn unguarded(stdout: &str) -> String {
    let mut names: Vec<&str> = stdout
        .lines()
        .filter(|l| l.contains("warning[Unguarded]: `"))
        .map(|l| {
            l.split_once("warning[Unguarded]: `")
                .unwrap()
                .1
                .split('`')
                .next()
                .unwrap()
        })
        .collect();
    names.sort_unstable();
    format!("unguarded: {}", names.join(", "))
}

fn compromise(path: &str) -> Run {
    infracle(&["compromise", path])
}

/// The one verdict line, in the prototype's spelling, whose head starts with `head`.
fn verdict_of(stdout: &str, head: &str) -> String {
    verdicts(stdout)
        .into_iter()
        .find(|l| l.starts_with(head))
        .unwrap_or_else(|| panic!("no {head} in\n{stdout}"))
}

fn sets_of(line: &str) -> &str {
    line.split_once("  sets: ").unwrap().1
}

// ---- the sample against the prototype ----------------------------------------------------------

#[test]
fn the_sample_gives_the_prototypes_six_verdicts_and_sets() {
    let run = compromise(&sample(SHOP));
    assert_eq!(run.code, 1, "{}", run.stdout);
    let want = oracle("compromise.txt");
    assert_eq!(unguarded(&run.stdout), want[0]);
    let checks: Vec<String> = want
        .iter()
        .filter(|l| l.starts_with("resistsCompromise("))
        .cloned()
        .collect();
    assert_eq!(checks.len(), 6);
    assert_eq!(verdicts(&run.stdout), checks);
}

#[test]
fn the_sample_output_has_the_shape_of_the_doc() {
    let run = infracle(&["compromise", "samples/compromise/shop.infra"]);
    let head = "\
bounds: minimal compromise sets up to size 3; routes and firewalls only, no port, egress rule or credential is read; every element is up
samples/compromise/shop.infra:37:7: warning[Unguarded]: `Metrics` has no `guardedBy`: anyone the routes carry can connect to it

resistsCompromise(Orders, 1) from Internet: unmet
  minimal compromise sets (size <= 3): 2
    {AppA}
    {AppC}

resistsCompromise(Orders, 1) from CorpLan: unmet
";
    assert!(run.stdout.starts_with(head), "{}", run.stdout);
    assert!(run.stdout.contains(
        "\nresistsCompromise(Audit, 3) from Internet: met\n  minimal compromise sets (size <= 3): 0\n"
    ));
}

#[test]
fn verify_carries_the_verdicts_and_the_warning() {
    let run = infracle(&["verify", &sample(SHOP)]);
    assert_eq!(run.code, 1);
    assert_eq!(unguarded(&run.stdout), "unguarded: Metrics");
    assert_eq!(
        verdicts(&run.stdout),
        oracle("compromise.txt")
            .into_iter()
            .filter(|l| l.starts_with("resistsCompromise("))
            .collect::<Vec<_>>()
    );
    assert!(run
        .stdout
        .lines()
        .next()
        .unwrap()
        .ends_with("; minimal compromise sets up to size 3, routes and firewalls only, no port, egress rule or credential is read; every element is up"));
}

#[test]
fn the_check_block_of_the_doc_with_no_orphan_component() {
    let run = infracle(&["check", "samples/compromise/shop.infra"]);
    assert_eq!(run.code, 0);
    assert_eq!(
        run.stdout,
        "\
bounds: static checks only; no numeric bound applies
samples/compromise/shop.infra:37:7: warning[Unguarded]: `Metrics` has no `guardedBy`: anyone the routes carry can connect to it

ok
"
    );
}

#[test]
fn without_the_new_syntax_the_five_are_orphans() {
    // The doc's count: the same model before S1 gives these five `OrphanComponent`.
    let mut text = String::new();
    for line in sample_text(SHOP).lines() {
        if line.starts_with("resistsCompromise") || line.contains(": Firewall = ") {
            continue;
        }
        let mut line = line.to_string();
        for field in [", guardedBy: [", ", forwardsTo: ["] {
            if let Some(at) = line.find(field) {
                let end = at + line[at..].find(']').unwrap() + 1;
                line.replace_range(at..end, "");
            }
        }
        text.push_str(&line);
        text.push('\n');
    }
    let (_dir, path) = fixture(&text);
    let run = infracle(&["check", &path]);
    let mut orphans: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| l.contains("warning[OrphanComponent]"))
        .map(|l| l.split('`').nth(1).unwrap())
        .collect();
    orphans.sort_unstable();
    assert_eq!(
        orphans,
        ["Alb", "Audit", "Bastion", "Metrics", "Reports"],
        "{}",
        run.stdout
    );
}

#[test]
fn a_cdn_in_front_of_the_alb_leaves_the_order_sets_unchanged() {
    let text = sample_text(SHOP)
        .edit(
            r#"const AlbSg: Firewall = { label: "alb", allowsAll: true }"#,
            r#"const AlbSg: Firewall = { label: "alb", allows: [Cdn] }
const Front: Role = { label: "front", needs: 1 }
const Cdn: Component = { label: "CDN", type: "cdn", scope: "global", attaches: [Internet], forwardsTo: [Front] }"#,
        )
        .edit("forwardsTo: [AppRole]", "forwardsTo: [AppRole], fulfils: [Front]");
    let (_dir, path) = fixture(&text);
    let run = compromise(&path);
    let want = oracle("compromise.txt");
    let chain = want
        .iter()
        .find_map(|l| l.strip_prefix("variant relay chain: Orders from Internet: "))
        .unwrap();
    let got = verdict_of(&run.stdout, "resistsCompromise(Orders, 1).from(Internet)");
    assert_eq!(sets_of(&got), chain, "{}", run.stdout);
    // The ALB admits only the CDN: the attacker cannot skip it.
    let direct = text.edit("forwardsTo: [Front]", "");
    let (_dir2, path2) = fixture(&direct);
    let run = compromise(&path2);
    let got = verdict_of(&run.stdout, "resistsCompromise(Orders, 1).from(Internet)");
    assert_eq!(sets_of(&got), "none", "{}", run.stdout);
}

/// The sets the prototype prints for one of its variants.
fn variant(prefix: &str) -> String {
    oracle("compromise.txt")
        .iter()
        .find_map(|l| l.strip_prefix(prefix))
        .unwrap_or_else(|| panic!("no {prefix}"))
        .to_string()
}

const NAT_A: &str =
    r#"const NatA: Component = { label: "NAT (1a)", type: "nat", in: Az1, attaches: [PublicA] }"#;

#[test]
fn a_nat_instance_is_a_hop_that_can_be_taken_over() {
    let text = sample_text(SHOP).edit(
        NAT_A,
        r#"const NatA: Component = { label: "NAT (1a)", type: "vm", in: Az1, attaches: [PublicA] }"#,
    );
    let (_dir, path) = fixture(&text);
    let run = compromise(&path);
    let got = verdict_of(&run.stdout, "resistsCompromise(Metrics, 1).from(Internet)");
    assert_eq!(
        sets_of(&got),
        variant("variant NAT instance: Metrics from Internet: ")
    );
    // The prototype's `unguarded` rule on this variant gives both.
    assert_eq!(unguarded(&run.stdout), "unguarded: Metrics, NatA");
}

#[test]
fn compromisable_true_makes_the_nat_a_foothold_without_changing_its_type() {
    let text = sample_text(SHOP).edit(
        NAT_A,
        r#"const NatA: Component = { label: "NAT (1a)", type: "nat", in: Az1, attaches: [PublicA], compromisable: true }"#,
    );
    let (_dir, path) = fixture(&text);
    let run = compromise(&path);
    let got = verdict_of(&run.stdout, "resistsCompromise(Metrics, 1).from(Internet)");
    assert_eq!(
        sets_of(&got),
        variant("variant NAT compromisable: Metrics from Internet: ")
    );
    assert_eq!(unguarded(&run.stdout), "unguarded: Metrics, NatA");
}

#[test]
fn compromisable_false_takes_the_bastion_out() {
    let text = sample_text(SHOP).edit(
        "guardedBy: [BastionSg] }",
        "guardedBy: [BastionSg], compromisable: false }",
    );
    let (_dir, path) = fixture(&text);
    let run = compromise(&path);
    let got = verdict_of(&run.stdout, "resistsCompromise(Audit, 1).from(CorpLan)");
    assert_eq!(
        sets_of(&got),
        variant("variant bastion not compromisable: Audit from CorpLan: ")
    );
    assert!(got.contains(": met "), "{got}");
    // Orders from CorpLan loses {Bastion} too.
    let orders = verdict_of(&run.stdout, "resistsCompromise(Orders, 1).from(CorpLan)");
    assert_eq!(sets_of(&orders), "{AppA}, {AppC}, {Reports}");
}

#[test]
fn only_compute_types_are_compromisable_by_default() {
    // The same unguarded component on the Internet's network, under each type.
    for (ty, sets) in [
        ("vm", "{Box}"),
        ("container", "{Box}"),
        ("function", "{Box}"),
        ("lb", "none"),
        ("nat", "none"),
        ("rdbms", "none"),
        ("Vm", "none"),
    ] {
        let (_dir, path) = with_net(&format!(
            r#"const Box: Component = {{ label: "box", type: "{ty}", in: Site, attaches: [Pub] }}
const TSg: Firewall = {{ label: "t", allows: [Box] }}
const T: Component = {{ label: "t", type: "db", in: Site, attaches: [Pub], guardedBy: [TSg] }}
resistsCompromise(T, 3)
"#
        ));
        let run = compromise(&path);
        let got = verdict_of(&run.stdout, "resistsCompromise(T, 3)");
        assert_eq!(sets_of(&got), sets, "{ty}: {}", run.stdout);
        let warned = run.stdout.contains("warning[Unguarded]: `Box`");
        assert_eq!(warned, sets != "none", "{ty}: {}", run.stdout);
    }
    // A component with no `type` is not compute either.
    let (_dir, path) = with_net(
        r#"const Box: Component = { label: "box", in: Site, attaches: [Pub] }
const TSg: Firewall = { label: "t", allows: [Box] }
const T: Component = { label: "t", type: "db", in: Site, attaches: [Pub], guardedBy: [TSg] }
resistsCompromise(T, 3)
"#,
    );
    let run = compromise(&path);
    assert_eq!(
        sets_of(&verdict_of(&run.stdout, "resistsCompromise(T, 3)")),
        "none"
    );
}

// ---- a model of our own against the prototype --------------------------------------------------

/// The prototype's `office` model (`python3 prototype/compromise_proto.py office`).
const OFFICE: &str = r#"const Site: Region = { label: "本社" }
const Internet: Network = { label: "インターネット", routes: { Dmz: Gw } }
const Corp: Network = { label: "社内", in: Site }
const Dmz: Network = { label: "DMZ", in: Site, partOf: Corp, routes: { default: Gw } }
const Apps: Network = { label: "アプリ", in: Site, partOf: Corp }
const Ops: Network = { label: "運用", in: Site, partOf: Corp }
const Data: Network = { label: "データ", in: Site, partOf: Corp }
const Gw: Component = { label: "gateway", type: "igw", in: Site, attaches: [Internet, Dmz] }

const ProxySg: Firewall = { label: "proxy", allowsAll: true }
const WebSg: Firewall = { label: "web", allows: [ProxySg] }
const JumpSg: Firewall = { label: "jump", allows: [WebSg] }
const AdminSg: Firewall = { label: "admin", allows: [JumpSg, AdminSg] }
const BackupSg: Firewall = { label: "backup", allows: [Corp] }
const VaultSg: Firewall = { label: "vault", allows: [AdminSg, BackupSg, Monitor] }

const WebRole: Role = { label: "web", needs: 1 }
const Secrets: Role = { label: "secrets", needs: 1 }
const Proxy: Component = { label: "nginx (VM)", type: "lb", compromisable: true, in: Site, attaches: [Dmz], guardedBy: [ProxySg], forwardsTo: [WebRole] }
const Web1: Component = { label: "web 1", type: "container", in: Site, attaches: [Apps], guardedBy: [WebSg], fulfils: [WebRole] }
const Web2: Component = { label: "web 2", type: "container", in: Site, attaches: [Apps], guardedBy: [WebSg], fulfils: [WebRole] }
const Jump: Component = { label: "jump", type: "vm", in: Site, attaches: [Dmz], guardedBy: [JumpSg] }
const Admin: Component = { label: "admin", type: "vm", in: Site, attaches: [Ops], guardedBy: [AdminSg] }
const Admin2: Component = { label: "admin 2", type: "vm", compromisable: false, in: Site, attaches: [Ops], guardedBy: [AdminSg] }
const Monitor: Component = { label: "monitor", type: "function", in: Site, attaches: [Ops] }
const Backup: Component = { label: "backup", type: "nas", compromisable: true, in: Site, attaches: [Data], guardedBy: [BackupSg] }
const Vault: Component = { label: "vault", type: "kms", in: Site, attaches: [Data], guardedBy: [VaultSg], fulfils: [Secrets] }

resistsCompromise(Vault, 1)
resistsCompromise(Secrets, 4)
resistsCompromise(Vault, 0).from(Corp)
resistsCompromise(Admin2, 3)
"#;

#[test]
fn the_office_model_matches_both_methods_of_the_prototype() {
    let (_dir, path) = fixture(OFFICE);
    let run = compromise(&path);
    assert_eq!(run.code, 1, "{}", run.stdout);
    let want = oracle("compromise-office.txt");
    assert_eq!(unguarded(&run.stdout), want[0]);
    assert_eq!(verdicts(&run.stdout), want[1..].to_vec(), "{}", run.stdout);
    // The check whose n is above the default largest set is searched up to n.
    assert!(run
        .stdout
        .contains("resistsCompromise(Secrets, 4) from Internet: unmet\n  minimal compromise sets (size <= 4): 8\n"));
}

#[test]
fn max_set_below_n_still_searches_up_to_n() {
    let (_dir, path) = fixture(OFFICE);
    let run = infracle(&["compromise", "--max-set", "1", &path]);
    assert!(run
        .stdout
        .starts_with("bounds: minimal compromise sets up to size 1;"));
    // n = 1: only sets of size 1 are searched, and there are none.
    assert!(run.stdout.contains(
        "resistsCompromise(Vault, 1) from Internet: met\n  minimal compromise sets (size <= 1): 0\n"
    ));
    // n = 4 > 1: searched up to 4, the same ten sets.
    let office = oracle("compromise-office.txt");
    let secrets = verdict_of(&run.stdout, "resistsCompromise(Secrets, 4).from(Internet)");
    assert_eq!(secrets, office[2]);
    // n = 3 > 1: the two sets of size 2.
    let admin = verdict_of(&run.stdout, "resistsCompromise(Admin2, 3).from(Internet)");
    assert_eq!(admin, office[4]);
    // --max-set 0 with n = 0: only the empty set is tried.
    let run = infracle(&["compromise", "--max-set", "0", &path]);
    assert!(run.stdout.contains(
        "resistsCompromise(Vault, 0) from Corp: met\n  minimal compromise sets (size <= 0): 0\n"
    ));
    assert_eq!(run.code, 1, "Secrets and Admin2 stay unmet");
}

#[test]
fn a_larger_max_set_lists_larger_sets_without_changing_the_verdict() {
    let (_dir, path) = fixture(OFFICE);
    let run = infracle(&["compromise", "--max-set", "2", &path]);
    let vault = verdict_of(&run.stdout, "resistsCompromise(Vault, 1).from(Internet)");
    assert_eq!(
        vault,
        "resistsCompromise(Vault, 1).from(Internet): met  sets: {Backup, Proxy}, {Backup, Web1}, {Backup, Web2}, {Monitor, Proxy}, {Monitor, Web1}, {Monitor, Web2}"
    );
}

// ---- diagnostics -------------------------------------------------------------------------------

const NET: &str = r#"const Site: Region = { label: "site" }
const Internet: Network = { label: "internet", routes: { Pub: Gw } }
const Vpc: Network = { label: "vpc", in: Site }
const Pub: Network = { label: "public", in: Site, partOf: Vpc, routes: { default: Gw } }
const Priv: Network = { label: "private", in: Site, partOf: Vpc }
const Isle: Network = { label: "isolated", in: Site }
const Gw: Component = { label: "gw", type: "igw", in: Site, attaches: [Internet, Pub] }
"#;

fn with_net(extra: &str) -> (tempfile::TempDir, String) {
    fixture(&format!("{NET}{extra}"))
}

/// The `code` and message of every error and warning line.
fn diagnostics(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| {
            let at = l.find(": error[").or_else(|| l.find(": warning["))?;
            Some(l[at + 2..].to_string())
        })
        .collect()
}

#[test]
fn unguarded_names_only_the_reachable_compute_without_a_firewall() {
    let (_dir, path) = with_net(
        r#"const Open: Component = { label: "open", type: "vm", in: Site, attaches: [Pub] }
const Hidden: Component = { label: "hidden", type: "vm", in: Site, attaches: [Isle] }
const Vendor: Component = { label: "vendor", type: "db", in: Site, attaches: [Pub] }
resistsCompromise(Vendor, 1)
"#,
    );
    let run = compromise(&path);
    let unguarded: Vec<String> = diagnostics(&run.stdout)
        .into_iter()
        .filter(|d| d.contains("[Unguarded]"))
        .collect();
    assert_eq!(
        unguarded,
        ["warning[Unguarded]: `Open` has no `guardedBy`: anyone the routes carry can connect to it"]
    );
    // No check, no attacker: no warning.
    let (_dir, path) = with_net(
        r#"const Open: Component = { label: "open", type: "vm", in: Site, attaches: [Pub] }
"#,
    );
    let run = infracle(&["check", &path]);
    assert!(!run.stdout.contains("Unguarded"), "{}", run.stdout);
}

#[test]
fn untyped_names_the_reachable_component_with_no_type_and_no_compromisable() {
    // A component with no `type` is counted as one that cannot be taken over; the warning says
    // so where the attacker can connect to it (docs/compromise.md, Diagnostics).
    let (_dir, path) = with_net(
        r#"const Box: Component = { label: "box", in: Site, attaches: [Pub] }
const Hidden: Component = { label: "hidden", in: Site, attaches: [Isle] }
const Written: Component = { label: "written", compromisable: false, in: Site, attaches: [Pub] }
const Db: Component = { label: "db", type: "rdbms", in: Site, attaches: [Pub] }
resistsCompromise(Db, 1)
"#,
    );
    for cmd in ["check", "compromise", "verify"] {
        let run = infracle(&[cmd, &path]);
        let untyped: Vec<String> = diagnostics(&run.stdout)
            .into_iter()
            .filter(|d| d.contains("[Untyped]"))
            .collect();
        assert_eq!(
            untyped,
            ["warning[Untyped]: `Box` has no `type` and no `compromisable`, and the attacker can \
              connect to it: it is counted as one that cannot be taken over"],
            "{cmd}: {}",
            run.stdout
        );
        // It is not compromisable, so it is no `Unguarded` component.
        assert!(!run.stdout.contains("[Unguarded]"), "{cmd}: {}", run.stdout);
    }
    // `compromisable: true` makes it a compute: `Unguarded` instead of `Untyped`.
    let (_dir, path) = with_net(
        r#"const Box: Component = { label: "box", compromisable: true, in: Site, attaches: [Pub] }
const Db: Component = { label: "db", type: "rdbms", in: Site, attaches: [Pub] }
resistsCompromise(Db, 1)
"#,
    );
    let found = diagnostics(&compromise(&path).stdout);
    assert!(
        found.iter().any(|d| d.contains("[Unguarded]: `Box`")),
        "{found:?}"
    );
    assert!(!found.iter().any(|d| d.contains("[Untyped]")), "{found:?}");
}

#[test]
fn unguarded_is_not_a_warning_of_avail_or_the_diagram() {
    let run = infracle(&["avail", &sample(SHOP)]);
    assert!(!run.stdout.contains("Unguarded"), "{}", run.stdout);
    let run = infracle(&["diagram", &sample(SHOP)]);
    assert!(run.stderr.is_empty(), "{}", run.stderr);
}

#[test]
fn no_attacker_origin_without_a_network_named_internet() {
    let text = r#"const Site: Region = { label: "site" }
const Lan: Network = { label: "lan", in: Site }
const Db: Component = { label: "db", type: "db", in: Site, attaches: [Lan] }
resistsCompromise(Db, 1)
resistsCompromise(Db, 1).from(Lan)
"#;
    let (_dir, path) = fixture(text);
    let run = compromise(&path);
    assert_eq!(run.code, 1);
    let diags = diagnostics(&run.stdout);
    assert_eq!(diags.len(), 1, "{}", run.stdout);
    assert!(
        diags[0].starts_with("error[NoAttackerOrigin]: "),
        "{diags:?}"
    );
    // A declaration named Internet that is not a network does not help.
    let (_dir, path) = fixture(&text.edit(
        "const Lan:",
        "const Internet: Component = { label: \"i\", type: \"vm\", in: Site, attaches: [Lan] }\nconst Lan:",
    ));
    let run = compromise(&path);
    assert!(
        run.stdout.contains("error[NoAttackerOrigin]"),
        "{}",
        run.stdout
    );
    // With the `.from` only, no error.
    let (_dir, path) = fixture(&text.edit("resistsCompromise(Db, 1)\n", ""));
    let run = compromise(&path);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
}

#[test]
fn wrong_kind_in_each_new_field_and_argument() {
    let cases = [
        (
            r#"const R: Role = { label: "r", needs: 1 }
const A: Component = { label: "a", type: "vm", in: Site, attaches: [Pub], guardedBy: [R], fulfils: [R] }"#,
            "`R` is a role, expected a firewall",
        ),
        (
            r#"const B: Component = { label: "b", type: "vm", in: Site, attaches: [Pub] }
const A: Component = { label: "a", type: "lb", in: Site, attaches: [Pub], forwardsTo: [B] }"#,
            "`B` is a component, expected a role",
        ),
        (
            r#"const R: Role = { label: "r", needs: 1 }
const M: Component = { label: "m", type: "vm", in: Site, attaches: [Pub], fulfils: [R] }
const F: Firewall = { label: "f", allows: [R] }"#,
            "`R` is a role, expected a firewall or a component or a network",
        ),
        (
            r#"const S: Service = { label: "s" }
resistsCompromise(S, 1)"#,
            "`S` is a service, expected a component or a role",
        ),
        (
            r#"const A: Component = { label: "a", type: "vm", in: Site, attaches: [Pub] }
resistsCompromise(A, 1).from(Gw)"#,
            "`Gw` is a component, expected a network",
        ),
        (
            r#"const A: Component = { label: "a", type: "vm", in: Site, attaches: [Pub] }
resistsCompromise(A, 1.5)"#,
            "`resistsCompromise` takes a whole number of compromised components",
        ),
    ];
    for (extra, message) in cases {
        let (_dir, path) = with_net(extra);
        let run = compromise(&path);
        assert_eq!(run.code, 1, "{extra}");
        let errors: Vec<String> = diagnostics(&run.stdout)
            .into_iter()
            .filter(|d| d.starts_with("error"))
            .collect();
        assert_eq!(errors, [format!("error[WrongKind]: {message}")], "{extra}");
    }
}

#[test]
fn invalid_clause_for_allows_all_with_allows_and_for_a_relay_that_is_a_hop() {
    let (_dir, path) = with_net(
        r#"const F: Firewall = { label: "f", allowsAll: true, allows: [Pub] }
"#,
    );
    let run = compromise(&path);
    assert_eq!(
        diagnostics(&run.stdout),
        ["error[InvalidClause]: firewall `F` has `allowsAll: true`, which admits every source; it takes no `allows` besides"]
    );
    // `allowsAll: false` beside `allows` is no error.
    let (_dir, path) = with_net(
        r#"const F: Firewall = { label: "f", allowsAll: false, allows: [Pub] }
"#,
    );
    assert!(!compromise(&path).stdout.contains("error["));
    let text = NET.edit(
        "const Gw: Component = { label: \"gw\", type: \"igw\", in: Site, attaches: [Internet, Pub] }",
        "const Gw: Component = { label: \"gw\", type: \"igw\", in: Site, attaches: [Internet, Pub], forwardsTo: [R] }\nconst R: Role = { label: \"r\", needs: 1 }\nconst A: Component = { label: \"a\", type: \"vm\", in: Site, attaches: [Priv], fulfils: [R] }",
    );
    let (_dir, path) = fixture(&text);
    let run = compromise(&path);
    let errors = diagnostics(&run.stdout);
    assert_eq!(errors.len(), 2, "{}", run.stdout);
    for e in errors {
        assert!(
            e.starts_with(
                "error[InvalidClause]: component `Gw` has `forwardsTo` and is a hop of a route of "
            ),
            "{e}"
        );
    }
}

// ---- sets, verdicts and exit codes ---------------------------------------------------------------

#[test]
fn the_empty_set_is_printed_and_is_the_only_set() {
    let (_dir, path) = with_net(
        r#"const Open: Component = { label: "open", type: "vm", in: Site, attaches: [Pub] }
const Db: Component = { label: "db", type: "db", in: Site, attaches: [Pub] }
resistsCompromise(Db, 0)
"#,
    );
    let run = compromise(&path);
    assert_eq!(run.code, 1);
    assert!(
        run.stdout.ends_with(
            "resistsCompromise(Db, 0) from Internet: unmet\n  minimal compromise sets (size <= 3): 1\n    {}\n"
        ),
        "{}",
        run.stdout
    );
}

#[test]
fn exit_codes() {
    // all met: 0
    let (_dir, path) = with_net(
        r#"const Closed: Firewall = { label: "closed" }
const Db: Component = { label: "db", type: "db", in: Site, attaches: [Pub], guardedBy: [Closed] }
resistsCompromise(Db, 3)
"#,
    );
    let run = compromise(&path);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(run
        .stdout
        .contains("resistsCompromise(Db, 3) from Internet: met\n"));
    // no resistsCompromise: no verdict, 0
    let (_dir, path) = with_net(
        r#"const Db: Component = { label: "db", type: "db", in: Site, attaches: [Pub] }
"#,
    );
    let run = compromise(&path);
    assert_eq!(run.code, 0);
    assert!(!run.stdout.contains("resistsCompromise"));
    assert_eq!(
        run.stdout.lines().count(),
        2,
        "bounds and an orphan warning: {}",
        run.stdout
    );
    // an error: 1
    let (_dir, path) = with_net("resistsCompromise(Nope, 1)\n");
    assert_eq!(compromise(&path).code, 1);
    // unmet: 1 (the sample)
    assert_eq!(compromise(&sample(SHOP)).code, 1);
}

#[test]
fn verify_exits_one_on_an_unmet_compromise_check_alone() {
    let (_dir, path) = with_net(
        r#"const Db: Component = { label: "db", type: "db", estimate: 99, in: Site, attaches: [Pub], fulfils: [R] }
const R: Role = { label: "r", needs: 1 }
const S: Service = { label: "s", slo: 90, requires: [R] }
resistsCompromise(Db, 0)
"#,
    );
    let run = infracle(&["verify", &path]);
    assert_eq!(run.code, 1, "{}", run.stdout);
    // The compromise check is the only unmet verdict.
    let unmet: Vec<&str> = run.stdout.lines().filter(|l| l.contains("unmet")).collect();
    assert_eq!(
        unmet,
        ["resistsCompromise(Db, 0) from Internet: unmet"],
        "{}",
        run.stdout
    );
    // Without it, nothing is unmet. (The gateway has no figure, so a flow-less verify can still
    // say not decided about it: 2, never 1.)
    let (_dir, path) = fixture(
        &std::fs::read_to_string(&path)
            .unwrap()
            .edit("resistsCompromise(Db, 0)\n", ""),
    );
    assert_ne!(infracle(&["verify", &path]).code, 1);
}

// ---- how a firewall admits a source --------------------------------------------------------------

/// The sets of `resistsCompromise(T, 3)` for a model on `NET`: a front component `Front` and the
/// target `T`, both on the public network the Internet routes to; `Front` has the firewalls
/// `front_guards`, and `T` admits what `rule` gives its firewall `TSg`.
fn sets_for(rule: &str, front_guards: &str) -> String {
    let (_dir, path) = with_net(&format!(
        r#"const Open: Firewall = {{ label: "open", allowsAll: true }}
const FrontSg: Firewall = {{ label: "front", allows: [FrontSg] }}
const TSg: Firewall = {{ label: "t"{rule} }}
const Front: Component = {{ label: "front", type: "vm", in: Site, attaches: [Pub], guardedBy: [{front_guards}] }}
const T: Component = {{ label: "t", type: "db", in: Site, attaches: [Pub], guardedBy: [TSg] }}
resistsCompromise(T, 3)
"#
    ));
    let run = compromise(&path);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    sets_of(&verdict_of(&run.stdout, "resistsCompromise(T, 3)")).to_string()
}

#[test]
fn firewall_source_rules() {
    // allowsAll: the attacker on the Internet connects straight away.
    assert_eq!(sets_for(", allowsAll: true", "Open"), "{}");
    // neither allows nor allowsAll: nothing is admitted.
    assert_eq!(sets_for("", "Open"), "none");
    assert_eq!(sets_for(", allowsAll: false", "Open"), "none");
    // a component: only that component, once taken over.
    assert_eq!(sets_for(", allows: [Front]", "Open"), "{Front}");
    // a firewall: whatever it guards.
    assert_eq!(sets_for(", allows: [Open]", "Open"), "{Front}");
    assert_eq!(sets_for(", allows: [FrontSg]", "Open"), "none");
    assert_eq!(sets_for(", allows: [FrontSg]", "Open, FrontSg"), "{Front}");
    // a firewall that admits itself: the components it guards reach each other.
    assert_eq!(sets_for(", allows: [TSg]", "Open, TSg"), "{Front}");
    assert_eq!(sets_for(", allows: [TSg]", "Open"), "none");
    // a network: whatever is on it, the attacker's origin included.
    assert_eq!(sets_for(", allows: [Pub]", "Open"), "{Front}");
    assert_eq!(sets_for(", allows: [Internet]", "Open"), "{}");
    assert_eq!(sets_for(", allows: [Priv]", "Open"), "none");
}

#[test]
fn a_network_source_admits_what_is_on_a_network_part_of_it() {
    let text = format!(
        "{NET}{}",
        r#"const Corp: Network = { label: "corp", in: Site }
const Lan: Network = { label: "lan", in: Site, partOf: Corp }
const Db: Component = { label: "db", type: "db", in: Site, attaches: [Lan], guardedBy: [DbSg] }
const DbSg: Firewall = { label: "db", allows: [Corp] }
const Desk: Component = { label: "desk", type: "vm", in: Site, attaches: [Lan] }
resistsCompromise(Db, 0).from(Lan)
resistsCompromise(Desk, 0).from(Corp)
"#
    );
    let (_dir, path) = fixture(&text);
    let run = compromise(&path);
    // The origin Lan is part of Corp, which DbSg admits.
    assert_eq!(
        verdict_of(&run.stdout, "resistsCompromise(Db, 0).from(Lan)"),
        "resistsCompromise(Db, 0).from(Lan): unmet  sets: {}"
    );
    // Corp reaches Lan by its own fabric.
    assert_eq!(
        verdict_of(&run.stdout, "resistsCompromise(Desk, 0).from(Corp)"),
        "resistsCompromise(Desk, 0).from(Corp): unmet  sets: {}"
    );
    // An admitted source the routes do not carry stays out: the Internet has no route to Lan.
    let (_dir, path) = fixture(&text.edit(
        "const DbSg: Firewall = { label: \"db\", allows: [Corp] }",
        "const DbSg: Firewall = { label: \"db\", allowsAll: true }\nresistsCompromise(Db, 3)",
    ));
    let run = compromise(&path);
    assert_eq!(
        verdict_of(&run.stdout, "resistsCompromise(Db, 3).from(Internet)"),
        "resistsCompromise(Db, 3).from(Internet): met  sets: none"
    );
}

#[test]
fn a_preset_takes_the_rule_of_its_type_and_compromisable_overrides_it_both_ways() {
    let text = sample_text(SHOP)
        .edit(
            "const Tokyo:",
            "import { NatGateway, Ec2Instance } from \"aws\"\nconst Tokyo:",
        )
        .edit(
            NAT_A,
            r#"const NatA: NatGateway = { label: "NAT (1a)", in: Az1, attaches: [PublicA] }"#,
        )
        .edit(
            r#"const Bastion: Component = { label: "踏み台", type: "vm", in: Az1, attaches: [PublicA], guardedBy: [BastionSg] }"#,
            r#"const Bastion: Ec2Instance = { label: "踏み台", in: Az1, attaches: [PublicA], guardedBy: [BastionSg] }"#,
        );
    let metrics = |text: &str| {
        let (_dir, path) = fixture(text);
        let run = compromise(&path);
        assert!(!run.stdout.contains("error["), "{}", run.stdout);
        (
            sets_of(&verdict_of(
                &run.stdout,
                "resistsCompromise(Metrics, 1).from(Internet)",
            ))
            .to_string(),
            sets_of(&verdict_of(
                &run.stdout,
                "resistsCompromise(Audit, 1).from(CorpLan)",
            ))
            .to_string(),
        )
    };
    // aws.NatGateway is "nat", aws.Ec2Instance is "vm".
    assert_eq!(
        metrics(&text),
        ("{AppA}, {AppC}".to_string(), "{Bastion}".to_string())
    );
    let overridden = text
        .edit(
            "attaches: [PublicA] }",
            "attaches: [PublicA], compromisable: true }",
        )
        .edit(
            "guardedBy: [BastionSg] }",
            "guardedBy: [BastionSg], compromisable: false }",
        );
    assert_eq!(
        metrics(&overridden),
        ("{AppA}, {AppC}, {NatA}".to_string(), "none".to_string())
    );
}

#[test]
fn a_role_target_is_reached_through_any_member() {
    let (_dir, path) = with_net(
        r#"const Closed: Firewall = { label: "closed" }
const Shut: Component = { label: "shut", type: "db", in: Site, attaches: [Pub], guardedBy: [Closed], fulfils: [R] }
const Open: Component = { label: "open", type: "db", in: Site, attaches: [Pub], fulfils: [R] }
const R: Role = { label: "r", needs: 2 }
resistsCompromise(R, 0)
resistsCompromise(Shut, 0)
"#,
    );
    let run = compromise(&path);
    assert_eq!(
        verdict_of(&run.stdout, "resistsCompromise(R, 0)"),
        "resistsCompromise(R, 0).from(Internet): unmet  sets: {}"
    );
    assert_eq!(
        verdict_of(&run.stdout, "resistsCompromise(Shut, 0)"),
        "resistsCompromise(Shut, 0).from(Internet): met  sets: none"
    );
}

#[test]
fn a_relay_passes_requests_only_to_the_members_it_forwards_to() {
    let (_dir, path) = with_net(
        r#"const LbSg: Firewall = { label: "lb", allowsAll: true }
const BackSg: Firewall = { label: "back", allows: [LbSg] }
const Pool: Role = { label: "pool", needs: 1 }
const Lb: Component = { label: "lb", type: "lb", in: Site, attaches: [Pub], guardedBy: [LbSg], forwardsTo: [Pool] }
const App: Component = { label: "app", type: "vm", in: Site, attaches: [Priv], guardedBy: [BackSg], fulfils: [Pool] }
const Admin: Component = { label: "admin", type: "vm", in: Site, attaches: [Priv], guardedBy: [BackSg] }
resistsCompromise(App, 0)
resistsCompromise(Admin, 3)
"#,
    );
    let run = compromise(&path);
    // The load balancer cannot be taken over, so the attacker reaches App only through it, in its name.
    assert_eq!(
        verdict_of(&run.stdout, "resistsCompromise(App, 0)"),
        "resistsCompromise(App, 0).from(Internet): unmet  sets: {}"
    );
    // Admin admits the load balancer too, but it forwards only to the pool: App first.
    assert_eq!(
        verdict_of(&run.stdout, "resistsCompromise(Admin, 3)"),
        "resistsCompromise(Admin, 3).from(Internet): met  sets: none"
    );
}

/// The text block that follows `marker` in docs/compromise.md.
fn doc_block(marker: &str) -> String {
    let doc = std::fs::read_to_string(repo_root().join("docs/compromise.md")).unwrap();
    let at = doc.find(marker).unwrap_or_else(|| panic!("no {marker}"));
    let start = at + doc[at..].find("```text\n").unwrap() + "```text\n".len();
    let end = start + doc[start..].find("```").unwrap();
    doc[start..end].to_string()
}

#[test]
fn the_docs_check_block_and_output_example_are_the_output() {
    let run = infracle(&["check", "samples/compromise/shop.infra"]);
    assert_eq!(run.stdout, doc_block("**Handling in `check`:**"));
    let run = infracle(&["compromise", "samples/compromise/shop.infra"]);
    let example = doc_block("Example output:");
    assert!(
        run.stdout.starts_with(&example),
        "{example}\n---\n{}",
        run.stdout
    );
}

#[test]
fn a_relay_alone_is_no_orphan_and_from_twice_is_an_error() {
    let (_dir, path) = with_net(
        r#"const Pool: Role = { label: "pool", needs: 1 }
const Lb: Component = { label: "lb", type: "lb", in: Site, attaches: [Pub], forwardsTo: [Pool] }
const App: Component = { label: "app", type: "vm", in: Site, attaches: [Priv], fulfils: [Pool] }
"#,
    );
    let run = infracle(&["check", &path]);
    assert!(
        !run.stdout.contains("`Lb` fulfils no role"),
        "{}",
        run.stdout
    );
    let (_dir, path) = with_net(
        r#"const App: Component = { label: "app", type: "vm", in: Site, attaches: [Priv] }
resistsCompromise(App, 1).from(Pub).from(Priv)
"#,
    );
    let run = compromise(&path);
    assert_eq!(
        diagnostics(&run.stdout)
            .into_iter()
            .filter(|d| d.starts_with("error"))
            .collect::<Vec<_>>(),
        ["error[InvalidClause]: `.from` is given twice"]
    );
}

#[test]
fn verify_without_resists_compromise_keeps_its_bounds_line() {
    let run = infracle(&["verify", &sample("checkout/checkout.infra")]);
    assert_eq!(
        run.stdout.lines().next().unwrap(),
        "bounds: exact availability by ROBDD (node cap 500000); cut sets up to size 3; basis estimate; failover term first order"
    );
}

#[test]
fn unguarded_reads_the_origin_of_every_check() {
    let (_dir, path) = with_net(
        r#"const Desk: Component = { label: "desk", type: "vm", in: Site, attaches: [Isle] }
const Db: Component = { label: "db", type: "db", in: Site, attaches: [Pub] }
resistsCompromise(Db, 1)
resistsCompromise(Desk, 0).from(Isle)
"#,
    );
    let run = compromise(&path);
    assert_eq!(unguarded(&run.stdout), "unguarded: Desk", "{}", run.stdout);
}

/// The nine Component presets that run the user's code (docs/compromise.md, Component roles).
const USER_CODE: [&str; 9] = [
    "aws.Ec2Instance",
    "aws.EcsTask",
    "aws.Lambda",
    "gcp.GceInstance",
    "gcp.GceMemoryOptimizedInstance",
    "gcp.CloudRun",
    "gcp.CloudRunGpu",
    "gcp.CloudRunGpuZonalRedundancy",
    "gcp.CloudFunctions",
];

#[test]
fn the_compute_presets_are_exactly_the_nine_the_doc_names() {
    let run = infracle(&["presets"]);
    assert_eq!(run.code, 0);
    let compute: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| l.contains("  extends Component  "))
        .filter(|l| {
            ["\"vm\"", "\"container\"", "\"function\""]
                .iter()
                .any(|t| l.contains(&format!("  type: {t}  ")))
        })
        .map(|l| l.split("  ").next().unwrap())
        .collect();
    let mut want = USER_CODE.to_vec();
    let mut got = compute.clone();
    want.sort_unstable();
    got.sort_unstable();
    assert_eq!(got, want);
    assert!(!run.stdout.contains("compromisable"));
}

// ---- a target on no network ----------------------------------------------------------------------

#[test]
fn a_target_on_no_network_is_not_decided() {
    let (_dir, path) = fixture(
        r#"const Site: Region = { label: "site" }
const Internet: Network = { label: "internet" }
const Db: Component = { label: "db", type: "db", in: Site }
resistsCompromise(Db, 0)
"#,
    );
    let run = compromise(&path);
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert!(
        run.stdout.ends_with(
            "\nresistsCompromise(Db, 0) from Internet: not decided (the target attaches to no network)\n"
        ),
        "{}",
        run.stdout
    );
    // verify gives the same 2 when nothing else is unmet or not decided.
    let run = infracle(&["verify", &path]);
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert!(run.stdout.ends_with(
        "\nresistsCompromise(Db, 0) from Internet: not decided (the target attaches to no network)\n"
    ));
    // unmet wins over not decided, in either order.
    for checks in [
        "resistsCompromise(Lost, 3)\nresistsCompromise(Open, 0)\n",
        "resistsCompromise(Open, 0)\nresistsCompromise(Lost, 3)\n",
    ] {
        let (_dir, path) = with_net(&format!(
            r#"const Lost: Component = {{ label: "lost", type: "db", in: Site }}
const Open: Component = {{ label: "open", type: "db", in: Site, attaches: [Pub] }}
{checks}"#
        ));
        assert_eq!(compromise(&path).code, 1, "{checks}");
        let run = infracle(&["verify", &path]);
        assert_eq!(run.code, 1, "{}", run.stdout);
        assert!(run.stdout.contains(
            "resistsCompromise(Lost, 3) from Internet: not decided (the target attaches to no network)\n"
        ));
    }
}

#[test]
fn verify_keeps_an_unmet_of_its_other_verdicts_over_a_compromise_not_decided() {
    // checkout-outage has an unmet `outages`; a check on a component with no `attaches`.
    let text = sample_text("checkout/checkout-outage.infra")
        + "\nconst Internet: Network = { label: \"internet\" }\nresistsCompromise(Dns, 0)\n";
    let (_dir, path) = fixture(&text);
    let run = infracle(&["verify", &path]);
    assert!(run.stdout.contains(
        "resistsCompromise(Dns, 0) from Internet: not decided (the target attaches to no network)\n"
    ), "{}", run.stdout);
    assert_eq!(run.code, 1, "{}", run.stdout);
}

#[test]
fn a_role_is_not_decided_only_when_no_member_attaches() {
    let (_dir, path) = with_net(
        r#"const A: Component = { label: "a", type: "db", in: Site, fulfils: [R] }
const B: Component = { label: "b", type: "db", in: Site, fulfils: [R] }
const C: Component = { label: "c", type: "db", in: Site, attaches: [Pub], fulfils: [S] }
const D: Component = { label: "d", type: "db", in: Site, fulfils: [S] }
const R: Role = { label: "r", needs: 1 }
const S: Role = { label: "s", needs: 1 }
resistsCompromise(R, 0)
resistsCompromise(S, 0)
"#,
    );
    let run = compromise(&path);
    assert!(
        run.stdout.contains(
            "resistsCompromise(R, 0) from Internet: not decided (the target attaches to no network)\n"
        ),
        "{}",
        run.stdout
    );
    assert_eq!(
        verdict_of(&run.stdout, "resistsCompromise(S, 0)"),
        "resistsCompromise(S, 0).from(Internet): unmet  sets: {}"
    );
    assert_eq!(run.code, 1);
}

// ---- S2a: keepsSource, an origin that reaches nothing, a source named in `allows` ------------

/// The prototype's S2a variant of the sample: a partner's server on the Internet reaches batch
/// through a Network Load Balancer with no firewall. `keeps` is the NLB's `keepsSource` and
/// `allows` what batch's firewall allows.
fn nlb_variant(keeps: &str, allows: &str) -> String {
    sample_text(SHOP).edit(
        "resistsCompromise(Orders, 1)\n",
        &format!(
            r#"const Partner: Component = {{ label: "partner", type: "external", scope: "external", attaches: [Internet], compromisable: true }}
const BatchRole: Role = {{ label: "batch", needs: 1 }}
const Nlb: Component = {{ label: "NLB", type: "lb", in: Tokyo, attaches: [PublicA], forwardsTo: [BatchRole]{keeps} }}
const BatchSg: Firewall = {{ label: "batch", allows: [{allows}] }}
const Batch: Component = {{ label: "batch", type: "vm", in: Az2, attaches: [PrivateC], guardedBy: [BatchSg], fulfils: [BatchRole] }}
resistsCompromise(Batch, 1)
resistsCompromise(Orders, 1)
"#
        ),
    )
}

#[test]
fn the_four_nlb_variants_of_the_prototype() {
    for (keeps, allows, line) in [
        (
            "",
            "Partner",
            "variant NLB without keepsSource: Batch from Internet: ",
        ),
        (
            ", keepsSource: true",
            "Partner",
            "variant NLB with keepsSource: Batch from Internet: ",
        ),
        (
            ", keepsSource: true",
            "",
            "variant NLB keepsSource, batch allows nothing: Batch from Internet: ",
        ),
        (
            ", keepsSource: true",
            "Nlb",
            "variant NLB keepsSource, batch allows the NLB: Batch from Internet: ",
        ),
    ] {
        let (_dir, path) = fixture(&nlb_variant(keeps, allows));
        let run = compromise(&path);
        let got = verdict_of(&run.stdout, "resistsCompromise(Batch, 1).from(Internet)");
        assert_eq!(sets_of(&got), variant(line), "{line}\n{}", run.stdout);
        // The partner is a foothold with no firewall in every variant.
        assert!(
            run.stdout.contains("warning[Unguarded]: `Partner`"),
            "{}",
            run.stdout
        );
    }
}

#[test]
fn keeps_source_false_is_no_keeps_source() {
    let sets = |keeps: &str| {
        let (_dir, path) = fixture(&nlb_variant(keeps, "Partner"));
        let run = compromise(&path);
        let line = verdict_of(&run.stdout, "resistsCompromise(Batch, 1).from(Internet)");
        sets_of(&line).to_string()
    };
    assert_eq!(sets(", keepsSource: false"), sets(""));
    assert_ne!(sets(", keepsSource: false"), sets(", keepsSource: true"));
}

/// The sets of `Batch` behind `Partner` -> `Front` -> `Back`, by the two relays' `keepsSource`
/// and what batch's firewall allows. The back admits the front only.
fn chain(front_keeps: bool, back_keeps: bool, allows: &str) -> String {
    let keeps = |k: bool| if k { ", keepsSource: true" } else { "" };
    let (_dir, path) = with_net(&format!(
        r#"const Partner: Component = {{ label: "partner", type: "external", scope: "external", attaches: [Internet], compromisable: true }}
const FrontRole: Role = {{ label: "front", needs: 1 }}
const BackRole: Role = {{ label: "back", needs: 1 }}
const Front: Component = {{ label: "front", type: "lb", in: Site, attaches: [Pub], forwardsTo: [FrontRole]{} }}
const BackSg: Firewall = {{ label: "back", allows: [Front] }}
const Back: Component = {{ label: "back", type: "lb", in: Site, attaches: [Pub], guardedBy: [BackSg], forwardsTo: [BackRole], fulfils: [FrontRole]{} }}
const BatchSg: Firewall = {{ label: "batch", allows: [{allows}] }}
const Batch: Component = {{ label: "batch", type: "vm", in: Site, attaches: [Priv], guardedBy: [BatchSg], fulfils: [BackRole] }}
resistsCompromise(Batch, 1)
"#,
        keeps(front_keeps),
        keeps(back_keeps)
    ));
    let run = compromise(&path);
    sets_of(&verdict_of(&run.stdout, "resistsCompromise(Batch, 1)")).to_string()
}

#[test]
fn a_chain_of_relays_keeps_the_source_only_while_each_relay_keeps_it() {
    // Both keep: the partner's address reaches batch through two relays.
    assert_eq!(chain(true, true, "Partner"), "{Partner}");
    // The front keeps and the back does not: batch sees the back only.
    assert_eq!(chain(true, false, "Partner"), "none");
    assert_eq!(chain(true, false, "Back"), "{}");
    // The front does not keep: the back keeps the front, not the partner.
    assert_eq!(chain(false, true, "Partner"), "none");
    assert_eq!(chain(false, true, "Front"), "{}");
    // Neither keeps: the partner is not seen.
    assert_eq!(chain(false, false, "Partner"), "none");
}

#[test]
fn keeps_source_on_a_component_with_no_forwards_to_is_invalid_clause() {
    for value in ["true", "false"] {
        let (_dir, path) = with_net(&format!(
            r#"const Box: Component = {{ label: "box", type: "vm", in: Site, attaches: [Pub], keepsSource: {value} }}
resistsCompromise(Box, 1)
"#
        ));
        let run = infracle(&["check", &path]);
        assert_eq!(run.code, 1, "{}", run.stdout);
        assert_eq!(
            diagnostics(&run.stdout),
            ["error[InvalidClause]: component `Box` has `keepsSource` and no `forwardsTo`; only a relay keeps the source of what it passes on"],
            "{}",
            run.stdout
        );
    }
    // With an empty `forwardsTo`, the component relays nothing either.
    let (_dir, path) = with_net(
        r#"const Box: Component = { label: "box", type: "lb", in: Site, attaches: [Pub], forwardsTo: [], keepsSource: true }
resistsCompromise(Box, 1)
"#,
    );
    assert!(infracle(&["check", &path])
        .stdout
        .contains("error[InvalidClause]: component `Box` has `keepsSource`"));
    // On a relay it is no error.
    let (_dir, path) = with_net(
        r#"const R: Role = { label: "r", needs: 1 }
const Box: Component = { label: "box", type: "lb", in: Site, attaches: [Pub], forwardsTo: [R], keepsSource: true }
const App: Component = { label: "app", type: "vm", in: Site, attaches: [Priv], fulfils: [R] }
resistsCompromise(App, 1)
"#,
    );
    let run = infracle(&["check", &path]);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
}

#[test]
fn an_origin_the_routes_carry_to_no_component_is_not_decided() {
    // Isle has no route and no component: whatever the firewalls, nothing is reached.
    let (_dir, path) = with_net(
        r#"const Db: Component = { label: "db", type: "db", in: Site, attaches: [Pub] }
resistsCompromise(Db, 1).from(Isle)
"#,
    );
    let run = compromise(&path);
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert!(
        run.stdout.ends_with(
            "\nresistsCompromise(Db, 1) from Isle: not decided (the origin reaches no component)\n"
        ),
        "{}",
        run.stdout
    );
    let run = infracle(&["verify", &path]);
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert!(run.stdout.contains(
        "resistsCompromise(Db, 1) from Isle: not decided (the origin reaches no component)\n"
    ));
    // A component on Isle is reached, even one its firewall shuts: the check is decided.
    let (_dir, path) = with_net(
        r#"const Db: Component = { label: "db", type: "db", in: Site, attaches: [Pub] }
const Shut: Firewall = { label: "shut" }
const Box: Component = { label: "box", type: "vm", in: Site, attaches: [Isle], guardedBy: [Shut] }
resistsCompromise(Db, 1).from(Isle)
"#,
    );
    let run = compromise(&path);
    assert_eq!(run.code, 0, "{}", run.stdout);
    assert!(
        run.stdout
            .contains("resistsCompromise(Db, 1) from Isle: met\n"),
        "{}",
        run.stdout
    );
    // A target on no network is the reason given first.
    let (_dir, path) = with_net(
        r#"const Db: Component = { label: "db", type: "db", in: Site }
resistsCompromise(Db, 1).from(Isle)
"#,
    );
    assert!(compromise(&path)
        .stdout
        .contains("from Isle: not decided (the target attaches to no network)\n"));
}

#[test]
fn a_component_a_firewall_allows_is_no_orphan() {
    let orphans = |allows: &str| -> Vec<String> {
        let (_dir, path) = with_net(&format!(
            r#"const Partner: Component = {{ label: "partner", type: "external", scope: "external", attaches: [Internet], compromisable: true }}
const DbSg: Firewall = {{ label: "db", allows: [{allows}] }}
const Db: Component = {{ label: "db", type: "db", in: Site, attaches: [Pub], guardedBy: [DbSg] }}
resistsCompromise(Db, 1)
"#
        ));
        diagnostics(&infracle(&["check", &path]).stdout)
            .into_iter()
            .filter(|d| d.starts_with("warning[OrphanComponent]"))
            .collect()
    };
    assert!(orphans("Partner").is_empty());
    assert_eq!(
        orphans("Internet"),
        ["warning[OrphanComponent]: component `Partner` fulfils no role"]
    );
}

// ---- S2b: passthrough -----------------------------------------------------------------------

#[test]
fn the_three_passthrough_variants_of_the_prototype() {
    for (relay, allows, line) in [
        (
            ", keepsSource: true",
            "PublicA",
            "variant NLB keepsSource, batch allows the NLB's subnet: Batch from Internet: ",
        ),
        (
            ", passthrough: true",
            "PublicA",
            "variant passthrough, batch allows the balancer's subnet: Batch from Internet: ",
        ),
        (
            ", passthrough: true",
            "Partner",
            "variant passthrough, batch allows the partner: Batch from Internet: ",
        ),
    ] {
        let (_dir, path) = fixture(&nlb_variant(relay, allows));
        let run = compromise(&path);
        let got = verdict_of(&run.stdout, "resistsCompromise(Batch, 1).from(Internet)");
        assert_eq!(sets_of(&got), variant(line), "{line}\n{}", run.stdout);
    }
}

/// The sets of `App` behind the relay `Lb`, which alone reaches `App`'s network, by the relay's
/// clauses and what `App`'s firewall allows. `Jump`, open to all, is on the relay's network.
fn behind(relay: &str, allows: &str) -> String {
    let (_dir, path) = with_net(&format!(
        r#"const R: Role = {{ label: "r", needs: 1 }}
const Lb: Component = {{ label: "lb", type: "lb", in: Site, attaches: [Pub, Isle], forwardsTo: [R]{relay} }}
const JumpFw: Firewall = {{ label: "jump", allowsAll: true }}
const Jump: Component = {{ label: "jump", type: "vm", in: Site, attaches: [Pub], guardedBy: [JumpFw] }}
const AppFw: Firewall = {{ label: "app", allows: [{allows}] }}
const App: Component = {{ label: "app", type: "vm", in: Site, attaches: [Isle], guardedBy: [AppFw], fulfils: [R] }}
resistsCompromise(App, 2)
"#
    ));
    let run = compromise(&path);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    sets_of(&verdict_of(&run.stdout, "resistsCompromise(App, 2)")).to_string()
}

#[test]
fn a_passthrough_relay_is_never_a_source_itself() {
    // From the Internet: a firewall that allows the relay admits it when the relay is a source
    // itself (with or without keepsSource), never when it passes the source through.
    assert_eq!(behind("", "Lb"), "{}");
    assert_eq!(behind(", keepsSource: true", "Lb"), "{}");
    assert_eq!(behind(", passthrough: true", "Lb"), "none");
    // Nor laterally: the jump host, taken over, sends through the relay, and a firewall that
    // allows the relay and the network it shares with the target still refuses...
    assert_eq!(behind(", passthrough: true", "Lb, Isle"), "none");
    // ... while one that allows the jump host, its firewall or its network admits it.
    assert_eq!(behind(", passthrough: true", "Jump"), "{Jump}");
    assert_eq!(behind(", passthrough: true", "JumpFw"), "{Jump}");
    assert_eq!(behind(", passthrough: true", "Lb, Pub"), "{Jump}");
    // `passthrough: false` is no passthrough.
    assert_eq!(behind(", passthrough: false", "Lb"), "{}");
    assert_eq!(
        behind(", passthrough: false, keepsSource: true", "Lb"),
        "{}"
    );
}

/// The sets of `Batch` behind `Partner` -> `Front` -> `Back`, with each relay's clauses written
/// out. The back admits the front only.
fn chain_of(front: &str, back: &str, allows: &str) -> String {
    let (_dir, path) = with_net(&format!(
        r#"const Partner: Component = {{ label: "partner", type: "external", scope: "external", attaches: [Internet], compromisable: true }}
const FrontRole: Role = {{ label: "front", needs: 1 }}
const BackRole: Role = {{ label: "back", needs: 1 }}
const Front: Component = {{ label: "front", type: "lb", in: Site, attaches: [Pub], forwardsTo: [FrontRole]{front} }}
const BackSg: Firewall = {{ label: "back", allows: [Front] }}
const Back: Component = {{ label: "back", type: "lb", in: Site, attaches: [Pub], guardedBy: [BackSg], forwardsTo: [BackRole], fulfils: [FrontRole]{back} }}
const BatchSg: Firewall = {{ label: "batch", allows: [{allows}] }}
const Batch: Component = {{ label: "batch", type: "vm", in: Site, attaches: [Priv], guardedBy: [BatchSg], fulfils: [BackRole] }}
resistsCompromise(Batch, 1)
"#
    ));
    let run = compromise(&path);
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    sets_of(&verdict_of(&run.stdout, "resistsCompromise(Batch, 1)")).to_string()
}

#[test]
fn a_chain_through_a_passthrough_relay_carries_the_sources_as_keeps_source_does() {
    const PASS: &str = ", passthrough: true";
    const KEEP: &str = ", keepsSource: true";
    // The back admits the front only, and a passthrough front is never seen.
    assert_eq!(chain_of(PASS, KEEP, "Partner"), "none");
    assert_eq!(chain_of(PASS, PASS, "Partner"), "none");
    assert_eq!(chain_of(PASS, "", "Back"), "none");
    // Behind a passthrough back, batch sees what the back carried (the front, and what the front
    // kept), never the back: the chaining of keepsSource (docs/compromise.md, S2b).
    assert_eq!(chain_of(KEEP, PASS, "Front"), "{}");
    assert_eq!(chain_of(KEEP, PASS, "Partner"), "{Partner}");
    assert_eq!(chain_of(KEEP, PASS, "Back"), "none");
    assert_eq!(chain_of("", PASS, "Front"), "{}");
    assert_eq!(chain_of("", PASS, "Partner"), "none");
}

#[test]
fn passthrough_on_a_component_with_no_forwards_to_or_with_keeps_source_is_invalid_clause() {
    let errors = |extra: &str| -> Vec<String> {
        let (_dir, path) = with_net(&format!("{extra}\nresistsCompromise(Box, 1)\n"));
        let run = infracle(&["check", &path]);
        diagnostics(&run.stdout)
            .into_iter()
            .filter(|d| d.starts_with("error["))
            .collect()
    };
    const NO_RELAY: &str = "error[InvalidClause]: component `Box` has `passthrough` and no `forwardsTo`; only a relay keeps the source of what it passes on";
    for value in ["true", "false"] {
        assert_eq!(
            errors(&format!(
                r#"const Box: Component = {{ label: "box", type: "vm", in: Site, attaches: [Pub], passthrough: {value} }}"#
            )),
            [NO_RELAY]
        );
    }
    assert_eq!(
        errors(
            r#"const Box: Component = { label: "box", type: "lb", in: Site, attaches: [Pub], forwardsTo: [], passthrough: true }"#
        ),
        [NO_RELAY]
    );
    let relay = |clauses: &str| {
        format!(
            r#"const R: Role = {{ label: "r", needs: 1 }}
const Box: Component = {{ label: "box", type: "lb", in: Site, attaches: [Pub], forwardsTo: [R]{clauses} }}
const App: Component = {{ label: "app", type: "vm", in: Site, attaches: [Priv], fulfils: [R] }}"#
        )
    };
    for clauses in [
        ", keepsSource: true, passthrough: true",
        ", passthrough: true, keepsSource: true",
    ] {
        assert_eq!(
            errors(&relay(clauses)),
            ["error[InvalidClause]: component `Box` has both `keepsSource: true` and `passthrough: true`; a passthrough relay is never a source itself"],
            "{clauses}"
        );
    }
    for clauses in [
        ", passthrough: true",
        ", keepsSource: false, passthrough: true",
        ", keepsSource: true, passthrough: false",
    ] {
        assert!(errors(&relay(clauses)).is_empty(), "{clauses}");
    }
    // Both on a component that relays nothing: one error for each.
    assert_eq!(
        errors(
            r#"const Box: Component = { label: "box", type: "vm", in: Site, attaches: [Pub], keepsSource: true, passthrough: true }"#
        )
        .len(),
        2
    );
}

#[test]
fn the_untyped_warning_behind_a_passthrough_relay_reads_the_sources_it_carries() {
    // `Untyped` is for a component the attacker can connect to. Behind a passthrough relay, a
    // firewall that allows the relay admits no one; behind any other relay it admits the relay.
    let untyped = |relay: &str| {
        let (_dir, path) = with_net(&format!(
            r#"const R: Role = {{ label: "r", needs: 1 }}
const Lb: Component = {{ label: "lb", type: "lb", in: Site, attaches: [Pub, Isle], forwardsTo: [R]{relay} }}
const AppFw: Firewall = {{ label: "app", allows: [Lb] }}
const App: Component = {{ label: "app", in: Site, attaches: [Isle], guardedBy: [AppFw], fulfils: [R] }}
resistsCompromise(App, 2)
"#
        ));
        let run = compromise(&path);
        assert!(!run.stdout.contains("error["), "{}", run.stdout);
        run.stdout.contains("warning[Untyped]: `App`")
    };
    assert!(untyped(""));
    assert!(untyped(", keepsSource: true"));
    assert!(!untyped(", passthrough: true"));
}

/// The audit's A6: four inputs that the compromise checks read as out of the attacker's reach
/// without a word, each next to the control it differs from by one field. Each now gets one
/// warning, on the line that leaves the field out; the control gets none.
#[test]
fn an_input_that_puts_a_part_out_of_reach_is_warned_about() {
    macro_rules! case {
        ($name:literal) => {
            include_str!(concat!(
                "../../../prototype/audit/2026-12-09/network/cases/",
                $name,
                ".infra"
            ))
        };
    }
    for (case, control, code, line) in [
        (
            case!("02-lb-without-forwardsTo"),
            case!("02-control"),
            "NeverConnects",
            10,
        ),
        (
            case!("03-foothold-without-attaches"),
            case!("03-control"),
            "Unattached",
            14,
        ),
        (
            case!("03b-relay-without-attaches"),
            case!("03b-control"),
            "Unattached",
            15,
        ),
        (
            case!("04-service-sender"),
            case!("04-sendersAll"),
            "NeverConnects",
            19,
        ),
    ] {
        let (_dir, path) = fixture(case);
        let run = infracle(&["compromise", &path]);
        let new: Vec<&str> = run
            .stdout
            .lines()
            .filter(|l| l.contains("[NeverConnects]") || l.contains("[Unattached]"))
            .collect();
        assert_eq!(new.len(), 1, "{code}: {}", run.stdout);
        assert!(
            new[0].contains(&format!(":{line}:7: warning[{code}]")),
            "{}",
            new[0]
        );
        // Without a compromise check the model says nothing of the attacker.
        let unchecked: String = case
            .lines()
            .filter(|l| !l.starts_with("resistsCompromise"))
            .map(|l| format!("{l}\n"))
            .collect();
        let (_dir, path) = fixture(&unchecked);
        let run = infracle(&["check", &path]);
        assert!(
            !run.stdout.contains("[NeverConnects]") && !run.stdout.contains("[Unattached]"),
            "{}",
            run.stdout
        );
        let (_dir, path) = fixture(control);
        let run = infracle(&["compromise", &path]);
        assert!(
            !run.stdout.contains("[NeverConnects]") && !run.stdout.contains("[Unattached]"),
            "{}",
            run.stdout
        );
    }
}

/// An attacker somewhere on a network may be on any network that is part of it, so an origin
/// is never safer than a network inside it (audit G2).
#[test]
fn an_attacker_on_a_network_is_also_on_each_of_its_parts() {
    let text = r#"const Corp: Network = { label: "corporate lan" }
const CorpAdmin: Network = { label: "admin segment", partOf: Corp, routes: { Dc: Vpn } }
const CorpUsers: Network = { label: "user segment", partOf: Corp }
const Dc: Network = { label: "data centre" }
const Vpn: Link = { label: "vpn", between: [CorpAdmin, Dc] }
const AdminOnly: Firewall = { label: "admin segment only", allows: [CorpAdmin] }
const Console: Component = { label: "console", type: "vm", scope: "external", attaches: [CorpUsers], guardedBy: [AdminOnly] }
const Vault: Component = { label: "vault", type: "rdbms", scope: "external", attaches: [Dc] }
resistsCompromise(Console, 0).from(Corp)
resistsCompromise(Console, 0).from(CorpUsers)
resistsCompromise(Vault, 0).from(Corp)
resistsCompromise(Vault, 0).from(CorpUsers)
"#;
    let (_dir, path) = fixture(text);
    let run = compromise(&path);
    for (head, met) in [
        ("resistsCompromise(Console, 0) from Corp", false),
        ("resistsCompromise(Console, 0) from CorpUsers", true),
        ("resistsCompromise(Vault, 0) from Corp", false),
        ("resistsCompromise(Vault, 0) from CorpUsers", true),
    ] {
        let line = run
            .stdout
            .lines()
            .find(|l| l.starts_with(head))
            .unwrap_or_else(|| panic!("no {head} in\n{}", run.stdout));
        assert_eq!(line.ends_with(": met"), met, "{line}");
    }
}

/// When only a part of the origin reaches anything, the origin reaches it too: the check is
/// decided, not "the origin reaches no component" (review of P32, G2).
#[test]
fn an_origin_whose_only_route_is_on_a_part_of_it_is_decided() {
    let text = r#"const Corp: Network = { label: "corporate lan" }
const CorpAdmin: Network = { label: "admin segment", partOf: Corp, routes: { Dc: Vpn } }
const Dc: Network = { label: "data centre" }
const Vpn: Link = { label: "vpn", between: [CorpAdmin, Dc] }
const Vault: Component = { label: "vault", type: "rdbms", scope: "external", attaches: [Dc] }
resistsCompromise(Vault, 0).from(Corp)
"#;
    let (_dir, path) = fixture(text);
    let run = compromise(&path);
    assert!(
        run.stdout
            .contains("resistsCompromise(Vault, 0) from Corp: unmet"),
        "{}",
        run.stdout
    );
}

/// An attacker on one side of two peerings in a row reaches the middle VPC only; a foothold
/// there opens its own connection onward (docs/forwarding.md, audit N7).
#[test]
fn a_peering_does_not_carry_an_attacker_on() {
    let text = r#"const R: Region = { label: "r" }
const VpcA: Network = { label: "a", in: R }
const VpcB: Network = { label: "b", in: R }
const VpcC: Network = { label: "c", in: R }
const SubA: Network = { label: "sub a", in: R, partOf: VpcA, routes: { VpcB: P1, VpcC: P1 } }
const SubB: Network = { label: "sub b", in: R, partOf: VpcB, routes: { VpcA: P1, VpcC: P2 } }
const SubC: Network = { label: "sub c", in: R, partOf: VpcC, routes: { VpcB: P2 } }
const P1: Link = { label: "peer a-b", type: "peering", estimate: 99.9, between: [SubA, SubB] }
const P2: Link = { label: "peer b-c", type: "peering", estimate: 99.9, between: [SubB, SubC] }
const Mid: Component = { label: "mid", type: "vm", in: R, attaches: [SubB] }
const Vault: Component = { label: "vault", type: "rdbms", in: R, attaches: [SubC] }
resistsCompromise(Vault, 0).from(SubA)
resistsCompromise(Vault, 1).from(SubA)
"#;
    let (_dir, path) = fixture(text);
    let run = compromise(&path);
    assert_eq!(
        verdict_of(&run.stdout, "resistsCompromise(Vault, 0)"),
        "resistsCompromise(Vault, 0).from(SubA): met  sets: {Mid}"
    );
    assert_eq!(
        verdict_of(&run.stdout, "resistsCompromise(Vault, 1)"),
        "resistsCompromise(Vault, 1).from(SubA): unmet  sets: {Mid}"
    );
    // Not a peering: the origin reaches the vault itself.
    let (_dir, path) = fixture(&text.replace("type: \"peering\", ", ""));
    let run = compromise(&path);
    assert_eq!(
        verdict_of(&run.stdout, "resistsCompromise(Vault, 0)"),
        "resistsCompromise(Vault, 0).from(SubA): unmet  sets: {}"
    );
}

/// A partner on the internet allowlists the NAT gateway's address; the app goes out through it
/// (docs/forwarding.md, audit G1).
const SNAT: &str = r#"const Tokyo: Region = { label: "tokyo" }
const Az1: Zone = { label: "1a", in: Tokyo }
const Internet: Network = { label: "internet", routes: { PublicA: Igw } }
const Vpc: Network = { label: "vpc", in: Tokyo }
const PublicA: Network = { label: "public a", in: Az1, partOf: Vpc, routes: { default: Igw } }
const PrivateA: Network = { label: "private a", in: Az1, partOf: Vpc, routes: { default: NatA } }
const Igw: Component = { label: "igw", type: "igw", in: Tokyo, attaches: [Vpc, Internet] }
const NatA: Component = { label: "nat", type: "nat", in: Az1, attaches: [PublicA] }
const AlbSg: Firewall = { label: "alb", allowsAll: true }
const AppSg: Firewall = { label: "app", allows: [AlbSg] }
const AppRole: Role = { label: "app", needs: 1 }
const Alb: Component = { label: "alb", type: "lb", in: Tokyo, attaches: [PublicA], guardedBy: [AlbSg], forwardsTo: [AppRole] }
const App: Component = { label: "app", type: "vm", in: Az1, attaches: [PrivateA], guardedBy: [AppSg], fulfils: [AppRole] }
const VaultFw: Firewall = { label: "partner allowlist", allows: [NatA] }
const Vault: Component = { label: "vault", type: "saas", scope: "external", attaches: [Internet], guardedBy: [VaultFw] }
resistsCompromise(Vault, 1)
"#;

#[test]
fn a_firewall_past_a_nat_sees_the_nat() {
    let verdict = |text: &str| {
        let (_dir, path) = fixture(text);
        verdict_of(&compromise(&path).stdout, "resistsCompromise(Vault, 1)")
    };
    // The app's packets reach the vault showing the NAT's address.
    assert_eq!(
        verdict(SNAT),
        "resistsCompromise(Vault, 1).from(Internet): unmet  sets: {App}"
    );
    // An allowlist of the app's own subnet admits nothing that went out through the NAT.
    assert_eq!(
        verdict(&SNAT.replace("allows: [NatA]", "allows: [PrivateA]")),
        "resistsCompromise(Vault, 1).from(Internet): met  sets: none"
    );
    // The NAT's own network admits it, as for any source.
    assert_eq!(
        verdict(&SNAT.replace("allows: [NatA]", "allows: [PublicA]")),
        "resistsCompromise(Vault, 1).from(Internet): unmet  sets: {App}"
    );
    // A hop of another type leaves the source alone.
    assert_eq!(
        verdict(&SNAT.replace("type: \"nat\"", "type: \"router\"")),
        "resistsCompromise(Vault, 1).from(Internet): met  sets: none"
    );
}

/// Audit repro 10 with the line typed: an office on premises reaches a private subnet over
/// Direct Connect, and the subnet leaves through a NAT gateway (docs/edge-to-edge.md).
const EDGE: &str = r#"const R: Region = { label: "r" }
const Internet: Network = { label: "internet", estimate: 99.99 }
const OnPrem: Network = { label: "on-prem", routes: { default: Dx } }
const Vpc: Network = { label: "vpc", in: R }
const PublicA: Network = { label: "public a", in: R, partOf: Vpc, routes: { default: Igw } }
const PrivateA: Network = { label: "private a", in: R, partOf: Vpc, routes: { default: NatA, OnPrem: Dx } }
const Dx: Link = { label: "dx", type: "directconnect", estimate: 99.9, between: [PrivateA, OnPrem] }
const Igw: Component = { label: "igw", type: "igw", estimate: 99.999, in: R, attaches: [Vpc, Internet] }
const NatA: Component = { label: "nat", type: "nat", estimate: 99.9, in: R, attaches: [PublicA] }
const App: Component = { label: "app", type: "vm", estimate: 99.9, in: R, attaches: [PrivateA] }
const Saas: Component = { label: "saas", type: "saas", estimate: 99.9, scope: "external", attaches: [Internet] }
resistsCompromise(Saas, 0).from(OnPrem)
"#;

/// A foothold on premises reaches the internet through the NAT only from a host it took over in
/// the VPC; through a transit gateway the packet leaves itself.
#[test]
fn an_edge_link_does_not_carry_an_attacker_through_a_nat() {
    let verdict = |text: &str| {
        let (_dir, path) = fixture(text);
        verdict_of(&compromise(&path).stdout, "resistsCompromise(Saas, 0)")
    };
    assert_eq!(
        verdict(EDGE),
        "resistsCompromise(Saas, 0).from(OnPrem): met  sets: {App}"
    );
    assert_eq!(
        verdict(&EDGE.replace("\"directconnect\"", "\"vpn\"")),
        "resistsCompromise(Saas, 0).from(OnPrem): met  sets: {App}"
    );
    // A line of no type carries the packet on.
    assert_eq!(
        verdict(&EDGE.replace("type: \"directconnect\", ", "")),
        "resistsCompromise(Saas, 0).from(OnPrem): unmet  sets: {}"
    );
    // P41's transit gateway network: the attachment is a hop, so the NAT takes the packet.
    let tgw = EDGE
        .replace(
            "routes: { default: Dx } }",
            "routes: { default: Dx } }\nconst TgwNet: Network = { label: \"tgw\", estimate: 99.99, in: R, routes: { default: Att, OnPrem: Dx } }\nconst Att: Link = { label: \"att\", type: \"attachment\", partOf: TgwNet, between: [Vpc, TgwNet], entersAt: [PrivateA] }",
        )
        .replace("OnPrem: Dx } }\nconst Dx", "OnPrem: Att } }\nconst Dx")
        .replace("between: [PrivateA, OnPrem]", "between: [TgwNet, OnPrem]");
    assert_eq!(
        verdict(&tgw),
        "resistsCompromise(Saas, 0).from(OnPrem): unmet  sets: {}"
    );
}

/// After an edge link a role of a NAT and a proxy carries the packet through the proxy only, so a
/// firewall that allows only the NAT does not see the NAT's address on it.
#[test]
fn after_an_edge_link_a_mixed_role_does_not_show_the_nat() {
    let text = EDGE
        .replace("default: NatA, OnPrem", "default: Egress, OnPrem")
        .replace(
            "attaches: [PublicA] }",
            "attaches: [PublicA], fulfils: [Egress] }",
        )
        .replace(
            "attaches: [Internet] }",
            "attaches: [Internet], guardedBy: [SaasFw] }",
        )
        + "const ProxyB: Component = { label: \"proxy\", type: \"proxy\", estimate: 99.9, in: R, attaches: [PublicA], fulfils: [Egress], compromisable: false }\n"
        + "const Egress: Role = { label: \"egress\", needs: 1 }\n"
        + "const SaasFw: Firewall = { label: \"allowlist\", allows: [NatA] }\n";
    let (_dir, path) = fixture(&text);
    assert_eq!(
        verdict_of(&compromise(&path).stdout, "resistsCompromise(Saas, 0)"),
        "resistsCompromise(Saas, 0).from(OnPrem): met  sets: {App}"
    );
    // Without the line's type the NAT member shows its address, and the firewall admits it.
    let (_dir, path) = fixture(&text.replace("type: \"directconnect\", ", ""));
    assert_eq!(
        verdict_of(&compromise(&path).stdout, "resistsCompromise(Saas, 0)"),
        "resistsCompromise(Saas, 0).from(OnPrem): unmet  sets: {}"
    );
}

/// Compromise asks only whether a packet gets through: after an edge link one carrier of a role
/// of a NAT and a proxy lets it through, whatever `needs` says (docs/edge-to-edge.md, P43). The
/// model has no flow, which would have too few carriers to have a path.
#[test]
fn after_an_edge_link_one_carrier_lets_an_attacker_through_whatever_the_role_needs() {
    let text = EDGE
        .replace("default: NatA, OnPrem", "default: Egress, OnPrem")
        .replace(
            "attaches: [PublicA] }",
            "attaches: [PublicA], fulfils: [Egress] }",
        )
        + "const ProxyB: Component = { label: \"proxy\", type: \"proxy\", estimate: 99.9, in: R, attaches: [PublicA], fulfils: [Egress], compromisable: false }\n"
        + "const Egress: Role = { label: \"egress\", needs: 2 }\n";
    let (_dir, path) = fixture(&text);
    assert_eq!(
        verdict_of(&compromise(&path).stdout, "resistsCompromise(Saas, 0)"),
        "resistsCompromise(Saas, 0).from(OnPrem): unmet  sets: {}"
    );
}
