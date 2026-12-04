//! `PerfectSla`: under `--basis sla`, `avail`, `impact` and `verify` warn once for each event
//! with `sla` 100 that a figure they read depends on (docs/cloudflare.md).

mod common;
use common::*;

/// A zone of the Business plan that the service needs, an origin with an ordinary contract,
/// and a 100% component that only a soft dependency reaches.
const SHOP: &str = r#"import { BusinessProxy } from "cloudflare"
const CfZoneShop: BusinessProxy = { label: "shop zone", scope: "global", estimate: 99.99, fulfils: Edge }
const Origin: Component = { label: "origin", type: "vm", scope: "global", sla: 99.9, estimate: 99.9, fulfils: Web }
const Spare: Component = { label: "spare", type: "vm", scope: "global", sla: 100, estimate: 99.9, fulfils: Cache }
const Edge: Role = { label: "edge", needs: 1 }
const Web: Role = { label: "web", needs: 1, requires: [Edge, soft(Cache)] }
const Cache: Role = { label: "cache", needs: 1 }
const Shop: Service = { label: "shop", slo: 99.9, requires: [Web] }
"#;

fn message(name: &str) -> String {
    format!(
        "warning[PerfectSla]: `{name}` has sla 100: under --basis sla it never fails, so no availability figure counts its outages; a 100% SLA promises credits, not availability; write `estimate` to count them"
    )
}

/// The names the `PerfectSla` lines of `stdout` warn about, in output order.
fn warned(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter(|l| l.contains("warning[PerfectSla]"))
        .map(|l| l.split('`').nth(1).expect("a quoted name").to_string())
        .collect()
}

fn run(text: &str, args: &[&str]) -> Run {
    let (_dir, path) = fixture(text);
    let mut all = vec![args[0], path.as_str()];
    all.extend(&args[1..]);
    infracle(&all)
}

#[test]
fn a_business_zone_the_service_needs_warns_under_sla_with_the_documented_message() {
    for cmd in ["avail", "impact", "verify"] {
        let out = run(SHOP, &[cmd, "--basis", "sla"]).stdout;
        let line = out
            .lines()
            .find(|l| l.contains("`CfZoneShop`"))
            .unwrap_or_else(|| panic!("{cmd}: no warning about CfZoneShop:\n{out}"));
        assert!(line.ends_with(&message("CfZoneShop")), "{cmd}: {line}");
        assert!(line.contains("model.infra:2:"), "{cmd}: {line}");
        assert_eq!(
            warned(&out).iter().filter(|n| *n == "CfZoneShop").count(),
            1,
            "{cmd}: one warning per event:\n{out}"
        );
    }
}

#[test]
fn no_warning_under_estimate_or_from_cuts() {
    for cmd in ["avail", "impact", "verify", "cuts"] {
        let out = run(SHOP, &[cmd, "--basis", "estimate"]).stdout;
        assert_eq!(warned(&out), Vec::<String>::new(), "{cmd} estimate:\n{out}");
    }
    let out = run(SHOP, &["cuts", "--basis", "sla"]).stdout;
    assert_eq!(warned(&out), Vec::<String>::new(), "cuts sla:\n{out}");
    let out = run(SHOP, &["check"]).stdout;
    assert_eq!(warned(&out), Vec::<String>::new(), "check:\n{out}");
}

/// `avail` and `verify` read the availability with soft dependencies, so the 100% component
/// behind `soft(Cache)` is read; `impact` reads the hard circuit only, so it is not.
#[test]
fn a_soft_dependency_is_read_by_avail_and_verify_but_not_by_impact() {
    for (cmd, want) in [
        ("avail", vec!["CfZoneShop", "Spare"]),
        ("verify", vec!["CfZoneShop", "Spare"]),
        ("impact", vec!["CfZoneShop"]),
    ] {
        let out = run(SHOP, &[cmd, "--basis", "sla"]).stdout;
        assert_eq!(warned(&out), want, "{cmd}:\n{out}");
    }
}

/// An event no checked target depends on is not read: a 100% component in no role, and one
/// whose role has its own contract, which folds the member away under `--basis sla`.
#[test]
fn an_event_no_target_depends_on_does_not_warn() {
    let text = format!(
        "{SHOP}const Loose: Component = {{ label: \"loose\", type: \"vm\", scope: \"global\", sla: 100, estimate: 99.9 }}
const Inner: Component = {{ label: \"inner\", type: \"vm\", scope: \"global\", sla: 100, estimate: 99.9, fulfils: Contracted }}
const Contracted: Role = {{ label: \"contracted\", needs: 1, sla: 99.95 }}
const Other: Service = {{ label: \"other\", slo: 99.9, requires: [Contracted] }}
"
    );
    for cmd in ["avail", "impact", "verify"] {
        let out = run(&text, &[cmd, "--basis", "sla"]).stdout;
        let names = warned(&out);
        assert!(names.contains(&"CfZoneShop".to_string()), "{cmd}:\n{out}");
        assert!(!names.contains(&"Loose".to_string()), "{cmd}:\n{out}");
        assert!(!names.contains(&"Inner".to_string()), "{cmd}:\n{out}");
    }
}

/// The built-in DNS types are 100 too, and warn the same way.
#[test]
fn route_53_and_cloud_dns_warn_under_sla() {
    for (module, ty) in [("aws", "Route53HostedZone"), ("gcp", "CloudDns")] {
        let text = format!(
            "import {{ {ty} }} from \"{module}\"
const Dns: {ty} = {{ label: \"dns\", scope: \"global\", estimate: 99.99, fulfils: Resolve }}
const Resolve: Role = {{ label: \"resolve\", needs: 1 }}
const Shop: Service = {{ label: \"shop\", slo: 99.9, requires: [Resolve] }}
"
        );
        for cmd in ["avail", "impact", "verify"] {
            let out = run(&text, &[cmd, "--basis", "sla"]).stdout;
            assert_eq!(warned(&out), vec!["Dns"], "{module} {cmd}:\n{out}");
            let out = run(&text, &[cmd, "--basis", "estimate"]).stdout;
            assert_eq!(warned(&out), Vec::<String>::new(), "{module} {cmd}:\n{out}");
        }
        let out = run(&text, &["cuts", "--basis", "sla"]).stdout;
        assert_eq!(warned(&out), Vec::<String>::new(), "{module} cuts:\n{out}");
    }
}

/// A sample written with the built-in Route 53 type gains the warning under `--basis sla`.
#[test]
fn the_aws_preset_sample_warns_about_its_hosted_zone() {
    let out = infracle(&[
        "avail",
        &sample("presets/checkout-aws.infra"),
        "--basis",
        "sla",
    ])
    .stdout;
    assert_eq!(warned(&out), vec!["Dns"], "{out}");
}

/// A role with a contract of 100 is a basic event under `--basis sla` and warns by its own
/// name; its member, folded away, does not.
#[test]
fn a_role_with_sla_100_warns_by_its_name() {
    let text = "const App: Component = { label: \"app\", type: \"vm\", scope: \"global\", sla: 99.9, estimate: 99.9, fulfils: Tier }
const Tier: Role = { label: \"tier\", needs: 1, sla: 100 }
const Shop: Service = { label: \"shop\", slo: 99.9, requires: [Tier] }
";
    for cmd in ["avail", "impact", "verify"] {
        let out = run(text, &[cmd, "--basis", "sla"]).stdout;
        assert_eq!(warned(&out), vec!["Tier"], "{cmd}:\n{out}");
    }
}
