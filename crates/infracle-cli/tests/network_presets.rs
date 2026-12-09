//! The network presets of `aws` and `gcp` (docs/presets.md, presets/SOURCES.md sections 1 and 4),
//! pinned one by one: each constraint accepts the right declaration with no error and rejects the
//! wrong one with exactly one. The generic tests in `profiles.rs` find their presets by reading
//! the listing, so they cannot notice a constraint that was dropped; this table can.

mod common;
use common::*;

const ZONES: &str = r#"const Tokyo: Region = { label: "t", mtbf: 43800h, mttr: 2h }
const Az1: Zone = { label: "a", mtbf: 8760h, mttr: 4h, in: Tokyo }
"#;

/// The clauses besides `in` that a declaration of each root needs on its own.
const COMPONENT: &str = "";
const LINK: &str = ", between: [NetA, NetB]";
const NETWORK: &str = "";
const NETS: &str = r#"const NetA: Network = { label: "a", estimate: 99 }
const NetB: Network = { label: "b", estimate: 99 }
"#;

struct Preset {
    module: &'static str,
    name: &'static str,
    /// The clauses `rest` a declaration needs.
    rest: &'static str,
    /// `in:` the level the preset asks for, if it does.
    level: Option<&'static str>,
    /// `partOf:` the type it asks for, if it does.
    parent: Option<&'static str>,
    /// `type:` it fixes, if it does.
    ty: Option<&'static str>,
    /// `sla = ` it carries, if it does.
    sla: Option<&'static str>,
}

const fn preset(module: &'static str, name: &'static str, rest: &'static str) -> Preset {
    Preset {
        module,
        name,
        rest,
        level: None,
        parent: None,
        ty: None,
        sla: None,
    }
}

fn presets() -> Vec<Preset> {
    vec![
        Preset {
            level: Some("Region"),
            ..preset("aws", "Vpc", NETWORK)
        },
        Preset {
            level: Some("Zone"),
            parent: Some("Vpc"),
            ..preset("aws", "Subnet", NETWORK)
        },
        Preset {
            level: Some("Region"),
            ty: Some("igw"),
            ..preset("aws", "InternetGateway", COMPONENT)
        },
        Preset {
            level: Some("Region"),
            ty: Some("tgw"),
            sla: Some("99.9"),
            ..preset("aws", "TransitGateway", COMPONENT)
        },
        Preset {
            level: Some("Region"),
            ty: Some("tgw"),
            sla: Some("99.99"),
            ..preset("aws", "TransitGatewayMultiAz", COMPONENT)
        },
        Preset {
            level: Some("Region"),
            ty: Some("vpn"),
            sla: Some("99.95"),
            ..preset("aws", "SiteToSiteVpn", LINK)
        },
        Preset {
            ty: Some("directconnect"),
            sla: Some("95.0"),
            ..preset("aws", "DirectConnect", LINK)
        },
        preset("gcp", "VpcNetwork", NETWORK),
        Preset {
            level: Some("Region"),
            parent: Some("VpcNetwork"),
            ..preset("gcp", "Subnetwork", NETWORK)
        },
        Preset {
            level: Some("Region"),
            ty: Some("vpn"),
            sla: Some("99.99"),
            ..preset("gcp", "HaVpn", LINK)
        },
        Preset {
            level: Some("Region"),
            ty: Some("vpn"),
            sla: Some("99.9"),
            ..preset("gcp", "ClassicVpn", LINK)
        },
    ]
}

/// The place that satisfies `level`, and the place that does not.
fn places(level: &str) -> (&'static str, &'static str) {
    if level == "Zone" {
        ("Az1", "Tokyo")
    } else {
        ("Tokyo", "Az1")
    }
}

/// The errors of a model: `(line, rest of the message)`.
fn errors_of(text: &str) -> Vec<(usize, String)> {
    let (_dir, path) = fixture(text);
    infracle(&["check", &path])
        .stdout
        .lines()
        .filter(|l| l.contains("error["))
        .map(|l| {
            let mut parts = l.splitn(4, ':');
            parts.next();
            let line = parts.next().unwrap().parse().unwrap();
            parts.next();
            (line, parts.next().unwrap().trim().to_string())
        })
        .collect()
}

/// A model that imports `p` and declares `Ok` then `Bad`, given the `in:`/`type:`/`partOf:` of
/// each. The imported `p` is on line 1 and the declarations follow `ZONES` and `NETS`.
fn model(p: &Preset, ok: &str, bad: &str) -> (String, usize, usize) {
    let head = format!(
        "import {{ {name}{extra} }} from \"{module}\"\n{ZONES}{NETS}{parent}",
        name = p.name,
        module = p.module,
        extra = p.parent.map(|t| format!(", {t}")).unwrap_or_default(),
        parent = p
            .parent
            .map(|t| format!(
                "const Net: {t} = {{ label: \"net\"{} }}\nconst Plain: Network = {{ label: \"plain\", in: Tokyo }}\n",
                if t == "Vpc" { ", in: Tokyo" } else { "" }
            ))
            .unwrap_or_default()
    );
    let ok_line = head.lines().count() + 1;
    let text = format!(
        "{head}const Ok: {n} = {{ label: \"ok\"{ok}{rest} }}\nconst Bad: {n} = {{ label: \"bad\"{bad}{rest} }}\n",
        n = p.name,
        rest = p.rest
    );
    (text, ok_line, ok_line + 1)
}

#[test]
fn a_network_preset_accepts_its_place_and_rejects_the_other_level() {
    for p in presets().iter().filter(|p| p.level.is_some()) {
        let level = p.level.unwrap();
        let (right, wrong) = places(level);
        let part = if p.parent.is_some() {
            ", partOf: Net"
        } else {
            ""
        };
        let (text, _, bad) = model(
            p,
            &format!(", in: {right}{part}"),
            &format!(", in: {wrong}{part}"),
        );
        let errors = errors_of(&text);
        assert_eq!(errors.len(), 1, "{}.{}: {errors:?}", p.module, p.name);
        let (line, message) = &errors[0];
        assert_eq!(*line, bad, "{}.{}", p.module, p.name);
        let other = if level == "Zone" { "Region" } else { "Zone" };
        assert!(
            message.contains(&format!(
                "is a {other}, but `in` of `{}.{}` asks for a {level}",
                p.module, p.name
            )),
            "{message}"
        );
    }
}

#[test]
fn a_subnet_of_aws_is_not_in_a_region_and_one_of_gcp_is_not_in_a_zone() {
    for (module, ty, vpc, wrong, asks) in [
        ("aws", "Subnet", "Vpc", "Tokyo", "Zone"),
        ("gcp", "Subnetwork", "VpcNetwork", "Az1", "Region"),
    ] {
        let (right, _) = places(asks);
        let text = format!(
            "import {{ {ty}, {vpc} }} from \"{module}\"\n{ZONES}\
const Net: {vpc} = {{ label: \"net\", in: Tokyo }}\n\
const Ok: {ty} = {{ label: \"ok\", in: {right}, partOf: Net }}\nconst Bad: {ty} = {{ label: \"bad\", in: {wrong}, partOf: Net }}\n"
        );
        let errors = errors_of(&text);
        assert_eq!(errors.len(), 1, "{module}: {errors:?}");
        assert_eq!(errors[0].0, 6, "{module}");
        assert!(
            errors[0]
                .1
                .contains(&format!("`in` of `{module}.{ty}` asks for a {asks}")),
            "{module}: {errors:?}"
        );
    }
}

#[test]
fn a_subnet_belongs_to_a_vpc_of_its_own_module() {
    for p in presets().iter().filter(|p| p.parent.is_some()) {
        let level = p.level.unwrap();
        let (right, _) = places(level);
        let (text, _, _) = model(
            p,
            &format!(", in: {right}, partOf: Net"),
            &format!(", in: {right}, partOf: Plain"),
        );
        let errors = errors_of(&text);
        assert_eq!(errors.len(), 1, "{}.{}: {errors:?}", p.module, p.name);
        let parent = p.parent.unwrap();
        assert!(
            errors[0].1.contains(&format!(
                "`Plain` is a Network, but `partOf` of `{m}.{n}` asks for a {m}.{parent}",
                m = p.module,
                n = p.name
            )),
            "{errors:?}"
        );
    }
}

#[test]
fn a_network_preset_fixes_its_type_word() {
    for p in presets().iter().filter(|p| p.ty.is_some()) {
        let ty = p.ty.unwrap();
        let place = p
            .level
            .map(|l| format!(", in: {}", places(l).0))
            .unwrap_or_default();
        let (text, _, bad) = model(
            p,
            &format!(", type: \"{ty}\"{place}"),
            &format!(", type: \"not-{ty}\"{place}"),
        );
        let errors = errors_of(&text);
        assert_eq!(errors.len(), 1, "{}.{}: {errors:?}", p.module, p.name);
        assert_eq!(errors[0].0, bad, "{}.{}", p.module, p.name);
        assert!(
            errors[0].1.starts_with("error[ConstraintViolation]")
                && errors[0].1.contains(&format!("`type` must be \"{ty}\"")),
            "{errors:?}"
        );
    }
}

#[test]
fn the_listing_shows_each_network_preset_with_its_figure_and_without_an_estimate() {
    for p in presets() {
        let listing = infracle(&["presets", p.module]).stdout;
        let line = listing
            .lines()
            .find(|l| l.starts_with(&format!("{}.{} ", p.module, p.name)))
            .unwrap_or_else(|| panic!("{}.{} is not listed", p.module, p.name));
        let sla = p.sla.map(|s| format!("sla = {s}"));
        match &sla {
            Some(s) => assert!(line.contains(&format!("  {s}  ")), "{line}"),
            None => assert!(!line.contains("sla ="), "{line}"),
        }
        assert!(
            !line.contains("estimate") && !line.contains("mtbf"),
            "{line}"
        );
        assert!(line.contains("asOf = \"2026-12-04\""), "{line}");
    }
}

/// A flow between two networks that cannot fail, through one hop of the preset's type, under
/// `--basis sla`: the flow is exactly as available as the hop's `sla`.
#[test]
fn a_flow_through_a_preset_hop_is_as_available_as_its_sla() {
    for p in presets().iter().filter(|p| p.sla.is_some()) {
        let hop = if p.rest == LINK {
            format!(
                "const Hop: {} = {{ label: \"hop\", between: [A, B] }}\n",
                p.name
            )
        } else {
            format!(
                "const Hop: {} = {{ label: \"hop\", attaches: [A, B] }}\n",
                p.name
            )
        };
        // A preset that asks for a place gets one. The places carry no figure, and under `--basis sla`
        // the hop's `sla` covers them.
        let hop = match p.level {
            Some(level) => hop.replace(" }\n", &format!(", in: {} }}\n", places(level).0)),
            None => hop,
        };
        let text = format!(
            "import {{ {} }} from \"{}\"\n\
const Tokyo: Region = {{ label: \"t\" }}\n\
const Az1: Zone = {{ label: \"a\", in: Tokyo }}\n\
const A: Network = {{ label: \"a\", sla: 100, routes: {{ B: Hop }} }}\n\
const B: Network = {{ label: \"b\", sla: 100 }}\n{hop}\
const F: Flow = {{ label: \"f\", from: A, to: B }}\n",
            p.name, p.module
        );
        let (_dir, path) = fixture(&text);
        let run = infracle(&["avail", "--basis", "sla", &path]);
        let want = format!("{:.5}%", p.sla.unwrap().parse::<f64>().unwrap());
        assert!(
            run.stdout
                .lines()
                .any(|l| l.trim_start().starts_with("F ") && l.trim_end().ends_with(&want)),
            "{}.{}: want {want}\n{}",
            p.module,
            p.name,
            run.stdout
        );
    }
}

/// The sample written with the `aws` types gives the same figures as the one written with
/// plain types on the default basis. Only the VPC's name differs (`ShopVpc` for `Vpc`).
#[test]
fn the_sample_with_aws_types_gives_the_untyped_figures_on_the_default_basis() {
    let (typed, plain) = (
        sample("network/shop-network-aws.infra"),
        sample("network/shop-network-split.infra"),
    );
    for command in ["check", "avail", "cuts", "impact", "paths"] {
        // `check` and `paths` take no `--basis`; given one they print nothing and exit 1.
        let basis: &[&str] = if ["check", "paths"].contains(&command) {
            &[]
        } else {
            &["--basis", "estimate"]
        };
        let run = |path: &str| infracle(&[&[command, path], basis].concat());
        let (a, b) = (run(&typed), run(&plain));
        assert_eq!(a.code, 0, "{command}: {}", a.stdout);
        assert_eq!(b.code, 0, "{command}: {}", b.stdout);
        assert!(a.stdout.len() > 20, "{command}: {}", a.stdout);
        let a_out = a.stdout.replace("ShopVpc", "Vpc");
        assert_eq!(a_out, b.stdout, "{command}");
    }
    let paths = infracle(&["paths", &typed]).stdout;
    assert!(paths.contains("ShopVpc"), "{paths}");
}
