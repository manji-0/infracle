//! Data stores as components (docs/data-policies.md, Decision 1): what a store that nothing
//! requires does to the other checks.

mod common;
use common::*;

const LONE: &str = r#"
const R: Region = { label: "r" }
const Z1: Zone = { label: "z1", in: R }
const Z2: Zone = { label: "z2", in: R }
const Db: Role = { label: "db", mode: "failover", needs: 1, switchover: 30s, replication: "sync", fencing: true }
const A: Component = { label: "a", type: "rdbms", in: Z1, fulfils: [primary(Db)] }
const B: Component = { label: "b", type: "rdbms", in: Z2, fulfils: [Db] }
const One: Property = { label: "one", holds: singleActive(Db) }
const Prod: Account = { label: "prod" }
"#;

fn states(text: &str) -> String {
    let (_dir, path) = fixture(text);
    let out = infracle(&["verify", &path]);
    out.stdout
        .lines()
        .find(|l| l.starts_with("property One"))
        .unwrap_or_else(|| panic!("{}{}", out.stdout, out.stderr))
        .to_string()
}

/// Decision 1, point 4: a component that nothing requires and no property names is not in the
/// temporal system.
#[test]
fn a_store_nothing_requires_adds_no_state_to_a_property() {
    let store =
        "const Bucket: Component = { label: \"bucket\", type: \"s3\", in: R, account: Prod }\n";
    let alone = states(LONE);
    assert!(alone.starts_with("property One: met  ["), "{alone}");
    assert_eq!(states(&format!("{LONE}{store}")), alone);
    // Nor does the region that holds nothing else.
    let far = format!(
        "const Far: Region = {{ label: \"far\" }}\n{}",
        store.edit("in: R", "in: Far")
    );
    assert_eq!(states(&format!("{LONE}{far}")), alone);
    // Named by the property, it is explored: it can fail.
    let named = LONE.edit("singleActive(Db)", "always(not(down(Bucket)))");
    let line = states(&format!("{named}{store}"));
    assert!(line.starts_with("property One: unmet"), "{line}");
    // Required, it is explored as well.
    let required = format!(
        "{}const Data: Role = {{ label: \"data\", needs: 1 }}\n{}",
        LONE.edit("fencing: true", "fencing: true, requires: [Data]"),
        store.edit("in: R", "in: R, fulfils: [Data]")
    );
    assert_ne!(states(&required), alone);
}

/// Decision 1, point 3: a store of the permission model is no orphan; a component of another
/// kind that fulfils no role still is.
#[test]
fn a_store_of_the_permission_model_is_no_orphan() {
    let orphans = |decl: &str| {
        let (_dir, path) = fixture(&format!("{LONE}{decl}"));
        infracle(&["check", &path])
            .stdout
            .lines()
            .filter(|l| l.contains("OrphanComponent"))
            .count()
    };
    for kind in ["s3", "dynamodb", "secret", "key", "gcs"] {
        let c = |rest: &str| {
            format!("const X: Component = {{ label: \"x\", type: \"{kind}\", in: R{rest} }}\n")
        };
        assert_eq!(orphans(&c(", account: Prod")), 0, "{kind} with an account");
        assert_eq!(
            orphans(&c(", terraform: \"aws_s3_bucket.x\"")),
            0,
            "{kind} as the import writes it"
        );
        let named = "const S: PermissionSet = { label: \"s\", allow: [read(X)] }\n";
        assert_eq!(orphans(&format!("{}{named}", c(""))), 0, "{kind} named");
        assert_eq!(orphans(&c("")), 1, "{kind} connected to nothing");
        assert_eq!(
            orphans(&c(", account: Prod, sla: 99.9")),
            1,
            "{kind} with a figure is meant for availability"
        );
    }
    let vm = "const X: Component = { label: \"x\", type: \"vm\", in: R, account: Prod }\n";
    assert_eq!(orphans(vm), 1);
}
