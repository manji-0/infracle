//! The checks of the generated tables (docs/managed-templates.md, Decision 15): each header's
//! SHA-256 of the data lines and each line's own SHA-256 are recomputed, and the GCP projection is
//! recomputed from the whole map it was made from.

use super::{compute_actions, gcp_roles, iam, iam_gcp};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

fn sha256(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The header lines and the data lines of a generated table, and the SHA-256 its header names.
fn split(table: &str) -> (Vec<&str>, String, String) {
    let header: Vec<&str> = table.lines().take_while(|l| l.starts_with('#')).collect();
    let body: String = table
        .lines()
        .skip(header.len())
        .map(|l| format!("{l}\n"))
        .collect();
    let named = header
        .iter()
        .find_map(|l| l.strip_prefix("# SHA-256 of the data lines: "))
        .expect("the header names the SHA-256 of the data lines")
        .to_string();
    (header, body, named)
}

#[test]
fn the_table_of_aws_managed_policies_is_as_generated() {
    let table = include_str!("aws_managed_policies.tsv");
    let (header, body, named) = split(table);
    assert_eq!(sha256(&body), named, "the data lines changed by hand");
    let lines: Vec<&str> = body.lines().collect();
    assert!(header
        .iter()
        .any(|l| l.starts_with(&format!("# {} policies: ", lines.len()))));
    let mut last = "";
    for line in &lines {
        let f: Vec<&str> = line.splitn(6, '\t').collect();
        assert_eq!(f.len(), 6, "{line}");
        assert!(f[0].starts_with("arn:aws:iam::aws:policy/"), "{}", f[0]);
        assert!(f[0] > last, "{} is out of order or twice", f[0]);
        last = f[0];
        assert_eq!(sha256(f[5]), f[4], "the document of {}", f[0]);
    }
    assert_eq!(iam::managed_fetched(), "2026-12-21");
}

#[test]
fn the_pinned_service_reference_is_as_generated() {
    let (_, body, named) = split(include_str!("aws_service_reference.tsv"));
    assert_eq!(sha256(&body), named, "the data lines changed by hand");
}

#[test]
fn the_gcp_projection_is_the_whole_map_projected() {
    let whole = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../prototype/permissions/templates/data/gcp-predefined-roles.tsv"
    ))
    .expect("the whole map of GCP roles is in the repository");
    let (_, body, named) = split(&whole);
    assert_eq!(sha256(&body), named, "the whole map changed by hand");
    let (header, pbody, pnamed) = split(gcp_roles::PROJECTION);
    assert_eq!(sha256(&pbody), pnamed, "the projection changed by hand");
    assert!(header.iter().any(|l| l.contains(&named)));
    // The permissions the projection holds are those the import reads.
    let read: BTreeSet<&str> = gcp_roles::read_permissions().into_iter().collect();
    let mut wanted: BTreeSet<&str> = iam_gcp::read_permissions().into_iter().collect();
    wanted.extend(compute_actions::permissions());
    assert_eq!(
        read,
        wanted,
        "regenerate: scripts/gen-gcp-predefined-roles.py --project --permissions \"{}\"",
        wanted.iter().copied().collect::<Vec<_>>().join(" ")
    );
    let mut expect: BTreeMap<&str, String> = BTreeMap::new();
    for line in body.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 5, "{line}");
        assert_eq!(sha256(f[4]), f[3], "the permissions of {}", f[0]);
        let held: BTreeSet<&str> = f[4].split(' ').filter(|p| !p.is_empty()).collect();
        assert_eq!(held.len().to_string(), f[2], "the count of {}", f[0]);
        let mine: Vec<&str> = read.iter().copied().filter(|p| held.contains(p)).collect();
        expect.insert(
            f[0],
            format!("{}\t{}\t{}\t{}", f[0], f[2], f[3], mine.join(" ")),
        );
    }
    let got: BTreeMap<&str, String> = pbody
        .lines()
        .map(|l| (l.split('\t').next().unwrap(), l.to_string()))
        .collect();
    assert_eq!(got, expect);
    assert_eq!(gcp_roles::fetched(), "2026-12-21");
}
