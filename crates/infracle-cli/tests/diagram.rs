//! `infracle diagram` (docs/diagram.md): the examples of the doc, a snapshot of every sample, and
//! the single points of failure against `cuts --max-cut 1`.

mod common;
use common::*;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const VIEWS: [&str; 2] = ["placement", "network"];

fn diagram(view: &str, model: &str) -> Run {
    infracle(&["diagram", "--view", view, model])
}

/// The `text` code blocks of docs/diagram.md that start a flowchart, in order.
fn doc_examples() -> Vec<String> {
    let doc = std::fs::read_to_string(repo_root().join("docs/diagram.md")).unwrap();
    let mut out = Vec::new();
    let mut block: Option<String> = None;
    for line in doc.lines() {
        match (&mut block, line) {
            (None, "```text") => block = Some(String::new()),
            (Some(b), "```") => {
                if b.starts_with("flowchart") {
                    out.push(block.take().unwrap());
                } else {
                    block = None;
                }
            }
            (Some(b), l) => {
                b.push_str(l);
                b.push('\n');
            }
            _ => {}
        }
    }
    out
}

#[test]
fn the_placement_example_of_the_doc_is_the_output() {
    let example = &doc_examples()[0];
    let run = infracle(&["diagram", &sample("failover/failover.infra")]);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(&run.stdout, example);
    let explicit = diagram("placement", &sample("failover/failover.infra"));
    assert_eq!(explicit.stdout, run.stdout, "placement is the default view");
}

#[test]
fn the_network_example_of_the_doc_is_in_the_output_in_order() {
    let example = &doc_examples()[1];
    let run = diagram("network", &sample("network/shop-network.infra"));
    assert_eq!(run.code, 0, "{}", run.stderr);
    let mut rest = run.stdout.lines();
    for line in example.lines() {
        assert!(
            rest.any(|l| l == line),
            "line {line:?} of the doc example is missing, or out of order, in:\n{}",
            run.stdout
        );
    }
    // the doc leaves out these edges ("経路と接続の辺の一部を省いています")
    let extra: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| !example.lines().any(|e| e == *l))
        .collect();
    assert_eq!(
        extra,
        [
            "  PublicA -.->|default| Igw",
            "  PublicB -.->|default| Igw",
            "  PrivateB -.->|default| NatB",
            "  Internet ==>|UserIn| Lb",
            "  App2 ==>|PayB| PayGw",
        ]
    );
}

fn snapshot_dir() -> PathBuf {
    repo_root().join("crates/infracle-cli/tests/snapshots/diagram")
}

fn snapshot_name(model: &Path, view: &str) -> String {
    let rel = model.strip_prefix(repo_root().join("samples")).unwrap();
    let key = rel.display().to_string().replace(['/', '\\'], "_");
    format!("{key}.{view}.mmd")
}

/// Set `INFRACLE_UPDATE_SNAPSHOTS=1` to rewrite the snapshots, then read the diff.
#[test]
fn every_sample_matches_its_snapshots() {
    let update = std::env::var_os("INFRACLE_UPDATE_SNAPSHOTS").is_some();
    let mut wanted = Vec::new();
    for model in sample_models() {
        for view in VIEWS {
            let run = diagram(view, &model.display().to_string());
            assert_eq!(run.code, 0, "{}: {}", model.display(), run.stderr);
            // Standard error has the diagnostics only, and a sample has no error. A warning is
            // part of a sample: the S2a example's `InstanceMetrics` is an `OrphanComponent`.
            assert!(
                run.stderr.lines().all(|l| l.contains(": warning[")),
                "{}: {}",
                model.display(),
                run.stderr
            );
            let name = snapshot_name(&model, view);
            let file = snapshot_dir().join(&name);
            if update {
                std::fs::create_dir_all(snapshot_dir()).unwrap();
                std::fs::write(&file, &run.stdout).unwrap();
            }
            let want = std::fs::read_to_string(&file).unwrap_or_else(|_| {
                panic!("no snapshot {name}; run with INFRACLE_UPDATE_SNAPSHOTS=1")
            });
            assert_eq!(run.stdout, want, "{name} changed");
            wanted.push(name);
        }
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(snapshot_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    on_disk.sort();
    wanted.sort();
    assert_eq!(
        on_disk, wanted,
        "a snapshot without a sample, or the reverse"
    );
}

/// The size-1 cut sets `cuts --max-cut 1` lists under the blocks that start with `kind`
/// (`service` or `flow`): event to the sorted subjects it stops.
fn size_one_cuts(model: &str, kind: &str) -> BTreeMap<String, Vec<String>> {
    let run = infracle(&["cuts", "--max-cut", "1", model]);
    assert_eq!(run.code, 0, "{}", run.stdout);
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut subject = None;
    for line in run.stdout.lines() {
        if let Some(head) = line.strip_prefix(&format!("{kind} ")) {
            subject = Some(head.split(' ').next().unwrap().to_string());
        } else if !line.starts_with("    {") && !line.starts_with(' ') && !line.is_empty() {
            subject = None;
        } else if let (Some(s), Some(set)) = (&subject, line.trim().strip_prefix('{')) {
            let set = set.strip_suffix('}').unwrap();
            if !set.is_empty() && !set.contains(", ") {
                found.entry(set.to_string()).or_default().push(s.clone());
            }
        }
    }
    for stops in found.values_mut() {
        stops.sort();
    }
    found
}

fn comment_line(diagram: &str) -> &str {
    diagram
        .lines()
        .find_map(|l| l.trim_start().strip_prefix("%% single points of failure: "))
        .expect("the diagram has the comment line")
}

#[test]
fn the_single_points_of_failure_are_the_size_one_cut_sets_of_cuts() {
    let mut listed = 0;
    for model in sample_models() {
        let path = model.display().to_string();
        for (view, kind) in [("placement", "service"), ("network", "flow")] {
            let cuts = size_one_cuts(&path, kind);
            let want = if cuts.is_empty() {
                "none".to_string()
            } else {
                cuts.iter()
                    .map(|(event, stops)| format!("{event} ({})", stops.join(", ")))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            listed += cuts.len();
            let run = diagram(view, &path);
            assert_eq!(comment_line(&run.stdout), want, "{path} {view}");
        }
    }
    assert!(
        listed > 10,
        "only {listed} single points of failure in the samples"
    );
}

const ERRORS: &str = r#"const D: Zone = { label: "d", estimate: 99 }
const A: Component = { label: "a", type: "vm", estimate: 99, in: D, fulfils: Nope }
const S: Service = { label: "s", slo: 99, requires: [A] }
"#;

// a component in no domain: a warning, no error
const WARNING: &str = r#"const Lone: Component = { label: "lone", type: "vm", estimate: 99, fulfils: R }
const R: Role = { label: "r", needs: 1 }
const S: Service = { label: "s", slo: 99, requires: [R] }
"#;

#[test]
fn an_error_prints_the_diagnostics_on_stderr_and_no_diagram() {
    let (_dir, path) = fixture(ERRORS);
    for view in VIEWS {
        let run = diagram(view, &path);
        assert_eq!(run.code, 1);
        assert_eq!(run.stdout, "");
        assert!(run.stderr.contains("error["), "{}", run.stderr);
        let check = infracle(&["check", &path]);
        assert!(
            check.stdout.contains(run.stderr.trim_end()),
            "the same diagnostics as check:\n{}\n{}",
            run.stderr,
            check.stdout
        );
    }
}

#[test]
fn a_warning_prints_the_diagram_and_exits_0() {
    let (_dir, path) = fixture(WARNING);
    let run = diagram("placement", &path);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stderr.contains("warning["), "{}", run.stderr);
    assert!(run.stdout.starts_with("flowchart TB\n"), "{}", run.stdout);
    assert!(!run.stdout.contains("warning"), "{}", run.stdout);
}

#[test]
fn basis_is_not_accepted() {
    let run = infracle(&[
        "diagram",
        "--basis",
        "sla",
        &sample("failover/failover.infra"),
    ]);
    assert_eq!(run.code, 1);
    assert_eq!(run.stdout, "");
}
