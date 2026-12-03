//! Every sample's `// expect:` header against the verdicts `infracle verify` prints.

mod common;
use common::*;
use walkdir::WalkDir;

/// The verdict word that opens `rest`: `met`, `unmet`, or `notdecided`.
fn verdict_word(rest: &str) -> &'static str {
    if rest.starts_with("unmet") {
        "unmet"
    } else if rest.starts_with("met") {
        "met"
    } else if rest.starts_with("not decided") {
        "notdecided"
    } else {
        panic!("no verdict in {rest:?}")
    }
}

/// The verdict the output gives for one expect item: `slo <Service>`, `outages <Service>`,
/// `survives(...)` or `tolerates(...)`.
fn verdict_of(output: &str, check: &str) -> &'static str {
    let line_prefix = [("slo ", "slo "), ("outages ", "outage objective ")]
        .into_iter()
        .find(|(item, _)| check.starts_with(item));
    if let Some((item, prefix)) = line_prefix {
        let service = &check[item.len()..];
        let block = output
            .split("\nservice ")
            .find(|b| b.starts_with(&format!("{service} ")))
            .unwrap_or_else(|| panic!("no service {service} in output:\n{output}"));
        let line = block
            .lines()
            .find(|l| l.trim_start().starts_with(prefix))
            .unwrap_or_else(|| panic!("no `{prefix}` line for {service}"));
        verdict_word(
            line.split_once(": ")
                .expect("the line has a verdict")
                .1
                .trim_start(),
        )
    } else {
        let line = output
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{check}: ")))
            .unwrap_or_else(|| panic!("no line for {check} in output:\n{output}"));
        verdict_word(line)
    }
}

#[test]
fn every_sample_meets_its_expect_header() {
    let mut checked = 0;
    for entry in WalkDir::new(repo_root().join("samples")) {
        let path = entry.unwrap().into_path();
        if path.extension().is_none_or(|e| e != "infra") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let header = text
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("// expect: "))
            .unwrap_or_else(|| panic!("{} has no `// expect:` first line", path.display()));
        let run = infracle(&["verify", &path.display().to_string()]);
        for item in header.split("; ") {
            let (check, want) = item.rsplit_once(' ').expect("item is `<check> <verdict>`");
            assert_eq!(
                verdict_of(&run.stdout, check),
                want,
                "{}: {check}\n{}",
                path.display(),
                run.stdout
            );
            checked += 1;
        }
    }
    assert!(checked >= 35, "only {checked} expect items found");
}
