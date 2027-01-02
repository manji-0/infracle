//! An import as it was before the marks of docs/permission-questions.md, Decision 2: what the widest world has. The
//! tests of what the import reads as reachable are of that text; `terraform_marks.rs` has those of the marks.

#[path = "../../src/tfstate.rs"]
#[allow(dead_code)]
mod tfstate;

use infracle_core::terraform;
use std::collections::BTreeSet;
use std::path::Path;

/// The import of the state at `path` without its marks. `marked` is what the command printed for it, which must
/// say the same but for the marks.
pub fn unmarked(path: &str, marked: &str) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    unmarked_of(&tfstate::read(&text).expect("a state"), path, marked)
}

/// The same with the guardrails of other states.
pub fn unmarked_with(path: &str, guardrails: &[&str], marked: &str) -> String {
    let read = |p: &str| tfstate::read(&std::fs::read_to_string(p).unwrap()).expect("a state");
    let mut state = read(path);
    for (n, g) in guardrails.iter().enumerate() {
        state.add_guardrails(read(g), &format!("guardrails_{}", n + 1));
    }
    unmarked_of(&state, path, marked)
}

fn unmarked_of(state: &terraform::state::State, path: &str, marked: &str) -> String {
    let skeleton = terraform::build(&state.without_marks()).expect("a model");
    let source = Path::new(path).file_name().unwrap().to_string_lossy();
    let old = terraform::render(&skeleton, &source);
    let new: Vec<&str> = marked.lines().filter(|l| !is_unread(l)).collect();
    let before: Vec<&str> = old.lines().collect();
    assert_eq!(
        before.len(),
        new.len(),
        "{old}\n---- and with the marks\n{marked}"
    );
    for (a, b) in before.iter().zip(&new) {
        assert!(
            a == b || Line::of(a) == Line::of(b),
            "without the marks\n{a}\nwith them\n{b}"
        );
    }
    old
}

/// A text whose marks are `marked: true` and guardrails that no state shows alone, without them.
pub fn plain(text: &str) -> String {
    assert!(
        !text
            .lines()
            .any(|l| l.contains("uncertain(") && !is_unread(l)),
        "{text}"
    );
    with_hops_marked(text)
}

/// The same of a text that may have `uncertain(...)`, which stays.
pub fn with_hops_marked(text: &str) -> String {
    let lines = text.split_inclusive('\n').filter(|l| !is_unread(l));
    lines.map(|l| l.replace(", marked: true", "")).collect()
}

/// Whether a line declares guardrails that no state shows.
pub fn is_unread(line: &str) -> bool {
    line.starts_with("const Unread")
        && line
            .split_once(": ")
            .is_some_and(|(_, t)| t.starts_with("Guardrail = "))
}

/// A statement for one target: the deed, the target, the conditions.
type One = (String, String, String);

/// A line with each field that takes a mark as what the widest world has of it.
#[derive(PartialEq, Eq)]
struct Line {
    rest: String,
    statements: Vec<(String, BTreeSet<One>)>,
}

const STATEMENTS: [&str; 3] = [", allow: [", ", deny: [", ", admits: ["];
const MARK: &str = ".uncertain()";

impl Line {
    fn of(line: &str) -> Line {
        let mut rest = line.replace(", marked: true", "");
        for wrapped in [
            "trusts",
            "runsAs",
            "unlocks",
            "codeFrom",
            "encryptedWith",
            "attaches",
        ] {
            if let Some(at) = rest.find(&format!(", {wrapped}: [")) {
                let from = at + wrapped.len() + 5;
                let to = from + end(&rest[from..]);
                let names: Vec<String> = split(&rest[from..to])
                    .into_iter()
                    .map(|n| {
                        match n
                            .strip_prefix("uncertain(")
                            .and_then(|n| n.strip_suffix(')'))
                        {
                            Some(n) => n
                                .trim_start_matches("caller(")
                                .trim_end_matches(')')
                                .to_string(),
                            None => n,
                        }
                    })
                    .collect();
                rest.replace_range(from..to, &names.join(", "));
            }
        }
        let mut statements = Vec::new();
        for field in STATEMENTS {
            if let Some(at) = rest.find(field) {
                let from = at + field.len();
                let to = from + end(&rest[from..]);
                let found = Self::least(&rest[from..to], field.contains("deny"));
                rest.replace_range(at..=to, "");
                if !(found.is_empty() && field.contains("deny")) {
                    statements.push((field.to_string(), found));
                }
            }
        }
        Line { rest, statements }
    }

    /// The statements, without the marked denies and without what another one covers.
    fn least(list: &str, deny: bool) -> BTreeSet<One> {
        let mut all: BTreeSet<One> = BTreeSet::new();
        for st in split(list) {
            let (deed, rest) = st.split_once('(').expect("a statement");
            let to = end(rest);
            let chain = &rest[to + 1..];
            if deny && chain.ends_with(MARK) {
                continue;
            }
            let chain = chain.trim_end_matches(MARK);
            let targets = split(&rest[..to]).into_iter();
            all.extend(targets.map(|t| (deed.to_string(), t, chain.to_string())));
        }
        let star = |deed: &str, c: &str| (deed.to_string(), "\"*\"".to_string(), c.to_string());
        let chains: BTreeSet<String> = all.iter().map(|s| s.2.clone()).collect();
        for c in chains {
            let seven = [
                "read", "write", "delete", "assume", "pass", "grant", "revoke",
            ];
            if seven.iter().all(|d| all.contains(&star(d, &c))) {
                all.insert(star("any", &c));
            }
        }
        let covers = |a: &One, b: &One| {
            a != b
                && (a.0 == b.0 || a.0 == "any")
                && (a.1 == b.1 || a.1 == "\"*\"")
                && (a.2.is_empty() || a.2 == b.2)
        };
        let least = all.iter().filter(|b| !all.iter().any(|a| covers(a, b)));
        least.cloned().collect()
    }
}

/// Where the bracket around `text` closes.
fn end(text: &str) -> usize {
    let (mut depth, mut quoted) = (0, false);
    for (i, c) in text.char_indices() {
        match c {
            '"' => quoted = !quoted,
            _ if quoted => {}
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => return i,
            ')' | ']' | '}' => depth -= 1,
            _ => {}
        }
    }
    panic!("no end of {text}")
}

/// The items of a list, at its commas outside brackets and strings.
fn split(text: &str) -> Vec<String> {
    let (mut out, mut depth, mut quoted, mut at) = (Vec::new(), 0, false, 0);
    for (i, c) in text.char_indices() {
        match c {
            '"' => quoted = !quoted,
            _ if quoted => {}
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(text[at..i].trim().to_string());
                at = i + 1;
            }
            _ => {}
        }
    }
    let last = text[at..].trim();
    if !last.is_empty() {
        out.push(last.to_string());
    }
    out
}
