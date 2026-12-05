#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Run {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn infracle(args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_infracle"))
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("infracle runs");
    Run {
        stdout: String::from_utf8(out.stdout).expect("utf-8 output"),
        stderr: String::from_utf8(out.stderr).expect("utf-8 stderr"),
        code: out.status.code().expect("exit code"),
    }
}

pub fn sample(name: &str) -> String {
    repo_root().join("samples").join(name).display().to_string()
}

/// Writes `text` to a temporary `.infra` file and returns its path. The directory lives as
/// long as the returned guard.
pub fn fixture(text: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("model.infra");
    std::fs::write(&path, text).expect("write fixture");
    let path = path.display().to_string();
    (dir, path)
}

/// The text of a sample, for fixtures that edit one line of it.
pub fn sample_text(name: &str) -> String {
    std::fs::read_to_string(sample(name)).expect("sample exists")
}

/// A replace that must find its pattern. A test that rewrites a model with `str::replace`
/// passes vacuously when a change of syntax stops the pattern from matching.
pub trait Edit {
    fn edit(&self, from: &str, to: &str) -> String;
}

impl Edit for str {
    fn edit(&self, from: &str, to: &str) -> String {
        assert!(self.contains(from), "pattern {from:?} is not in:\n{self}");
        self.replace(from, to)
    }
}

/// The marker of a model directory: the `.infra` files of the directory that has a file of this
/// name are one model, to be loaded together. Any other directory under `samples/` only groups
/// models that are one file each.
pub const MODEL_MARKER: &str = "MODEL";

/// Every model under `samples/`, in path order: a `.infra` file, or a model directory.
pub fn sample_models() -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        if dir.join(MODEL_MARKER).exists() {
            out.push(dir.to_path_buf());
            return;
        }
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|x| x == "infra") {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(&repo_root().join("samples"), &mut out);
    out.sort();
    out
}

/// The `.infra` files of a model: the file, or those of a model directory in path order.
pub fn model_files(model: &Path) -> Vec<PathBuf> {
    if !model.is_dir() {
        return vec![model.to_path_buf()];
    }
    let mut files: Vec<_> = std::fs::read_dir(model)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "infra"))
        .collect();
    files.sort();
    files
}

/// Every `.infra` file under a directory, in path order.
fn files_under(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(files_under(&path));
        } else if path.extension().is_some_and(|x| x == "infra") {
            files.push(path);
        }
    }
    files.sort();
    files
}

/// A library holds an `export interface`; a member of a model never does.
fn is_library(text: &str) -> bool {
    text.lines().any(|l| l.starts_with("export interface "))
}

/// The text of a model: its files one after the other, which loads as the same model. The
/// libraries it imports (the files with an `export interface`, at any depth) are written into
/// it: `module` and the `export` words go, and so do the path `import`s of the members, which
/// are written on one line.
pub fn model_text(model: &Path) -> String {
    let files = if model.is_dir() {
        files_under(model)
    } else {
        vec![model.to_path_buf()]
    };
    let texts: Vec<String> = files
        .iter()
        .map(|f| std::fs::read_to_string(f).unwrap())
        .collect();
    let (libraries, members): (Vec<_>, Vec<_>) = texts.iter().partition(|t| is_library(t));
    let path_import =
        |l: &str| l.starts_with("import ") && (l.contains("from \"./") || l.contains("from \"../"));
    let library = |text: &String| {
        text.lines()
            .filter(|l| !l.starts_with("module ") && !path_import(l))
            .map(|l| l.strip_prefix("export ").unwrap_or(l))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let member = |text: &String| {
        text.lines()
            .filter(|l| !path_import(l))
            .collect::<Vec<_>>()
            .join("\n")
    };
    libraries
        .into_iter()
        .map(library)
        .chain(members.into_iter().map(member))
        .collect::<Vec<_>>()
        .join("\n")
}

const EXPECT: &str = "// expect: ";

/// The `// expect:` header of a sample, from the first line of its file. A model directory
/// states it in exactly one of its files.
pub fn expect_header(model: &Path) -> Option<String> {
    let headers: Vec<String> = model_files(model)
        .iter()
        .filter_map(|f| {
            let text = std::fs::read_to_string(f).unwrap();
            let first = text.lines().next()?;
            first.strip_prefix(EXPECT).map(String::from)
        })
        .collect();
    assert!(
        headers.len() <= 1,
        "{} states its `// expect:` header in {} files",
        model.display(),
        headers.len()
    );
    headers.into_iter().next()
}
