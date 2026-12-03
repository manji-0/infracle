#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Run {
    pub stdout: String,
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
