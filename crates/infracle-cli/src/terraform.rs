//! `infracle import terraform` and `infracle drift` (docs/terraform.md).

use crate::{load, tfstate};
use infracle_core::render;
use infracle_core::terraform::{self, State};
use infracle_core::{Checked, Diagnostic, Severity};
use std::fs;
use std::path::Path;
use std::process::ExitCode;

fn read_state(path: &Path) -> Result<State, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    tfstate::read(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn fail(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("error: {message}");
    ExitCode::from(1)
}

/// Writes the skeleton model of a state to standard output.
pub fn import(state_path: &Path) -> ExitCode {
    let state = match read_state(state_path) {
        Ok(state) => state,
        Err(e) => return fail(e),
    };
    let skeleton = match terraform::build(&state) {
        Ok(skeleton) => skeleton,
        Err(e) => return fail(e),
    };
    let source = state_path
        .file_name()
        .map_or_else(|| "state".into(), |n| n.to_string_lossy());
    print!("{}", terraform::render(&skeleton, &source));
    ExitCode::SUCCESS
}

/// Checks the model, then reports where it and the state disagree. Exit code 1 for an error in
/// the model or any difference, 0 for none.
pub fn drift(model_path: &Path, state_path: &Path) -> ExitCode {
    let state = match read_state(state_path) {
        Ok(state) => state,
        Err(e) => return fail(e),
    };
    let sources = match load::read(model_path) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let (model, diags) = load::model(sources);
    let mut out = render::drift_bounds_line();
    let checked = match Checked::new(&model, diags) {
        Ok(checked) => checked,
        Err(diags) => {
            out.push_str(&render::diagnostics(&model, &diags));
            print!("{out}");
            return ExitCode::from(1);
        }
    };
    out.push_str(&render::diagnostics(&model, &checked.warnings));
    let findings = match terraform::drift(&model, &state) {
        Ok(findings) => findings,
        Err(e) => return fail(format_args!("{}: {e}", state_path.display())),
    };
    // A difference is reported as a diagnostic at the declaration; a resource no declaration
    // writes has no place in the model, so it is at the state file.
    let (placed, unplaced): (Vec<_>, Vec<_>) = findings.iter().partition(|f| f.span.is_some());
    let placed: Vec<Diagnostic> = placed
        .iter()
        .map(|f| Diagnostic::new(f.code, f.span.expect("partitioned on span"), &f.message))
        .collect();
    out.push_str(&render::diagnostics(&model, &placed));
    for f in unplaced {
        let severity = match f.code.severity() {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        out.push_str(&format!(
            "{}: {severity}[{}]: {}\n",
            state_path.display(),
            f.code,
            f.message
        ));
    }
    if findings.is_empty() {
        out.push_str("\nok\n");
    }
    print!("{out}");
    ExitCode::from(u8::from(!findings.is_empty()))
}
