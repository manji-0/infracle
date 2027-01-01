//! `infracle diagram` (docs/diagram.md).

use crate::load;
use infracle_core::render;
use infracle_core::Checked;
use infracle_emit::{unmarked, View};
use std::path::Path;
use std::process::ExitCode;

/// Prints the Mermaid diagram to standard output. The diagnostics go to standard error, so the
/// output is the diagram and nothing else. Exit code 1 for an error in the model, 2 when the cut sets are not decided.
pub fn run(path: &Path, view: View) -> ExitCode {
    let sources = match load::read(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let (model, diags) = load::model(sources);
    let checked = match Checked::new(&model, diags) {
        Ok(checked) => checked,
        Err(diags) => {
            eprint!("{}", render::diagnostics(&model, &diags));
            return ExitCode::from(1);
        }
    };
    eprint!("{}", render::diagnostics(&model, &checked.warnings));
    for (subject, open) in unmarked(&model, view) {
        eprintln!(
            "warning: the single points of failure of `{subject}` are not marked: `oneOf` leaves open where {} may be",
            open.join(" and ")
        );
    }
    match infracle_emit::diagram(&checked, view) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            let why = render::reason(&model, &why);
            eprintln!("error: single points of failure not decided ({why})");
            ExitCode::from(2)
        }
    }
}
