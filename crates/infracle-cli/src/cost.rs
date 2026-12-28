//! `infracle cost`: the price of the parts plus the expected cost of downtime, one model after
//! another and then side by side (docs/cost.md).

use crate::{load, BasisArg};
use infracle_core::render::{self, CostSummary, Mode};
use infracle_core::{Analysis, Basis, Bounds, Checked, Reads};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub fn run(paths: &[PathBuf], basis: BasisArg, bdd_nodes: usize) -> ExitCode {
    let basis = match basis {
        BasisArg::Estimate => Basis::Estimate,
        BasisArg::Sla => Basis::Sla,
    };
    let bounds = Bounds {
        bdd_nodes,
        ..Bounds::default()
    };
    let mut out = render::bounds_line(
        Mode::Cost,
        basis,
        bounds,
        infracle_core::temporal::Config::default(),
        false,
        None,
        false,
        false,
    );
    let mut rows: Vec<(String, Option<CostSummary>)> = Vec::new();
    for path in paths {
        let shown = path.display().to_string();
        out.push_str(&format!("\nmodel {shown}\n"));
        rows.push((shown, model(path, basis, bounds, &mut out)));
    }
    if paths.len() > 1 {
        out.push('\n');
        out.push_str(&render::cost_compare(&rows));
    }
    print!("{out}");
    ExitCode::from(if rows.iter().any(|(_, s)| s.is_none()) {
        1
    } else if rows
        .iter()
        .any(|(_, s)| s.as_ref().is_some_and(|s| s.undecided()))
    {
        2
    } else {
        0
    })
}

/// The figures of one model, or `None` when it cannot be read or has an error.
fn model(path: &Path, basis: Basis, bounds: Bounds, out: &mut String) -> Option<CostSummary> {
    let sources = match load::read(path) {
        Ok(s) => s,
        Err(e) => {
            out.push_str(&format!("error: {e}\n"));
            return None;
        }
    };
    let (model, diags) = load::model(sources);
    match Checked::new(&model, diags) {
        Err(diags) => {
            out.push_str(&render::diagnostics(&model, &diags));
            None
        }
        Ok(checked) => {
            let analysis = Analysis::new(&checked, basis, bounds);
            let mut warnings = checked.warnings.clone();
            warnings.extend(analysis.perfect_sla(Reads::Availability));
            out.push_str(&render::diagnostics(&model, &warnings));
            Some(render::cost(&analysis, out))
        }
    }
}
