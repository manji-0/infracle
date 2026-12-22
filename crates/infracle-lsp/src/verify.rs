//! `infracle.verify`: the verdicts of `infracle verify` for the model of an open document, run on
//! a thread of their own and shown as diagnostics where each verdict is asked for
//! (docs/lsp.md, stage 3). The server holds no rule of the analysis and no wording: both are
//! `infracle_core::render::verdicts`.

use crate::workspace::Resolved;
use infracle_core::compromise::{Attack, DEFAULT_MAX_SET};
use infracle_core::render::{verdicts, Finding, Judged};
use infracle_core::stop::Stop;
use infracle_core::temporal::{Config, Temporal};
use infracle_core::{Analysis, Basis, Bounds, Checked, Diagnostic, Reads};
use std::sync::Arc;

pub const COMMAND: &str = "infracle.verify";

/// The deadline when the client sets none (`initializationOptions.verifyTimeoutSeconds`).
pub const DEFAULT_TIMEOUT_SECONDS: f64 = 30.0;

/// The verdicts of one run, with the resolution they were read from: their spans point into
/// it, and a later resolution with other text makes them stale.
pub struct Verdicts {
    pub read: Arc<Resolved>,
    pub findings: Vec<Finding>,
    /// The warnings `verify` prints that `check` does not: those about the basis.
    pub warnings: Vec<Diagnostic>,
}

/// What one run gives.
pub struct Ran {
    pub findings: Vec<Finding>,
    pub warnings: Vec<Diagnostic>,
}

impl Verdicts {
    /// How many verdicts came out each way: the answer to the command.
    pub fn counts(&self) -> serde_json::Value {
        let count = |j: Judged| self.findings.iter().filter(|f| f.judged == j).count();
        serde_json::json!({
            "met": count(Judged::Met),
            "unmet": count(Judged::Unmet),
            "notDecided": count(Judged::NotDecided),
        })
    }
}

/// The verdicts of a resolved model, as `infracle verify --basis <basis>` gives them with its
/// default bounds. A model with an error is not analyzed, as by the CLI.
pub fn run(read: &Resolved, basis: Basis, stop: Stop) -> Result<Ran, String> {
    if infracle_core::diag::has_errors(&read.diagnostics) {
        return Err("the model has errors: `infracle check` lists them; fix them first".into());
    }
    let model = &read.model;
    let checked = Checked::new(model, Vec::new())
        .map_err(|_| "the model has errors: fix them first".to_string())?;
    let analysis = Analysis::new(&checked, basis, Bounds::default()).stopping(stop.clone());
    // As `infracle verify` adds them to the warnings of `check`.
    let mut warnings = analysis.perfect_sla(Reads::Availability);
    warnings.extend(analysis.degraded_below_under_sla());
    let temporal = Temporal::new(&checked).stopping(stop.clone());
    let mut attack = Attack::new(model).stopping(stop.clone());
    let findings = verdicts(
        &analysis,
        &temporal,
        Config::default(),
        &mut attack,
        DEFAULT_MAX_SET,
        &stop,
    );
    Ok(Ran { findings, warnings })
}
