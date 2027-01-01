//! Model, static checks and exact availability analysis for `.infra` files.

pub mod analysis;
pub mod bdd;
pub mod chain;
pub mod check;
pub mod circuit;
pub mod compromise;
pub mod diag;
mod flow_ends;
pub mod ids;
pub mod loss;
pub mod minimal;
pub mod model;
pub mod network;
pub mod num;
pub mod permissions;
pub mod placements;
pub mod presets;
pub mod recovery;
pub mod render;
pub mod resolve;
pub mod stop;
pub mod temporal;
pub mod terraform;
pub mod twins;
pub mod types;

pub use analysis::{
    Absorbed, Analysis, AssertionReport, AvailReport, BlastRadius, BlastRow, Bounds, CostReport,
    Counterexample, Downtime, Importance, ImportanceReport, ImportanceRow, Level, LossReport,
    NotDecided, ObjectiveReport, OutageFigures, OutageReport, Precision, Reads, RecoveryReport,
    SloReport, Verdict, HOURS_PER_MONTH, HOURS_PER_YEAR,
};
pub use check::Checked;
pub use circuit::Basis;
pub use diag::{Code, Diagnostic, Severity};
pub use model::Model;
pub use resolve::{load, load_reading, load_with, Disk, Files, Reader};
