mod load;
mod render;

use clap::{Args, Parser, Subcommand, ValueEnum};
use infracle_core::temporal::{Config, Temporal};
use infracle_core::{Analysis, Basis, Bounds, Checked};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "infracle",
    about = "Availability and fault-tolerance checks for .infra models"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Report structural errors and warnings.
    Check { path: PathBuf },
    /// Exact availability, the failover term and the SLO verdict of each service.
    Avail(Run),
    /// Minimal cut sets of each service.
    Cuts(Run),
    /// Everything: availability, cut sets, every survives and tolerates assertion, and every
    /// property.
    Verify(Run),
}

#[derive(Args)]
struct Run {
    /// A `.infra` file, or a directory whose `.infra` files form one model.
    path: PathBuf,
    /// Which figures feed the calculation.
    #[arg(long, value_enum, default_value_t = BasisArg::Estimate)]
    basis: BasisArg,
    /// Largest minimal cut set to list.
    #[arg(long, default_value_t = 3)]
    max_cut: usize,
    /// Node cap of the BDD. A calculation that needs more is not decided.
    #[arg(long, default_value_t = Bounds::default().bdd_nodes)]
    bdd_nodes: usize,
    /// Failure budget of a property without `.faults(n)`.
    #[arg(long, default_value_t = Config::default().faults)]
    faults: u32,
    /// Most states one property's search keeps. A search that reaches it without finding a
    /// counterexample is not decided.
    #[arg(long, default_value_t = Config::default().state_cap)]
    state_cap: usize,
}

#[derive(Clone, Copy, ValueEnum)]
enum BasisArg {
    Estimate,
    Sla,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    Check,
    Avail,
    Cuts,
    Verify,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // clap exits 2 on a usage error, which here means "not decided"
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { 1 } else { 0 });
        }
    };
    let (mode, run) = match cli.command {
        Command::Check { path } => (
            Mode::Check,
            Run {
                path,
                basis: BasisArg::Estimate,
                max_cut: 3,
                bdd_nodes: Bounds::default().bdd_nodes,
                faults: Config::default().faults,
                state_cap: Config::default().state_cap,
            },
        ),
        Command::Avail(r) => (Mode::Avail, r),
        Command::Cuts(r) => (Mode::Cuts, r),
        Command::Verify(r) => (Mode::Verify, r),
    };
    let basis = match run.basis {
        BasisArg::Estimate => Basis::Estimate,
        BasisArg::Sla => Basis::Sla,
    };
    let bounds = Bounds {
        max_cut: run.max_cut,
        bdd_nodes: run.bdd_nodes,
    };
    let config = Config {
        faults: run.faults,
        state_cap: run.state_cap,
    };
    let sources = match load::read(&run.path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let (model, diags) = infracle_core::load(sources);
    let mut out = String::new();
    out.push_str(&render::bounds_line(
        mode,
        basis,
        bounds,
        config,
        !model.properties.is_empty(),
    ));
    let code = match Checked::new(&model, diags) {
        Err(diags) => {
            out.push_str(&render::diagnostics(&model, &diags));
            1
        }
        Ok(checked) => {
            out.push_str(&render::diagnostics(&model, &checked.warnings));
            if mode == Mode::Check {
                out.push_str("\nok\n");
                0
            } else {
                let analysis = Analysis::new(&checked, basis, bounds);
                let temporal = Temporal::new(&checked);
                render::analysis(&analysis, &temporal, config, mode, &mut out)
            }
        }
    };
    print!("{out}");
    ExitCode::from(code)
}
