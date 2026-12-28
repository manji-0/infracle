mod cost;
mod diagram;
mod load;
mod terraform;
mod tfstate;
mod who;

use clap::{Args, Parser, Subcommand, ValueEnum};
use infracle_core::render::{self, Mode};
use infracle_core::temporal::{Config, Temporal};
use infracle_core::{Analysis, Basis, Bounds, Checked, Reads};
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
    /// Minimal cut sets of each service and each flow.
    Cuts(Run),
    /// Which services each basic event takes down or degrades, and which events matter most
    /// to each service's availability.
    Impact(Run),
    /// The paths of each flow, found by following the route tables. No figure is read.
    Paths { path: PathBuf },
    /// Everything: availability, cut sets, every survives and tolerates assertion, and every
    /// property.
    Verify(Run),
    /// The minimal compromise sets and the verdict of each `resistsCompromise`: which
    /// components an attacker must take over to connect to a target.
    Compromise {
        /// A `.infra` file, or a directory whose `.infra` files form one model.
        model: PathBuf,
        /// Largest minimal compromise set to list. A check whose `n` is larger is searched up
        /// to `n`.
        #[arg(long, default_value_t = infracle_core::compromise::DEFAULT_MAX_SET)]
        max_set: usize,
        /// Also write the queries of each permission set and each `cannot`, as SMT-LIB 2 files
        /// in this directory.
        #[arg(long)]
        smt2: Option<PathBuf>,
        /// Print only who can read, write and delete this component or role, or who comes to hold
        /// this permission set: each permission set, and each component that runs as several, on
        /// its own and from anywhere. No check is judged.
        #[arg(long, value_name = "NAME", conflicts_with = "max_set")]
        who: Option<String>,
    },
    /// A Mermaid flowchart of the model, with its single points of failure marked.
    Diagram {
        /// A `.infra` file, or a directory whose `.infra` files form one model.
        model: PathBuf,
        /// What to draw.
        #[arg(long, value_enum, default_value_t = ViewArg::Placement)]
        view: ViewArg,
    },
    /// The monthly price of the parts plus the expected cost of downtime, of each model and
    /// side by side.
    Cost {
        /// Models: a `.infra` file, or a directory whose `.infra` files form one model.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Which figures feed the calculation.
        #[arg(long, value_enum, default_value_t = BasisArg::Estimate)]
        basis: BasisArg,
        /// Node cap of the BDD. A calculation that needs more is not decided.
        #[arg(long, default_value_t = Bounds::default().bdd_nodes)]
        bdd_nodes: usize,
    },
    /// Write a skeleton model from the state of another tool.
    Import {
        #[command(subcommand)]
        from: ImportFrom,
    },
    /// Report where a model and a Terraform state disagree, for the declarations that write a
    /// `terraform` address.
    Drift {
        /// A `.infra` file, or a directory whose `.infra` files form one model.
        model: PathBuf,
        /// The JSON `terraform show -json` writes for a state; `-` reads standard input.
        state: PathBuf,
        /// States that hold the guardrails of this one (an organization's SCPs and structure,
        /// GCP deny policies), read for those alone.
        #[arg(long, num_args = 1.., value_name = "STATE")]
        guardrails: Vec<PathBuf>,
    },
    /// Run the language server on the standard input and output.
    Lsp,
    /// List the interfaces of the built-in modules `import` loads.
    Presets {
        /// One module, such as `aws`. Without it, every module.
        module: Option<String>,
    },
}

#[derive(Subcommand)]
enum ImportFrom {
    /// Declarations for the AWS, Google Cloud and Cloudflare resources of a Terraform state:
    /// placement, networks, routes and redundancy. No figure, service or flow: those are not in
    /// a state.
    Terraform {
        /// The JSON `terraform show -json` writes for a state; `-` reads standard input.
        state: PathBuf,
        /// Write the model to this file instead of standard output, and only if it was
        /// generated whole. A file there must be one this command wrote.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Write nothing; exit 1 when the model differs from the file of `--output`.
        #[arg(long, requires = "output")]
        check: bool,
        /// States that hold the guardrails of this one (an organization's SCPs and structure,
        /// GCP deny policies), read for those alone.
        #[arg(long, num_args = 1.., value_name = "STATE")]
        guardrails: Vec<PathBuf>,
    },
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
enum ViewArg {
    /// Fault domains, what is placed in them, roles and services.
    Placement,
    /// Networks, what attaches to them, links, routes and flows.
    Network,
    /// The parts that can fail, joined in the order a request goes, for a review.
    Architecture,
}

#[derive(Clone, Copy, ValueEnum)]
enum BasisArg {
    Estimate,
    Sla,
}

/// The `Run` of a command that takes no figure flags: the defaults.
fn checked_run(path: PathBuf) -> Run {
    Run {
        path,
        basis: BasisArg::Estimate,
        max_cut: 3,
        bdd_nodes: Bounds::default().bdd_nodes,
        faults: Config::default().faults,
        state_cap: Config::default().state_cap,
    }
}

/// The stack of the thread that does the work. Resolving, building the circuit and solving
/// recurse along the model's dependencies, so a deep chain needs a deep stack; the memory is
/// taken only as it is used (audit X1).
const STACK: usize = 1 << 30;

fn main() -> ExitCode {
    std::thread::Builder::new()
        .stack_size(STACK)
        .spawn(run)
        .expect("start the worker thread")
        .join()
        .unwrap_or(ExitCode::from(101))
}

fn run() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // clap exits 2 on a usage error, which here means "not decided"
            let _ = e.print();
            return ExitCode::from(if e.use_stderr() { 1 } else { 0 });
        }
    };
    let command = match cli.command {
        Command::Presets { module } => return presets(module.as_deref()),
        Command::Lsp => return lsp(),
        Command::Import {
            from:
                ImportFrom::Terraform {
                    state,
                    output,
                    check,
                    guardrails,
                },
        } => {
            let to = match (output, check) {
                (None, _) => terraform::To::Stdout,
                (Some(file), false) => terraform::To::File(file),
                (Some(file), true) => terraform::To::Check(file),
            };
            return terraform::import(&state, &guardrails, to);
        }
        Command::Cost {
            paths,
            basis,
            bdd_nodes,
        } => return cost::run(&paths, basis, bdd_nodes),
        Command::Drift {
            model,
            state,
            guardrails,
        } => return terraform::drift(&model, &state, &guardrails),
        Command::Diagram { model, view } => {
            return diagram::run(
                &model,
                match view {
                    ViewArg::Placement => infracle_emit::View::Placement,
                    ViewArg::Network => infracle_emit::View::Network,
                    ViewArg::Architecture => infracle_emit::View::Architecture,
                },
            )
        }
        Command::Compromise {
            model,
            smt2,
            who: Some(name),
            ..
        } => return who::run(&model, &name, smt2.as_deref()),
        other => other,
    };
    let mut max_set = infracle_core::compromise::DEFAULT_MAX_SET;
    let mut smt2 = None;
    let (mode, run) = match command {
        Command::Check { path } => (Mode::Check, checked_run(path)),
        Command::Avail(r) => (Mode::Avail, r),
        Command::Cuts(r) => (Mode::Cuts, r),
        Command::Paths { path } => (Mode::Paths, checked_run(path)),
        Command::Compromise {
            model,
            max_set: m,
            smt2: dir,
            who: _,
        } => {
            max_set = m;
            smt2 = dir;
            (Mode::Compromise, checked_run(model))
        }
        Command::Impact(r) => (Mode::Impact, r),
        Command::Verify(r) => (Mode::Verify, r),
        Command::Presets { .. }
        | Command::Lsp
        | Command::Import { .. }
        | Command::Cost { .. }
        | Command::Drift { .. }
        | Command::Diagram { .. } => unreachable!(),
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
    let (model, diags) = load::model(sources);
    let mut out = String::new();
    // `verify` lists the compromise sets up to the default size, `compromise` up to its flag.
    let compromise = render::CompromiseBounds {
        max_set,
        permissions: model.compromise.iter().any(|c| c.permissions),
        calls: model.reads_calls(),
    };
    let compromise_bound = match mode {
        Mode::Compromise => Some(compromise),
        Mode::Verify if !model.compromise.is_empty() => Some(compromise),
        _ => None,
    };
    let mut bounds_line = render::bounds_line(
        mode,
        basis,
        bounds,
        config,
        !model.properties.is_empty(),
        compromise_bound,
    );
    // `compromise` prints the permission sets, `verify` the verdicts of `cannot` and `can`.
    let reads_permissions = match mode {
        Mode::Compromise => !model.permission_sets.is_empty() || model.asks_of_permissions(),
        Mode::Verify => model.asks_of_permissions(),
        _ => false,
    };
    if reads_permissions {
        bounds_line.pop();
        bounds_line.push_str(&render::permissions_bounds(&model));
        bounds_line.push('\n');
    }
    out.push_str(&bounds_line);
    if mode == Mode::Check {
        let diags = infracle_core::check::diagnose(&model, diags);
        out.push_str(&render::diagnostics(&model, &diags));
        let code = if infracle_core::diag::has_errors(&diags) {
            1
        } else {
            out.push_str("\nok\n");
            0
        };
        print!("{out}");
        return ExitCode::from(code);
    }
    let code = match Checked::new(&model, diags) {
        Err(diags) => {
            out.push_str(&render::diagnostics(&model, &diags));
            1
        }
        Ok(checked) => {
            let mut attack = infracle_core::compromise::Attack::new(&model);
            // `Unguarded`, `Untyped` and `UnrestrictedChannel` are warnings of the commands that read the compromise checks.
            let unguarded = match mode {
                Mode::Compromise | Mode::Verify => attack.warnings(),
                _ => Vec::new(),
            };
            if mode == Mode::Compromise {
                let mut warnings = checked.warnings.clone();
                warnings.extend(unguarded);
                out.push_str(&render::diagnostics(&model, &warnings));
                let reports = attack.reports(max_set);
                let code = render::compromise(&model, &reports, true, &mut out);
                let report = infracle_core::permissions::analyse(
                    &model,
                    true,
                    smt2.is_some(),
                    &infracle_core::stop::Stop::never(),
                );
                if let Some(dir) = &smt2 {
                    if let Err(e) = write_smt(dir, &report.smt) {
                        eprintln!("error: {}: {e}", dir.display());
                        print!("{out}");
                        return ExitCode::from(1);
                    }
                }
                // unmet over not decided over met; the CLI never stops, so only `cannot` and `can` decide
                match render::permissions(&model, &report, true, &mut out) {
                    1 => 1,
                    2 if code == 0 => 2,
                    _ => code,
                }
            } else if mode == Mode::Paths {
                out.push_str(&render::diagnostics(&model, &checked.warnings));
                render::paths(&model, &mut out);
                0
            } else {
                let analysis = Analysis::new(&checked, basis, bounds);
                let mut warnings = checked.warnings.clone();
                let reads = match mode {
                    Mode::Avail | Mode::Verify => Some(Reads::Availability),
                    Mode::Impact => Some(Reads::Importance),
                    // `cuts` reads no figure.
                    _ => None,
                };
                if let Some(reads) = reads {
                    warnings.extend(analysis.perfect_sla(reads));
                    warnings.extend(analysis.degraded_below_under_sla());
                }
                warnings.extend(unguarded);
                out.push_str(&render::diagnostics(&model, &warnings));
                let temporal = Temporal::new(&checked);
                let code = render::analysis(&analysis, &temporal, config, mode, &mut out);
                if mode == Mode::Verify {
                    let reports = attack.reports(max_set);
                    // unmet over not decided over met, as for every other verdict
                    let code = match render::compromise(&model, &reports, false, &mut out) {
                        1 => 1,
                        2 if code == 0 => 2,
                        _ => code,
                    };
                    let report = infracle_core::permissions::analyse(
                        &model,
                        false,
                        false,
                        &infracle_core::stop::Stop::never(),
                    );
                    match render::permissions(&model, &report, false, &mut out) {
                        1 => 1,
                        2 if code == 0 => 2,
                        _ => code,
                    }
                } else {
                    code
                }
            }
        }
    };
    print!("{out}");
    ExitCode::from(code)
}

/// The SMT-LIB files of `compromise --smt2`.
fn write_smt(dir: &std::path::Path, files: &[(String, String)]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    for (name, text) in files {
        std::fs::write(dir.join(name), text)?;
    }
    Ok(())
}

fn lsp() -> ExitCode {
    match infracle_lsp::run_stdio() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn presets(module: Option<&str>) -> ExitCode {
    let all = infracle_core::presets::MODULES;
    let chosen: Vec<_> = match module {
        None => all.to_vec(),
        Some(name) => match all.iter().find(|m| m.name == name) {
            Some(m) => vec![*m],
            None => {
                let known: Vec<_> = all.iter().map(|m| m.name).collect();
                eprintln!(
                    "error: unknown module `{name}`; the built-in modules are {}",
                    known.join(", ")
                );
                return ExitCode::from(1);
            }
        },
    };
    let presets = infracle_core::presets::list(&chosen);
    if presets.is_empty() {
        println!("no built-in interfaces");
    }
    print!("{}", render::presets(&presets));
    ExitCode::SUCCESS
}
