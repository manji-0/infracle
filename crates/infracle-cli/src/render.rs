//! Text output of every command. The layout is the contract documented in
//! `docs/cli-reference.md`; `crates/infracle-cli/tests` reads it back.

use crate::Mode;
use infracle_core::ids::{Basic, ServiceId};
use infracle_core::loss::{data_members, Loss, Rule};
use infracle_core::model::{Assertion, Form, Property, Replication};
use infracle_core::num::{duration, exact, fixed, percent, Ratio};
use infracle_core::recovery::{End, Time};
use infracle_core::temporal::{Config, PropertyReport, PropertyVerdict, Temporal, Trace};
use infracle_core::{
    Analysis, AssertionReport, AvailReport, Basis, BlastRadius, Bounds, Counterexample, Diagnostic,
    ImportanceReport, Level, LossReport, Model, NotDecided, OutageFigures, Precision,
    RecoveryReport, Severity, SloReport, Verdict,
};
use num_traits::{One, Zero};
use std::fmt::Write;

pub fn bounds_line(
    mode: Mode,
    basis: Basis,
    b: Bounds,
    config: Config,
    has_properties: bool,
) -> String {
    if mode == Mode::Check {
        return "bounds: static checks only; no numeric bound applies\n".to_string();
    }
    let properties = if mode == Mode::Verify && has_properties {
        format!(
            "; properties by exhaustive search (state cap {}, faults {} unless a property sets its own)",
            config.state_cap, config.faults
        )
    } else {
        String::new()
    };
    format!(
        "bounds: exact availability by ROBDD (node cap {}); cut sets up to size {}; basis {}; failover term first order{properties}\n",
        b.bdd_nodes,
        b.max_cut,
        basis.name()
    )
}

/// Errors first, then in source order.
pub fn diagnostics(model: &Model, diags: &[Diagnostic]) -> String {
    let mut sorted: Vec<&Diagnostic> = diags.iter().collect();
    sorted.sort_by_key(|d| (d.severity() != Severity::Error, d.span.file, d.span.start));
    sorted
        .iter()
        .map(|d| format!("{}\n", d.render(&model.sources)))
        .collect()
}

#[derive(Default)]
struct Outcome {
    unmet: bool,
    undecided: bool,
}

impl Outcome {
    fn verdict(&mut self, v: &Verdict) {
        match v {
            Verdict::Met => {}
            Verdict::Unmet { .. } => self.unmet = true,
            Verdict::NotDecided { .. } => self.undecided = true,
        }
    }

    fn figure<T>(&mut self, r: &Result<T, NotDecided>) {
        self.undecided |= r.is_err();
    }

    fn code(&self) -> u8 {
        if self.unmet {
            1
        } else if self.undecided {
            2
        } else {
            0
        }
    }
}

/// Renders the analysis and returns the exit code.
pub fn analysis(
    a: &Analysis,
    temporal: &Temporal,
    config: Config,
    mode: Mode,
    out: &mut String,
) -> u8 {
    let mut outcome = Outcome::default();
    for s in a.model.service_ids() {
        let svc = a.model.service(s);
        write!(out, "\nservice {} \"{}\"\n", svc.name, svc.label).unwrap();
        if matches!(mode, Mode::Avail | Mode::Verify) {
            avail_section(a, &a.avail(s), &mut outcome, out);
        }
        if matches!(mode, Mode::Cuts | Mode::Verify) {
            cuts_section(a, s, &mut outcome, out);
        }
        if matches!(mode, Mode::Impact | Mode::Verify) {
            importance_section(a, &a.importance(s), &mut outcome, out);
        }
    }
    if matches!(mode, Mode::Impact | Mode::Verify) {
        blast_section(a, &a.blast_radius(), &mut outcome, out);
    }
    if mode == Mode::Verify {
        out.push('\n');
        for i in 0..a.model.assertions.len() {
            let report = a.assertion(i);
            outcome.verdict(&report.verdict);
            assertion_lines(a.model, &report, out);
        }
        for i in 0..a.model.properties.len() {
            let report = temporal.verify(i, config);
            match report.verdict {
                PropertyVerdict::Met => {}
                PropertyVerdict::NotDecided { .. } => outcome.undecided = true,
                PropertyVerdict::Unmet(_) | PropertyVerdict::ToolBug(_) => outcome.unmet = true,
            }
            property_lines(a.model, &report, out);
        }
    }
    outcome.code()
}

fn names(model: &Model, set: &[Basic]) -> String {
    set.iter()
        .map(|&b| model.basic_name(b))
        .collect::<Vec<_>>()
        .join(", ")
}

fn reason(model: &Model, r: &NotDecided) -> String {
    match r {
        NotDecided::NoFigure(events) => format!("no figure for {}", names(model, events)),
        NotDecided::FailoverRateMissing(pairs) => {
            let list: Vec<String> = pairs
                .iter()
                .map(|(role, b)| {
                    format!(
                        "{}: {} has no mtbf",
                        model.role(*role).name,
                        model.basic_name(*b)
                    )
                })
                .collect();
            format!("FailoverRateMissing: {}", list.join("; "))
        }
        NotDecided::RateMissing(events) => format!("RateMissing: {}", names(model, events)),
        NotDecided::NoRatesUnderSla => "NoRatesUnderSla".to_string(),
        NotDecided::BddCapExceeded { cap } => format!("BDD node cap {cap} exceeded"),
        NotDecided::NoDataRole => "NoDataRole".to_string(),
        NotDecided::RepairUnbounded { events, mean } => {
            let mean = mean.as_ref().map_or(String::new(), |m| {
                format!("; mean recovery {} from mttr", duration(m))
            });
            format!("RepairUnbounded: {}{mean}", names(model, events))
        }
        NotDecided::VacuousUnderSla(hits) => {
            let list: Vec<String> = hits
                .iter()
                .map(|h| {
                    format!(
                        "{} absorbed by {}",
                        model.basic_name(h.event),
                        names(model, &h.by)
                    )
                })
                .collect();
            format!("VacuousUnderSla: {}", list.join("; "))
        }
    }
}

/// What `meetsRto` adds to its line once decided: when the service is back and by what.
fn recovery_text(model: &Model, r: &RecoveryReport) -> String {
    let time = match &r.recovery.time {
        Time::At(t) => duration(t),
        Time::Never => "never".to_string(),
    };
    let when = match r.precision {
        Precision::Exact => "recovers at",
        Precision::Latest => "recovers within",
        Precision::Earliest => "recovers no earlier than",
    };
    let path = &r.recovery.path;
    let cause = match &path.end {
        End::Nothing => String::new(),
        End::Repair(b) => format!(" by repair of {}", model.basic_name(*b)),
        End::Switchover(role) => format!(" by switchover of {}", model.role(*role).name),
        End::Restore(role, backup) => format!(
            " by restore of {} from {}",
            model.role(*role).name,
            model.component(*backup).name
        ),
    };
    let between: Vec<String> = path
        .steps
        .iter()
        .skip(1)
        .take(path.steps.len().saturating_sub(2))
        .map(|step| {
            let name = model.node_name(step.node);
            match (&step.switchover, &step.restore) {
                (Some(sw), _) => format!("{name} (switchover {})", duration(sw)),
                (None, Some(rs)) => format!("{name} (restore {})", duration(rs)),
                (None, None) => name.to_string(),
            }
        })
        .collect();
    let via = if between.is_empty() {
        String::new()
    } else {
        format!(" via {}", between.join(" -> "))
    };
    format!(
        "{when} {time}{cause}{via}; objective {}",
        duration(&r.objective)
    )
}

/// What `meetsRpo` adds to its line: the loss, the role that set it and the reason.
fn loss_text(model: &Model, r: &LossReport) -> String {
    let cause = r
        .loss
        .cause
        .as_ref()
        .expect("a loss report exists only when a data role was reached");
    let role = model.role(cause.role);
    let name = |c| model.component(c).name.as_str();
    let objective = format!("; objective {}", duration(&r.objective));
    let loss = match &cause.loss {
        Loss::Bounded(h) => format!("loss {}", duration(h)),
        Loss::Unbounded => "loss unbounded".to_string(),
    };
    let why = match &cause.rule {
        Rule::PrimaryUp => format!("{} keeps its primary", role.name),
        Rule::Promote {
            standby,
            replication,
        } => {
            let how = match replication {
                Replication::Sync => "replication sync".to_string(),
                Replication::Async { max_lag } => {
                    format!("replication async, maxLag {}", duration(max_lag))
                }
                Replication::None => unreachable!("a standby needs replication"),
            };
            format!("{} fails over to {}, {how}", role.name, name(*standby))
        }
        Rule::WaitForPrimary => format!("{} waits for the repair of its only copy", role.name),
        Rule::Restore { backup } => {
            let interval = model.component(*backup).backup_interval_hours.as_ref();
            format!(
                "{} restores from {}, backupInterval {}",
                role.name,
                name(*backup),
                interval.map_or(String::new(), duration)
            )
        }
        Rule::Rollback { backup, detection } => {
            let interval = model.component(*backup).backup_interval_hours.as_ref();
            format!(
                "{} rolls back to {}, backupInterval {} + maxDetection {}",
                role.name,
                name(*backup),
                interval.map_or(String::new(), duration),
                duration(detection)
            )
        }
        Rule::NoUsableBackup => {
            return format!(
                "{loss}: {} corrupted and no backup outlives detection{objective}",
                role.name
            );
        }
        Rule::Lost => {
            let lost: Vec<&str> = data_members(role).into_iter().map(name).collect();
            let backups = if role.backups.is_empty() {
                "has no backups".to_string()
            } else {
                let b: Vec<&str> = role.backups.iter().map(|&c| name(c)).collect();
                format!("its backups {}", b.join(", "))
            };
            // An unbounded loss states no objective: nothing bounds it.
            return format!(
                "{loss}: {} lost {} and {backups}",
                role.name,
                lost.join(", ")
            );
        }
    };
    format!("{loss}: {why}{objective}")
}

fn figure(model: &Model, r: &Result<Ratio, NotDecided>, f: impl Fn(&Ratio) -> String) -> String {
    match r {
        Ok(x) => f(x),
        Err(why) => format!("not decided ({})", reason(model, why)),
    }
}

fn avail_section(a: &Analysis, r: &AvailReport, outcome: &mut Outcome, out: &mut String) {
    let model = a.model;
    let pct = |x: &Ratio| percent(x);
    outcome.figure(&r.availability);
    outcome.figure(&r.failover_term);
    outcome.figure(&r.full);
    let with_switchover = match (&r.availability, &r.failover_term) {
        (Ok(av), Ok(fo)) => Ok(Ratio::one() - ((Ratio::one() - av) + fo)),
        (Err(e), _) | (_, Err(e)) => Err(e.clone()),
    };
    let lines = [
        (
            "basic events:",
            format!("{}: {}", r.support.len(), names(model, &r.support)),
        ),
        ("availability (exact):", figure(model, &r.availability, pct)),
        ("switchover term:", figure(model, &r.failover_term, pct)),
        (
            "avail. with switchover:",
            figure(model, &with_switchover, pct),
        ),
        ("full (soft deps up):", figure(model, &r.full, pct)),
    ];
    for (label, value) in lines {
        writeln!(out, "  {label:<24} {value}").unwrap();
    }
    if let Some(slo) = &r.slo {
        slo_line(model, slo, outcome, out);
    }
    outage_lines(a, r, outcome, out);
}

fn slo_line(model: &Model, slo: &SloReport, outcome: &mut Outcome, out: &mut String) {
    outcome.verdict(&slo.verdict);
    let minutes = |x: &Ratio| fixed(&(x * &slo.window_hours * Ratio::from_integer(60.into())), 1);
    let budget = minutes(&(Ratio::one() - &slo.target));
    let detail = match &slo.unavailability {
        Some(u) => format!("expected downtime {} min, budget {budget} min", minutes(u)),
        None => format!("budget {budget} min"),
    };
    writeln!(
        out,
        "  slo {}% / {}: {}  ({detail})",
        exact(&(&slo.target * Ratio::from_integer(100.into()))),
        window_text(&slo.window_hours),
        verdict_word(model, &slo.verdict),
    )
    .unwrap();
}

/// `outages:` and the objective, after the SLO line. A model without `maxOutages` is not
/// held to a verdict, so a frequency that is not decided leaves its exit code alone.
fn outage_lines(a: &Analysis, r: &AvailReport, outcome: &mut Outcome, out: &mut String) {
    let model = a.model;
    let line = |out: &mut String, label: &str, value: String| {
        writeln!(out, "  {label:<24} {value}").unwrap();
    };
    let o = &r.outages;
    match &o.figures {
        Err(why) => line(
            out,
            "outages:",
            format!("not decided ({})", reason(model, why)),
        ),
        Ok(f) => {
            if r.availability.as_ref() != Ok(&f.availability) {
                line(out, "avail. (mtbf/mttr):", percent(&f.availability));
            }
            let year = OutageFigures::per_year;
            let minutes = |hours: &Ratio| {
                format!(
                    "{} min",
                    fixed(&(hours * Ratio::from_integer(60.into())), 1)
                )
            };
            let part = |count: &Ratio, down: &Ratio| {
                let each = if count.is_zero() {
                    String::new()
                } else {
                    format!(" x {}", minutes(&(down / count)))
                };
                format!("{}/y{each}", fixed(&year(count), 2))
            };
            let total = match f.mean() {
                Some(mean) => format!(", mean {}", minutes(&mean)),
                None => String::new(),
            };
            line(
                out,
                "outages:",
                format!(
                    "{} per year{total}  (structure {}; switchover {})",
                    fixed(&year(&f.frequency()), 2),
                    part(&f.structure, &f.structure_down()),
                    part(&f.switchover, &f.switchover_term),
                ),
            );
        }
    }
    if let Some(objective) = &o.objective {
        outcome.verdict(&objective.verdict);
        line(
            out,
            &format!("outage objective {}/y:", exact(&objective.max_per_year)),
            verdict_word(model, &objective.verdict),
        );
    }
}

fn window_text(hours: &Ratio) -> String {
    let days = hours / Ratio::from_integer(24.into());
    if days.is_integer() {
        format!("{days}d")
    } else {
        format!("{}h", exact(hours))
    }
}

fn verdict_word(model: &Model, v: &Verdict) -> String {
    match v {
        Verdict::Met => "met".to_string(),
        Verdict::Unmet { .. } => "unmet".to_string(),
        Verdict::NotDecided { reason: r } => format!("not decided ({})", reason(model, r)),
    }
}

fn cuts_section(a: &Analysis, s: ServiceId, outcome: &mut Outcome, out: &mut String) {
    let max = a.bounds.max_cut;
    match a.cuts(s) {
        Ok(cuts) => {
            writeln!(out, "  minimal cut sets (size <= {max}): {}", cuts.len()).unwrap();
            for c in cuts {
                writeln!(out, "    {{{}}}", names(a.model, &c)).unwrap();
            }
        }
        Err(why) => {
            outcome.undecided = true;
            writeln!(
                out,
                "  minimal cut sets: not decided ({})",
                reason(a.model, &why)
            )
            .unwrap();
        }
    }
}

fn importance_section(a: &Analysis, r: &ImportanceReport, outcome: &mut Outcome, out: &mut String) {
    let model = a.model;
    outcome.figure(&r.availability);
    if let Err(why) = &r.availability {
        let why = reason(model, why);
        writeln!(out, "  importance: not decided ({why})").unwrap();
        return;
    }
    writeln!(out, "  importance (Birnbaum), by I(e) descending:").unwrap();
    let width = r
        .rows
        .iter()
        .map(|row| model.basic_name(row.event).len())
        .max()
        .unwrap_or(0);
    for row in &r.rows {
        let name = model.basic_name(row.event);
        match &row.importance {
            Err(why) => {
                outcome.undecided = true;
                let why = reason(model, why);
                writeln!(out, "    {name:<width$}  not decided ({why})").unwrap();
            }
            Ok(i) => {
                let share = match &row.switchover_share {
                    Ok(x) => format!("{:>10}", percent(x)),
                    Err(why) => {
                        outcome.undecided = true;
                        format!("not decided ({})", reason(model, why))
                    }
                };
                writeln!(
                    out,
                    "    {name:<width$}  I(e) {:>10}  gain {:>10}  switchover share {share}",
                    percent(&i.birnbaum),
                    percent(&i.gain),
                )
                .unwrap();
            }
        }
    }
}

fn blast_section(a: &Analysis, r: &BlastRadius, outcome: &mut Outcome, out: &mut String) {
    let model = a.model;
    out.push_str("\nblast radius (one basic event down at a time):\n");
    for row in &r.rows {
        let mut down = Vec::new();
        let mut degraded = Vec::new();
        let mut undecided = Vec::new();
        for (s, level) in &row.services {
            let name = model.service(*s).name.as_str();
            match level {
                Ok(Level::Down) => down.push(name),
                Ok(Level::Degraded) => degraded.push(name),
                Ok(Level::Up) => {}
                Err(why) => undecided.push((name, why)),
            }
        }
        let list = |mut names: Vec<&str>| {
            names.sort_unstable();
            if names.is_empty() {
                "-".to_string()
            } else {
                names.join(", ")
            }
        };
        writeln!(
            out,
            "  {}: down {}; degraded {}",
            model.basic_name(row.event),
            list(down),
            list(degraded)
        )
        .unwrap();
        undecided.sort_by_key(|(name, _)| *name);
        for (name, why) in undecided {
            outcome.undecided = true;
            writeln!(out, "    {name}: not decided ({})", reason(model, why)).unwrap();
        }
    }
}

fn assertion_lines(model: &Model, r: &AssertionReport, out: &mut String) {
    let (head, span) = match &model.assertions[r.assertion] {
        Assertion::Survives {
            subject,
            scenario,
            span,
        } => (
            format!(
                "survives({}, {})",
                model.node_name(subject.node()),
                model.scenario(*scenario).name
            ),
            *span,
        ),
        Assertion::Tolerates {
            subject,
            n,
            over,
            span,
        } => {
            let over = over
                .as_ref()
                .map_or(String::new(), |l| format!(".over(\"{l}\")"));
            (
                format!("tolerates({}, {n}){over}", model.node_name(subject.node())),
                *span,
            )
        }
        Assertion::MeetsRto {
            service,
            scenario,
            span,
        } => (
            format!(
                "meetsRto({}, {})",
                model.service(*service).name,
                model.scenario(*scenario).name
            ),
            *span,
        ),
        Assertion::MeetsRpo {
            service,
            scenario,
            span,
        } => (
            format!(
                "meetsRpo({}, {})",
                model.service(*service).name,
                model.scenario(*scenario).name
            ),
            *span,
        ),
    };
    let level = r.level.map_or(String::new(), |l| {
        format!(
            "  [{}]",
            match l {
                Level::Down => "down",
                Level::Degraded => "degraded",
                Level::Up => "up",
            }
        )
    });
    let word = verdict_word(model, &r.verdict);
    match &r.verdict {
        Verdict::Unmet {
            counterexample: Counterexample::CutSet(cut),
        } => {
            writeln!(
                out,
                "{head}: {word}  counterexample {{{}}}",
                names(model, cut)
            )
            .unwrap();
            for &b in cut {
                let at = model.sources.location(model.basic_span(b));
                writeln!(out, "  {} declared at {at}", model.basic_name(b)).unwrap();
            }
        }
        _ => {
            let detail = match (&r.recovery, &r.loss) {
                (Some(r), _) => format!("  ({})", recovery_text(model, r)),
                (None, Some(l)) => format!("  ({})", loss_text(model, l)),
                (None, None) => String::new(),
            };
            writeln!(out, "{head}: {word}{level}{detail}").unwrap();
            if matches!(r.verdict, Verdict::Unmet { .. }) {
                writeln!(out, "  asserted at {}", model.sources.location(span)).unwrap();
            }
        }
    }
}

/// The property as written, on one line: `recovers(Checkout).over(zone)`.
fn form_text(model: &Model, p: &Property) -> String {
    let span = p.form_span;
    let text = &model.sources.text(span.file)[span.start as usize..span.end as usize];
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn property_lines(model: &Model, r: &PropertyReport, out: &mut String) {
    let p = &model.properties[r.property];
    let word = match &r.verdict {
        PropertyVerdict::Met => "met".to_string(),
        PropertyVerdict::Unmet(_) => "unmet".to_string(),
        PropertyVerdict::NotDecided { state_cap } => {
            format!("not decided (state cap {state_cap} reached)")
        }
        PropertyVerdict::ToolBug(_) => "tool bug".to_string(),
    };
    writeln!(out, "property {}: {word}  [{} states]", p.name, r.states).unwrap();
    writeln!(out, "  declared at {}", model.sources.location(p.span)).unwrap();
    writeln!(out, "  {}  \"{}\"", form_text(model, p), p.label).unwrap();
    match &r.verdict {
        PropertyVerdict::Unmet(Trace::Path { steps, end }) => {
            writeln!(out, "  counterexample, a shortest path:").unwrap();
            numbered(steps, 1, out);
            writeln!(out, "  state reached: {end}").unwrap();
        }
        PropertyVerdict::Unmet(Trace::Lasso {
            prefix,
            bridge,
            cycle,
        }) => {
            let Form::Recovers(node) = p.form else {
                unreachable!("only recovers has a lasso counterexample")
            };
            writeln!(
                out,
                "  counterexample, a weakly fair behavior where {} never comes back up:",
                model.node_name(node)
            )
            .unwrap();
            numbered(prefix, 1, out);
            writeln!(out, "       --- down from here on").unwrap();
            numbered(bridge, prefix.len() + 1, out);
            if cycle.is_empty() {
                writeln!(out, "       --- stops: no weakly fair action is enabled").unwrap();
            } else {
                writeln!(out, "       --- then repeats forever").unwrap();
                numbered(cycle, prefix.len() + bridge.len() + 1, out);
            }
        }
        PropertyVerdict::ToolBug(why) => {
            writeln!(
                out,
                "  a counterexample failed its self-check: {why}\n  this is a bug in infracle, not a finding about the model"
            )
            .unwrap();
        }
        PropertyVerdict::Met | PropertyVerdict::NotDecided { .. } => {}
    }
}

fn numbered(steps: &[String], first: usize, out: &mut String) {
    for (i, step) in steps.iter().enumerate() {
        writeln!(out, "    {}. {step}", first + i).unwrap();
    }
}

/// One line per built-in interface: name, `extends`, label, defaults and constraints, `source`,
/// `asOf`.
pub fn presets(presets: &[infracle_core::presets::Preset]) -> String {
    let mut out = String::new();
    for p in presets {
        write!(out, "{}  extends {}", p.name, p.extends).unwrap();
        if let Some(label) = &p.label {
            write!(out, "  \"{label}\"").unwrap();
        }
        for field in &p.fields {
            write!(out, "  {field}").unwrap();
        }
        if let Some(source) = &p.source {
            write!(out, "  source = \"{source}\"").unwrap();
        }
        if let Some(as_of) = &p.as_of {
            write!(out, "  asOf = \"{as_of}\"").unwrap();
        }
        out.push('\n');
    }
    out
}
