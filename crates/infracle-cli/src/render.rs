//! Text output of every command. The layout is the contract documented in
//! `docs/cli-reference.md`; `crates/infracle-cli/tests` reads it back.

use crate::Mode;
use infracle_core::ids::{Basic, ServiceId};
use infracle_core::model::Assertion;
use infracle_core::num::{exact, fixed, percent, Ratio};
use infracle_core::{
    Analysis, AssertionReport, AvailReport, Basis, Bounds, Counterexample, Diagnostic, Level,
    Model, NotDecided, Severity, Verdict,
};
use num_traits::One;
use std::fmt::Write;

pub fn bounds_line(mode: Mode, basis: Basis, b: Bounds) -> String {
    if mode == Mode::Check {
        return "bounds: static checks only; no numeric bound applies\n".to_string();
    }
    format!(
        "bounds: exact availability by ROBDD (node cap {}); cut sets up to size {}; basis {}; failover term first order\n",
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
pub fn analysis(a: &Analysis, mode: Mode, out: &mut String) -> u8 {
    let mut outcome = Outcome::default();
    for s in a.model.service_ids() {
        let svc = a.model.service(s);
        write!(out, "\nservice {} \"{}\"\n", svc.name, svc.label).unwrap();
        if mode != Mode::Cuts {
            avail_section(a, &a.avail(s), &mut outcome, out);
        }
        if mode != Mode::Avail {
            cuts_section(a, s, &mut outcome, out);
        }
    }
    if mode == Mode::Verify {
        out.push('\n');
        for i in 0..a.model.assertions.len() {
            let report = a.assertion(i);
            outcome.verdict(&report.verdict);
            assertion_lines(a.model, &report, out);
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
        NotDecided::BddCapExceeded { cap } => format!("BDD node cap {cap} exceeded"),
    }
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
    let with_rto = match (&r.availability, &r.failover_term) {
        (Ok(av), Ok(fo)) => Ok(Ratio::one() - ((Ratio::one() - av) + fo)),
        (Err(e), _) | (_, Err(e)) => Err(e.clone()),
    };
    let lines = [
        (
            "basic events:",
            format!("{}: {}", r.support.len(), names(model, &r.support)),
        ),
        ("availability (exact):", figure(model, &r.availability, pct)),
        ("failover rto term:", figure(model, &r.failover_term, pct)),
        ("availability with rto:", figure(model, &with_rto, pct)),
        ("full (soft deps up):", figure(model, &r.full, pct)),
    ];
    for (label, value) in lines {
        writeln!(out, "  {label:<24} {value}").unwrap();
    }
    let Some(slo) = &r.slo else { return };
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

fn assertion_lines(model: &Model, r: &AssertionReport, out: &mut String) {
    let (head, span) = match &model.assertions[r.assertion] {
        Assertion::Survives {
            service,
            scenario,
            span,
        } => (
            format!(
                "survives({}, {})",
                model.service(*service).name,
                model.scenario(*scenario).name
            ),
            *span,
        ),
        Assertion::Tolerates {
            service,
            n,
            over,
            span,
        } => {
            let over = over
                .as_ref()
                .map_or(String::new(), |l| format!(".over({l})"));
            (
                format!("tolerates({}, {n}){over}", model.service(*service).name),
                *span,
            )
        }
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
            writeln!(out, "{head}: {word}{level}").unwrap();
            if matches!(r.verdict, Verdict::Unmet { .. }) {
                writeln!(out, "  asserted at {}", model.sources.location(span)).unwrap();
            }
        }
    }
}
