//! Text output of every command of the CLI, which the language server reuses for its verdicts. The layout is the contract documented in
//! `docs/cli-reference.md`; `crates/infracle-cli/tests` reads it back.

use crate::analysis::unavailability;
use crate::compromise::{Attack, CompromiseReport, CompromiseVerdict};
use crate::ids::{Basic, ComponentId, FlowId, ServiceId};
use crate::loss::{data_members, Loss, Rule};
use crate::model::{Assertion, Asset, Attackers, Form, Holder, Hop, Property, Replication, Step};
use crate::num::{duration, exact, fixed, percent, Ratio};
use crate::placements::{Cut, Cuts, Extreme, Fall, Placed, Range, Seat, Worths};
use crate::recovery::{End, Time};
use crate::temporal::{Config, PropertyReport, PropertyVerdict, Temporal, Trace};
use crate::{
    Analysis, AssertionReport, AvailReport, Basis, BlastRadius, Bounds, Counterexample, Diagnostic,
    Level, LossReport, Model, NotDecided, ObjectiveReport, OutageFigures, Precision,
    RecoveryReport, Severity, SloReport, Verdict,
};
use infracle_syntax::Span;
use num_traits::{One, Zero};
use std::fmt::Write;

/// The command whose output is rendered.
#[derive(Clone, Copy, PartialEq)]
pub enum Mode {
    Check,
    Avail,
    Cuts,
    Impact,
    Verify,
    Paths,
    Compromise,
    Cost,
}

/// What the checks of `resistsCompromise` go by.
#[derive(Clone, Copy)]
pub struct CompromiseBounds {
    /// The largest set that is listed.
    pub max_set: usize,
    /// Some check reads the credentials of what is taken over.
    pub permissions: bool,
    /// Who may call or send matters ([`Model::reads_calls`]).
    pub calls: bool,
}

impl CompromiseBounds {
    fn reads(self) -> String {
        let ways = ways_in(self.calls);
        match self.permissions {
            true => format!("{ways}, and in a check with permissions what they allow; no port or egress rule is read; every element is up"),
            false => format!("{ways} only, no port, egress rule or credential is read; every element is up"),
        }
    }
}

pub fn bounds_line(
    mode: Mode,
    basis: Basis,
    b: Bounds,
    config: Config,
    has_properties: bool,
    compromise: Option<CompromiseBounds>,
) -> String {
    if mode == Mode::Compromise {
        let c = compromise.expect("`compromise` has a largest set");
        return format!(
            "bounds: minimal compromise sets up to size {}; {}\n",
            c.max_set,
            c.reads()
        );
    }
    if mode == Mode::Check {
        return "bounds: static checks only; no numeric bound applies\n".to_string();
    }
    if mode == Mode::Cost {
        return format!(
            "bounds: exact availability by ROBDD (node cap {}); basis {}; failover term first order; a month is {} h\n",
            b.bdd_nodes,
            basis.name(),
            crate::HOURS_PER_MONTH
        );
    }
    if mode == Mode::Paths {
        return format!(
            "bounds: simple paths from the route tables, at most {} per flow; no figure is read\n",
            crate::network::PATH_LIMIT
        );
    }
    let properties = if mode == Mode::Verify && has_properties {
        format!(
            "; properties by exhaustive search (state cap {}, faults {} unless a property sets its own)",
            config.state_cap, config.faults
        )
    } else {
        String::new()
    };
    let compromise = compromise.map_or(String::new(), |c| {
        format!(
            "; minimal compromise sets up to size {}, {}",
            c.max_set,
            c.reads()
        )
    });
    // Each command names the bounds of what it computes: `avail` and `impact` list no cut set,
    // `cuts` reads no probability.
    match mode {
        Mode::Cuts => format!(
            "bounds: minimal cut sets up to size {} by ROBDD (node cap {}); basis {}\n",
            b.max_cut,
            b.bdd_nodes,
            basis.name()
        ),
        Mode::Avail | Mode::Impact => format!(
            "bounds: exact availability by ROBDD (node cap {}); basis {}; failover term first order\n",
            b.bdd_nodes,
            basis.name()
        ),
        _ => format!(
            "bounds: exact availability by ROBDD (node cap {}); cut sets up to size {}; basis {}; failover term first order{properties}{compromise}\n",
            b.bdd_nodes,
            b.max_cut,
            basis.name()
        ),
    }
}

/// The first line of `infracle drift`.
pub fn drift_bounds_line() -> String {
    "bounds: declarations with a `terraform` address, compared on in, partOf, attaches, between, entersAt, the routes the state proves, the zones and attachments of a role's parts, the target groups a component fulfils and the targets a load balancer requires; no figure is read\n".to_string()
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

    /// A figure that leaves out some placement is not decided either.
    fn ranged<T, U>(&mut self, placed: &Placed<T>, f: impl Fn(&T) -> Result<U, NotDecided>) {
        self.undecided |= !placed.leaves_out(&f).is_empty() || placed.values(f).is_err();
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

/// How a check of `verify` came out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Judged {
    Met,
    Unmet,
    NotDecided,
}

impl Judged {
    fn of(v: &Verdict) -> Self {
        match v {
            Verdict::Met => Judged::Met,
            Verdict::Unmet { .. } => Judged::Unmet,
            Verdict::NotDecided { .. } => Judged::NotDecided,
        }
    }
}

/// One verdict of `verify`, at the place that asks for it: the service for its `slo` and
/// outage objective, the statement for a check or a property. `text` is what `verify` prints
/// for it, without the indent of its first line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub span: Span,
    pub judged: Judged,
    pub text: String,
}

/// Every verdict `verify` prints, in its order, with nothing else: no figure, no cut set, no
/// importance. The language server shows these (docs/lsp.md, stage 3). `stop` gives up the
/// `cannot` checks as `Analysis`, `Temporal` and `Attack` give up theirs.
pub fn verdicts(
    a: &Analysis,
    temporal: &Temporal,
    config: Config,
    attack: &mut Attack,
    max_set: usize,
    stop: &crate::stop::Stop,
) -> Vec<Finding> {
    let model = a.model;
    let mut found = Vec::new();
    let mut push = |span: Span, judged: Judged, text: String| {
        found.push(Finding {
            span,
            judged,
            text: text.trim_start().trim_end().to_string(),
        });
    };
    for s in model.service_ids() {
        let svc = model.service(s);
        if svc.slo.is_none() && svc.max_outages.is_none() {
            continue;
        }
        let r = a.avail(s);
        if svc.slo.is_some() {
            let mut text = String::new();
            let verdict = slo_line(model, &r, &mut text);
            push(svc.span, Judged::of(&verdict), text);
        }
        if svc.max_outages.is_some() {
            let mut text = String::new();
            let verdict = objective_line(model, &r, &mut text);
            push(svc.span, Judged::of(&verdict), text);
        }
    }
    for i in 0..model.assertions.len() {
        let report = a.assertion(i);
        let mut text = String::new();
        assertion_lines(model, &report, &mut text);
        push(
            model.assertions[i].span(),
            Judged::of(&report.verdict),
            text,
        );
    }
    for i in 0..model.properties.len() {
        let report = temporal.verify(i, config);
        let judged = match report.verdict {
            PropertyVerdict::Met => Judged::Met,
            PropertyVerdict::NotDecided { .. }
            | PropertyVerdict::PlacementOpen(_)
            | PropertyVerdict::Stopped => Judged::NotDecided,
            PropertyVerdict::Unmet(_) | PropertyVerdict::ToolBug(_) => Judged::Unmet,
        };
        let mut text = String::new();
        property_lines(model, &report, &mut text);
        push(model.properties[i].span, judged, text);
    }
    for i in 0..model.compromise.len() {
        let report = attack.report(i, max_set);
        let judged = match report.verdict {
            CompromiseVerdict::Met => Judged::Met,
            CompromiseVerdict::Unmet => Judged::Unmet,
            CompromiseVerdict::NotDecided(_) | CompromiseVerdict::Unsaid(_) => Judged::NotDecided,
        };
        let mut text = String::new();
        compromise(model, &[report], false, &mut text);
        push(model.compromise[i].span, judged, text);
    }
    if model.asks_of_permissions() {
        let report = crate::permissions::analyse(model, false, false, stop);
        for r in &report.checks {
            use crate::permissions::CannotVerdict;
            let judged = match r.verdict {
                CannotVerdict::Met => Judged::Met,
                CannotVerdict::Unmet { .. } => Judged::Unmet,
                CannotVerdict::NotDecided(_) | CannotVerdict::Stopped => Judged::NotDecided,
            };
            let mut text = String::new();
            cannot_lines(model, r, &mut text);
            push(model.cannot[r.check].span, judged, text);
        }
        for r in &report.can {
            use crate::permissions::CanVerdict;
            let judged = match r.verdict {
                CanVerdict::Met => Judged::Met,
                CanVerdict::Unmet => Judged::Unmet,
                CanVerdict::NotDecided | CanVerdict::Stopped => Judged::NotDecided,
            };
            let mut text = String::new();
            can_lines(model, r, &mut text);
            push(model.can[r.check].span, judged, text);
        }
    }
    found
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
            importance_section(a, &a.importance(s), mode, &mut outcome, out);
        }
    }
    if matches!(mode, Mode::Avail | Mode::Verify) {
        flow_and_link_avail(a, &mut outcome, out);
    }
    if matches!(mode, Mode::Cuts | Mode::Verify) {
        for f in a.model.flow_ids() {
            flow_cuts_section(a, f, &mut outcome, out);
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
                PropertyVerdict::NotDecided { .. }
                | PropertyVerdict::PlacementOpen(_)
                | PropertyVerdict::Stopped => outcome.undecided = true,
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

/// `where P is`, `where P and S are`.
fn where_are(model: &Model, of: &[ComponentId]) -> String {
    let names: Vec<&str> = of
        .iter()
        .map(|&c| model.component(c).name.as_str())
        .collect();
    match names.as_slice() {
        [one] => format!("where {one} is"),
        [rest @ .., last] => format!("where {} and {last} are", rest.join(", ")),
        [] => unreachable!("something is open"),
    }
}

fn placement_open(model: &Model, open: &[ComponentId]) -> String {
    format!(
        "PlacementOpen: `oneOf` leaves open {}",
        where_are(model, open)
    )
}

/// `OrdersPrimary in ZoneB and OrdersStandby in ZoneC`.
fn seats_text(model: &Model, seats: &[Seat]) -> String {
    let all: Vec<String> = seats
        .iter()
        .map(|s| format!("{} in {}", model.component(s.component).name, s.place))
        .collect();
    all.join(" and ")
}

pub fn reason(model: &Model, r: &NotDecided) -> String {
    match r {
        NotDecided::PlacementsDisagree(d) => {
            let parts: Vec<ComponentId> = d.seats.iter().map(|s| s.component).collect();
            let how = if d.unmet { "unmet" } else { "not decided" };
            let when = match d.cut.as_slice() {
                [] => String::new(),
                cut => format!(" when {} fails", cut.join(", ")),
            };
            format!(
                "PlacementsDisagree: depends on {}; {how}{when} with {}",
                where_are(model, &parts),
                seats_text(model, &d.seats)
            )
        }
        NotDecided::PlacementOpen(open) => placement_open(model, open),
        NotDecided::ZoneNotDeclared(open) => format!(
            "ZoneNotDeclared: {} may be in a zone that the model does not declare, which has no figure",
            part_names(model, open)
        ),
        NotDecided::TooManyPlacements(parts) => format!(
            "TooManyPlacements: `oneOf` leaves open {}, in over {} combinations",
            where_are(model, parts),
            crate::placements::MAX_PLACEMENTS
        ),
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
        NotDecided::CostMissing(names) => format!("CostMissing: {}", names.join(", ")),
        NotDecided::NoDataRole => "NoDataRole".to_string(),
        NotDecided::MaxLagMissing(failovers) => {
            let list: Vec<String> = failovers
                .iter()
                .map(|(role, standby)| {
                    format!(
                        "{} fails over to {}, replication async with no maxLag",
                        model.role(*role).name,
                        model.component(*standby).name
                    )
                })
                .collect();
            format!("MaxLagMissing: {}", list.join("; "))
        }
        NotDecided::Stopped => "Stopped: given up at the deadline or on a cancel".to_string(),
        NotDecided::TooManyUsers(n) => format!(
            "TooManyUsers: the shards roles split the users into {n} classes, over {}",
            crate::analysis::MAX_USERS
        ),
        NotDecided::ServingSetsPastCap { role, sets } => format!(
            "ServingSetsPastCap: role {} can serve from {sets} sets of members, over {}",
            model.role(*role).name,
            crate::analysis::MAX_SERVING_SETS
        ),
        NotDecided::RepairUnbounded { events, mean } => {
            let mean = mean.as_ref().map_or(String::new(), |m| {
                format!("; mean recovery {} from mttr", duration(m))
            });
            format!("RepairUnbounded: {}{mean}", names(model, events))
        }
        NotDecided::DegradedBelowUnderSla(roles) => {
            let list: Vec<&str> = roles.iter().map(|&r| model.role(r).name.as_str()).collect();
            format!(
                "DegradedBelowUnderSla: {} folded by its sla",
                list.join(", ")
            )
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
    // An outage that began after the start is measured from then (docs/ordered-failures.md).
    let when = if r.recovery.from.is_zero() {
        when.to_string()
    } else {
        format!("down from {}, {when}", duration(&r.recovery.from))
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
        End::RepairThenRestore(b, role, backup) => format!(
            " by repair of {}, then restore of {} from {}",
            model.basic_name(*b),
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
                (None, Some(rs)) => {
                    let took = rs
                        .took
                        .as_ref()
                        .map_or(String::new(), |t| format!(", {}", duration(t)));
                    format!(
                        "{name} (restore of {} from {}{took})",
                        model.role(rs.role).name,
                        model.component(rs.backup).name
                    )
                }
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
            stale,
        } => {
            let how = match replication {
                Replication::Sync => "replication sync".to_string(),
                Replication::Async {
                    max_lag: Some(max_lag),
                } => format!("replication async, maxLag {}", duration(max_lag)),
                Replication::Async { max_lag: None } => {
                    unreachable!("a failover with no maxLag has no known loss")
                }
                Replication::None => unreachable!("a standby needs replication"),
            };
            // A standby that stopped first missed the writes since (docs/ordered-failures.md).
            let missed = if stale.is_zero() {
                String::new()
            } else {
                format!(", down for {} before the primary stopped", duration(stale))
            };
            format!(
                "{} fails over to {}, {how}{missed}",
                role.name,
                name(*standby)
            )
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
        Rule::QuorumKept { lost } => format!(
            "{} keeps a copy of every write it holds: data lost on {lost} of its units, a write is on {}",
            role.name,
            acks(role)
        ),
        Rule::QuorumLost { lost, backup } => {
            let copies = format!(
                "{} lost data on {lost} of its units, all {} copies of some write",
                role.name,
                acks(role)
            );
            match backup {
                Some(b) => {
                    let interval = model.component(*b).backup_interval_hours.as_ref();
                    format!(
                        "{copies}; {} keeps the rest, backupInterval {}",
                        name(*b),
                        interval.map_or(String::new(), duration)
                    )
                }
                None => return format!("{loss}: {copies}, and no backup remains"),
            }
        }
        Rule::FlushedLost { flushed } => {
            return format!(
                "{loss}: {} lost its data, and what {} flushed there is on no member",
                name(*flushed),
                role.name
            );
        }
        Rule::MajorityKept { kept } => format!(
            "{} keeps its majority: {kept} of {} members kept their data, it needs {}",
            role.name,
            role.members.len(),
            role.needs
        ),
        Rule::MajorityLost { kept, backup } => {
            let quorum = format!(
                "{} kept data on {kept} of {} members, fewer than its majority of {}",
                role.name,
                role.members.len(),
                role.needs
            );
            match backup {
                Some(b) => {
                    let interval = model.component(*b).backup_interval_hours.as_ref();
                    format!(
                        "{quorum}; every member restores from {}, backupInterval {}",
                        name(*b),
                        interval.map_or(String::new(), duration)
                    )
                }
                None => return format!("{loss}: {quorum}, and no backup remains"),
            }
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

/// A range as `low to high`, or as one value where both read the same.
fn span(range: &Range, f: impl Fn(&Ratio) -> String) -> String {
    let (low, high) = (f(&range.low), f(&range.high));
    match low == high {
        true => low,
        false => format!("{low} to {high}"),
    }
}

/// The figure `of` of every placement.
fn ranged<T>(
    model: &Model,
    placed: &Placed<T>,
    of: impl Fn(&T) -> Result<Ratio, NotDecided>,
    f: impl Fn(&Ratio) -> String,
) -> String {
    match placed.range(of) {
        Ok(range) => span(&range, f),
        Err(why) => format!("not decided ({})", reason(model, &why)),
    }
}

/// `Primary and Standby`.
fn part_names(model: &Model, parts: &[ComponentId]) -> String {
    let names: Vec<&str> = parts
        .iter()
        .map(|&c| model.component(c).name.as_str())
        .collect();
    match names.as_slice() {
        [rest @ .., last] if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        names => names.join(""),
    }
}

fn level_word(level: Level) -> &'static str {
    match level {
        Level::Down => "down",
        Level::Degraded => "degraded",
        Level::Up => "up",
    }
}

/// What a range leaves out.
fn left_out_text(model: &Model, left_out: &[ComponentId]) -> String {
    format!(
        "but for {} in a zone that the model does not declare, which has no figure",
        part_names(model, left_out)
    )
}

/// What the figures of a service are a range over, when the model leaves a place open.
fn places_text(model: &Model, open: &[ComponentId], left_out: &[ComponentId]) -> Option<String> {
    (!open.is_empty()).then(|| {
        let over = format!("every place of {}", part_names(model, open));
        match left_out {
            [] => over,
            _ => format!("{over}, {}", left_out_text(model, left_out)),
        }
    })
}

fn avail_section(a: &Analysis, r: &Placed<AvailReport>, outcome: &mut Outcome, out: &mut String) {
    let model = a.model;
    let figure =
        |of: &dyn Fn(&AvailReport) -> Result<Ratio, NotDecided>| ranged(model, r, of, percent);
    let availability = |r: &AvailReport| r.availability.clone();
    let failover_term = |r: &AvailReport| r.failover_term.clone();
    let full = |r: &AvailReport| r.full.clone();
    outcome.ranged(r, availability);
    outcome.ranged(r, failover_term);
    outcome.ranged(r, full);
    let with_switchover = |r: &AvailReport| {
        unavailability(&r.availability, &r.failover_term).map(|u| Ratio::one() - u)
    };
    let capped = r.each.iter().any(|one| {
        matches!((&one.of.availability, &one.of.failover_term),
            (Ok(av), Ok(fo)) if (Ratio::one() - av) + fo > Ratio::one())
    });
    let with_switchover_text = figure(&with_switchover)
        + if capped {
            "  (the first-order switchover term passes 100%: switchovers overlap, see formal.md)"
        } else {
            ""
        };
    let mut support: Vec<Basic> = r
        .each
        .iter()
        .flat_map(|one| one.of.support.iter().copied())
        .filter(|&b| r.declares(b))
        .collect();
    support.sort_by_key(|&b| (model.basic_name(b), b));
    support.dedup();
    let mut lines = vec![(
        "basic events:",
        format!("{}: {}", support.len(), names(model, &support)),
    )];
    if let Some(over) = places_text(model, &r.open, r.leaves_out(full)) {
        lines.push(("ranges over:", over));
    }
    lines.extend([
        ("availability (exact):", figure(&availability)),
        ("switchover term:", figure(&failover_term)),
        ("avail. with switchover:", with_switchover_text),
        ("fully up:", figure(&full)),
    ]);
    // Above, the means over users; here, every user at once (docs/shares.md).
    if r.each[0].of.everyone.is_some() {
        let everyone = |r: &AvailReport| r.everyone.clone().expect("it is of the service");
        outcome.ranged(r, everyone);
        lines.push(("everyone served:", figure(&everyone)));
    }
    for (label, value) in lines {
        writeln!(out, "  {label:<24} {value}").unwrap();
    }
    if r.each[0].of.slo.is_some() {
        outcome.verdict(&slo_line(model, r, out));
    }
    outage_lines(a, r, outcome, out);
}

fn slo_line(model: &Model, r: &Placed<AvailReport>, out: &mut String) -> Verdict {
    fn slo(r: &AvailReport) -> &SloReport {
        r.slo.as_ref().expect("the service has an slo")
    }
    let SloReport {
        target,
        window_hours,
        ..
    } = slo(&r.each[0].of);
    let verdict = r.verdict(|r| slo(r).verdict.clone());
    let minutes = |x: &Ratio| fixed(&(x * window_hours * Ratio::from_integer(60.into())), 1);
    let budget = minutes(&(Ratio::one() - target));
    let detail = match r.range(|r| slo(r).unavailability.clone()) {
        Ok(u) => format!(
            "expected downtime {} min, budget {budget} min",
            span(&u, minutes)
        ),
        Err(_) => format!("budget {budget} min"),
    };
    writeln!(
        out,
        "  slo {}% / {}: {}  ({detail})",
        exact(&(target * Ratio::from_integer(100.into()))),
        window_text(window_hours),
        verdict_word(model, &verdict),
    )
    .unwrap();
    verdict
}

/// `outages:` and the objective, after the SLO line. A model without `maxOutages` is not
/// held to a verdict, so a frequency that is not decided leaves its exit code alone.
fn outage_lines(a: &Analysis, r: &Placed<AvailReport>, outcome: &mut Outcome, out: &mut String) {
    let model = a.model;
    let line = |out: &mut String, label: &str, value: String| {
        writeln!(out, "  {label:<24} {value}").unwrap();
    };
    match r.values(|r| {
        r.outages
            .figures
            .clone()
            .map(|f| (f, r.availability.clone()))
    }) {
        Err(why) => line(
            out,
            "outages:",
            format!("not decided ({})", reason(model, &why)),
        ),
        Ok(each) => {
            // The range of what `of` gives, over the placements where it gives something.
            let over = |of: &dyn Fn(&OutageFigures) -> Option<Ratio>| {
                Range::of(each.iter().filter_map(|(f, _)| of(f)))
            };
            if each
                .iter()
                .any(|(f, avail)| avail.as_ref() != Ok(&f.availability))
            {
                let rates = over(&|f| Some(f.availability.clone())).expect("a placement");
                line(out, "avail. (mtbf/mttr):", span(&rates, percent));
            }
            let minutes = |hours: &Range| {
                let text = |x: &Ratio| fixed(&(x * Ratio::from_integer(60.into())), 1);
                format!("{} min", span(hours, text))
            };
            let year = |rate: &Range| span(rate, |x| fixed(&OutageFigures::per_year(x), 2));
            let part = |count: fn(&OutageFigures) -> Ratio, down: fn(&OutageFigures) -> Ratio| {
                let each = over(&|f| {
                    let count = count(f);
                    (!count.is_zero()).then(|| down(f) / count)
                });
                let each = each.map_or(String::new(), |each| format!(" x {}", minutes(&each)));
                let count = over(&|f| Some(count(f))).expect("a placement");
                format!("{}/y{each}", year(&count))
            };
            let total = match over(&|f| f.mean()) {
                Some(mean) => format!(", mean {}", minutes(&mean)),
                None => String::new(),
            };
            let frequency = over(&|f| Some(f.frequency())).expect("a placement");
            line(
                out,
                "outages:",
                format!(
                    "{} per year{total}  (structure {}; switchover {})",
                    year(&frequency),
                    part(|f| f.structure.clone(), |f| f.structure_down()),
                    part(|f| f.switchover.clone(), |f| f.switchover_term.clone()),
                ),
            );
        }
    }
    if r.each[0].of.outages.objective.is_some() {
        outcome.verdict(&objective_line(model, r, out));
    }
}

fn objective_line(model: &Model, r: &Placed<AvailReport>, out: &mut String) -> Verdict {
    fn objective(r: &AvailReport) -> &ObjectiveReport {
        let objective = r.outages.objective.as_ref();
        objective.expect("the service has a maxOutages")
    }
    let verdict = r.verdict(|r| objective(r).verdict.clone());
    let max = &objective(&r.each[0].of).max_per_year;
    let label = format!("outage objective {}/y:", exact(max));
    writeln!(out, "  {label:<24} {}", verdict_word(model, &verdict)).unwrap();
    verdict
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

/// How many columns `s` takes on a terminal: a wide character, such as kanji or kana, takes two.
fn display_width(s: &str) -> usize {
    s.chars()
        .map(|c| match c as u32 {
            0x1100..=0x115F
            | 0x2E80..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE30..=0xFE6F
            | 0xFF00..=0xFF60
            | 0xFFE0..=0xFFE6 => 2,
            _ => 1,
        })
        .sum()
}

/// `text` followed by enough spaces to take `width` columns.
fn pad(text: &str, width: usize) -> String {
    let fill = width.saturating_sub(display_width(text));
    format!("{text}{}", " ".repeat(fill))
}

/// The end-to-end availability of each flow and the availability alone of each link, one line
/// each: name, label, figure. The columns are as wide as the widest entry of either list, so
/// the figures line up even where labels are in wide characters.
fn flow_and_link_avail(a: &Analysis, outcome: &mut Outcome, out: &mut String) {
    let model = a.model;
    type Row<'m> = (&'m str, &'m str, Placed<Result<Ratio, NotDecided>>);
    let flows: Vec<Row> = model
        .flow_ids()
        .map(|f| {
            let flow = model.flow(f);
            (flow.name.as_str(), flow.label.as_str(), a.flow_avail(f))
        })
        .collect();
    let links: Vec<Row> = model
        .link_ids()
        .map(|l| {
            let link = model.link(l);
            (link.name.as_str(), link.label.as_str(), a.link_avail(l))
        })
        .collect();
    let all = || flows.iter().chain(&links);
    let name_width = all().map(|r| display_width(r.0)).max().unwrap_or(0) + 2;
    let label_width = all().map(|r| display_width(r.1)).max().unwrap_or(0) + 2;
    for (heading, rows) in [("flows", flows), ("links", links)] {
        if rows.is_empty() {
            continue;
        }
        // One blank line before the first heading only: `links` follows `flows` directly.
        if heading == "flows" || model.flows.is_empty() {
            out.push('\n');
        }
        writeln!(out, "{heading}").unwrap();
        for (name, label, avail) in rows {
            outcome.ranged(&avail, Clone::clone);
            let left_out = match (avail.leaves_out(Clone::clone), avail.range(Clone::clone)) {
                ([], _) | (_, Err(_)) => String::new(),
                (parts, Ok(_)) => format!("  ({})", left_out_text(model, parts)),
            };
            writeln!(
                out,
                "  {}{}{}{left_out}",
                pad(name, name_width),
                pad(label, label_width),
                ranged(model, &avail, Clone::clone, percent)
            )
            .unwrap();
        }
    }
}

fn flow_cuts_section(a: &Analysis, f: FlowId, outcome: &mut Outcome, out: &mut String) {
    let flow = a.model.flow(f);
    write!(out, "\nflow {} \"{}\"\n", flow.name, flow.label).unwrap();
    cut_lines(a, a.flow_cuts(f), outcome, out);
}

/// One path per line: the networks it crosses, each pair joined by the hop between them, or by
/// `local(P)` where the fabric of their common ancestor `P` carried the packet. A role step that
/// needs carriers names them after the role, `Egress[ProxyB, ProxyC]`.
pub fn paths(model: &Model, out: &mut String) {
    out.push('\n');
    if model.flows.is_empty() {
        out.push_str("no flows\n");
        return;
    }
    for f in model.flow_ids() {
        let flow = model.flow(f);
        writeln!(out, "{}  {}", flow.name, flow.label).unwrap();
        for path in &flow.paths {
            let mut line = model.network(path.networks[0]).name.clone();
            for (i, (step, next)) in path.steps.iter().zip(&path.networks[1..]).enumerate() {
                let mut via = match step {
                    Step::Hop(Hop::Component(c)) => model.component(*c).name.clone(),
                    Step::Hop(Hop::Link(l)) => model.link(*l).name.clone(),
                    Step::Hop(Hop::Role(r)) => model.role(*r).name.clone(),
                    Step::Local(p) => format!("local({})", model.network(*p).name),
                };
                // The members a role step needs besides the role (docs/edge-to-edge.md, P43).
                let carriers = path.carriers.get(i).map_or(&[][..], Vec::as_slice);
                if !carriers.is_empty() {
                    let names: Vec<&str> = carriers
                        .iter()
                        .map(|&c| model.component(c).name.as_str())
                        .collect();
                    write!(via, "[{}]", names.join(", ")).unwrap();
                }
                write!(line, " -> {via} -> {}", model.network(*next).name).unwrap();
            }
            writeln!(out, "  {line}").unwrap();
        }
    }
}

fn cuts_section(a: &Analysis, s: ServiceId, outcome: &mut Outcome, out: &mut String) {
    cut_lines(a, a.cuts(s), outcome, out);
}

/// A cut stops some user; one that stops only some carries the share it stops
/// (docs/shares.md).
fn cut_lines(
    a: &Analysis,
    cuts: Result<Cuts, NotDecided>,
    outcome: &mut Outcome,
    out: &mut String,
) {
    let max = a.bounds.max_cut;
    match cuts {
        Ok(cuts) => {
            let mut list = |heading: &str, cuts: &[Cut]| {
                writeln!(out, "  {heading} (size <= {max}): {}", cuts.len()).unwrap();
                for c in cuts {
                    let share = match &c.users {
                        Some(share) if !share.low.is_one() => {
                            format!("  ({} of users)", span(share, share_text))
                        }
                        _ => String::new(),
                    };
                    writeln!(out, "    {{{}}}{share}", names(a.model, &c.events)).unwrap();
                }
            };
            list("minimal cut sets", &cuts.sure);
            if !cuts.open.is_empty() {
                let more = match cuts.nowhere.as_slice() {
                    [] => "",
                    _ => ", without the zones that the model does not declare",
                };
                let more = format!("more, by {}{more}", where_are(a.model, &cuts.open));
                list(&more, &cuts.possible);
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

fn importance_section(
    a: &Analysis,
    r: &Worths,
    mode: Mode,
    outcome: &mut Outcome,
    out: &mut String,
) {
    let model = a.model;
    outcome.undecided |= !r.left_out.is_empty();
    let rows = match &r.rows {
        Ok(rows) => rows,
        Err(why) => {
            outcome.undecided = true;
            let why = reason(model, why);
            writeln!(out, "  importance: not decided ({why})").unwrap();
            return;
        }
    };
    // `verify` says it above the availability.
    if let (Some(over), Mode::Impact) = (places_text(model, &r.open, &r.left_out), mode) {
        writeln!(out, "  {:<24} {over}", "ranges over:").unwrap();
    }
    let by = match r.open.as_slice() {
        [] => "I(e)",
        _ => "highest I(e)",
    };
    writeln!(out, "  importance (Birnbaum), by {by} descending:").unwrap();
    let width = rows
        .iter()
        .map(|row| model.basic_name(row.event).len())
        .max()
        .unwrap_or(0);
    // Two values beside each other take more than the ten columns of one.
    let mut widths = [10; 2];
    if !r.open.is_empty() {
        for (i, g) in rows.iter().filter_map(|row| row.importance.as_ref().ok()) {
            widths[0] = widths[0].max(span(i, percent).len());
            widths[1] = widths[1].max(span(g, percent).len());
        }
    }
    let [wide_i, wide_g] = widths;
    for row in rows {
        let name = model.basic_name(row.event);
        match &row.importance {
            Err(why) => {
                outcome.undecided = true;
                let why = reason(model, why);
                writeln!(out, "    {name:<width$}  not decided ({why})").unwrap();
            }
            Ok((birnbaum, gain)) => {
                let share = match &row.switchover_share {
                    Ok(x) => format!("{:>10}", span(x, percent)),
                    Err(why) => {
                        outcome.undecided = true;
                        format!("not decided ({})", reason(model, why))
                    }
                };
                writeln!(
                    out,
                    "    {name:<width$}  I(e) {:>wide_i$}  gain {:>wide_g$}  switchover share {share}",
                    span(birnbaum, percent),
                    span(gain, percent),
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
        let mut other = Vec::new();
        for (s, fall) in &row.services {
            let name = model.service(*s).name.clone();
            let users = |fall: &Fall| match &fall.users {
                Some(share) if !share.low.is_one() => format!(" ({})", span(share, share_text)),
                _ => String::new(),
            };
            match fall {
                Ok(f) if f.worst != f.best => other.push((
                    name,
                    format!(
                        "{}{} in the worst placement, {} in the best",
                        level_word(f.worst),
                        users(f),
                        level_word(f.best)
                    ),
                )),
                Ok(f) => match f.worst {
                    Level::Down => down.push(format!("{name}{}", users(f))),
                    Level::Degraded => degraded.push(name),
                    Level::Up => {}
                },
                Err(why) => {
                    outcome.undecided = true;
                    other.push((name, format!("not decided ({})", reason(model, why))));
                }
            }
        }
        let list = |mut names: Vec<String>| {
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
        other.sort();
        for (name, text) in other {
            writeln!(out, "    {name}: {text}").unwrap();
        }
    }
}

/// The `.fullyUp()` an assertion was written with.
fn fully_up_text(fully_up: bool) -> &'static str {
    if fully_up {
        ".fullyUp()"
    } else {
        ""
    }
}

fn assertion_lines(model: &Model, r: &AssertionReport, out: &mut String) {
    let (head, span) = match &model.assertions[r.assertion] {
        Assertion::Survives {
            subject,
            scenario,
            fully_up,
            span,
        } => (
            format!(
                "survives({}, {}){}",
                model.node_name(subject.node()),
                model.scenario(*scenario).name,
                fully_up_text(*fully_up)
            ),
            *span,
        ),
        Assertion::Tolerates {
            subject,
            n,
            over,
            fully_up,
            span,
        } => {
            let over = over
                .as_ref()
                .map_or(String::new(), |l| format!(".over(\"{l}\")"));
            (
                format!(
                    "tolerates({}, {n}){over}{}",
                    model.node_name(subject.node()),
                    fully_up_text(*fully_up)
                ),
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
        let down = match &r.users_down {
            Some(share) if !share.is_one() => format!("down for {}", share_text(share)),
            _ => "down".to_string(),
        };
        format!(
            "  [{}]",
            match l {
                Level::Down => down.as_str(),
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
        Verdict::Unmet {
            counterexample: Counterexample::CutSetPlaced { cut, seats },
        } => {
            let at = match seats.as_slice() {
                [] => String::new(),
                seats => format!(" with {}", seats_text(model, seats)),
            };
            writeln!(
                out,
                "{head}: {word} in every placement  counterexample {{{}}}{at}",
                cut.join(", ")
            )
            .unwrap();
            writeln!(out, "  asserted at {}", model.sources.location(span)).unwrap();
        }
        _ => {
            let detail = match (&r.recovery, &r.loss) {
                (Some(r), _) => format!("  ({})", recovery_text(model, r)),
                (None, Some(l)) => format!("  ({})", loss_text(model, l)),
                (None, None) => String::new(),
            };
            let extreme = match r.extreme {
                None => "",
                Some(Extreme::Worst) => "  (in the worst placement)",
                Some(Extreme::Best) => "  (in the best placement)",
                Some(Extreme::One) => "  (in one of the placements)",
            };
            writeln!(out, "{head}: {word}{level}{detail}{extreme}").unwrap();
            if matches!(r.verdict, Verdict::Unmet { .. }) {
                writeln!(out, "  asserted at {}", model.sources.location(span)).unwrap();
            }
        }
    }
}

/// The verdict and minimal compromise sets of every `resistsCompromise` (docs/compromise.md),
/// and the exit code they give: 1 when one is unmet, else 2 when one is not decided. With `gap`, each check follows a blank
/// line, as in `compromise`; `verify` lists them under its other verdicts.
pub fn compromise(model: &Model, reports: &[CompromiseReport], gap: bool, out: &mut String) -> u8 {
    let mut code = 0;
    for r in reports {
        let check = &model.compromise[r.check];
        let word = match &r.verdict {
            CompromiseVerdict::Met => "met".to_string(),
            CompromiseVerdict::Unmet => {
                code = 1;
                "unmet".to_string()
            }
            CompromiseVerdict::NotDecided(why) => {
                if code == 0 {
                    code = 2;
                }
                format!("not decided ({why})")
            }
            CompromiseVerdict::Unsaid(why) => {
                if code == 0 {
                    code = 2;
                }
                format!("not decided ({why})")
            }
        };
        if gap {
            out.push('\n');
        }
        writeln!(out, "{}: {word}", check.text(model)).unwrap();
        if matches!(r.verdict, CompromiseVerdict::NotDecided(_)) {
            // Nothing was searched.
            continue;
        }
        writeln!(
            out,
            "  minimal compromise sets (size <= {}): {}",
            r.limit,
            r.sets.len()
        )
        .unwrap();
        for set in &r.sets {
            let names: Vec<&str> = set
                .iter()
                .map(|&c| model.component(c).name.as_str())
                .collect();
            writeln!(out, "    {{{}}}", names.join(", ")).unwrap();
        }
        for line in &r.chain {
            writeln!(out, "  {line}").unwrap();
        }
    }
    code
}

/// What the `bounds:` line adds for the permission checks (docs/permissions.md).
pub const PERMISSIONS_BOUNDS: &str =
    "; permissions: every escalation, conditions on the source network only";

/// The `bounds:` line of `compromise --who`, which reads the permissions alone.
pub fn who_bounds_line() -> String {
    format!("bounds: {}\n", PERMISSIONS_BOUNDS.trim_start_matches("; "))
}

/// What it adds for a `can`: what a `met` does not say (docs/permission-questions.md, Decision 1).
pub const CAN_BOUNDS: &str = "; can: by the rights the model writes, not that the call succeeds (quotas, deletion protection and passwords are not read)";

/// What it adds for a `can(...).during(S)`: where what is up is read generously.
pub const DURING_BOUNDS: &str = "; during: what is degraded counts as up, and a standby as soon as the primary is down, before `switchover` has passed";

/// What the checks that read the network go by: with functions of an import or senders that are not read, also by who may
/// send to a channel or call a function (docs/callers.md, Implemented (P54a)).
fn ways_in(with_calls: bool) -> &'static str {
    match with_calls {
        true => "routes, firewalls and who may send or call",
        false => "routes and firewalls",
    }
}

/// What the `bounds:` line adds for the permissions of `model`.
pub fn permissions_bounds(model: &Model) -> String {
    let can = if model.can.is_empty() { "" } else { CAN_BOUNDS };
    let during = model.can.iter().any(|c| c.during.is_some());
    let during = if during { DURING_BOUNDS } else { "" };
    let footholds = model.cannot.iter().any(|c| c.footholds.is_some());
    // A `cannot` with footholds reads the network as well.
    let footholds = match footholds {
        true => format!("; with footholds: connections by {}, no port or egress rule is read; every element is up", ways_in(model.reads_calls())),
        false => String::new(),
    };
    format!("{PERMISSIONS_BOUNDS}{can}{during}{footholds}")
}

/// The set blocks of `compromise` (when `gap`, each after a blank line), every `cannot` verdict with
/// its chain and every `can` verdict with its reason. The exit code: 1 when a check is unmet, else 2
/// when a block or a check is not decided.
pub fn permissions(
    model: &Model,
    report: &crate::permissions::Report,
    gap: bool,
    out: &mut String,
) -> u8 {
    let names = |cs: &[crate::ids::ComponentId]| {
        if cs.is_empty() {
            "none".to_string()
        } else {
            cs.iter()
                .map(|&c| model.component(c).name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    let mut code = 0;
    for b in &report.blocks {
        let set = model.permission_set(b.set);
        let reach = match &b.reach {
            Ok(reach) => reach,
            Err(_) => {
                // Only a stopped run leaves a block undecided; the CLI never stops.
                if code == 0 {
                    code = 2;
                }
                writeln!(
                    out,
                    "\npermission set {} \"{}\": not decided ({})",
                    set.name,
                    set.label,
                    crate::compromise::STOPPED
                )
                .unwrap();
                continue;
            }
        };
        let holds: Vec<&str> = reach
            .holds
            .iter()
            .map(|&s| model.permission_set(s).name.as_str())
            .collect();
        writeln!(
            out,
            "\npermission set {} \"{}\"\n  holds: {}\n  read: {}\n  write: {}\n  delete: {}",
            set.name,
            set.label,
            holds.join(", "),
            names(&reach.read),
            names(&reach.write),
            names(&reach.delete)
        )
        .unwrap();
    }
    for r in &report.checks {
        if gap {
            out.push('\n');
        }
        match cannot_lines(model, r, out) {
            1 => code = 1,
            2 if code == 0 => code = 2,
            _ => {}
        }
    }
    for r in &report.can {
        if gap {
            out.push('\n');
        }
        match can_lines(model, r, out) {
            1 => code = 1,
            2 if code == 0 => code = 2,
            _ => {}
        }
    }
    code
}

fn holder_names(model: &Model, holders: &[Holder]) -> String {
    let names: Vec<&str> = holders.iter().map(|h| h.name(model)).collect();
    names.join(", ")
}

/// What `compromise --who` prints: who does each deed to the target, `none` when nobody.
pub fn who(model: &Model, who: &crate::permissions::Who, out: &mut String) {
    use crate::permissions::WhoTarget;
    let (does, name, label) = match who.target {
        WhoTarget::Data(Asset::Component(c)) => {
            let c = model.component(c);
            ("reaches", &c.name, &c.label)
        }
        WhoTarget::Data(Asset::Role(r)) => {
            let r = model.role(r);
            ("reaches a member of", &r.name, &r.label)
        }
        WhoTarget::Set(s) => {
            let s = model.permission_set(s);
            ("comes to hold", &s.name, &s.label)
        }
    };
    writeln!(out, "\nwho {does} {name} \"{label}\"").unwrap();
    for (word, by) in &who.reached {
        let names = match by.is_empty() {
            true => "none".to_string(),
            false => holder_names(model, by),
        };
        writeln!(out, "  {word}: {names}").unwrap();
    }
}

/// The line of one `cannot`, and under an unmet one who reaches the goal, when its subject is a
/// pattern, and the chain. The exit code: 1 when unmet, 2 when not decided.
pub fn cannot_lines(model: &Model, r: &crate::permissions::CannotReport, out: &mut String) -> u8 {
    use crate::permissions::CannotVerdict;
    let check = &model.cannot[r.check];
    let (word, code) = match &r.verdict {
        CannotVerdict::Met => ("met".to_string(), 0),
        CannotVerdict::Unmet { .. } => ("unmet".to_string(), 1),
        CannotVerdict::NotDecided(why) => (format!("not decided ({why})"), 2),
        CannotVerdict::Stopped => (format!("not decided ({})", crate::compromise::STOPPED), 2),
    };
    writeln!(out, "{}: {word}", check.text(model)).unwrap();
    if let CannotVerdict::Unmet { by, chain } = &r.verdict {
        if let Attackers::Each { .. } = check.subject {
            writeln!(out, "  reached by {}", holder_names(model, by)).unwrap();
        }
        for line in chain {
            writeln!(out, "  {line}").unwrap();
        }
    }
    code
}

/// The line of one `can`, and under it why. The exit code: 1 when unmet, 2 when not decided.
pub fn can_lines(model: &Model, r: &crate::permissions::CanReport, out: &mut String) -> u8 {
    use crate::permissions::CanVerdict;
    let stopped = format!("not decided ({})", crate::compromise::STOPPED);
    let (word, code) = match r.verdict {
        CanVerdict::Met => ("met", 0),
        CanVerdict::Unmet => ("unmet", 1),
        CanVerdict::NotDecided => ("not decided", 2),
        CanVerdict::Stopped => (stopped.as_str(), 2),
    };
    writeln!(out, "{}: {word}", model.can[r.check].text(model)).unwrap();
    for line in &r.because {
        writeln!(out, "  {line}").unwrap();
    }
    code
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
        PropertyVerdict::PlacementOpen(open) => {
            format!("not decided ({})", placement_open(model, open))
        }
        PropertyVerdict::Stopped => {
            "not decided (Stopped: given up at the deadline or on a cancel)".to_string()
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
        PropertyVerdict::Met
        | PropertyVerdict::NotDecided { .. }
        | PropertyVerdict::PlacementOpen(_)
        | PropertyVerdict::Stopped => {}
    }
}

fn numbered(steps: &[String], first: usize, out: &mut String) {
    for (i, step) in steps.iter().enumerate() {
        writeln!(out, "    {}. {step}", first + i).unwrap();
    }
}

/// One line per built-in interface: name, `extends`, label, defaults and constraints, `source`,
/// `asOf`.
pub fn presets(presets: &[crate::presets::Preset]) -> String {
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

/// The three figures of one model in the `compare` table of `infracle cost`, as text.
pub struct CostSummary {
    infrastructure: String,
    downtime: String,
    total: String,
    undecided: bool,
}

fn money(x: &Ratio) -> String {
    fixed(x, 2)
}

/// The text of a cost figure that may not be decided.
fn money_or_reason(model: &Model, r: &Result<Ratio, NotDecided>) -> String {
    figure(model, r, money)
}

/// What `infracle cost` prints for one model: the priced parts, the downtime of each service
/// and the total. The columns are as wide as the widest entry, and amounts line up on the right.
pub fn cost(a: &Analysis, out: &mut String) -> CostSummary {
    let model = a.model;
    let r = a.cost();
    // (indent, label, amount or reason, what follows an amount)
    let mut rows: Vec<(usize, String, Result<String, String>, String)> = Vec::new();
    let amount = |x: &Result<Ratio, NotDecided>| match x {
        Ok(x) => Ok(money(x)),
        Err(why) => Err(money_or_reason(model, &Err(why.clone()))),
    };
    rows.push((
        0,
        "infrastructure:".into(),
        amount(&r.infrastructure),
        " per month".into(),
    ));
    for (name, price) in &r.parts {
        rows.push((2, name.clone(), Ok(money(price)), String::new()));
    }
    let ranged = |x: &Result<Range, NotDecided>| match x {
        Ok(x) => Ok(span(x, money)),
        Err(why) => Err(money_or_reason(model, &Err(why.clone()))),
    };
    let mut left_out = false;
    for (s, d) in &r.services {
        let label = format!("downtime {}:", model.service(*s).name);
        match d {
            Ok(d) => {
                let over = places_text(model, &d.open, &d.left_out)
                    .map_or(String::new(), |over| format!("; over {over}"));
                let detail = format!(
                    " per month  (unavailability {}, {} per hour{over})",
                    span(&d.unavailability, percent),
                    money(&d.per_hour)
                );
                left_out |= !d.left_out.is_empty();
                rows.push((0, label, Ok(span(&d.per_month, money)), detail));
            }
            Err(why) => rows.push((0, label, amount(&Err(why.clone())), String::new())),
        }
    }
    rows.push((0, "total:".into(), ranged(&r.total), " per month".into()));
    let label_width = rows
        .iter()
        .map(|(i, l, ..)| i + display_width(l))
        .max()
        .unwrap_or(0);
    let value_width = rows
        .iter()
        .filter_map(|(_, _, v, _)| v.as_ref().ok().map(|v| v.len()))
        .max()
        .unwrap_or(0);
    for (indent, label, value, tail) in rows {
        let label = pad(&format!("{}{label}", " ".repeat(indent)), label_width);
        match value {
            Ok(v) => writeln!(out, "  {label} {v:>value_width$}{tail}").unwrap(),
            Err(why) => writeln!(out, "  {label} {why}").unwrap(),
        }
    }
    CostSummary {
        undecided: left_out || r.infrastructure.is_err() || r.downtime.is_err() || r.total.is_err(),
        infrastructure: short(&r.infrastructure, money),
        downtime: short(&r.downtime, |x| span(x, money)),
        total: short(&r.total, |x| span(x, money)),
    }
}

/// A figure for the `compare` table: the amount, or `not decided` without the reason.
fn short<T>(r: &Result<T, NotDecided>, f: impl Fn(&T) -> String) -> String {
    r.as_ref().map_or("not decided".to_string(), f)
}

impl CostSummary {
    /// Whether a figure of the model is not decided.
    pub fn undecided(&self) -> bool {
        self.undecided
    }
}

/// The `compare` table of `infracle cost`: one row per model in the order given; `None` is a
/// model with an error.
pub fn cost_compare(rows: &[(String, Option<CostSummary>)]) -> String {
    let cells: Vec<[String; 3]> = rows
        .iter()
        .map(|(_, s)| match s {
            Some(s) => [
                s.infrastructure.clone(),
                s.downtime.clone(),
                s.total.clone(),
            ],
            None => ["error".into(), "error".into(), "error".into()],
        })
        .collect();
    let path_width = rows
        .iter()
        .map(|(p, _)| display_width(p))
        .max()
        .unwrap_or(0)
        .max("compare".len());
    let heads = ["infrastructure", "downtime", "total"];
    let widths: Vec<usize> = (0..3)
        .map(|i| {
            cells
                .iter()
                .map(|c| c[i].len())
                .max()
                .unwrap_or(0)
                .max(heads[i].len())
        })
        .collect();
    let line = |first: &str, c: [&str; 3]| {
        format!(
            "{}  {:>w0$}  {:>w1$}  {:>w2$}\n",
            pad(first, path_width),
            c[0],
            c[1],
            c[2],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2]
        )
    };
    let mut out = line("compare", heads);
    for ((path, _), c) in rows.iter().zip(&cells) {
        out.push_str(&line(path, [&c[0], &c[1], &c[2]]));
    }
    out
}

/// A share of users as a percentage, to one decimal, without a trailing `.0`.
fn share_text(share: &Ratio) -> String {
    let text = fixed(&(share * Ratio::from_integer(100.into())), 1);
    format!("{}%", text.strip_suffix(".0").unwrap_or(&text))
}

/// How many copies acknowledge a write to a ring.
fn acks(role: &crate::model::Role) -> u32 {
    role.replicas.as_ref().map_or(role.needs, |r| r.acks)
}
