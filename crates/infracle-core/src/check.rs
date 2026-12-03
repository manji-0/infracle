//! Static checks of the model: the diagnostics of `infracle check`.

use crate::circuit::{Basis, Circuit, SoftMode};
use crate::diag::{has_errors, Code, Diagnostic};
use crate::ids::*;
use crate::loss::stopped_events;
use crate::model::{Model, Node, Replication, Role};
use std::collections::HashSet;

/// A model that passed every check an analysis relies on. Warnings may remain.
pub struct Checked<'m> {
    pub model: &'m Model,
    pub warnings: Vec<Diagnostic>,
}

impl<'m> Checked<'m> {
    /// `Err` carries every diagnostic when any of them is an error.
    pub fn new(model: &'m Model, mut diags: Vec<Diagnostic>) -> Result<Self, Vec<Diagnostic>> {
        diags.extend(check(model));
        if has_errors(&diags) {
            Err(diags)
        } else {
            Ok(Checked {
                model,
                warnings: diags,
            })
        }
    }
}

/// Every diagnostic the model's structure raises, errors first.
pub fn check(model: &Model) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    out.extend(cycles(model));
    for role in &model.roles {
        if (role.needs as usize) > role.members.len() {
            out.push(Diagnostic::new(
                Code::RoleUnderfilled,
                role.span,
                format!(
                    "role `{}` needs {} but has {} member(s)",
                    role.name,
                    role.needs,
                    role.members.len()
                ),
            ));
        }
        out.extend(replication(role));
        if role.failover {
            if role.primaries.is_empty() {
                out.push(Diagnostic::new(
                    Code::PrimaryMissing,
                    role.span,
                    format!(
                        "role `{}` has mode failover but no member marked `primary`",
                        role.name
                    ),
                ));
            }
            if role.primaries.len() > 1 {
                out.push(Diagnostic::new(
                    Code::PrimaryAmbiguous,
                    role.span,
                    format!(
                        "role `{}` has {} primaries",
                        role.name,
                        role.primaries.len()
                    ),
                ));
            }
            if role.needs != 1 {
                out.push(Diagnostic::new(
                    Code::FailoverNeedsOne,
                    role.span,
                    format!(
                        "role `{}` has mode failover and needs {}; a failover role needs exactly 1",
                        role.name, role.needs
                    ),
                ));
            }
            if role.switchover_hours.is_none() {
                out.push(Diagnostic::new(
                    Code::SwitchoverMissing,
                    role.span,
                    format!("role `{}` has mode failover but no `switchover`", role.name),
                ));
            }
        }
    }
    let backups: HashSet<ComponentId> = model
        .roles
        .iter()
        .flat_map(|r| r.backups.iter().copied())
        .collect();
    // A component that only stores backups of a role is used too.
    let fulfilled: HashSet<ComponentId> = model
        .roles
        .iter()
        .flat_map(|r| r.members.iter().chain(&r.backups).copied())
        .collect();
    for (i, c) in model.components.iter().enumerate() {
        if c.placed.is_empty() && c.scope.is_none() {
            out.push(Diagnostic::new(
                Code::UnplacedComponent,
                c.span,
                format!(
                    "component `{}` is placed in no domain and has no `scope`; shared fault domains are invisible to it",
                    c.name
                ),
            ));
        }
        let backup_clauses = [
            ("backup_interval", c.backup_interval_hours.is_some()),
            ("max_restore", c.max_restore_hours.is_some()),
            ("retention", c.retention_hours.is_some()),
        ];
        if !backups.contains(&ComponentId(i as u32)) {
            for (clause, _) in backup_clauses.iter().filter(|(_, set)| *set) {
                out.push(Diagnostic::new(
                    Code::UnusedBackupClause,
                    c.span,
                    format!(
                        "component `{}` has `{clause}` but backs up no role; no check reads it",
                        c.name
                    ),
                ));
            }
        }
        if !fulfilled.contains(&ComponentId(i as u32)) {
            out.push(Diagnostic::new(
                Code::OrphanComponent,
                c.span,
                format!("component `{}` fulfils no role", c.name),
            ));
        }
    }
    out.extend(corruption(model));
    if !has_errors(&out) {
        out.extend(vacuous_scenarios(model));
    }
    out.sort_by_key(|d| d.severity() != crate::diag::Severity::Error);
    out
}

/// What a scenario that corrupts needs (docs/corruption.md): a `max_detection`, and a
/// `retention` on every backup of a corrupted role. A `max_detection` with nothing to corrupt
/// is read by no check.
fn corruption(model: &Model) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let mut without_retention: HashSet<ComponentId> = HashSet::new();
    for sc in &model.scenarios {
        if sc.corrupts.is_empty() {
            if sc.max_detection.is_some() {
                out.push(Diagnostic::new(
                    Code::InvalidClause,
                    sc.span,
                    format!(
                        "scenario `{}` has `max_detection` but corrupts no role; no check reads it",
                        sc.name
                    ),
                ));
            }
            continue;
        }
        if sc.max_detection.is_none() {
            out.push(Diagnostic::new(
                Code::DetectionMissing,
                sc.span,
                format!(
                    "scenario `{}` corrupts a role but has no `max_detection`",
                    sc.name
                ),
            ));
        }
        for &r in &sc.corrupts {
            let role = model.role(r);
            for &b in &role.backups {
                let backup = model.component(b);
                if backup.retention_hours.is_none() && without_retention.insert(b) {
                    out.push(Diagnostic::new(
                        Code::RetentionMissing,
                        backup.span,
                        format!(
                            "component `{}` backs up role `{}`, which scenario `{}` corrupts, but has no `retention`",
                            backup.name, role.name, sc.name
                        ),
                    ));
                }
            }
        }
    }
    out
}

/// `replication` copies between members, so it needs a failover role or a single member, and
/// a single member has nothing to copy to.
fn replication(role: &Role) -> Option<Diagnostic> {
    let clause = role.replication.as_ref()?;
    let single = role.members.len() == 1;
    let problem = if !role.failover && !single {
        "`replication` applies to a role with mode failover or a single member"
    } else if single && clause.mode != Replication::None {
        "a role with a single member has no one to replicate to; only `replication none` fits"
    } else {
        return None;
    };
    Some(Diagnostic::new(
        Code::InvalidClause,
        clause.span,
        format!("role `{}`: {problem}", role.name),
    ))
}

/// A scenario is vacuous when none of its events can stop or degrade any service, whichever
/// basis is used: it is judged against the full structure, soft dependencies included.
fn vacuous_scenarios(model: &Model) -> Vec<Diagnostic> {
    let circuit = Circuit::build_unchecked(model, Basis::Estimate, SoftMode::SoftAsHard);
    let mut touched = HashSet::new();
    for s in model.service_ids() {
        for e in circuit.support(circuit.root(Node::Service(s))) {
            touched.insert(circuit.event_node(e));
        }
    }
    model
        .scenarios
        .iter()
        .filter(|sc| {
            !stopped_events(model, sc)
                .iter()
                .any(|b| touched.contains(b))
        })
        .map(|sc| {
            Diagnostic::new(
                Code::VacuousScenario,
                sc.span,
                format!(
                    "scenario `{}` fails nothing any service depends on",
                    sc.name
                ),
            )
        })
        .collect()
}

/// The nodes a node's stopping depends on: parents, placement, membership and `requires`.
fn edges(model: &Model, n: Node) -> Vec<Node> {
    match n {
        Node::Domain(d) => model
            .domain(d)
            .parents
            .iter()
            .map(|&p| Node::Domain(p))
            .collect(),
        Node::Component(c) => {
            let comp = model.component(c);
            comp.placed
                .iter()
                .map(|&d| Node::Domain(d))
                .chain(comp.requires.iter().map(|d| Node::Role(d.target)))
                .collect()
        }
        Node::Role(r) => {
            let role = model.role(r);
            role.members
                .iter()
                .map(|&c| Node::Component(c))
                .chain(role.requires.iter().map(|d| Node::Role(d.target)))
                .collect()
        }
        Node::Service(s) => model
            .service(s)
            .requires
            .iter()
            .map(|d| Node::Role(d.target))
            .collect(),
        Node::Scenario(_) => Vec::new(),
    }
}

/// Depth-first search for back edges. Membership and placement edges count: a component that
/// requires the role it fulfils is a cycle too, although no `requires` pair closes it alone.
fn cycles(model: &Model) -> Vec<Diagnostic> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        Active,
        Done,
    }
    fn walk(
        model: &Model,
        n: Node,
        marks: &mut std::collections::HashMap<Node, Mark>,
        path: &mut Vec<Node>,
        out: &mut Vec<Diagnostic>,
    ) {
        marks.insert(n, Mark::Active);
        path.push(n);
        for next in edges(model, n) {
            match marks.get(&next) {
                Some(Mark::Done) => {}
                Some(Mark::Active) => {
                    let from = path.iter().position(|&p| p == next).unwrap_or(0);
                    let cycle = &path[from..];
                    let names: Vec<&str> = cycle
                        .iter()
                        .chain([&next])
                        .map(|&c| model.node_name(c))
                        .collect();
                    let only_domains = cycle.iter().all(|c| matches!(c, Node::Domain(_)));
                    let code = if only_domains {
                        Code::WithinCycle
                    } else {
                        Code::RequiresCycle
                    };
                    out.push(Diagnostic::new(
                        code,
                        model.node_span(next),
                        names.join(" -> "),
                    ));
                }
                None => walk(model, next, marks, path, out),
            }
        }
        path.pop();
        marks.insert(n, Mark::Done);
    }

    let mut out = Vec::new();
    let mut marks = std::collections::HashMap::new();
    for n in model.nodes() {
        if !marks.contains_key(&n) {
            walk(model, n, &mut marks, &mut Vec::new(), &mut out);
        }
    }
    out
}
