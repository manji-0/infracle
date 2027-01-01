//! Static checks of the model: the diagnostics of `infracle check`.

use crate::circuit::{Basis, Circuit, Mode};
use crate::diag::{has_errors, Code, Diagnostic};
use crate::ids::*;
use crate::loss::stopped_events;
use crate::model::{
    Access, Aim, Asset, Data, Endpoint, Figures, Grantee, Hold, Hop, Model, Node, Replicas,
    Replication, Role, Sender, Senders, SlaShortfall, Source, Spot,
};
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
            diags.extend(no_hard_requirement(model));
            diags.extend(crate::permissions::during_warnings(model));
            Ok(Checked {
                model,
                warnings: diags,
            })
        }
    }

    /// A model whose diagnostics are known already, as [`diagnose`] gave them, without a second check of it.
    /// `None`: one of them is an error.
    pub fn known(model: &'m Model, diags: &[Diagnostic]) -> Option<Self> {
        (!has_errors(diags)).then(|| Checked {
            model,
            warnings: diags.to_vec(),
        })
    }
}

/// A service whose `requires` has no hard entry: none, an empty list, or only `soft(...)`. It is
/// down only when an outage outlasts a grace, and never with no grace, so its checks are met on
/// that alone; the warning says why. A grace that every outage ends within (`maxRepair`) leaves
/// it at 100% too. Only for a model with no error, where a `requires` entry that did not resolve
/// cannot be what emptied it.
fn no_hard_requirement(model: &Model) -> Vec<Diagnostic> {
    model
        .services
        .iter()
        .filter(|s| s.requires.iter().all(|d| d.hold != Hold::Hard))
        .map(|s| {
            Diagnostic::new(
                Code::NoHardRequirement,
                s.span,
                format!(
                    "service `{}` has no hard requirement (no `requires`, an empty list, or only `soft(...)`): only an outage that outlasts a `soft(X, g)` grace can stop it, and with no grace it is never down",
                    s.name
                ),
            )
        })
        .collect()
}

/// The diagnostics of `infracle check`: `diags` (what loading found), the structural checks, and,
/// when none is an error, the warnings of the compromise checks (`Unguarded`, `Untyped`,
/// `UnrestrictedChannel`, `NeverConnects`, `Unattached`, `PermissionsNotRead`). Every consumer of these diagnostics calls this, so they agree.
pub fn diagnose(model: &Model, diags: Vec<Diagnostic>) -> Vec<Diagnostic> {
    match Checked::new(model, diags) {
        Err(diags) => diags,
        Ok(checked) => {
            let mut warnings = checked.warnings;
            warnings.extend(crate::compromise::Attack::new(model).warnings());
            warnings
        }
    }
}

/// Every diagnostic the model's structure raises, errors first.
pub fn check(model: &Model) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    out.extend(cycles(model));
    out.extend(crate::placements::apart_broken(model));
    for (r, role) in model.role_ids().zip(&model.roles) {
        match &role.replicas {
            None => {
                if (role.needs as usize) > role.members.len() + role.shard_roles.len() {
                    out.push(Diagnostic::new(
                        Code::RoleUnderfilled,
                        role.span,
                        format!(
                            "role `{}` needs {} but has {} member(s)",
                            role.name,
                            role.needs,
                            role.members.len() + role.shard_roles.len()
                        ),
                    ));
                }
            }
            Some(replicas) => out.extend(replicas_fit(model, r, replicas)),
        }
        out.extend(quorum_unstated(role));
        out.extend(degraded_below(role));
        out.extend(sla_condition(model, r));
        out.extend(replication(role));
        out.extend(consensus(role));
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
                        "role `{}` has mode failover and needs {}; a failover role needs exactly 1 (for {} serving members and spares, write `switchover` without `mode` and mark {} members `primary`)",
                        role.name, role.needs, role.needs, role.needs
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
        // docs/failback.md: only a role with spares has primaries to move back to.
        if role.failback_hours.is_some() && !role.serving_moves() {
            out.push(Diagnostic::new(
                Code::InvalidClause,
                role.span,
                format!(
                    "`failback` has no effect: role `{}` does not have `needs` members marked `primary`, spares and a `switchover`",
                    role.name
                ),
            ));
        }
        // A role reads `start(X)` on its takeover: one that does not switch has none.
        if !role.switching() {
            // The end of a flow stands at the same entry, which is one mistake.
            let written = role.requires.iter().filter(|d| d.end_of.is_none());
            for d in written.filter(|d| d.hold == Hold::Start) {
                out.push(Diagnostic::new(
                    Code::InvalidClause,
                    d.span,
                    format!(
                        "`start` on role `{}` has no transition to wait for: the role has no `switchover`, or one member; write it on the members that need it to start",
                        role.name
                    ),
                ));
            }
        }
        if !role.failover && role.switchover_hours.is_some() {
            // docs/transitions.md: the members marked `primary` serve and the rest are spares,
            // or every member serves.
            if role.members.len() <= 1 {
                out.push(Diagnostic::new(
                    Code::NotFailover,
                    role.span,
                    format!(
                        "`switchover` has no effect: role `{}` has {} member, so no other member takes over",
                        role.name,
                        role.members.len()
                    ),
                ));
            } else if !role.primaries.is_empty() && role.primaries.len() != role.needs as usize {
                out.push(Diagnostic::new(
                    Code::PrimaryCountNotNeeds,
                    role.span,
                    format!(
                        "role `{}` needs {} but marks {} members `primary`; mark as many as it needs, or none for every member to serve",
                        role.name,
                        role.needs,
                        role.primaries.len()
                    ),
                ));
            }
        }
    }
    let backups: HashSet<ComponentId> = model
        .roles
        .iter()
        .flat_map(|r| r.backups.iter().copied())
        .collect();
    // A component that only stores backups of a role is used too, and so is one that a route
    // table sends traffic through or that a flow starts or ends at, and one the compromise
    // check reads: guarded by a firewall, a relay, the target of a `resistsCompromise`, or a
    // source a firewall allows.
    let fulfilled: HashSet<ComponentId> = model
        .roles
        .iter()
        .flat_map(|r| r.members.iter().chain(&r.backups).copied())
        .chain(model.networks.iter().flat_map(|n| {
            n.routes
                .iter()
                .flat_map(|r| &r.hops)
                .filter_map(|h| match h.hop {
                    Hop::Component(c) => Some(c),
                    Hop::Link(_) | Hop::Role(_) => None,
                })
        }))
        .chain(model.flows.iter().flat_map(|f| {
            [f.from, f.to]
                .into_iter()
                .flatten()
                .filter_map(|e| match e {
                    Endpoint::Component(c) => Some(c),
                    Endpoint::Network(_) => None,
                })
        }))
        .chain(
            model
                .components
                .iter()
                .enumerate()
                .filter(|(_, c)| !c.guarded_by.is_empty() || !c.forwards_to.is_empty())
                .map(|(i, _)| ComponentId(i as u32)),
        )
        // A channel, and a component a channel names as a sender (docs/compromise.md, S3).
        .chain(
            model
                .components
                .iter()
                .enumerate()
                .filter(|(_, c)| !c.delivers_to.is_empty())
                .map(|(i, _)| ComponentId(i as u32)),
        )
        .chain(model.components.iter().flat_map(|c| {
            match &c.senders {
                Senders::Named(list) => list
                    .iter()
                    .filter_map(|s| match s {
                        Sender::Component(x) => Some(*x),
                        Sender::Role(_) => None,
                    })
                    .collect(),
                Senders::Unwritten | Senders::All => Vec::new(),
            }
        }))
        // A component that runs as a permission set (docs/permissions.md).
        .chain(
            model
                .components
                .iter()
                .enumerate()
                .filter(|(_, c)| !c.runs_as.is_empty())
                .map(|(i, _)| ComponentId(i as u32)),
        )
        // A data store of the permission model (docs/data-policies.md, Decision 1).
        .chain(stores(model))
        .chain(compute(model))
        .chain(model.compromise.iter().filter_map(|c| match c.target {
            Asset::Component(c) => Some(c),
            Asset::Role(_) => None,
        }))
        // A source a firewall names (docs/compromise.md, S2a): an external source the generator
        // writes, or a component a `/32` rule names.
        .chain(
            model
                .firewalls
                .iter()
                .flat_map(|f| &f.allows)
                .filter_map(|s| match s {
                    Source::Component(c) => Some(*c),
                    Source::Firewall(_) | Source::Network(_) => None,
                }),
        )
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
            ("backupInterval", c.backup_interval_hours.is_some()),
            ("maxRestore", c.max_restore_hours.is_some()),
            ("retention", c.retention_hours.is_some()),
            ("flushes", c.flushes.is_some()),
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
    out.extend(flush_unstated(model));
    out.extend(corruption(model));
    out.extend(relay_hops(model));
    out.extend(crate::permissions::unmatched(model));
    out.extend(crate::permissions::subjects(model));
    out.extend(crate::permissions::claims(model));
    out.extend(crate::permissions::not_shareable(model));
    out.extend(crate::permissions::own_policies(model));
    if !has_errors(&out) {
        out.extend(vacuous_scenarios(model));
        out.extend(order_not_read(model));
    }
    out.sort_by_key(|d| d.severity() != crate::diag::Severity::Error);
    out
}

/// The `type` of the data stores the Terraform import writes as plain components.
pub const STORES: [&str; 6] = ["s3", "dynamodb", "secret", "key", "gcs", "registry"];

/// The data stores that only the permission checks read (docs/data-policies.md, Decision 1): a
/// component of a store type with no figure, which an `account`, `admits`, `encryptedWith`,
/// `unlocks`, the `codeFrom` of another, a statement, a `cannot`, a `can` or a Terraform address ties to them. It fulfils no role on purpose. One with a figure is meant for
/// an availability check, so an orphan there is still a mistake.
fn stores(model: &Model) -> Vec<ComponentId> {
    let named: HashSet<ComponentId> = model
        .statements()
        .chain(model.maybe_denies())
        .flat_map(|st| &st.targets)
        .filter_map(|t| match t {
            Grantee::Component(c) => Some(*c),
            _ => None,
        })
        .chain(
            model
                .cannot
                .iter()
                .flat_map(|c| c.goal.aims())
                .filter_map(|aim| match aim {
                    Aim::Do(_, Data::Component(c)) => Some(*c),
                    Aim::Do(..) | Aim::Hold(_) | Aim::HoldAny { .. } => None,
                }),
        )
        .chain(model.can.iter().filter_map(|c| match c.access {
            Access::Do(_, Data::Component(c)) => Some(c),
            _ => None,
        }))
        .chain(model.components.iter().flat_map(|c| {
            c.encrypted_with
                .iter()
                .map(|k| k.key)
                .chain(c.code_from.clone())
        }))
        .collect();
    model
        .components
        .iter()
        .enumerate()
        .map(|(i, c)| (ComponentId(i as u32), c))
        .filter(|(_, c)| c.ty.as_deref().is_some_and(|t| STORES.contains(&t)))
        .filter(|(_, c)| plain(&c.figures))
        .filter(|(id, c)| {
            c.account.is_some()
                || c.terraform.is_some()
                || c.admits.is_some()
                || !c.encrypted_with.is_empty()
                || !c.unlocks.is_empty()
                || named.contains(id)
        })
        .map(|(id, _)| id)
        .collect()
}

/// The services, groups and jobs the Terraform import writes for the permission checks, with no figure
/// (docs/compute-roles.md, Decision 1). They fulfil no role on purpose: what stands for them in the
/// availability model is written by hand.
fn compute(model: &Model) -> Vec<ComponentId> {
    let all = model.components.iter().enumerate();
    all.filter(|(_, c)| plain(&c.figures))
        .filter(|(_, c)| {
            let address = c.terraform.as_ref();
            address.is_some_and(|t| crate::terraform::is_compute(&t.address))
        })
        .map(|(i, _)| ComponentId(i as u32))
        .collect()
}

fn plain(f: &Figures) -> bool {
    f.sla.is_none() && f.estimate.is_none() && f.mtbf_hours.is_none() && f.mttr_hours.is_none()
}

/// A relay (`forwardsTo`) passes requests on in its own name; a route hop carries packets as
/// they are. One component cannot be both (docs/compromise.md).
fn relay_hops(model: &Model) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for net in &model.networks {
        for rh in net.routes.iter().flat_map(|r| &r.hops) {
            // A role hop carries packets through its members.
            let members = match rh.hop {
                Hop::Component(c) => vec![c],
                Hop::Role(r) => model.flat_members(r),
                Hop::Link(_) => continue,
            };
            for c in members {
                let comp = model.component(c);
                if !comp.forwards_to.is_empty() {
                    out.push(Diagnostic::new(
                    Code::InvalidClause,
                    rh.span,
                    format!(
                        "component `{}` has `forwardsTo` and is a hop of a route of `{}`; a relay passes requests on and cannot also carry packets for a route",
                        comp.name, net.name
                    ),
                ));
                }
            }
        }
    }
    out
}

/// What a scenario that corrupts needs (docs/corruption.md): a `maxDetection`, and a
/// `retention` on every backup of a corrupted role. A `maxDetection` with nothing to corrupt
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
                        "scenario `{}` has `maxDetection` but corrupts no role; no check reads it",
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
                    "scenario `{}` corrupts a role but has no `maxDetection`",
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

/// `SlaConditionUnmet` when role `r` has an `sla` its configuration falls outside.
fn sla_condition(model: &Model, r: RoleId) -> Option<Diagnostic> {
    let role = model.role(r);
    role.sla.as_ref()?;
    let level = role.sla_across.as_deref()?;
    let why = match model.sla_shortfall(r)? {
        SlaShortfall::Needs(k) => {
            format!("it needs {k} members, and the contract promises only that one answers")
        }
        SlaShortfall::OneDomain(None) => "it has no members".to_string(),
        SlaShortfall::OneDomain(Some(d)) => {
            format!("its members are all in `{}`", model.domain(d).name)
        }
    };
    Some(Diagnostic::new(
        Code::SlaConditionUnmet,
        role.span,
        format!(
            "role `{}` has an `sla` that holds for members in two or more domains of level \"{level}\" while one answers, but {why}; under --basis sla its members count instead",
            role.name
        ),
    ))
}

/// A role with `replicas` (docs/replicas.md) needs at most `replicas` copies, room for them on
/// distinct units, and, with `spreadOver`, each member in one domain of that level.
fn replicas_fit(model: &Model, r: RoleId, replicas: &Replicas) -> Vec<Diagnostic> {
    let role = model.role(r);
    let mut out = Vec::new();
    if let Some(level) = &replicas.spread {
        // A level no domain has is one mistake, not one per member.
        if !model
            .domains
            .iter()
            .any(|d| d.level.as_deref() == Some(level.as_str()))
        {
            out.push(Diagnostic::new(
                Code::SpreadUnplaced,
                role.span,
                format!(
                    "role `{}` spreads over \"{level}\", but no domain has that level",
                    role.name
                ),
            ));
            return out;
        }
        for &c in &role.members {
            let comp = model.component(c);
            // Each place of a `oneOf` is one domain of the level, or the member fits nowhere.
            if let Some(one_of) = &comp.one_of {
                let fits = |spot: &Spot| match spot {
                    Spot::In(d) => {
                        let at = model.domain_and_above(*d).into_iter();
                        at.filter(|&d| model.domain(d).level.as_ref() == Some(level))
                            .count()
                            == 1
                    }
                    Spot::Unnamed(_) => false,
                };
                if !one_of.spots.iter().all(fits) {
                    out.push(Diagnostic::new(
                        Code::SpreadUnplaced,
                        comp.span,
                        format!(
                            "`{}` is a member of role `{}`, which spreads over \"{level}\", and its `oneOf` has a place that is not one declared domain of that level",
                            comp.name, role.name
                        ),
                    ));
                }
                continue;
            }
            let at = model.domains_at(c, level);
            if at.len() != 1 {
                let found = if at.is_empty() {
                    "none".to_string()
                } else {
                    at.iter()
                        .map(|&d| format!("`{}`", model.domain(d).name))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                out.push(Diagnostic::new(
                    Code::SpreadUnplaced,
                    comp.span,
                    format!(
                        "`{}` is a member of role `{}`, which spreads over \"{level}\", but is in {found} of that level; it needs exactly one",
                        comp.name, role.name
                    ),
                ));
            }
        }
    }
    if role.needs > replicas.count {
        out.push(Diagnostic::new(
            Code::RoleUnderfilled,
            role.span,
            format!(
                "role `{}` needs {} of its {} replicas",
                role.name, role.needs, replicas.count
            ),
        ));
    } else {
        let units = model.quorum(r).units.len();
        if units < replicas.count as usize {
            let what = match &replicas.spread {
                Some(level) => format!("{units} domain(s) of level \"{level}\""),
                None => format!("{units} member(s)"),
            };
            out.push(Diagnostic::new(
                Code::RoleUnderfilled,
                role.span,
                format!(
                    "role `{}` keeps {} replicas but has {what} to hold them",
                    role.name, replicas.count
                ),
            ));
        }
    }
    out
}

/// `replication` copies between members, so it needs a failover role, a role with `replicas`
/// (docs/replicas.md), or a single member, and a single member has nothing to copy to.
/// `degradedBelow` counts what `needs` counts, members or copies: under `needs` the role would
/// be degraded while it still serves, and over the member or replica count it could never be
/// `up`.
fn degraded_below(role: &Role) -> Option<Diagnostic> {
    let clause = role.degraded_below?;
    if clause.members < role.needs {
        Some(Diagnostic::new(
            Code::DegradedBelowUnderNeeds,
            clause.span,
            format!(
                "role `{}` has degradedBelow {} under its needs {}; a role that serves is not degraded",
                role.name, clause.members, role.needs
            ),
        ))
    } else if let Some(replicas) = role.replicas.as_ref().filter(|r| clause.members > r.count) {
        Some(Diagnostic::new(
            Code::DegradedBelowUnreachable,
            clause.span,
            format!(
                "role `{}` has degradedBelow {} but {} replicas; it is never up",
                role.name, clause.members, replicas.count
            ),
        ))
    } else if role.replicas.is_none() && (clause.members as usize) > role.members.len() {
        Some(Diagnostic::new(
            Code::DegradedBelowUnreachable,
            clause.span,
            format!(
                "role `{}` has degradedBelow {} but {} member(s); it is never up",
                role.name,
                clause.members,
                role.members.len()
            ),
        ))
    } else {
        None
    }
}

/// Whether a role that needs two or more of its members serves without two of them. It is right for
/// workers, and may be stronger than reality for a store that keeps each piece of data on some of the
/// members: a ring of 3 copies that needs 2 serves without one member only, however many it has
/// (docs/replicas.md).
pub(crate) fn serves_without_two(needs: u32, members: usize) -> bool {
    needs >= 2 && members.saturating_sub(needs as usize) >= 2
}

/// A plain role that [`serves_without_two`] and does not say what its members hold. A role with
/// `switchover` moves load between its members, which says that they are workers.
fn quorum_unstated(role: &Role) -> Option<Diagnostic> {
    let plain = role.replicas.is_none() && !role.failover && !role.consensus && !role.shards;
    let says = role.interchangeable || role.switchover_hours.is_some();
    let members = role.members.len();
    if !plain || says || !serves_without_two(role.needs, members) {
        return None;
    }
    let vote = if role.needs as usize == members / 2 + 1 {
        "; if they vote and a majority decides, write `mode: \"consensus\", replication: \"sync\"`"
    } else {
        ""
    };
    Some(Diagnostic::new(
        Code::QuorumUnstated,
        role.span,
        format!(
            "role `{}` is up with any {} of its {} members: if each piece of its data is on some of them only, write `replicas`{vote}; if any of them can do the work, write `interchangeable: true`",
            role.name, role.needs, members
        ),
    ))
}

/// The backups of rings that do not say whether the data moves into them. A ring's `backsUp` is
/// written both for a flush, after which the backup has the only copy, and for a snapshot; the
/// loss of a backup reads as nothing lost until the text says which (docs/replicas.md).
fn flush_unstated(model: &Model) -> Vec<Diagnostic> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for role in model.roles.iter().filter(|r| r.replicas.is_some()) {
        for &b in &role.backups {
            let backup = model.component(b);
            if backup.flushes.is_none() && seen.insert(b) {
                out.push(Diagnostic::new(
                    Code::FlushUnstated,
                    backup.span,
                    format!(
                        "component `{}` backs up role `{}`, and nothing says whether the data moves there: if what is older is there only, as after a flush, write `flushes: true`; if it is a copy, write `flushes: false`",
                        backup.name, role.name
                    ),
                ));
            }
        }
    }
    out
}

fn replication(role: &Role) -> Option<Diagnostic> {
    let clause = role.replication.as_ref()?;
    let single = role.members.len() == 1;
    let problem = if role.replicas.is_some() {
        if clause.mode == Replication::Sync {
            return None;
        }
        "a role with `replicas` acknowledges a write on `needs` copies; only `replication sync` fits"
    } else if role.consensus {
        if clause.mode == Replication::Sync {
            return None;
        }
        "a consensus role commits a write on a majority; only `replication sync` fits"
    } else if !role.failover && !single {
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

/// A consensus role (docs/consensus.md) votes among its members: it holds data, counts
/// members rather than copies, and serves while a majority does, so `needs` is that majority.
fn consensus(role: &Role) -> Vec<Diagnostic> {
    if !role.consensus {
        return Vec::new();
    }
    let mut problems = Vec::new();
    if role.replication.is_none() {
        problems.push("a consensus role holds data; write `replication: \"sync\"`".to_string());
    }
    if role.replicas.is_some() {
        problems.push("a consensus role counts its members; `replicas` does not apply".to_string());
    }
    let majority = role.members.len() as u32 / 2 + 1;
    if role.needs != majority {
        problems.push(format!(
            "a consensus role of {} member(s) needs a majority, {majority}, not {}",
            role.members.len(),
            role.needs
        ));
    }
    problems
        .into_iter()
        .map(|p| {
            Diagnostic::new(
                Code::InvalidClause,
                role.span,
                format!("role `{}`: {p}", role.name),
            )
        })
        .collect()
}

/// A scenario is vacuous when none of its events can stop or degrade any service, whichever
/// basis is used: it is judged against the full structure, soft dependencies included.
fn vacuous_scenarios(model: &Model) -> Vec<Diagnostic> {
    let circuit = Circuit::build_unchecked(model, Basis::Estimate);
    // A scenario that only a flow depends on is not vacuous: `survives(Flow, ...)` reads it.
    let mut touched = HashSet::new();
    let roots = model
        .service_ids()
        .map(Node::Service)
        .chain(model.flow_ids().map(Node::Flow));
    for root in roots {
        for e in circuit.support(circuit.root(root), Mode::Full) {
            touched.insert(circuit.event_node(e));
        }
    }
    // What a component reached needs to start again matters too, though no gate reads it
    // while the component runs (docs/transitions.md).
    let mut grew = true;
    while grew {
        grew = false;
        for (i, comp) in model.components.iter().enumerate() {
            if !touched.contains(&Basic::Component(ComponentId(i as u32))) {
                continue;
            }
            for d in comp.requires.iter().filter(|d| d.hold == Hold::Start) {
                for e in circuit.support(circuit.root(d.target.node()), Mode::Full) {
                    grew |= touched.insert(circuit.event_node(e));
                }
            }
        }
    }
    model
        .scenarios
        .iter()
        .enumerate()
        .filter(|(i, sc)| {
            // One that a `can` alone names is judged by what that check reads (`permissions::during_warnings`).
            let id = ScenarioId(*i as u32);
            let in_can = model.can.iter().any(|c| c.during == Some(id));
            let elsewhere = model.assertions.iter().any(|a| a.scenario() == Some(id));
            (elsewhere || !in_can)
                && !stopped_events(model, sc)
                    .iter()
                    .any(|b| touched.contains(b))
        })
        .map(|(_, sc)| {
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

/// The nodes a node's stopping depends on: parents, placement, membership, `requires`, and for
/// a flow what its paths cross.
pub(crate) fn edges(model: &Model, n: Node) -> Vec<Node> {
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
                .chain(comp.requires.iter().map(|d| d.target.node()))
                .collect()
        }
        Node::Role(r) => {
            let role = model.role(r);
            role.members
                .iter()
                .map(|&c| Node::Component(c))
                .chain(role.requires.iter().map(|d| d.target.node()))
                .collect()
        }
        Node::Service(s) => model
            .service(s)
            .requires
            .iter()
            .map(|d| d.target.node())
            .collect(),
        Node::Scenario(_)
        | Node::Firewall(_)
        | Node::PermissionSet(_)
        | Node::Account(_)
        | Node::Policy(_)
        | Node::Guardrail(_)
        | Node::UnreadGuardrail(_) => Vec::new(),
        Node::Network(n) => {
            let net = model.network(n);
            net.placed
                .iter()
                .map(|&d| Node::Domain(d))
                .chain(net.part_of.map(Node::Network))
                .collect()
        }
        Node::Link(l) => model
            .link(l)
            .placed
            .iter()
            .map(|&d| Node::Domain(d))
            .collect(),
        Node::Flow(f) => model
            .flow(f)
            .paths
            .iter()
            .flat_map(|p| p.elements())
            .collect(),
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

/// `OrderNotRead` for a scenario with `after` that stops a member of a ring (`replicas`) or of a
/// consensus role: those read every event as happening at the start (docs/ordered-failures.md).
fn order_not_read(model: &Model) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for sc in model.scenarios.iter().filter(|sc| sc.timed()) {
        let down = |b: Basic| {
            if sc.fails.contains(&b) {
                crate::recovery::Time::Never
            } else {
                crate::recovery::Time::zero()
            }
        };
        let roles: Vec<&str> = model
            .roles
            .iter()
            .filter(|role| role.replicas.is_some() || role.consensus)
            .filter(|role| {
                role.members.iter().any(|&c| {
                    crate::recovery::recover_node(model, Node::Component(c), &down)
                        != crate::recovery::Time::zero()
                })
            })
            .map(|role| role.name.as_str())
            .collect();
        if !roles.is_empty() {
            out.push(Diagnostic::new(
                Code::OrderNotRead,
                sc.span,
                format!(
                    "scenario `{}` times its events with `after`, but {} read every event as happening at the start",
                    sc.name,
                    roles
                        .iter()
                        .map(|r| format!("`{r}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
    }
    out
}
