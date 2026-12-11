//! Data loss: how much written data a scenario takes with it (docs/rpo.md). A closed form over
//! the declared bounds `maxLag` and `backupInterval`, in exact hours.
//!
//! "Stopped" is the `estimate` structure of `recovery`: placement, `within`, membership and
//! hard `requires`. "Destroyed" follows placement and `within` only.

use crate::ids::*;
use crate::model::{Corruption, Model, Node, Replication, Role, Scenario};
use crate::num::Ratio;
use crate::recovery::{recover_node, Time};
use num_traits::Zero;
use std::collections::{BTreeSet, HashSet};

/// How much data is lost. `Unbounded` is more than any time.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Loss {
    Bounded(Ratio),
    Unbounded,
}

/// The rows of the loss table in docs/rpo.md, first match first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rule {
    /// The primary did not stop.
    PrimaryUp,
    /// The primary stopped and a standby with data takes over.
    Promote {
        standby: ComponentId,
        replication: Replication,
    },
    /// The primary stopped and holds the only copy; its repair is awaited.
    WaitForPrimary,
    /// Every copy is gone and a backup remains. The newest backup is at most this old.
    Restore { backup: ComponentId },
    /// Every copy and every backup is gone.
    Lost,
    /// The role is corrupted and a backup that outlives detection remains. Restoring it loses
    /// everything written since the backup, at most its interval plus `detection`.
    Rollback {
        backup: ComponentId,
        detection: Ratio,
    },
    /// The role is corrupted and no backup outlives detection.
    NoUsableBackup,
    /// A role with `replicas` lost data on `lost` units, fewer than the `needs` copies a write
    /// is acknowledged on: every write keeps a copy (docs/replicas.md).
    QuorumKept { lost: usize },
    /// A role with `replicas` lost data on `lost` units, at least `needs`: some write had all its
    /// acknowledged copies there. A backup keeps what is older than its interval; `None` when
    /// none remains.
    QuorumLost {
        lost: usize,
        backup: Option<ComponentId>,
    },
    /// A consensus role whose members that kept their data are still a majority, `kept` of
    /// them: every committed write is on one of them (docs/consensus.md).
    MajorityKept { kept: usize },
    /// A consensus role whose members that kept their data are fewer than a majority: the
    /// quorum is gone for good, and every member is restored from one backup, which keeps
    /// what is older than its interval; `None` when none remains.
    MajorityLost {
        kept: usize,
        backup: Option<ComponentId>,
    },
}

/// The loss of one role, and the row that set it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleLoss {
    pub role: RoleId,
    pub loss: Loss,
    pub rule: Rule,
}

/// The loss of a service: its worst role whose loss is known, or none when no such role is
/// reachable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceLoss {
    pub loss: Loss,
    pub cause: Option<RoleLoss>,
    /// The roles that fail over to an `async` standby with no `maxLag`, each with that standby:
    /// what they lose is not known, so the loss is at least `loss` (docs/rpo.md).
    pub lag_unknown: Vec<(RoleId, ComponentId)>,
}

/// Whether `d` is named by the scenario or is within a domain that is.
fn domain_destroyed(model: &Model, d: DomainId, named: &[Basic]) -> bool {
    named.contains(&Basic::Domain(d))
        || model
            .domain(d)
            .parents
            .iter()
            .any(|&p| domain_destroyed(model, p, named))
}

/// The components whose stored data a scenario destroys: those it names, and those placed in a
/// domain it names, or in a domain within one.
pub fn destroyed_components(model: &Model, destroys: &[Basic]) -> HashSet<ComponentId> {
    (0..model.components.len() as u32)
        .map(ComponentId)
        .filter(|&id| {
            destroys.contains(&Basic::Component(id))
                || model
                    .component(id)
                    .placed
                    .iter()
                    .any(|&d| domain_destroyed(model, d, destroys))
        })
        .collect()
}

/// The roles `service` reaches through hard dependencies: its own, those of the roles it
/// reaches, and those of their members. A soft dependency is outside the service's promise.
fn reachable_roles(model: &Model, service: ServiceId) -> BTreeSet<RoleId> {
    let mut seen = BTreeSet::new();
    let mut todo: Vec<RoleId> = hard(&model.service(service).requires);
    while let Some(r) = todo.pop() {
        if !seen.insert(r) {
            continue;
        }
        let role = model.role(r);
        todo.extend(hard(&role.requires));
        for &c in &role.members {
            todo.extend(hard(&model.component(c).requires));
        }
    }
    seen
}

fn hard(deps: &[crate::model::Dep]) -> Vec<RoleId> {
    deps.iter()
        .filter(|d| !d.soft())
        .filter_map(|d| d.target.role())
        .collect()
}

/// The member that takes writes: the primary of a failover role, or the only member.
pub fn primary_of(role: &Role) -> ComponentId {
    role.primaries
        .first()
        .or(role.members.first())
        .copied()
        .expect("a checked role has a member")
}

/// The members that hold the role's data: all of them, unless the role does not replicate.
pub fn data_members(role: &Role) -> Vec<ComponentId> {
    match role.replication.as_ref().map(|c| &c.mode) {
        Some(Replication::None) => vec![primary_of(role)],
        _ => role.members.clone(),
    }
}

/// Whether consensus role `r` lost its quorum's data: fewer members than `needs`, a
/// majority, kept theirs, so the members that are left cannot elect a leader and a restore of
/// every member from a backup is the way back (docs/consensus.md). `meetsRpo` and `meetsRto`
/// both read this one test.
pub fn majority_lost(model: &Model, r: RoleId, destroyed: &HashSet<ComponentId>) -> bool {
    let role = model.role(r);
    role.consensus && kept_members(role, destroyed) < role.needs as usize
}

/// How many members of `role` kept their data.
fn kept_members(role: &Role, destroyed: &HashSet<ComponentId>) -> usize {
    role.members
        .iter()
        .filter(|c| !destroyed.contains(c))
        .count()
}

/// How many units of role `r` (`Model::quorum`) hold a member whose data is destroyed.
pub fn lost_units(model: &Model, r: RoleId, destroyed: &HashSet<ComponentId>) -> usize {
    model
        .quorum(r)
        .units
        .iter()
        .filter(|unit| unit.iter().any(|c| destroyed.contains(c)))
        .count()
}

/// The events that are stopped at time 0 in `scenario`, for the checks that read a stopped
/// set (`survives`, `VacuousScenario`): its `fails`, and every member of each corrupted role.
/// They stop when corruption is noticed and wait for the restore, as `meetsRto` has them do;
/// a `replication none` standby holds no data to serve instead (docs/corruption.md).
pub fn stopped_events(model: &Model, scenario: &Scenario) -> Vec<Basic> {
    let mut stopped = scenario.fails.clone();
    for &r in &scenario.corrupts {
        for &c in &model.role(r).members {
            if !stopped.contains(&Basic::Component(c)) {
                stopped.push(Basic::Component(c));
            }
        }
    }
    stopped
}

/// The backups of `role` a restore may use: those whose data the scenario did not destroy and,
/// when the role is corrupted (`detection` is its scenario's `maxDetection`), those kept at
/// least `backupInterval + detection` (docs/corruption.md). Both the loss and the recovery
/// time of a scenario judge a backup by this one rule.
pub fn usable_backups<'a>(
    model: &'a Model,
    role: RoleId,
    destroyed: &'a HashSet<ComponentId>,
    detection: Option<&'a Ratio>,
) -> impl Iterator<Item = ComponentId> + 'a {
    model
        .role(role)
        .backups
        .iter()
        .copied()
        .filter(move |c| !destroyed.contains(c))
        .filter(move |&c| {
            detection.is_none_or(|d| {
                let backup = model.component(c);
                matches!(
                    (&backup.retention_hours, &backup.backup_interval_hours),
                    (Some(retention), Some(interval)) if *retention >= interval + d
                )
            })
        })
}

/// The usable backup with the shortest interval, and that interval. Of equal ones the first
/// declared.
fn newest_backup(
    model: &Model,
    role: RoleId,
    destroyed: &HashSet<ComponentId>,
    detection: Option<&Ratio>,
) -> Option<(Ratio, ComponentId)> {
    usable_backups(model, role, destroyed, detection)
        .filter_map(|c| {
            model
                .component(c)
                .backup_interval_hours
                .clone()
                .map(|h| (h, c))
        })
        .min()
}

/// The row of the loss tables that sets the loss of one role with `replication`, when `fails`
/// stop and `destroyed` lose their data. A corrupted role is judged by its backups alone:
/// corruption reaches every copy.
fn role_rule(
    model: &Model,
    r: RoleId,
    replication: &Replication,
    fails: &[Basic],
    destroyed: &HashSet<ComponentId>,
    corruption: Option<Corruption>,
) -> Rule {
    if let Some(detection) = corruption.and_then(|c| c.detection_of(r)) {
        return match newest_backup(model, r, destroyed, Some(detection)) {
            Some((_, backup)) => Rule::Rollback {
                backup,
                detection: detection.clone(),
            },
            None => Rule::NoUsableBackup,
        };
    }
    let role = model.role(r);
    if role.consensus {
        let kept = kept_members(role, destroyed);
        return if majority_lost(model, r, destroyed) {
            Rule::MajorityLost {
                kept,
                backup: newest_backup(model, r, destroyed, None).map(|(_, b)| b),
            }
        } else {
            Rule::MajorityKept { kept }
        };
    }
    // A ring has no primary: it loses a write when every copy acknowledged went.
    if role.replicas.is_some() {
        let lost = lost_units(model, r, destroyed);
        return if lost < role.needs as usize {
            Rule::QuorumKept { lost }
        } else {
            Rule::QuorumLost {
                lost,
                backup: newest_backup(model, r, destroyed, None).map(|(_, b)| b),
            }
        };
    }
    let primary = primary_of(role);
    let stopped = recover_node(model, Node::Component(primary), &|b| {
        if fails.contains(&b) {
            Time::Never
        } else {
            Time::zero()
        }
    }) != Time::zero();
    let standby = data_members(role)
        .into_iter()
        .find(|&c| c != primary && !destroyed.contains(&c));
    if !stopped {
        Rule::PrimaryUp
    } else if let Some(standby) = standby {
        Rule::Promote {
            standby,
            replication: replication.clone(),
        }
    } else if !destroyed.contains(&primary) {
        Rule::WaitForPrimary
    } else {
        match newest_backup(model, r, destroyed, None) {
            Some((_, backup)) => Rule::Restore { backup },
            None => Rule::Lost,
        }
    }
}

impl Rule {
    /// The loss the row gives, or `None` for a failover to an `async` standby whose role states
    /// no `maxLag`.
    fn loss(&self, model: &Model) -> Option<Loss> {
        let interval = |backup: &ComponentId| {
            model
                .component(*backup)
                .backup_interval_hours
                .clone()
                .expect("a restore names a component with a backup interval")
        };
        Some(match self {
            Rule::PrimaryUp
            | Rule::WaitForPrimary
            | Rule::QuorumKept { .. }
            | Rule::MajorityKept { .. } => Loss::Bounded(Ratio::zero()),
            Rule::MajorityLost {
                backup: Some(backup),
                ..
            } => Loss::Bounded(interval(backup)),
            Rule::MajorityLost { backup: None, .. } => Loss::Unbounded,
            Rule::QuorumLost {
                backup: Some(backup),
                ..
            } => Loss::Bounded(interval(backup)),
            Rule::QuorumLost { backup: None, .. } => Loss::Unbounded,
            Rule::Promote { replication, .. } => match replication {
                Replication::Async { max_lag } => Loss::Bounded(max_lag.clone()?),
                _ => Loss::Bounded(Ratio::zero()),
            },
            Rule::Restore { backup } => Loss::Bounded(interval(backup)),
            Rule::Rollback { backup, detection } => Loss::Bounded(interval(backup) + detection),
            Rule::Lost | Rule::NoUsableBackup => Loss::Unbounded,
        })
    }
}

/// What `service` loses when the events of `fails` stop, those of `destroys` lose their data
/// and `corruption` corrupts its roles. The worst role wins; of equal ones the first declared.
pub fn service_loss(
    model: &Model,
    service: ServiceId,
    fails: &[Basic],
    destroys: &[Basic],
    corruption: Option<Corruption>,
) -> ServiceLoss {
    let destroyed = destroyed_components(model, destroys);
    let mut worst: Option<RoleLoss> = None;
    let mut lag_unknown = Vec::new();
    for r in reachable_roles(model, service) {
        let Some(clause) = &model.role(r).replication else {
            continue;
        };
        let rule = role_rule(model, r, &clause.mode, fails, &destroyed, corruption);
        let Some(loss) = rule.loss(model) else {
            if let Rule::Promote { standby, .. } = rule {
                lag_unknown.push((r, standby));
            }
            continue;
        };
        let candidate = RoleLoss {
            role: r,
            loss,
            rule,
        };
        if worst.as_ref().is_none_or(|w| candidate.loss > w.loss) {
            worst = Some(candidate);
        }
    }
    ServiceLoss {
        loss: worst
            .as_ref()
            .map_or(Loss::Bounded(Ratio::zero()), |w| w.loss.clone()),
        cause: worst,
        lag_unknown,
    }
}
