//! Data loss: how much written data a scenario takes with it (docs/rpo.md). A closed form over
//! the declared bounds `maxLag` and `backupInterval`, in exact hours.
//!
//! "Stopped" is the `estimate` structure of `recovery`: placement, `within`, membership and
//! hard `requires`. "Destroyed" follows placement and `within` only.

use crate::ids::*;
use crate::model::{Corruption, Model, Node, Replication, Role, Scenario, Target};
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
    /// The primary stopped and a standby with data takes over. `stale` is how long before the
    /// primary stopped the standby did: it missed the writes since (docs/ordered-failures.md).
    Promote {
        standby: ComponentId,
        replication: Replication,
        stale: Ratio,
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
    /// A role with `replicas` lost data on `lost` units, fewer than the `acks` copies a write
    /// is acknowledged on: every write keeps a copy (docs/replicas.md).
    QuorumKept { lost: usize },
    /// A role with `replicas` lost data on `lost` units, at least `acks`: some write had all its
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
    /// The data of `flushed` is gone, a backup the role's data moves into (`flushes`): what had
    /// moved is on no member, and in no copy of the members taken after it moved
    /// (docs/replicas.md).
    FlushedLost { flushed: ComponentId },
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
    let mut parts = HashSet::new();
    let mut todo: Vec<Target> = hard(&model.service(service).requires);
    while let Some(t) = todo.pop() {
        let r = match t {
            Target::Role(r) => r,
            // A component is one only at the end of a flow, and then it fulfils no role.
            Target::Component(c) => {
                if parts.insert(c) {
                    todo.extend(hard(&model.component(c).requires));
                }
                continue;
            }
            Target::Flow(_) => continue,
        };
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

fn hard(deps: &[crate::model::Dep]) -> Vec<Target> {
    deps.iter()
        .filter(|d| !d.soft())
        .map(|d| d.target)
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

/// When each event of a scenario is down: from `at(b)` until `at(b)` plus its `maxRepair`, or for
/// ever without one (docs/ordered-failures.md).
struct Timeline<'a> {
    model: &'a Model,
    fails: &'a [Basic],
    at: &'a dyn Fn(Basic) -> Ratio,
}

impl Timeline<'_> {
    fn down(&self, b: Basic, t: &Ratio) -> bool {
        let start = (self.at)(b);
        self.fails.contains(&b)
            && start <= *t
            && self
                .model
                .basic_figures(b)
                .max_repair_hours
                .is_none_or(|r| start + r > *t)
    }

    /// Whether `node` is stopped at `t` by the events down then.
    fn stopped(&self, node: Node, t: &Ratio) -> bool {
        recover_node(self.model, node, &|b| {
            if self.down(b, t) {
                Time::Never
            } else {
                Time::zero()
            }
        }) != Time::zero()
    }

    /// The times at which some event starts or ends, in order.
    fn breaks(&self) -> Vec<Ratio> {
        let mut out: Vec<Ratio> = Vec::new();
        for &b in self.fails {
            let start = (self.at)(b);
            if let Some(r) = self.model.basic_figures(b).max_repair_hours {
                out.push(&start + r);
            }
            out.push(start);
        }
        out.sort();
        out.dedup();
        out
    }

    /// The first time `node` is stopped, `None` when it never is.
    fn first_stop(&self, node: Node) -> Option<Ratio> {
        self.breaks().into_iter().find(|t| self.stopped(node, t))
    }

    /// How long `node` has been stopped at `t`: 0 when it is up then, else back to the start of
    /// that stop. The state changes only at the breaks, so they are the candidates.
    fn stopped_for(&self, node: Node, t: &Ratio) -> Ratio {
        if !self.stopped(node, t) {
            return Ratio::zero();
        }
        let mut since = t.clone();
        for b in self.breaks().into_iter().rev().filter(|b| b < t) {
            if !self.stopped(node, &b) {
                break;
            }
            since = b;
        }
        t - since
    }
}

/// The row of the loss tables that sets the loss of one role with `replication`, when `fails`
/// stop and `destroyed` lose their data. A corrupted role is judged by its backups alone:
/// corruption reaches every copy.
fn role_rule(
    model: &Model,
    r: RoleId,
    replication: &Replication,
    timeline: &Timeline,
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
    if let Some(replicas) = &role.replicas {
        let lost = lost_units(model, r, destroyed);
        return if lost < replicas.acks as usize {
            Rule::QuorumKept { lost }
        } else {
            Rule::QuorumLost {
                lost,
                backup: newest_backup(model, r, destroyed, None).map(|(_, b)| b),
            }
        };
    }
    let primary = primary_of(role);
    let Some(stop) = timeline.first_stop(Node::Component(primary)) else {
        return Rule::PrimaryUp;
    };
    // The standby that missed the least since it stopped: writes go on without a standby
    // unless the role blocks them. Of equal ones the first.
    let standby = data_members(role)
        .into_iter()
        .filter(|&c| c != primary && !destroyed.contains(&c))
        .map(|c| {
            let stale = if role.blocks_without_standby {
                Ratio::zero()
            } else {
                timeline.stopped_for(Node::Component(c), &stop)
            };
            (stale, c)
        })
        .reduce(|best, next| if next.0 < best.0 { next } else { best });
    if let Some((stale, standby)) = standby {
        Rule::Promote {
            standby,
            replication: replication.clone(),
            stale,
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

/// What role `r` loses with a backup its data moves into, beside what its members lose: the
/// members no longer have what moved. `None` when every such backup kept its data.
fn flush_rule(model: &Model, r: RoleId, destroyed: &HashSet<ComponentId>) -> Option<Rule> {
    let flushed = model
        .role(r)
        .backups
        .iter()
        .copied()
        .find(|b| destroyed.contains(b) && model.component(*b).flushes == Some(true))?;
    Some(Rule::FlushedLost { flushed })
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
            Rule::QuorumLost { backup: None, .. } | Rule::FlushedLost { .. } => Loss::Unbounded,
            Rule::Promote {
                replication, stale, ..
            } => match replication {
                Replication::Async { max_lag } => Loss::Bounded(stale + max_lag.clone()?),
                _ => Loss::Bounded(stale.clone()),
            },
            Rule::Restore { backup } => Loss::Bounded(interval(backup)),
            Rule::Rollback { backup, detection } => Loss::Bounded(interval(backup) + detection),
            Rule::Lost | Rule::NoUsableBackup => Loss::Unbounded,
        })
    }
}

/// What role `r` loses in `scenario`, as far as it is known, and whether a failover with no
/// `maxLag` may add to it. `None` for a role without `replication`.
pub(crate) fn role_outcome(model: &Model, r: RoleId, scenario: &Scenario) -> (Option<Loss>, bool) {
    let Some(clause) = &model.role(r).replication else {
        return (None, false);
    };
    let at = |b: Basic| scenario.time_of(b);
    let timeline = Timeline {
        model,
        fails: &scenario.fails,
        at: &at,
    };
    let destroyed = destroyed_components(model, &scenario.destroys);
    let corruption = scenario.corruption();
    let members = role_rule(model, r, &clause.mode, &timeline, &destroyed, corruption);
    let rules = [Some(members), flush_rule(model, r, &destroyed)];
    let losses: Vec<Option<Loss>> = rules.iter().flatten().map(|x| x.loss(model)).collect();
    let unknown = losses.iter().any(Option::is_none);
    (losses.into_iter().flatten().max(), unknown)
}

/// What `service` loses when the events of `fails` stop, each `at(b)` hours after the start,
/// those of `destroys` lose their data and `corruption` corrupts its roles. The worst role wins;
/// of equal ones the first declared.
pub fn service_loss(
    model: &Model,
    service: ServiceId,
    fails: &[Basic],
    at: &dyn Fn(Basic) -> Ratio,
    destroys: &[Basic],
    corruption: Option<Corruption>,
) -> ServiceLoss {
    let timeline = Timeline { model, fails, at };
    let destroyed = destroyed_components(model, destroys);
    let mut worst: Option<RoleLoss> = None;
    let mut lag_unknown = Vec::new();
    for r in reachable_roles(model, service) {
        let Some(clause) = &model.role(r).replication else {
            continue;
        };
        let members = role_rule(model, r, &clause.mode, &timeline, &destroyed, corruption);
        for rule in [Some(members), flush_rule(model, r, &destroyed)]
            .into_iter()
            .flatten()
        {
            let Some(loss) = rule.loss(model) else {
                if let Rule::Promote { standby, .. } = rule {
                    lag_unknown.push((r, standby));
                }
                continue;
            };
            if worst.as_ref().is_none_or(|w| loss > w.loss) {
                worst = Some(RoleLoss {
                    role: r,
                    loss,
                    rule,
                });
            }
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
