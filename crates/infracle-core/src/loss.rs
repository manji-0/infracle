//! Data loss: how much written data a scenario takes with it (docs/rpo.md). A closed form over
//! the declared bounds `max_lag` and `backup_interval`, in exact hours.
//!
//! "Stopped" is the `estimate` structure of `recovery`: placement, `within`, membership and
//! hard `requires`. "Destroyed" follows placement and `within` only.

use crate::ids::*;
use crate::model::{Model, Node, Replication, Role};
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
}

/// The loss of one role, and the row that set it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleLoss {
    pub role: RoleId,
    pub loss: Loss,
    pub rule: Rule,
}

/// The loss of a service: its worst role, or none when no data role is reachable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceLoss {
    pub loss: Loss,
    pub cause: Option<RoleLoss>,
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
    deps.iter().filter(|d| !d.soft).map(|d| d.target).collect()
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

/// The loss of one role with `replication`, when `fails` stop and `destroyed` lose their data.
fn role_loss(
    model: &Model,
    r: RoleId,
    replication: &Replication,
    fails: &[Basic],
    destroyed: &HashSet<ComponentId>,
) -> RoleLoss {
    let role = model.role(r);
    let primary = primary_of(role);
    let stopped = recover_node(model, Node::Component(primary), &|b| {
        if fails.contains(&b) {
            Time::Never
        } else {
            Time::zero()
        }
    }) != Time::zero();
    let holders = data_members(role);
    let standby = holders
        .iter()
        .copied()
        .find(|&c| c != primary && !destroyed.contains(&c));
    let rule = if !stopped {
        Rule::PrimaryUp
    } else if let Some(standby) = standby {
        Rule::Promote {
            standby,
            replication: replication.clone(),
        }
    } else if !destroyed.contains(&primary) {
        Rule::WaitForPrimary
    } else {
        let newest = role
            .backups
            .iter()
            .copied()
            .filter(|c| !destroyed.contains(c))
            .filter_map(|c| {
                model
                    .component(c)
                    .backup_interval_hours
                    .clone()
                    .map(|h| (h, c))
            })
            .min();
        match newest {
            Some((_, backup)) => Rule::Restore { backup },
            None => Rule::Lost,
        }
    };
    let loss = match &rule {
        Rule::PrimaryUp | Rule::WaitForPrimary => Loss::Bounded(Ratio::zero()),
        Rule::Promote { replication, .. } => match replication {
            Replication::Async { max_lag } => Loss::Bounded(max_lag.clone()),
            _ => Loss::Bounded(Ratio::zero()),
        },
        Rule::Restore { backup } => Loss::Bounded(
            model
                .component(*backup)
                .backup_interval_hours
                .clone()
                .expect("a restore names a component with a backup interval"),
        ),
        Rule::Lost => Loss::Unbounded,
    };
    RoleLoss {
        role: r,
        loss,
        rule,
    }
}

/// What `service` loses when the events of `fails` stop and those of `destroys` lose their
/// data. The worst role wins; of equal ones the first declared.
pub fn service_loss(
    model: &Model,
    service: ServiceId,
    fails: &[Basic],
    destroys: &[Basic],
) -> ServiceLoss {
    let destroyed = destroyed_components(model, destroys);
    let mut worst: Option<RoleLoss> = None;
    for r in reachable_roles(model, service) {
        let Some(clause) = &model.role(r).replication else {
            continue;
        };
        let candidate = role_loss(model, r, &clause.mode, fails, &destroyed);
        if worst.as_ref().is_none_or(|w| candidate.loss > w.loss) {
            worst = Some(candidate);
        }
    }
    ServiceLoss {
        loss: worst
            .as_ref()
            .map_or(Loss::Bounded(Ratio::zero()), |w| w.loss.clone()),
        cause: worst,
    }
}
