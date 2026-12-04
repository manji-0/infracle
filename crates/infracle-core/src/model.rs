use crate::ids::*;
use crate::num::Ratio;
use infracle_syntax::{SourceMap, Span};
use std::collections::HashMap;

/// A declared name of any kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Node {
    Domain(DomainId),
    Component(ComponentId),
    Role(RoleId),
    Service(ServiceId),
    Scenario(ScenarioId),
}

/// What a `requires` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    Role(RoleId),
}

impl Target {
    /// The node whose stopping stops the one that requires it.
    pub fn node(self) -> Node {
        match self {
            Target::Role(r) => Node::Role(r),
        }
    }

    /// The role, for the checks that follow roles only.
    pub fn role(self) -> Option<RoleId> {
        match self {
            Target::Role(r) => Some(r),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Dep {
    pub target: Target,
    pub soft: bool,
    pub span: Span,
}

/// Where a figure for a basic event comes from.
#[derive(Clone, Debug, Default)]
pub struct Figures {
    pub sla: Option<Ratio>,
    pub estimate: Option<Ratio>,
    pub mtbf_hours: Option<Ratio>,
    pub mttr_hours: Option<Ratio>,
    /// An upper bound on the time from failing to being up again. Only the operator who
    /// controls the repair can state one; `recovery` reads it.
    pub max_repair_hours: Option<Ratio>,
}

#[derive(Clone, Debug)]
pub struct Domain {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub level: Option<String>,
    pub figures: Figures,
    pub parents: Vec<DomainId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Global,
    External,
}

#[derive(Clone, Debug)]
pub struct Component {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub ty: Option<String>,
    pub scope: Option<Scope>,
    pub figures: Figures,
    pub placed: Vec<DomainId>,
    pub requires: Vec<Dep>,
    /// The longest time between two backups, when the component stores backups of a role.
    pub backup_interval_hours: Option<Ratio>,
    /// The longest time to restore a role's data from this component once it is up
    /// (`maxRestore`, docs/rto.md).
    pub max_restore_hours: Option<Ratio>,
    /// How long a backup this component stores is kept at least (`retention`,
    /// docs/corruption.md).
    pub retention_hours: Option<Ratio>,
}

/// How the members of a role copy writes to each other (docs/rpo.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Replication {
    /// A write reaches a standby before it is acknowledged.
    Sync,
    /// A standby may lag the primary by up to `maxLag`.
    Async { max_lag: Ratio },
    /// The members do not copy each other.
    None,
}

/// A `replication` clause with where it was written.
#[derive(Clone, Debug)]
pub struct ReplicationClause {
    pub mode: Replication,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct Role {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub needs: u32,
    pub failover: bool,
    pub switchover_hours: Option<Ratio>,
    pub sla: Option<Ratio>,
    /// A promotion revokes the old primary, even one the monitor cannot see.
    pub fencing: bool,
    pub members: Vec<ComponentId>,
    pub primaries: Vec<ComponentId>,
    pub requires: Vec<Dep>,
    /// Set for a role that holds data.
    pub replication: Option<ReplicationClause>,
    /// The components that store backups of the role's data (`backsUp`).
    pub backups: Vec<ComponentId>,
}

#[derive(Clone, Debug)]
pub struct Service {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub slo: Option<Ratio>,
    pub window_hours: Option<Ratio>,
    /// The recovery time objective `meetsRto` checks against.
    pub rto_hours: Option<Ratio>,
    /// The data loss objective `meetsRpo` checks against.
    pub rpo_hours: Option<Ratio>,
    /// The most outages per year the service may have (`maxOutages`, docs/outage.md).
    pub max_outages: Option<Ratio>,
    pub requires: Vec<Dep>,
}

#[derive(Clone, Debug)]
pub struct Scenario {
    pub name: String,
    pub label: String,
    pub span: Span,
    /// Everything that stops, destroyed things included.
    pub fails: Vec<Basic>,
    /// The part of `fails` whose stored data is lost too (`destroys`).
    pub destroys: Vec<Basic>,
    /// The roles whose data is logically corrupted (`corrupts`, docs/corruption.md).
    pub corrupts: Vec<RoleId>,
    /// The longest time between the corruption and noticing it (`maxDetection`).
    pub max_detection: Option<Ratio>,
}

impl Scenario {
    /// The scenario's corruption, when it corrupts a role. A checked model gives every such
    /// scenario a `maxDetection`.
    pub fn corruption(&self) -> Option<Corruption<'_>> {
        if self.corrupts.is_empty() {
            return None;
        }
        Some(Corruption {
            roles: &self.corrupts,
            max_detection: self
                .max_detection
                .as_ref()
                .expect("a checked scenario that corrupts has a max_detection"),
        })
    }
}

/// What a scenario corrupts and how long it takes to notice (docs/corruption.md).
#[derive(Clone, Copy, Debug)]
pub struct Corruption<'a> {
    pub roles: &'a [RoleId],
    pub max_detection: &'a Ratio,
}

impl<'a> Corruption<'a> {
    /// The detection time that applies to `role`, when the scenario corrupts it.
    pub fn detection_of(&self, role: RoleId) -> Option<&'a Ratio> {
        self.roles.contains(&role).then_some(self.max_detection)
    }
}

#[derive(Clone, Debug)]
pub enum Assertion {
    Survives {
        service: ServiceId,
        scenario: ScenarioId,
        span: Span,
    },
    Tolerates {
        service: ServiceId,
        n: u32,
        over: Option<String>,
        span: Span,
    },
    MeetsRto {
        service: ServiceId,
        scenario: ScenarioId,
        span: Span,
    },
    MeetsRpo {
        service: ServiceId,
        scenario: ScenarioId,
        span: Span,
    },
}

/// A condition over node states, the argument of `always`.
#[derive(Clone, Debug)]
pub enum Cond {
    Up(Node),
    Down(Node),
    Not(Box<Cond>),
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
}

#[derive(Clone, Debug)]
pub enum Form {
    /// At most one up member of the role believes it is the active one.
    SingleActive(RoleId),
    /// The condition holds in every reachable state.
    Always(Cond),
    /// Whenever the node is down it comes up again.
    Recovers(Node),
}

/// Which failure events a property lets happen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Over {
    /// Only the fault domains with this `level`.
    Level(String),
    /// Only the loss of sight of a failover member, `Isolate:m`.
    Partition,
}

#[derive(Clone, Debug)]
pub struct Property {
    pub name: String,
    pub label: String,
    pub span: Span,
    /// The form with its chain as written, for display.
    pub form_span: Span,
    pub form: Form,
    pub faults: Option<u32>,
    pub over: Option<Over>,
}

#[derive(Default)]
pub struct Model {
    pub sources: SourceMap,
    pub domains: Vec<Domain>,
    pub components: Vec<Component>,
    pub roles: Vec<Role>,
    pub services: Vec<Service>,
    pub scenarios: Vec<Scenario>,
    pub assertions: Vec<Assertion>,
    pub properties: Vec<Property>,
    pub(crate) names: HashMap<String, Node>,
}

impl Model {
    pub fn lookup(&self, name: &str) -> Option<Node> {
        self.names.get(name).copied()
    }

    pub fn domain(&self, id: DomainId) -> &Domain {
        &self.domains[id.index()]
    }
    pub fn component(&self, id: ComponentId) -> &Component {
        &self.components[id.index()]
    }
    pub fn role(&self, id: RoleId) -> &Role {
        &self.roles[id.index()]
    }
    pub fn service(&self, id: ServiceId) -> &Service {
        &self.services[id.index()]
    }
    pub fn scenario(&self, id: ScenarioId) -> &Scenario {
        &self.scenarios[id.index()]
    }

    pub fn service_ids(&self) -> impl Iterator<Item = ServiceId> {
        (0..self.services.len() as u32).map(ServiceId)
    }

    /// Every node that takes part in the structure function (everything but scenarios),
    /// services first.
    pub fn nodes(&self) -> impl Iterator<Item = Node> {
        let n = |len: usize| 0..len as u32;
        n(self.services.len())
            .map(|i| Node::Service(ServiceId(i)))
            .chain(n(self.roles.len()).map(|i| Node::Role(RoleId(i))))
            .chain(n(self.components.len()).map(|i| Node::Component(ComponentId(i))))
            .chain(n(self.domains.len()).map(|i| Node::Domain(DomainId(i))))
    }

    pub fn node_name(&self, n: Node) -> &str {
        match n {
            Node::Domain(d) => &self.domain(d).name,
            Node::Component(c) => &self.component(c).name,
            Node::Role(r) => &self.role(r).name,
            Node::Service(s) => &self.service(s).name,
            Node::Scenario(s) => &self.scenario(s).name,
        }
    }

    pub fn node_span(&self, n: Node) -> Span {
        match n {
            Node::Domain(d) => self.domain(d).span,
            Node::Component(c) => self.component(c).span,
            Node::Role(r) => self.role(r).span,
            Node::Service(s) => self.service(s).span,
            Node::Scenario(s) => self.scenario(s).span,
        }
    }

    pub fn basic_name(&self, b: Basic) -> &str {
        match b {
            Basic::Domain(d) => &self.domain(d).name,
            Basic::Component(c) => &self.component(c).name,
            Basic::Role(r) => &self.role(r).name,
        }
    }

    pub fn basic_span(&self, b: Basic) -> Span {
        match b {
            Basic::Domain(d) => self.domain(d).span,
            Basic::Component(c) => self.component(c).span,
            Basic::Role(r) => self.role(r).span,
        }
    }

    pub fn basic_figures(&self, b: Basic) -> Figures {
        match b {
            Basic::Domain(d) => self.domain(d).figures.clone(),
            Basic::Component(c) => self.component(c).figures.clone(),
            Basic::Role(r) => Figures {
                sla: self.role(r).sla.clone(),
                ..Figures::default()
            },
        }
    }
}
