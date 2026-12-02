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

/// Something that can `requires` a role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Requirer {
    Component(ComponentId),
    Role(RoleId),
    Service(ServiceId),
}

#[derive(Clone, Debug)]
pub struct Dep {
    pub target: RoleId,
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
}

#[derive(Clone, Debug)]
pub struct Role {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub needs: u32,
    pub failover: bool,
    pub rto_hours: Option<Ratio>,
    pub sla: Option<Ratio>,
    pub members: Vec<ComponentId>,
    pub primaries: Vec<ComponentId>,
    pub requires: Vec<Dep>,
}

#[derive(Clone, Debug)]
pub struct Service {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub slo: Option<Ratio>,
    pub window_hours: Option<Ratio>,
    pub requires: Vec<Dep>,
}

#[derive(Clone, Debug)]
pub struct Scenario {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub fails: Vec<Basic>,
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

    pub fn requires_of(&self, r: Requirer) -> &[Dep] {
        match r {
            Requirer::Component(c) => &self.component(c).requires,
            Requirer::Role(r) => &self.role(r).requires,
            Requirer::Service(s) => &self.service(s).requires,
        }
    }
}
