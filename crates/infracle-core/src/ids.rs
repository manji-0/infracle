macro_rules! id {
    ($($name:ident),*) => {$(
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub u32);
        impl $name {
            pub fn index(self) -> usize {
                self.0 as usize
            }
        }
    )*};
}

id!(
    DomainId,
    ComponentId,
    RoleId,
    ServiceId,
    ScenarioId,
    EventId,
    GateId,
    NetworkId,
    LinkId,
    FlowId,
    FirewallId,
    PermissionSetId,
    AccountId,
    PolicyId,
    GuardrailId,
    UnreadGuardrailId
);

/// A node that can be a basic failure event: a fault domain, a component, a link, a network
/// that carries a figure, or (under `--basis sla`) a role whose contract covers its members.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Basic {
    Domain(DomainId),
    Component(ComponentId),
    Role(RoleId),
    Network(NetworkId),
    Link(LinkId),
}
