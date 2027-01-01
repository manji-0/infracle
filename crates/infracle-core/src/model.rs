use crate::ids::*;
use crate::num::Ratio;
use infracle_syntax::{SourceMap, Span};
use std::collections::{BTreeSet, HashMap, HashSet};

/// A declared name of any kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Node {
    Domain(DomainId),
    Component(ComponentId),
    Role(RoleId),
    Service(ServiceId),
    Scenario(ScenarioId),
    Network(NetworkId),
    Link(LinkId),
    Flow(FlowId),
    /// A firewall: a rule, never a basic event, and not part of the structure function.
    Firewall(FirewallId),
    /// A permission set (docs/permissions.md): never a basic event either.
    PermissionSet(PermissionSetId),
    /// A unit of IAM scope (docs/grant-scope.md): an AWS account, OU or organization, a GCP
    /// project, folder or organization.
    Account(AccountId),
    /// A document attached to one permission set, that holds a deny (docs/grant-scope.md).
    Policy(PolicyId),
    /// A deny, with an optional ceiling, that binds sets from outside them (docs/grant-scope.md).
    Guardrail(GuardrailId),
    /// What stands for guardrails that no state shows ([`Model::unread_guardrails`]).
    UnreadGuardrail(UnreadGuardrailId),
}

impl Node {
    /// The built-in kind a declaration of this node is of.
    pub fn root(self) -> crate::types::Root {
        use crate::types::Root;
        match self {
            Node::Domain(_) => Root::Domain,
            Node::Component(_) => Root::Component,
            Node::Role(_) => Root::Role,
            Node::Service(_) => Root::Service,
            Node::Scenario(_) => Root::Scenario,
            Node::Network(_) => Root::Network,
            Node::Link(_) => Root::Link,
            Node::Flow(_) => Root::Flow,
            Node::Firewall(_) => Root::Firewall,
            Node::PermissionSet(_) => Root::PermissionSet,
            Node::Account(_) => Root::Account,
            Node::Policy(_) => Root::Policy,
            Node::Guardrail(_) | Node::UnreadGuardrail(_) => Root::Guardrail,
        }
    }
}

/// What a `requires` names, a role or a flow, or the component at an end of a flow it names
/// (docs/network.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    Role(RoleId),
    Flow(FlowId),
    /// Only as an end of a flow: no `requires` names a component.
    Component(ComponentId),
}

impl Target {
    /// The node whose stopping stops the one that requires it.
    pub fn node(self) -> Node {
        match self {
            Target::Role(r) => Node::Role(r),
            Target::Flow(f) => Node::Flow(f),
            Target::Component(c) => Node::Component(c),
        }
    }

    /// The role, for the checks that follow roles only.
    pub fn role(self) -> Option<RoleId> {
        match self {
            Target::Role(r) => Some(r),
            Target::Flow(_) | Target::Component(_) => None,
        }
    }
}

/// How a dependency's outage reaches the node that requires it (docs/delayed.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hold {
    /// Down while the target is down.
    Hard,
    /// Degraded while the target is down, never down for it: `soft(X)`.
    Soft,
    /// Degraded while the target is down, and down once it has been down longer than this
    /// many hours: `soft(X, 1h)`.
    SoftFor(Ratio),
    /// Needed only for a transition, never while the dependant runs: `start(X)`. A component
    /// cannot come back from its own failure while `X` is down; a role's spares cannot take
    /// over (docs/transitions.md).
    Start,
}

#[derive(Clone, Debug)]
pub struct Dep {
    pub target: Target,
    pub hold: Hold,
    pub span: Span,
    /// The flow that `target` is an end of, for a dependency that nobody wrote: the dependant
    /// requires the flow (docs/network.md).
    pub end_of: Option<FlowId>,
}

impl Dep {
    /// Whether the dependency can never stop its dependant while it runs: `soft(X)` with no
    /// grace, or `start(X)`. Neither carries the target's data into the dependant.
    pub fn soft(&self) -> bool {
        matches!(self.hold, Hold::Soft | Hold::Start)
    }
}

/// The Terraform resource a declaration writes (`terraform`, docs/terraform.md), by the address
/// as written, with where the string is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerraformRef {
    pub address: String,
    pub span: Span,
    /// The names of the declaration's type and of the types it extends, nearest first
    /// (`aws.TransitGatewayMultiAz`, `Component`). `drift` asks whether a type is among them.
    pub types: Vec<String>,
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

/// `in: oneOf(...)`: the component is in exactly one place, and the model does not say which
/// (docs/unknown-placement.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneOf {
    /// The domains as they are written.
    pub written: Vec<DomainId>,
    /// The places it may be in: each written domain, and for a region each zone in it.
    pub spots: Vec<Spot>,
}

/// A place a component with `oneOf` may be in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Spot {
    In(DomainId),
    /// A zone of this region that the model does not declare.
    Unnamed(DomainId),
}

#[derive(Clone, Debug)]
pub struct Component {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub ty: Option<String>,
    pub scope: Option<Scope>,
    pub figures: Figures,
    /// The domains it is in, and stops with. With [`Component::one_of`], every domain it may be in:
    /// it is in one of them, and only [`crate::placements`] gives a verdict on such a component.
    pub placed: Vec<DomainId>,
    /// `in: oneOf(A, B)` (docs/unknown-placement.md).
    pub one_of: Option<OneOf>,
    pub requires: Vec<Dep>,
    /// `requires: []` is written: it needs nothing, where the absence of the field says nothing of one that
    /// the import wrote (docs/permission-questions.md, Decision 5).
    pub requires_nothing: bool,
    /// The networks the component sends and receives on (`attaches`).
    pub attaches: Attaches,
    /// The longest time between two backups, when the component stores backups of a role.
    pub backup_interval_hours: Option<Ratio>,
    /// The longest time to restore a role's data from this component once it is up
    /// (`maxRestore`, docs/rto.md).
    pub max_restore_hours: Option<Ratio>,
    /// How long a backup this component stores is kept at least (`retention`,
    /// docs/corruption.md).
    pub retention_hours: Option<Ratio>,
    /// `flushes`: whether the data moves out of the role into this backup, so that what is
    /// older is here only, or the backup is a copy. `None` when it is not written
    /// (docs/replicas.md).
    pub flushes: Option<bool>,
    /// The price per month (`monthlyCost`, docs/cost.md).
    pub monthly_cost: Option<Ratio>,
    /// The host name or IP address the component stands for (`address`, docs/cloudflare.md):
    /// an origin outside the state. Only `drift` reads it.
    pub address: Option<String>,
    pub terraform: Option<TerraformRef>,
    /// The firewalls that admit connections to it (`guardedBy`, docs/compromise.md). Empty
    /// when it has none, and then anyone the routes carry can connect to it.
    pub guarded_by: Vec<FirewallId>,
    /// The roles whose members it relays requests to (`forwardsTo`): a load balancer or a
    /// reverse proxy.
    pub forwards_to: Vec<RoleId>,
    /// A relay that keeps the source (`keepsSource`, docs/compromise.md, S2a): a firewall behind
    /// it admits the relay or whoever reached the relay. A Network Load Balancer that preserves
    /// the client's IP.
    pub keeps_source: bool,
    /// A passthrough relay (`passthrough`, docs/compromise.md, S2b): it carries the sources as
    /// `keepsSource` does, and a firewall behind it admits only those, never the relay itself. A
    /// GCP passthrough Network Load Balancer.
    pub passthrough: bool,
    /// The roles whose members a message put in it is delivered to (`deliversTo`,
    /// docs/compromise.md, S3). A component with any is a channel: a queue or a topic.
    pub delivers_to: Vec<RoleId>,
    /// Who may put a message in it, when it is a channel (`senders`, `sendersAll`).
    pub senders: Senders,
    /// Somebody may put a message in it whom `senders` does not name (`sendersUnread`, docs/callers.md,
    /// Decision 3), and no `override` says otherwise. A check that this changes is not decided.
    pub senders_unread: bool,
    /// `noUnseenCallers`: whether the model names whoever calls it. `None` leaves it to its account
    /// ([`Model::may_have_unseen_callers`]).
    pub no_unseen_callers: Option<bool>,
    /// An attacker who connects to it can take it over (docs/compromise.md, Component roles): it
    /// runs code (`type` "vm", "container" or "function"), unless `compromisable` says otherwise.
    pub compromisable: bool,
    /// It has no `type` and writes no `compromisable`, so it is not compromisable by default
    /// only: the `Untyped` warning names it when the attacker can connect to it.
    pub untyped: bool,
    /// The permission sets its code runs as (`runsAs`, docs/permissions.md).
    pub runs_as: Vec<PermissionSetId>,
    /// It has a policy of its own, which `grant` on it rewrites (`shareable`,
    /// docs/data-policies.md, Decision 5).
    pub shareable: bool,
    /// Whom its own policy lets act on it (`admits`, docs/data-policies.md, Decision 6): entries
    /// whose targets are permission sets and accounts. `None`: left out, and then a set's own
    /// allow decides, as before; an empty list admits nobody.
    pub admits: Option<Vec<Statement>>,
    /// The keys its data is encrypted with (`encryptedWith`, Decision 7).
    pub encrypted_with: Vec<KeyUse>,
    /// The sets whoever reads the component comes to hold (`unlocks`), as a login its value holds
    /// (docs/data-policies.md, Decision 9).
    pub unlocks: Vec<PermissionSetId>,
    /// The components that hold the code it runs (`codeFrom`, docs/compute-roles.md, Decision 7):
    /// whoever reaches a `write` on one of them reaches it on this one.
    pub code_from: Vec<ComponentId>,
    /// The names of `runsAs`, `unlocks` and `codeFrom` that are written `uncertain(X)`. Each is in
    /// its list too: who asks what an attacker may reach reads it as there.
    pub uncertain: UncertainNames,
    /// Every mark its fields need is written (`marked: true`): the Terraform import writes it.
    pub marked: bool,
    /// Where it lives, for the scope of a pattern (`account`, docs/grant-scope.md).
    pub account: Option<AccountId>,
}

/// The networks of an `attaches`, of which `uncertain(N)` says that the component may not be on `N`. Neither reading
/// is safe for every question, so whoever asks says which one it wants (docs/network.md, Attachments that may be
/// missing).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attaches {
    all: Vec<NetworkId>,
    uncertain: Vec<NetworkId>,
}

/// Which networks of an `attaches` count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    /// Those it is on for certain: what carries a flow.
    Sure,
    /// Those it may be on as well: what an attacker may use.
    Widest,
}

impl Attaches {
    pub fn push(&mut self, n: NetworkId, uncertain: bool) {
        self.all.push(n);
        self.uncertain.extend(uncertain.then_some(n));
    }

    /// The networks the component may be on, in the order they are written.
    pub fn widest(&self) -> &[NetworkId] {
        &self.all
    }

    /// The networks the component is on.
    pub fn sure(&self) -> Vec<NetworkId> {
        let sure = |n: &NetworkId| !self.uncertain.contains(n);
        self.all.iter().copied().filter(sure).collect()
    }

    /// The networks written `uncertain(N)`.
    pub fn uncertain(&self) -> &[NetworkId] {
        &self.uncertain
    }

    pub fn read(&self, reading: Reading) -> Vec<NetworkId> {
        match reading {
            Reading::Sure => self.sure(),
            Reading::Widest => self.all.clone(),
        }
    }

    /// The model names no network at all, not even one it may be on.
    pub fn is_unwritten(&self) -> bool {
        self.all.is_empty()
    }
}

/// The names of a component that may be missing (docs/permission-questions.md, Decision 2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UncertainNames {
    pub runs_as: Vec<PermissionSetId>,
    pub unlocks: Vec<PermissionSetId>,
    pub code_from: Vec<ComponentId>,
}

/// One key of a component's `encryptedWith`: deleting it deletes the data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyUse {
    pub key: ComponentId,
    /// `caller(K)`: a reader of the data uses the key itself, so it needs `read` of it.
    pub caller: bool,
    /// `uncertain(caller(K))`: a reader may need the key. `caller` is false, as in `[K]`.
    pub caller_uncertain: bool,
    pub span: Span,
}

impl Component {
    /// Whether it stands for the right to call a function, as the import writes it (`type: "call"`): a channel that no
    /// resource backs, so nobody is billed for it (docs/cost.md, Missing figures).
    pub fn is_right_to_call(&self) -> bool {
        self.ty.as_deref() == Some("call") && !self.delivers_to.is_empty()
    }

    /// The keys of which a reader of the data needs one itself: every key, when each is written
    /// `caller(K)`. None when some key is not, since the data may be under that one alone.
    pub fn caller_keys(&self) -> impl Iterator<Item = ComponentId> + '_ {
        let all = self.encrypted_with.iter().all(|k| k.caller);
        self.encrypted_with
            .iter()
            .filter(move |_| all)
            .map(|k| k.key)
    }
}

/// Who `senders` names: a component, or the members of a role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sender {
    Component(ComponentId),
    Role(RoleId),
}

/// Who may put a message in a channel (docs/compromise.md, S3).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Senders {
    /// Neither `senders` nor `sendersAll` is written. Counted as everyone, and a channel is
    /// warned about it (`UnrestrictedChannel`).
    #[default]
    Unwritten,
    /// `sendersAll: true`: everyone, the attacker on its network included.
    All,
    /// `senders`: the components and the members of the roles, and no attacker on a network.
    /// Empty for `senders: []`, or `sendersAll: false` alone: nobody.
    Named(Vec<Sender>),
}

/// What a firewall's `allows` names: a source it admits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The component itself.
    Component(ComponentId),
    /// Every component this firewall guards.
    Firewall(FirewallId),
    /// Whatever is on this network or on a network that is part of it.
    Network(NetworkId),
}

/// A rule that admits connections to the components it guards (docs/compromise.md).
#[derive(Clone, Debug)]
pub struct Firewall {
    pub name: String,
    pub label: String,
    pub span: Span,
    /// Admits every source, inside or outside (`allowsAll`, `0.0.0.0/0`).
    pub allows_all: bool,
    /// The sources it admits (`allows`). A firewall with neither this nor `allows_all` admits
    /// nothing.
    pub allows: Vec<Source>,
    pub terraform: Option<TerraformRef>,
}

/// One identity and what it may do (docs/permissions.md): an IAM role with its policies, a
/// service account with its grants, a user.
#[derive(Clone, Debug)]
pub struct PermissionSet {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub allow: Vec<Statement>,
    pub deny: Vec<Statement>,
    /// The entries of `deny` marked `.uncertain()`.
    pub maybe_deny: Vec<Statement>,
    /// Who may assume it (`trusts`). `None` when it is not written: any set whose own `allow`
    /// permits `assume` on it.
    pub trusts: Option<Vec<PermissionSetId>>,
    /// The accounts `trusts` names: any set of such an account (or one below it) whose own
    /// allow permits the assume (docs/grant-scope.md, Trust). Empty when `trusts` names none.
    pub trust_accounts: Vec<AccountId>,
    /// The names of `trusts` written `uncertain(X)`, which are in `trusts` or `trust_accounts` too.
    pub uncertain_trusts: Vec<PermissionSetId>,
    pub uncertain_trust_accounts: Vec<AccountId>,
    /// Where it lives (`account`, docs/grant-scope.md, Scope).
    pub account: Option<AccountId>,
    /// The documents attached to it beyond its own `allow` and `deny` (`policies`).
    pub policies: Vec<PolicyId>,
    /// Every attacker holds it from the start (`anyone: true`): `"*"`, `allUsers`.
    pub anyone: bool,
    /// The sets that may create it (`createdBy`): a principal the attacker creates.
    pub created_by: Vec<PermissionSetId>,
    /// What has to be up to use the set (`requires`), which `can(...).during(S)` alone reads. `None` when it
    /// is not written: nobody says whether it needs something.
    pub requires: Option<Vec<Target>>,
    /// Every mark its fields need is written (`marked: true`).
    pub marked: bool,
    pub terraform: Option<TerraformRef>,
}

/// A unit of IAM scope (docs/grant-scope.md, Scope): an AWS account, OU or organization; a GCP
/// project, folder or organization. Accounts nest by `partOf`.
#[derive(Clone, Debug)]
pub struct Account {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub part_of: Option<AccountId>,
    /// `noUnseenDenials: true`: nothing denies in it, or in an account below it, that the state does not
    /// show (docs/permission-questions.md, Decision 12).
    pub no_unseen_denials: bool,
    /// `noUnseenCallers: true`: nobody calls a function or a service in it, or in an account below it, whom the
    /// model does not name (docs/callers.md, Decision 4).
    pub no_unseen_callers: bool,
    pub terraform: Option<TerraformRef>,
}

/// A document attached to one permission set (docs/grant-scope.md, Decision 2): an AWS inline or
/// managed policy that holds a `Deny`. Revoking it removes its allows with its denies.
#[derive(Clone, Debug)]
pub struct Policy {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub allow: Vec<Statement>,
    pub deny: Vec<Statement>,
    /// The entries of `deny` marked `.uncertain()`.
    pub maybe_deny: Vec<Statement>,
    pub account: Option<AccountId>,
    /// Every mark its fields need is written (`marked: true`).
    pub marked: bool,
    pub terraform: Option<TerraformRef>,
}

/// A deny, with an optional ceiling, that binds sets from outside them (docs/grant-scope.md,
/// Guardrails): an SCP, a permissions boundary, a GCP deny policy. It grants nothing.
#[derive(Clone, Debug)]
pub struct Guardrail {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub deny: Vec<Statement>,
    /// The entries of `deny` marked `.uncertain()`.
    pub maybe_deny: Vec<Statement>,
    /// `allow`: a request outside it is blocked. `None`: no ceiling.
    pub ceiling: Option<Vec<Statement>>,
    /// The sets it binds: named sets, the sets of named accounts (or below), pattern matches.
    pub bounds: Vec<Grantee>,
    /// The targets it applies to: only declarations within one of these accounts. `None`: all.
    pub over: Option<Vec<AccountId>>,
    pub account: Option<AccountId>,
    /// The accounts that administer it (docs/guardrail-import.md, Decision 4): a pattern of a set
    /// whose scope holds one of them matches it. Empty: P47's rule, by `account`.
    pub managed_from: Vec<AccountId>,
    /// `unseenIn`: where the denials lie that it stands for, of which a state never shows one. Only the
    /// import knows, so only what it wrote on is settled by [`Account::no_unseen_denials`].
    pub unseen_in: Vec<AccountId>,
    /// The marked denies that the accounts of `unseen_in` say are not there: left out of `maybe_deny`, and kept
    /// for a `can` to say that it relies on that.
    pub taken: Vec<Statement>,
    /// Every mark its fields need is written (`marked: true`).
    pub marked: bool,
    pub terraform: Option<TerraformRef>,
}

/// What a statement lets a set do (docs/permissions.md, Statements).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Action {
    Read,
    Write,
    Delete,
    Assume,
    Pass,
    Grant,
    /// Lift one layer: a set's own deny, a `Policy`, a `Guardrail` (docs/grant-scope.md).
    Revoke,
    /// Every action that applies to the target.
    Any,
}

impl Action {
    pub const DATA: [Action; 3] = [Action::Read, Action::Write, Action::Delete];

    pub fn word(self) -> &'static str {
        match self {
            Action::Read => "read",
            Action::Write => "write",
            Action::Delete => "delete",
            Action::Assume => "assume",
            Action::Pass => "pass",
            Action::Grant => "grant",
            Action::Revoke => "revoke",
            Action::Any => "any",
        }
    }

    /// The word a counterexample step uses: `reads`, `assumes`.
    pub fn verb(self) -> &'static str {
        match self {
            Action::Read => "reads",
            Action::Write => "writes",
            Action::Delete => "deletes",
            Action::Assume => "assumes",
            Action::Pass => "passes",
            Action::Grant => "grants",
            Action::Revoke => "revokes",
            Action::Any => "may do anything to",
        }
    }

    pub fn parse(word: &str) -> Option<Action> {
        [
            Action::Read,
            Action::Write,
            Action::Delete,
            Action::Assume,
            Action::Pass,
            Action::Grant,
            Action::Revoke,
            Action::Any,
        ]
        .into_iter()
        .find(|a| a.word() == word)
    }

    /// Whether it is done to components (`read`, `write`, `delete`, `any`, and `grant` on a
    /// `shareable` one).
    pub fn on_components(self) -> bool {
        matches!(
            self,
            Action::Read | Action::Write | Action::Delete | Action::Grant | Action::Any
        )
    }

    /// Whether it is done to permission sets (`assume`, `pass`, `grant`, `revoke`, `any`).
    pub fn on_sets(self) -> bool {
        matches!(
            self,
            Action::Assume | Action::Pass | Action::Grant | Action::Revoke | Action::Any
        )
    }

    /// Whether it is done to `Policy` and `Guardrail` declarations (`revoke`, `any`).
    pub fn on_layers(self) -> bool {
        matches!(self, Action::Revoke | Action::Any)
    }

    /// Whether it is done to accounts (`grant`, `any`).
    pub fn on_accounts(self) -> bool {
        matches!(self, Action::Grant | Action::Any)
    }

    /// Whether a statement of this action covers a request for `a`.
    pub fn covers(self, a: Action) -> bool {
        self == a || self == Action::Any
    }
}

/// What a statement names: a declaration, or a pattern over declaration names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grantee {
    Component(ComponentId),
    /// Its members, at any depth.
    Role(RoleId),
    Set(PermissionSetId),
    Account(AccountId),
    Policy(PolicyId),
    Guardrail(GuardrailId),
    /// `*` and `?` over the names of the kinds the action is done to.
    Pattern(String, Span),
}

impl Grantee {
    /// As written: a name, or a pattern in quotes.
    pub fn text(&self, m: &Model) -> String {
        let name = match self {
            Grantee::Component(x) => &m.component(*x).name,
            Grantee::Role(x) => &m.role(*x).name,
            Grantee::Set(x) => &m.permission_set(*x).name,
            Grantee::Account(x) => &m.account(*x).name,
            Grantee::Policy(x) => &m.policy(*x).name,
            Grantee::Guardrail(x) => &m.guardrail(*x).name,
            Grantee::Pattern(p, _) => return format!("\"{p}\""),
        };
        name.clone()
    }
}

/// A condition on the network a request comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    /// `.from(N, ...)`: from one of them, or a network that is part of one.
    From(Vec<NetworkId>),
    /// `.notFrom(N, ...)`: from none of them, nor from their parts.
    NotFrom(Vec<NetworkId>),
}

/// `action(target, ...).from(N)`, one item of a permission set's `allow` or `deny`.
#[derive(Clone, Debug)]
pub struct Statement {
    pub action: Action,
    pub targets: Vec<Grantee>,
    /// All must hold.
    pub conditions: Vec<Condition>,
    /// `.uncertain()`: whether it is there is not known (docs/permission-questions.md, Decision 2).
    /// Of a right, an attacker is taken to have it. Of a deny, the declaration keeps it apart, in
    /// `maybe_deny`.
    pub uncertain: bool,
    pub span: Span,
}

impl Statement {
    /// As a model writes it, without its mark.
    pub fn text(&self, m: &Model) -> String {
        let targets: Vec<String> = self.targets.iter().map(|t| t.text(m)).collect();
        let mut out = format!("{}({})", self.action.word(), targets.join(", "));
        for c in &self.conditions {
            let (word, nets) = match c {
                Condition::From(nets) => ("from", nets),
                Condition::NotFrom(nets) => ("notFrom", nets),
            };
            let nets: Vec<&str> = nets.iter().map(|n| m.network(*n).name.as_str()).collect();
            out += &format!(".{word}({})", nets.join(", "));
        }
        out
    }
}

/// Who the attacker of a `cannot` holds at the start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    Set(PermissionSetId),
    /// Every set the component runs as.
    Component(ComponentId),
}

impl Holder {
    pub fn name(self, m: &Model) -> &str {
        match self {
            Holder::Set(s) => &m.permission_set(s).name,
            Holder::Component(c) => &m.component(c).name,
        }
    }
}

/// `*` and `?` over the names of one kind of declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamePattern {
    pub text: String,
    pub span: Span,
}

impl NamePattern {
    pub fn quoted(&self) -> String {
        format!("\"{}\"", self.text)
    }
}

/// Permission sets, by name or by pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetRef {
    Set(PermissionSetId),
    Pattern(NamePattern),
}

impl SetRef {
    /// As written: a name, or a pattern in quotes.
    pub fn text(&self, m: &Model) -> String {
        match self {
            SetRef::Set(s) => m.permission_set(*s).name.clone(),
            SetRef::Pattern(p) => p.quoted(),
        }
    }
}

/// Whom a `cannot` asks about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attackers {
    One(Holder),
    /// Each holder the pattern gives, on its own (docs/permission-questions.md, Decision 6;
    /// [`crate::permissions::holders`]).
    Each {
        pattern: NamePattern,
        /// `.except(S, ...)`: takes out subjects, and no way through them.
        except: Vec<SetRef>,
    },
}

/// What is done to data in a `cannot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Deed {
    Read,
    Write,
    Delete,
    /// Any of the three.
    Any,
}

impl Deed {
    pub fn word(self) -> &'static str {
        match self {
            Deed::Read => "read",
            Deed::Write => "write",
            Deed::Delete => "delete",
            Deed::Any => "any",
        }
    }

    pub fn parse(word: &str) -> Option<Deed> {
        [Deed::Read, Deed::Write, Deed::Delete, Deed::Any]
            .into_iter()
            .find(|d| d.word() == word)
    }

    /// The data actions that meet it.
    pub fn actions(self) -> &'static [Action] {
        match self {
            Deed::Read => &[Action::Read],
            Deed::Write => &[Action::Write],
            Deed::Delete => &[Action::Delete],
            Deed::Any => &Action::DATA,
        }
    }
}

/// What a deed of a `cannot` is done to: any one of these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Data {
    Component(ComponentId),
    /// Its members, at any depth.
    Role(RoleId),
    Pattern(NamePattern),
}

impl Data {
    /// As written: a name, or a pattern in quotes.
    pub fn text(&self, m: &Model) -> String {
        match self {
            Data::Component(c) => m.component(*c).name.clone(),
            Data::Role(r) => m.role(*r).name.clone(),
            Data::Pattern(p) => p.quoted(),
        }
    }
}

/// The word of a `"hold"`.
pub const HOLD: &str = "hold";

/// One thing the attacker of a `cannot` is not to reach.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Aim {
    Do(Deed, Data),
    /// To come to hold this set.
    Hold(PermissionSetId),
    /// To come to hold a set the pattern matches that the subject does not hold from the start.
    HoldAny {
        pattern: NamePattern,
        /// `.besides(S, ...)`: not asked about. What they lead to is.
        besides: Vec<PermissionSetId>,
    },
}

impl Aim {
    /// The word of the deed, and its target as written: a name, or a pattern in quotes.
    pub fn text(&self, m: &Model) -> (&'static str, String) {
        match self {
            Aim::Do(deed, data) => (deed.word(), data.text(m)),
            Aim::Hold(s) => (HOLD, m.permission_set(*s).name.clone()),
            Aim::HoldAny { pattern, .. } => (HOLD, pattern.quoted()),
        }
    }
}

/// What a `cannot` asks about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Goal {
    One(Aim),
    /// `both(...)`: each of them, by one attacker.
    Both {
        first: Aim,
        second: Aim,
        more: Vec<Aim>,
    },
}

impl Goal {
    /// The aims the attacker has to reach, all of them.
    pub fn aims(&self) -> impl Iterator<Item = &Aim> {
        let (first, second, more): (_, _, &[Aim]) = match self {
            Goal::One(aim) => (aim, None, &[]),
            Goal::Both {
                first,
                second,
                more,
            } => (first, Some(second), more),
        };
        std::iter::once(first).chain(second).chain(more)
    }

    /// As the arguments of `cannot`: `"delete", Orders` or `both(write(Repo), hold(Admin))`.
    pub fn text(&self, m: &Model) -> String {
        if let Goal::One(aim) = self {
            let (word, target) = aim.text(m);
            return format!("\"{word}\", {target}");
        }
        let deeds: Vec<String> = self
            .aims()
            .map(|aim| {
                let (word, target) = aim.text(m);
                format!("{word}({target})")
            })
            .collect();
        format!("both({})", deeds.join(", "))
    }

    pub fn aims_mut(&mut self) -> impl Iterator<Item = &mut Aim> {
        let (first, second, more): (_, _, &mut [Aim]) = match self {
            Goal::One(aim) => (aim, None, &mut []),
            Goal::Both {
                first,
                second,
                more,
            } => (first, Some(second), more),
        };
        std::iter::once(first).chain(second).chain(more)
    }

    /// The sets of `.besides`, which every `"hold"` with a pattern in the check has.
    pub fn besides(&self) -> &[PermissionSetId] {
        self.aims()
            .find_map(|aim| match aim {
                Aim::HoldAny { besides, .. } => Some(besides.as_slice()),
                _ => None,
            })
            .unwrap_or_default()
    }
}

impl CannotCheck {
    /// The check as its verdict line writes it: the methods in one order, however they are written.
    pub fn text(&self, m: &Model) -> String {
        let set = |s: &PermissionSetId| m.permission_set(*s).name.clone();
        let (subject, except): (String, &[SetRef]) = match &self.subject {
            Attackers::One(holder) => (holder.name(m).to_string(), &[]),
            Attackers::Each { pattern, except } => (pattern.quoted(), except),
        };
        let except = except.iter().map(|x| x.text(m));
        let from = self.origin.map(|n| m.network(n).name.clone());
        let mut out = format!("cannot({subject}, {})", self.goal.text(m));
        for (word, names) in [
            ("except", except.collect::<Vec<_>>()),
            ("besides", self.goal.besides().iter().map(set).collect()),
            ("from", from.into_iter().collect()),
        ] {
            if !names.is_empty() {
                out += &format!(" {word} {}", names.join(", "));
            }
        }
        if let Some(n) = self.footholds {
            out += &format!(" with footholds {n}");
        }
        out
    }
}

/// `cannot(X, "action", target).from(N)` (docs/permissions.md), and its forms with a pattern as
/// `X`, `.except`, `.besides` and `both(...)` (docs/permission-questions.md).
#[derive(Clone, Debug)]
pub struct CannotCheck {
    pub subject: Attackers,
    pub goal: Goal,
    pub origin: Option<NetworkId>,
    /// `.withFootholds(n)`: the attacker may also take over `n` components that he connects to
    /// (docs/permission-questions.md, Decisions 9 and 10).
    pub footholds: Option<u32>,
    pub span: Span,
}

/// What the subject of a `can` is to do, to every one of its targets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Access {
    /// One of [`Action::DATA`].
    Do(Action, Data),
    /// To hold the set, or each set the pattern matches.
    Hold(SetRef),
}

impl Access {
    /// The word of the deed, and its target as written.
    pub fn text(&self, m: &Model) -> (&'static str, String) {
        match self {
            Access::Do(action, data) => (action.word(), data.text(m)),
            Access::Hold(set) => (HOLD, set.text(m)),
        }
    }
}

/// `can(X, "deed", target).from(N).during(S)`: whoever holds `X` may do the deed to every target, from every
/// place in `N`, by the rights he is given (docs/permission-questions.md, Decisions 1, 3 and 4), while the
/// scenario `S` lasts (Decision 5).
#[derive(Clone, Debug)]
pub struct CanCheck {
    pub subject: Holder,
    pub access: Access,
    pub origin: Option<NetworkId>,
    pub during: Option<ScenarioId>,
    pub span: Span,
}

impl CanCheck {
    /// The check as its verdict line writes it.
    pub fn text(&self, m: &Model) -> String {
        let (word, target) = self.access.text(m);
        let from = self.origin.map(|n| format!(" from {}", m.network(n).name));
        let during = self
            .during
            .map(|s| format!(" during {}", m.scenario(s).name));
        format!(
            "can({}, \"{word}\", {target}){}{}",
            self.subject.name(m),
            from.unwrap_or_default(),
            during.unwrap_or_default()
        )
    }
}

/// What `resistsCompromise` protects: a component, or a role reached through any member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asset {
    Component(ComponentId),
    Role(RoleId),
}

/// `resistsCompromise(T, n).from(N)`: an attacker on `origin` who takes over at most `n`
/// components cannot connect to `target` (docs/compromise.md).
#[derive(Clone, Debug)]
pub struct CompromiseCheck {
    pub target: Asset,
    pub n: u32,
    pub origin: NetworkId,
    /// `.withPermissions()`: what is taken over also does what the sets it runs as may do
    /// (docs/permission-questions.md, Decisions 9 and 10).
    pub permissions: bool,
    pub span: Span,
}

impl CompromiseCheck {
    /// The check as its verdict line writes it.
    pub fn text(&self, m: &Model) -> String {
        let target = match self.target {
            Asset::Component(c) => &m.component(c).name,
            Asset::Role(r) => &m.role(r).name,
        };
        let with = if self.permissions {
            " with permissions"
        } else {
            ""
        };
        format!(
            "resistsCompromise({target}, {}) from {}{with}",
            self.n,
            m.network(self.origin).name
        )
    }
}

/// How the members of a role copy writes to each other (docs/rpo.md).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Replication {
    /// A write reaches a standby before it is acknowledged.
    Sync,
    /// A standby may lag the primary by up to `maxLag`; `None` when the role states no bound,
    /// and a failover to it loses an amount nobody declared.
    Async { max_lag: Option<Ratio> },
    /// The members do not copy each other.
    None,
}

/// A `replication` clause with where it was written.
#[derive(Clone, Debug)]
pub struct ReplicationClause {
    pub mode: Replication,
    pub span: Span,
}

/// A `degradedBelow` clause (docs/degraded.md): the role is `degraded`, not `up`, when fewer
/// than `members` of its members are up.
#[derive(Clone, Copy, Debug)]
pub struct DegradedBelow {
    pub members: u32,
    pub span: Span,
}

/// A `replicas` clause (docs/replicas.md): each piece of the role's data has `count` copies on
/// its members, spread over distinct domains of the level `spread` when it is written.
#[derive(Clone, Debug)]
pub struct Replicas {
    pub count: u32,
    /// How many copies acknowledge a write: `acks`, or `needs`.
    pub acks: u32,
    pub spread: Option<String>,
    pub span: Span,
}

/// What a role counts, and how many of those units must be up: `k` of `units`. A unit is up
/// when every member in it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quorum {
    pub units: Vec<Vec<ComponentId>>,
    pub k: u32,
}

#[derive(Clone, Debug)]
pub struct Role {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub needs: u32,
    pub degraded_below: Option<DegradedBelow>,
    /// With `replicas`, `needs` and `degradedBelow` count copies of one piece of data.
    pub replicas: Option<Replicas>,
    pub failover: bool,
    /// `mode: "consensus"`: the members vote, and a write is committed on a majority
    /// (docs/consensus.md).
    pub consensus: bool,
    /// `interchangeable`: any `needs` of the members will do, since none holds a copy of data
    /// that the others lack (docs/replicas.md).
    pub interchangeable: bool,
    /// `mode: "shards"`: each member serves its own share of the users, and only that share
    /// (docs/shares.md).
    pub shards: bool,
    /// The roles that write `fulfils` this shards role: members besides `members`. Each is
    /// also a hard entry of `requires`, which is what every user at once needs; one user's
    /// circuit reads only the member that holds the user (docs/cluster-mode.md).
    pub shard_roles: Vec<RoleId>,
    /// The weight `share(R, w)` gives a member of this shards role, a positive number; a
    /// member not here weighs 1 (docs/shares.md, P40).
    pub shares: HashMap<Node, Ratio>,
    /// `quorum: "majority"` on a shards role: a user is served only while more than half of
    /// its members are up (docs/cluster-mode.md).
    pub majority: bool,
    pub switchover_hours: Option<Ratio>,
    /// `failback`: the primary takes over again once repaired, and the service is down this
    /// long. `None`: whoever took over keeps serving (docs/failback.md).
    pub failback_hours: Option<Ratio>,
    pub sla: Option<Ratio>,
    /// `slaAcross`: the `sla` holds only for members in two or more domains of this level,
    /// and only while one of them answers (docs/presets.md).
    pub sla_across: Option<String>,
    /// `apart`: no one domain of this level holds every member (docs/unknown-placement.md).
    pub apart: Option<String>,
    /// A promotion revokes the old primary, even one the monitor cannot see.
    pub fencing: bool,
    /// `withoutStandby: "block"` on a sync failover role: writes wait while the member that
    /// serves has no other member up, so the role needs one member more than `needs`
    /// (docs/ordered-failures.md).
    pub blocks_without_standby: bool,
    pub members: Vec<ComponentId>,
    pub primaries: Vec<ComponentId>,
    pub requires: Vec<Dep>,
    /// Set for a role that holds data.
    pub replication: Option<ReplicationClause>,
    /// The components that store backups of the role's data (`backsUp`).
    pub backups: Vec<ComponentId>,
    pub terraform: Option<TerraformRef>,
}

impl Role {
    /// The members of a shards role, the components then the roles, each with its share of
    /// the role's users.
    pub fn shard_members(&self) -> Vec<(Node, Ratio)> {
        let members: Vec<Node> = self
            .members
            .iter()
            .map(|&c| Node::Component(c))
            .chain(self.shard_roles.iter().map(|&s| Node::Role(s)))
            .collect();
        let weight = |m: &Node| {
            self.shares
                .get(m)
                .cloned()
                .unwrap_or_else(<Ratio as num_traits::One>::one)
        };
        let total: Ratio = members.iter().map(weight).sum();
        members.iter().map(|m| (*m, weight(m) / &total)).collect()
    }

    /// Whether losing a serving member costs `switchover`: a failover role, or a role with
    /// `switchover` and more than one member (docs/transitions.md).
    pub fn switching(&self) -> bool {
        self.failover || (self.switchover_hours.is_some() && self.members.len() > 1)
    }

    /// The members marked `primary` serve, as many as `needs`, and the others are spares: the
    /// roles whose serving set moves at a takeover, and that `failback` can move back
    /// (docs/failback.md). A failover role is the case `needs: 1`.
    pub fn serving_moves(&self) -> bool {
        self.switching()
            && self.primaries.len() == self.needs as usize
            && self.primaries.len() < self.members.len()
    }

    /// The members that serve: the primaries, or every member when none is marked. The others
    /// are spares (docs/transitions.md).
    pub fn serving(&self) -> &[ComponentId] {
        if self.primaries.is_empty() {
            &self.members
        } else {
            &self.primaries
        }
    }
}

/// Why a role's configuration falls outside what its `sla` measures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlaShortfall {
    /// The role needs this many units; the contract promises only that one answers.
    Needs(u32),
    /// One domain of the level holds every member (`None` for a role without members).
    OneDomain(Option<DomainId>),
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
    /// What an hour of the service being down costs (`downtimeCost`, docs/cost.md).
    pub downtime_cost: Option<Ratio>,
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
    /// The hours after the start at which an event of `fails` happens, `after(X, d)`, for the
    /// events written with a time above 0 (docs/ordered-failures.md).
    pub at: Vec<(Basic, Ratio)>,
    /// What `fails` or `destroys` names and the scenario does not stop, since it has no event of its own: a
    /// network without a figure, a link that is `partOf` a network. It is `VacuousScenario`, and every check
    /// reads it as up but `can(...).during(S)`, for which it is in doubt.
    pub eventless: Vec<Basic>,
}

impl Scenario {
    /// When event `b` happens: hours after the start, 0 unless written with `after`.
    pub fn time_of(&self, b: Basic) -> Ratio {
        self.at
            .iter()
            .find(|(e, _)| *e == b)
            .map_or_else(<Ratio as num_traits::Zero>::zero, |(_, t)| t.clone())
    }

    /// Whether some event happens after the start.
    pub fn timed(&self) -> bool {
        !self.at.is_empty()
    }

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

/// A part of the network a packet crosses: a component, a link, or a role whose members
/// each carry it, such as an active/standby firewall pair (docs/transitions.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Hop {
    Component(ComponentId),
    Link(LinkId),
    Role(RoleId),
}

impl Hop {
    pub fn node(self) -> Node {
        match self {
            Hop::Component(c) => Node::Component(c),
            Hop::Link(l) => Node::Link(l),
            Hop::Role(r) => Node::Role(r),
        }
    }
}

/// The destination a route table entry is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKey {
    /// Every destination.
    Default,
    /// This network and every network that is part of it.
    Network(NetworkId),
}

/// A hop of a route, with where its name is written.
#[derive(Clone, Copy, Debug)]
pub struct RouteHop {
    pub hop: Hop,
    /// `uncertain(X)`: whether the entry goes through the hop is not known (docs/network.md, Routes that may be
    /// missing).
    pub uncertain: bool,
    pub span: Span,
}

/// The route value that drops a packet: `routes: { X: drop }` (docs/network.md). No
/// declaration may take the name.
pub const DROP: &str = "drop";

/// One entry of a network's route table: where it sends traffic bound for `key`.
#[derive(Clone, Debug)]
pub struct Route {
    pub key: RouteKey,
    /// Where the key is written.
    pub span: Span,
    /// The candidate hops, in the order written. Any one that carries the traffic is enough.
    /// Empty for a route that drops.
    pub hops: Vec<RouteHop>,
    /// `drop`: a packet bound for `key` is dropped here and falls to no broader key.
    pub drop: bool,
}

impl Route {
    /// Every hop is `uncertain(...)`, so the table may have no such entry.
    pub fn may_be_missing(&self) -> bool {
        !self.hops.is_empty() && self.hops.iter().all(|h| h.uncertain)
    }

    /// The hops that carry a packet in `reading`.
    pub fn hops_in(&self, reading: Reading) -> impl Iterator<Item = &RouteHop> {
        let widest = matches!(reading, Reading::Widest);
        self.hops.iter().filter(move |h| widest || !h.uncertain)
    }
}

/// A region packets are carried in following route tables: a VPC, a subnet, the Internet, a
/// LAN (docs/network.md). It is a basic event only when it carries a figure.
#[derive(Clone, Debug)]
pub struct Network {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub figures: Figures,
    pub placed: Vec<DomainId>,
    /// The network this one is part of. A network stops when its parent does.
    pub part_of: Option<NetworkId>,
    pub routes: Vec<Route>,
    /// The destination CIDR the network stands for (`cidr`, docs/terraform.md). Only `drift`
    /// reads it.
    pub cidr: Option<String>,
    /// The price per month (`monthlyCost`, docs/cost.md).
    pub monthly_cost: Option<Ratio>,
    pub terraform: Option<TerraformRef>,
}

impl Network {
    /// A network with an `sla`, `estimate`, `mtbf` or `mttr` can fail by itself. `maxRepair`
    /// alone says nothing about the chance of failing.
    pub fn has_event(&self) -> bool {
        let f = &self.figures;
        f.sla.is_some() || f.estimate.is_some() || f.mtbf_hours.is_some() || f.mttr_hours.is_some()
    }
}

/// A line that joins two networks: a dedicated circuit, a VPN tunnel, a peering.
#[derive(Clone, Debug)]
pub struct Link {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub ty: Option<String>,
    pub figures: Figures,
    pub placed: Vec<DomainId>,
    /// The two ends. `None` when `between` was missing or wrong, which is an error.
    pub between: Option<(NetworkId, NetworkId)>,
    /// The networks a packet lands in when it crosses toward the end they are part of: the
    /// route table the attachment is associated with, and the attachment's subnet on the other
    /// side (`entersAt`, docs/forwarding.md#n4). Several under one end are alternatives.
    pub enters_at: Vec<(NetworkId, Span)>,
    /// The network whose failure is this link's (`partOf`, docs/tgw-route-tables.md): a link
    /// with one and no figure is no event of its own. It is one of the link's ends.
    pub part_of: Option<(NetworkId, Span)>,
    /// The price per month (`monthlyCost`, docs/cost.md).
    pub monthly_cost: Option<Ratio>,
    pub terraform: Option<TerraformRef>,
}

impl Link {
    /// A link fails by itself unless it is `partOf` a network: then it fails exactly when that
    /// network does (docs/tgw-route-tables.md). `check` makes sure such a link has no figure.
    pub fn has_event(&self) -> bool {
        self.part_of.is_none()
    }
}

/// An end of a flow: a component, which is on the networks it `attaches` to, or one network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Component(ComponentId),
    Network(NetworkId),
}

/// One move of a packet along a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Through a hop to the next network.
    Hop(Hop),
    /// Straight to the next network over the fabric of this common ancestor of the two.
    Local(NetworkId),
}

/// One simple path of a flow: the networks it crosses, and how it gets from each to the next.
/// `steps` has one entry fewer than `networks`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    pub networks: Vec<NetworkId>,
    pub steps: Vec<Step>,
    /// One entry per step: the members a role step needs up besides the role, its carriers
    /// after an edge link (docs/edge-to-edge.md, P43). Empty for every other step.
    pub carriers: Vec<Vec<ComponentId>>,
}

impl Path {
    /// The hops the path goes through, in order.
    pub fn hops(&self) -> impl Iterator<Item = Hop> + '_ {
        self.steps.iter().filter_map(|s| match s {
            Step::Hop(h) => Some(*h),
            Step::Local(_) => None,
        })
    }

    /// The common ancestors whose fabric the local steps use, in order.
    pub fn locals(&self) -> impl Iterator<Item = NetworkId> + '_ {
        self.steps.iter().filter_map(|s| match s {
            Step::Local(p) => Some(*p),
            Step::Hop(_) => None,
        })
    }

    /// Everything the path needs to be up: its networks, the common ancestors of its local
    /// steps, its hops, and the carriers its role steps need. The one list the circuit, the
    /// recovery time and the dependency check read.
    pub fn elements(&self) -> impl Iterator<Item = Node> + '_ {
        self.networks
            .iter()
            .copied()
            .chain(self.locals())
            .map(Node::Network)
            .chain(self.hops().map(Hop::node))
            .chain(self.carriers.iter().flatten().map(|&c| Node::Component(c)))
    }
}

/// A connection from one end to another, over the paths the route tables allow.
#[derive(Clone, Debug)]
pub struct Flow {
    pub name: String,
    pub label: String,
    pub span: Span,
    pub from: Option<Endpoint>,
    pub to: Option<Endpoint>,
    /// Every simple path from `from` to `to`, found once when the model is resolved. Empty
    /// when the flow is unreachable, which is an error.
    pub paths: Vec<Path>,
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

/// What `survives` and `tolerates` are about: a service, or a flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    Service(ServiceId),
    Flow(FlowId),
}

impl Subject {
    pub fn node(self) -> Node {
        match self {
            Subject::Service(s) => Node::Service(s),
            Subject::Flow(f) => Node::Flow(f),
        }
    }
}

#[derive(Clone, Debug)]
pub enum Assertion {
    Survives {
        subject: Subject,
        scenario: ScenarioId,
        /// `.fullyUp()`: met only when the level is `up`, not for `degraded` too.
        fully_up: bool,
        span: Span,
    },
    Tolerates {
        subject: Subject,
        n: u32,
        over: Option<String>,
        /// `.fullyUp()`: the sets counted are those that keep the service from `up`, which
        /// `Mode::Full` reads, not only those that stop it.
        fully_up: bool,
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

impl Assertion {
    /// The scenario it reads.
    pub fn scenario(&self) -> Option<ScenarioId> {
        match self {
            Assertion::Survives { scenario, .. }
            | Assertion::MeetsRto { scenario, .. }
            | Assertion::MeetsRpo { scenario, .. } => Some(*scenario),
            Assertion::Tolerates { .. } => None,
        }
    }

    /// The statement as written.
    pub fn span(&self) -> Span {
        match self {
            Assertion::Survives { span, .. }
            | Assertion::Tolerates { span, .. }
            | Assertion::MeetsRto { span, .. }
            | Assertion::MeetsRpo { span, .. } => *span,
        }
    }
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

/// What a name refers to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RefTarget {
    /// A `const` declaration: the span of its name.
    Decl(Span),
    /// An `interface`, by its key in [`Model::registry`]. `span` is the span of its name; it is
    /// `None` for a built-in type, which has no text.
    Type { key: String, span: Option<Span> },
}

/// A name written in a reference position (or a declaration's own name) and what it stands for.
/// Only names that resolved are here; the others are diagnostics.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Ref {
    pub at: Span,
    pub to: RefTarget,
}

#[derive(Default)]
pub struct Model {
    pub sources: SourceMap,
    /// Every name that resolved, in the order the resolver met them, and every declaration's own
    /// name (which stands for itself).
    pub refs: Vec<Ref>,
    /// The types, as the resolver left them: the defaults and constraints of each interface
    /// with its parents' merged in.
    pub registry: crate::types::Registry,
    pub domains: Vec<Domain>,
    pub components: Vec<Component>,
    pub roles: Vec<Role>,
    pub services: Vec<Service>,
    pub scenarios: Vec<Scenario>,
    pub networks: Vec<Network>,
    pub links: Vec<Link>,
    pub flows: Vec<Flow>,
    pub assertions: Vec<Assertion>,
    pub properties: Vec<Property>,
    pub firewalls: Vec<Firewall>,
    /// The `resistsCompromise` checks, in source order.
    pub compromise: Vec<CompromiseCheck>,
    pub permission_sets: Vec<PermissionSet>,
    pub accounts: Vec<Account>,
    pub policies: Vec<Policy>,
    pub guardrails: Vec<Guardrail>,
    /// The guardrails nobody has seen: what may hold and no state shows, as the policies of an
    /// organization that is in another state (docs/permission-questions.md, Decision 2). Apart from
    /// `guardrails`, so that nothing can be done to them and no answer of `cannot` counts them.
    pub unread_guardrails: Vec<Guardrail>,
    /// The `cannot` checks, in source order.
    pub cannot: Vec<CannotCheck>,
    /// The `can` checks, in source order.
    pub can: Vec<CanCheck>,
    pub(crate) names: HashMap<String, Node>,
    /// The key in [`Model::registry`] of each declaration's type, by the declaration's name. A
    /// `Property` is here too.
    pub types: HashMap<String, String>,
    /// The files a variant reached through `extends`, as opposed to the ones it was given.
    pub base_files: Vec<infracle_syntax::FileId>,
    /// The place of each declaration, by its span, in the order the model reads them: the base's
    /// first, a replaced declaration where it was, a variant's own after.
    pub(crate) declaration_order: HashMap<infracle_syntax::Span, u32>,
    /// What `override X { ... }` did to a declaration, by the span of its name.
    pub field_overrides: HashMap<infracle_syntax::Span, FieldOverrides>,
    /// The names of the declarations that an `override const` writes in place of one of a base.
    pub replaced: HashSet<infracle_syntax::Span>,
}

/// The `override X { ... }` clauses of one declaration (docs/variants.md, Overriding fields).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldOverrides {
    /// Each clause, base first. `drift` reports a difference at the last one that writes a field
    /// it compares.
    pub clauses: Vec<FieldOverride>,
    /// The fields of the declaration once every clause is applied, in the order the resolver
    /// reads them: the span of each field's name and of its value, in whichever file wrote it.
    pub fields: Vec<(infracle_syntax::Span, infracle_syntax::Span)>,
}

/// One `override X { ... }` of a declaration (docs/variants.md, Overriding fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldOverride {
    /// The name after `override`.
    pub at: infracle_syntax::Span,
    /// The names of the fields it writes.
    pub fields: Vec<String>,
}

impl Model {
    /// A sort key that puts declarations in the order the model reads them. A variant's
    /// replaced declaration is in another file than its place, so the span alone does not say.
    pub fn declared_at(&self, span: infracle_syntax::Span) -> (u32, u32) {
        match self.declaration_order.get(&span) {
            Some(&n) => (0, n),
            None => (1 + span.file.0, span.start),
        }
    }

    pub fn lookup(&self, name: &str) -> Option<Node> {
        self.names.get(name).copied()
    }

    /// Every declared name with its kind, in name order. A `Property` makes no node, so it is
    /// not among them.
    pub fn declarations(&self) -> Vec<(&str, crate::types::Root)> {
        let mut all: Vec<_> = self
            .names
            .iter()
            .map(|(name, node)| (name.as_str(), node.root()))
            .collect();
        all.sort_by_key(|(name, _)| *name);
        all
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

    /// The domains of the level `level` that hold `c`: where it is placed, and their parents.
    pub fn domains_at(&self, c: ComponentId, level: &str) -> BTreeSet<DomainId> {
        let mut seen = BTreeSet::new();
        let mut stack: Vec<DomainId> = self.component(c).placed.clone();
        let mut found = BTreeSet::new();
        while let Some(d) = stack.pop() {
            if !seen.insert(d) {
                continue;
            }
            let dom = self.domain(d);
            if dom.level.as_deref() == Some(level) {
                found.insert(d);
            }
            stack.extend(dom.parents.iter().copied());
        }
        found
    }

    /// `d` and every domain it is within.
    pub fn domain_and_above(&self, d: DomainId) -> BTreeSet<DomainId> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![d];
        while let Some(d) = stack.pop() {
            if seen.insert(d) {
                stack.extend(self.domain(d).parents.iter().copied());
            }
        }
        seen
    }

    /// The components of role `r` and, through the roles that are members of a shards role, of
    /// those roles, each once, in order (docs/cluster-mode.md).
    /// A cycle of such roles, which `check` reports, is read once.
    pub fn flat_members(&self, r: RoleId) -> Vec<ComponentId> {
        let mut out = Vec::new();
        let mut seen = vec![r];
        let mut todo = vec![r];
        while let Some(r) = todo.pop() {
            let role = self.role(r);
            for &c in &role.members {
                if !out.contains(&c) {
                    out.push(c);
                }
            }
            // Depth first, in declaration order.
            for &s in role.shard_roles.iter().rev() {
                if !seen.contains(&s) {
                    seen.push(s);
                    todo.push(s);
                }
            }
        }
        out
    }

    /// The units role `r` counts and how many must be up (docs/replicas.md). Without
    /// `replicas` each member is a unit and `k` is `needs`. With it, `k` leaves `replicas -
    /// needs` units to fail; with `spreadOver`, a unit is the members in one domain of that
    /// level. A member `check` refuses (`SpreadUnplaced`) is a unit of its own.
    pub fn quorum(&self, r: RoleId) -> Quorum {
        let role = self.role(r);
        let Some(replicas) = &role.replicas else {
            return Quorum {
                units: role.members.iter().map(|&c| vec![c]).collect(),
                // Read for every user at once, a shards role needs each member; a role that
                // blocks writes without a standby needs one.
                k: if role.shards {
                    role.members.len() as u32
                } else if role.blocks_without_standby {
                    role.needs + 1
                } else {
                    role.needs
                },
            };
        };
        let mut units: Vec<Vec<ComponentId>> = Vec::new();
        let mut keys: Vec<Option<DomainId>> = Vec::new();
        for &c in &role.members {
            let key = replicas.spread.as_deref().and_then(|level| {
                let at = self.domains_at(c, level);
                (at.len() == 1).then(|| *at.first().expect("one domain"))
            });
            match keys.iter().position(|k| key.is_some() && *k == key) {
                Some(i) => units[i].push(c),
                None => {
                    keys.push(key);
                    units.push(vec![c]);
                }
            }
        }
        let k = (units.len() as u32).saturating_sub(replicas.count.saturating_sub(role.needs));
        Quorum { units, k }
    }
    /// Why role `r`'s `sla` does not hold for its configuration, `None` when it does or the
    /// role states no condition (`slaAcross`, docs/presets.md).
    pub fn sla_shortfall(&self, r: RoleId) -> Option<SlaShortfall> {
        let role = self.role(r);
        let level = role.sla_across.as_deref()?;
        let quorum = self.quorum(r);
        if quorum.k > 1 {
            return Some(SlaShortfall::Needs(quorum.k));
        }
        if role.members.is_empty() {
            return Some(SlaShortfall::OneDomain(None));
        }
        // Only a placement the model states can refute the condition: a member in no domain
        // of the level may be in any (a generated standby whose zone the state omits).
        let mut shared: Option<BTreeSet<DomainId>> = None;
        for &c in &role.members {
            let at = self.domains_at(c, level);
            if at.is_empty() || self.component(c).one_of.is_some() {
                return None;
            }
            shared = Some(match shared {
                None => at,
                Some(s) => s.intersection(&at).copied().collect(),
            });
        }
        // A member in several domains of the level stops with any of them, so the condition
        // fails when one domain holds every member.
        shared.and_then(|s| s.first().map(|&d| SlaShortfall::OneDomain(Some(d))))
    }
    pub fn service(&self, id: ServiceId) -> &Service {
        &self.services[id.index()]
    }
    pub fn scenario(&self, id: ScenarioId) -> &Scenario {
        &self.scenarios[id.index()]
    }
    pub fn network(&self, id: NetworkId) -> &Network {
        &self.networks[id.index()]
    }
    pub fn link(&self, id: LinkId) -> &Link {
        &self.links[id.index()]
    }
    pub fn flow(&self, id: FlowId) -> &Flow {
        &self.flows[id.index()]
    }
    pub fn firewall(&self, id: FirewallId) -> &Firewall {
        &self.firewalls[id.index()]
    }

    /// Every marked deny: the ones [`Model::statements`] leaves out, since nothing that asks what an
    /// attacker may reach reads them.
    pub fn maybe_denies(&self) -> impl Iterator<Item = &Statement> {
        let sets = self.permission_sets.iter().map(|s| &s.maybe_deny);
        let policies = self.policies.iter().map(|x| &x.maybe_deny);
        let guardrails = self.guardrails.iter().chain(&self.unread_guardrails);
        let guardrails = guardrails.map(|g| &g.maybe_deny);
        sets.chain(policies).chain(guardrails).flatten()
    }

    /// Every statement of the permission sets, the policies and the guardrails that is read as
    /// there: each but the marked denies ([`Model::maybe_denies`]).
    pub fn statements(&self) -> impl Iterator<Item = &Statement> {
        self.permission_sets
            .iter()
            .flat_map(|s| s.allow.iter().chain(&s.deny))
            .chain(
                self.policies
                    .iter()
                    .flat_map(|x| x.allow.iter().chain(&x.deny)),
            )
            .chain(
                self.guardrails
                    .iter()
                    .flat_map(|g| g.deny.iter().chain(g.ceiling.iter().flatten())),
            )
    }

    /// The keys the data of `c` is lost with: those of its `encryptedWith`, and in turn the keys
    /// that encrypt them, each once, nearest first.
    pub fn keys_of(&self, c: ComponentId) -> Vec<ComponentId> {
        let mut out: Vec<ComponentId> = Vec::new();
        let mut at = vec![c];
        while let Some(x) = at.pop() {
            for k in &self.component(x).encrypted_with {
                if !out.contains(&k.key) {
                    out.push(k.key);
                    at.insert(0, k.key);
                }
            }
        }
        out
    }

    /// The components whose code `c` runs: those of its `codeFrom`, and in turn theirs, each once,
    /// nearest first and without `c`. Each comes with the one that takes its code from it.
    fn code_steps(&self, c: ComponentId) -> Vec<(ComponentId, ComponentId)> {
        let mut out: Vec<(ComponentId, ComponentId)> = Vec::new();
        if self.component(c).code_from.is_empty() {
            return out;
        }
        let mut seen = vec![false; self.components.len()];
        seen[c.index()] = true;
        let mut at = c;
        for next in 0.. {
            for &source in &self.component(at).code_from {
                if !std::mem::replace(&mut seen[source.index()], true) {
                    out.push((source, at));
                }
            }
            match out.get(next) {
                Some(&(source, _)) => at = source,
                None => break,
            }
        }
        out
    }

    /// The components whose code `c` runs, at any depth, nearest first and without `c`.
    pub fn code_of(&self, c: ComponentId) -> Vec<ComponentId> {
        self.code_steps(c).into_iter().map(|(s, _)| s).collect()
    }

    /// The shortest way the code of `source` gets into `c`: `source` first, `c` last. `c` alone when
    /// they are one.
    pub fn code_path(&self, source: ComponentId, c: ComponentId) -> Vec<ComponentId> {
        let steps = self.code_steps(c);
        let mut out = vec![source];
        while let Some(&(_, into)) = steps.iter().find(|(s, _)| Some(s) == out.last()) {
            out.push(into);
        }
        out
    }

    pub fn permission_set(&self, id: PermissionSetId) -> &PermissionSet {
        &self.permission_sets[id.index()]
    }
    pub fn account(&self, id: AccountId) -> &Account {
        &self.accounts[id.index()]
    }
    pub fn policy(&self, id: PolicyId) -> &Policy {
        &self.policies[id.index()]
    }
    pub fn guardrail(&self, id: GuardrailId) -> &Guardrail {
        &self.guardrails[id.index()]
    }
    pub fn unread_guardrail(&self, id: UnreadGuardrailId) -> &Guardrail {
        &self.unread_guardrails[id.index()]
    }

    /// Whether a check asks what a right lets somebody do.
    pub fn asks_of_permissions(&self) -> bool {
        !self.cannot.is_empty()
            || !self.can.is_empty()
            || self.compromise.iter().any(|c| c.permissions)
    }

    /// Whether a check asks where the network lets somebody connect: every `resistsCompromise`, and a
    /// `cannot` with footholds.
    pub fn asks_of_connections(&self) -> bool {
        !self.compromise.is_empty() || self.cannot.iter().any(|c| c.footholds.is_some())
    }

    /// Whether a check joins the two: an attacker who takes over components and uses their permissions.
    pub fn joins_permissions(&self) -> bool {
        self.compromise.iter().any(|c| c.permissions)
            || self.cannot.iter().any(|c| c.footholds.is_some())
    }

    /// Whether `field` of the declaration whose name is at `span` is written by an `override`: an
    /// `override X { ... }` with the field, or an `override const X`, which writes them all.
    pub fn is_overridden(&self, span: Span, field: &str) -> bool {
        if self.replaced.contains(&span) {
            return true;
        }
        let clauses = self.field_overrides.get(&span).map(|o| &o.clauses);
        let mut clauses = clauses.into_iter().flatten();
        clauses.any(|c| c.fields.iter().any(|f| f == field))
    }

    /// The account that says that no denial is missing in `a`: `a` itself, or the nearest above it.
    pub fn no_unseen_denials(&self, a: AccountId) -> Option<AccountId> {
        self.says(a, |a| a.no_unseen_denials)
    }

    /// `a`, or the nearest account above it, of which `claim` holds.
    fn says(&self, a: AccountId, claim: impl Fn(&Account) -> bool) -> Option<AccountId> {
        let above = std::iter::successors(Some(a), |&a| self.account(a).part_of);
        let mut above = above.take(self.accounts.len());
        above.find(|&a| claim(self.account(a)))
    }

    /// Whether `x` is a function or a service that the import wrote: the provider calls it for whoever may, and nobody
    /// connects to it (docs/callers.md, Decision 4). The resource of its address says so, whatever an `override` makes of
    /// its `type`, then its own type and what this extends. A container of an import that names neither may be a service.
    pub fn is_called(&self, x: ComponentId) -> bool {
        const RESOURCES: [&str; 5] = [
            "aws_lambda_function",
            "google_cloud_run_service",
            "google_cloud_run_v2_service",
            "google_cloudfunctions_function",
            "google_cloudfunctions2_function",
        ];
        const TYPES: [&str; 5] = [
            "aws.Lambda",
            "gcp.CloudRun",
            "gcp.CloudRunGpu",
            "gcp.CloudRunGpuZonalRedundancy",
            "gcp.CloudFunctions",
        ];
        let c = self.component(x);
        if c.terraform.is_none() && !c.marked {
            return false;
        }
        let mut names: Vec<&str> = Vec::new();
        let mut at = self.types.get(&c.name);
        while let Some(entry) = at.and_then(|k| self.registry.types.get(k)) {
            names.push(&entry.name);
            at = entry.parent.as_ref();
        }
        match &c.terraform {
            Some(t) => {
                let address = crate::terraform::state::Address::new(&t.address);
                if RESOURCES.contains(&address.tf_type()) {
                    return true;
                }
            }
            None if c.ty.as_deref() == Some("container") && !names.contains(&"aws.EcsTask") => {
                return true;
            }
            None => {}
        }
        c.ty.as_deref() == Some("function") || names.iter().any(|n| TYPES.contains(n))
    }

    /// Whether somebody may call `x` whom the model does not name: it [is called](Self::is_called), and neither it nor
    /// its account says that there is nobody. What `x` says itself counts first.
    pub fn may_have_unseen_callers(&self, x: ComponentId) -> bool {
        let c = self.component(x);
        let settled = c.no_unseen_callers.unwrap_or_else(|| {
            c.account
                .and_then(|a| self.says(a, |a| a.no_unseen_callers))
                .is_some()
        });
        !settled && self.is_called(x)
    }

    /// Whether some part of the model is called by the provider, or lets somebody send whom it does not name.
    pub fn reads_calls(&self) -> bool {
        let mut all = (0..self.components.len() as u32).map(ComponentId);
        all.any(|x| self.component(x).senders_unread || self.is_called(x))
    }

    /// Whether account `x` is `a` or below it by `partOf`, at any depth (`within(a)`).
    pub fn within(&self, x: AccountId, a: AccountId) -> bool {
        let mut at = Some(x);
        let mut hops = 0;
        while let Some(y) = at {
            if y == a {
                return true;
            }
            hops += 1;
            if hops > self.accounts.len() {
                return false;
            }
            at = self.account(y).part_of;
        }
        false
    }

    pub fn service_ids(&self) -> impl Iterator<Item = ServiceId> {
        (0..self.services.len() as u32).map(ServiceId)
    }

    pub fn role_ids(&self) -> impl Iterator<Item = RoleId> {
        (0..self.roles.len() as u32).map(RoleId)
    }

    pub fn flow_ids(&self) -> impl Iterator<Item = FlowId> {
        (0..self.flows.len() as u32).map(FlowId)
    }

    pub fn link_ids(&self) -> impl Iterator<Item = LinkId> {
        (0..self.links.len() as u32).map(LinkId)
    }

    /// The networks an end of a flow is on.
    pub fn endpoint_networks(&self, e: Endpoint, reading: Reading) -> Vec<NetworkId> {
        match e {
            Endpoint::Component(c) => self.component(c).attaches.read(reading),
            Endpoint::Network(n) => vec![n],
        }
    }

    /// Every node that takes part in the structure function (everything but scenarios),
    /// services first, then roles, components, domains, networks, links and flows.
    pub fn nodes(&self) -> impl Iterator<Item = Node> {
        let n = |len: usize| 0..len as u32;
        n(self.services.len())
            .map(|i| Node::Service(ServiceId(i)))
            .chain(n(self.roles.len()).map(|i| Node::Role(RoleId(i))))
            .chain(n(self.components.len()).map(|i| Node::Component(ComponentId(i))))
            .chain(n(self.domains.len()).map(|i| Node::Domain(DomainId(i))))
            .chain(n(self.networks.len()).map(|i| Node::Network(NetworkId(i))))
            .chain(n(self.links.len()).map(|i| Node::Link(LinkId(i))))
            .chain(n(self.flows.len()).map(|i| Node::Flow(FlowId(i))))
    }

    pub fn node_name(&self, n: Node) -> &str {
        match n {
            Node::Domain(d) => &self.domain(d).name,
            Node::Component(c) => &self.component(c).name,
            Node::Role(r) => &self.role(r).name,
            Node::Service(s) => &self.service(s).name,
            Node::Scenario(s) => &self.scenario(s).name,
            Node::Network(n) => &self.network(n).name,
            Node::Link(l) => &self.link(l).name,
            Node::Flow(f) => &self.flow(f).name,
            Node::Firewall(f) => &self.firewall(f).name,
            Node::PermissionSet(p) => &self.permission_set(p).name,
            Node::Account(a) => &self.account(a).name,
            Node::Policy(p) => &self.policy(p).name,
            Node::Guardrail(g) => &self.guardrail(g).name,
            Node::UnreadGuardrail(g) => &self.unread_guardrail(g).name,
        }
    }

    pub fn node_span(&self, n: Node) -> Span {
        match n {
            Node::Domain(d) => self.domain(d).span,
            Node::Component(c) => self.component(c).span,
            Node::Role(r) => self.role(r).span,
            Node::Service(s) => self.service(s).span,
            Node::Scenario(s) => self.scenario(s).span,
            Node::Network(n) => self.network(n).span,
            Node::Link(l) => self.link(l).span,
            Node::Flow(f) => self.flow(f).span,
            Node::Firewall(f) => self.firewall(f).span,
            Node::PermissionSet(p) => self.permission_set(p).span,
            Node::Account(a) => self.account(a).span,
            Node::Policy(p) => self.policy(p).span,
            Node::Guardrail(g) => self.guardrail(g).span,
            Node::UnreadGuardrail(g) => self.unread_guardrail(g).span,
        }
    }

    pub fn basic_name(&self, b: Basic) -> &str {
        match b {
            Basic::Domain(d) => &self.domain(d).name,
            Basic::Component(c) => &self.component(c).name,
            Basic::Role(r) => &self.role(r).name,
            Basic::Network(n) => &self.network(n).name,
            Basic::Link(l) => &self.link(l).name,
        }
    }

    pub fn basic_span(&self, b: Basic) -> Span {
        match b {
            Basic::Domain(d) => self.domain(d).span,
            Basic::Component(c) => self.component(c).span,
            Basic::Role(r) => self.role(r).span,
            Basic::Network(n) => self.network(n).span,
            Basic::Link(l) => self.link(l).span,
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
            Basic::Network(n) => self.network(n).figures.clone(),
            Basic::Link(l) => self.link(l).figures.clone(),
        }
    }
}
