use infracle_syntax::{SourceMap, Span};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    Syntax,
    /// The text is a form of the notation before the TypeScript-like one.
    OldForm,
    UnknownKind,
    UnknownClause,
    InvalidClause,
    UnknownPredicate,
    UnknownMethod,
    UnknownReference,
    UnknownModule,
    /// A library imports itself, directly or through other libraries.
    ImportCycle,
    WrongKind,
    BadArity,
    DuplicateDeclaration,
    /// `override` or `delete` names something the base model does not declare, or a file with
    /// no `extends` writes one.
    NotInBase,
    /// A name `delete` removed is still used by a declaration or a check that stayed.
    DeletedInUse,
    /// A name is also the name of a built-in type or of an imported one.
    NameOverlap,
    /// A value does not meet a constraint of its type, or an interface loosens its parent's.
    ConstraintViolation,
    /// A name refers to a declaration whose type is not the one the field asks for.
    TypeMismatch,
    /// A field the type requires is not written.
    MissingField,
    /// Interfaces extend each other in a cycle.
    ExtendsCycle,
    RequiresCycle,
    WithinCycle,
    RoleUnderfilled,
    /// A member of a role with `spreadOver` is not in exactly one domain of that level.
    SpreadUnplaced,
    /// No placement of the members keeps them in two domains, as the role's `apart` says
    /// (docs/unknown-placement.md).
    ApartBroken,
    /// A role with no `replicas` or `mode` needs two or more of its members, and at most half: any
    /// `needs` of them serve, which a store that keeps copies does not do (docs/replicas.md).
    QuorumUnstated,
    /// A backup of a role with `replicas` does not say whether the data moves into it or is
    /// copied (`flushes`, docs/replicas.md).
    FlushUnstated,
    /// The end of a flow needs what requires the flow, so only the flow is counted
    /// (docs/network.md).
    FlowEndNotCounted,
    PrimaryMissing,
    PrimaryAmbiguous,
    /// A role with `switchover` and no `mode` marks some members `primary`, but not as many as
    /// it `needs` (docs/transitions.md).
    PrimaryCountNotNeeds,
    /// A role that is a route hop has a member off the route's network, or members on
    /// different networks (docs/transitions.md).
    RoleHopUnattached,
    SwitchoverMissing,
    BackupIntervalMissing,
    DetectionMissing,
    RetentionMissing,
    FailoverNeedsOne,
    /// A role's `degradedBelow` is under its `needs`.
    DegradedBelowUnderNeeds,
    UnplacedComponent,
    OrphanComponent,
    UnusedBackupClause,
    /// A role's `degradedBelow` is over its member count: it is never `up`.
    DegradedBelowUnreachable,
    /// Under `--basis sla`, a role with an `sla` is one basic event, so a command that reads the
    /// level of a service that requires it cannot read its `degradedBelow`. Added by the
    /// commands that read levels, not by `check`.
    DegradedBelowUnderSla,
    VacuousScenario,
    UnusedInterface,
    /// Under `--basis sla`, an event a checked target depends on has `sla` 100, so it never
    /// fails. Added by the commands that read figures, not by `check`.
    PerfectSla,
    /// A flow has no path from its start to its end.
    Unreachable,
    /// A component a route or a flow uses has no `attaches`.
    NotAttached,
    /// A route sends through a link that is not attached to the network or any it is part of.
    LinkNotAttached,
    /// Networks are `partOf` each other in a cycle.
    PartOfCycle,
    /// A flow has more paths than the limit.
    PathLimit,
    /// A declaration writes a `terraform` address the state does not have.
    DriftMissing,
    /// A declaration and the state's resource differ in a field the generator makes.
    DriftMismatch,
    /// A declaration is of another kind than the state's resource makes (a Role for a
    /// database that is not Multi-AZ).
    DriftKind,
    /// A resource the generator declares is in the state, and no declaration writes its address.
    DriftUnmodeled,
    /// A compromisable component that has no `guardedBy`, which the attacker of some
    /// `resistsCompromise` can connect to (docs/compromise.md).
    Unguarded,
    /// A component with no `type` and no `compromisable`, which the attacker of some
    /// `resistsCompromise` can connect to: it was counted as not compromisable (docs/compromise.md).
    Untyped,
    /// A channel (`deliversTo`) with neither `senders` nor `sendersAll`: anyone is counted as able
    /// to put a message in it (docs/compromise.md, S3).
    UnrestrictedChannel,
    /// A `resistsCompromise` without `.from`, and no network is named `Internet`.
    NoAttackerOrigin,
    /// A `maxLag` on a role without `replication: "async"`: nothing reads it (docs/rpo.md).
    UnusedMaxLag,
    /// A `maxRepair` below the `mttr` of the same event, after the type's defaults and any
    /// `override` (docs/language-reference.md).
    MaxRepairBelowMttr,
    /// A service whose `requires` has no entry without `soft`: it is never down.
    NoHardRequirement,
    /// `switchover`, or `primary(R)`, on a role without `mode: "failover"`: nothing reads it.
    NotFailover,
    /// A firewall's `allows`, or a channel's `senders`, names only parts that never connect: not
    /// compromisable and no `forwardsTo`. The entry admits nothing in the compromise checks.
    NeverConnects,
    /// A relay forwards to a function and to no channel that delivers to it. The provider calls a function, and what
    /// is read here is a connection, which its firewall and its network may stop (docs/callers.md, Decision 2).
    ConnectsToFunction,
    /// A component the compromise checks connect to or through attaches no network, so nothing
    /// reaches it.
    Unattached,
    /// A `resistsCompromise` without `.withPermissions()` in a model where compute that can be taken over runs as a
    /// permission set: its `met` says nothing of what the set may do (docs/permission-questions.md, Decision 9).
    PermissionsNotRead,
    /// A role's configuration falls outside what its `sla` measures (`slaAcross`): under
    /// `--basis sla` its members count in place of the contract (docs/presets.md).
    SlaConditionUnmet,
    /// A scenario with `after` stops a member of a ring or a consensus role, which reads every
    /// event as happening at the start (docs/ordered-failures.md).
    OrderNotRead,
    /// A pattern of a permission statement, or of a `cannot` (its subject, an exception or its
    /// target), matches no declaration of the kinds it is matched against (docs/permissions.md).
    UnmatchedPattern,
    /// A `cannot` on a component that runs as no permission set: it is met with nothing to
    /// escalate from (P46).
    VacuousSubject,
    /// A `cannot(X, "hold", target)` whose target names a set the attacker holds from the start:
    /// it is unmet whatever the sets allow (P46).
    HeldFromStart,
    /// An `Account` with `noUnseenDenials`, and nothing in the model that stands for denials unseen in it: the
    /// claim settles nothing (docs/permission-questions.md, Decision 12). Or `noUnseenCallers` where no function or
    /// service of an import is (docs/callers.md, Decision 4).
    VacuousClaim,
    /// A permission set on the way of a `can(...).during(S)` that has no `requires`: nobody says what has to be
    /// up to use it (docs/permission-questions.md, Decision 5).
    RequiresMissing,
    /// A `grant` that names a component without `shareable`: it has no policy to rewrite, so the
    /// statement gives nothing there (docs/data-policies.md, Decision 5).
    NotShareable,
    /// An `admits` names an account to let in a set that carries none: a set with no `account` is
    /// in no account, so the entry does not reach it (docs/data-policies.md, Decision 6).
    AdmitsNoAccount,
    /// `caller(K)` beside a key without `caller`: a reader is asked for no key, since the data may
    /// be under the other one alone (docs/data-policies.md, Decision 7).
    KeyNotRequired,
    /// A `Policy` with an `account` is attached to a set of another account
    /// (docs/grant-scope.md, Scope): AWS attaches a policy only within its account.
    PolicyAccount,
}

impl Code {
    pub fn severity(self) -> Severity {
        match self {
            Code::UnplacedComponent
            | Code::OrphanComponent
            | Code::UnusedBackupClause
            | Code::DegradedBelowUnreachable
            | Code::DegradedBelowUnderSla
            | Code::VacuousScenario
            | Code::QuorumUnstated
            | Code::FlushUnstated
            | Code::FlowEndNotCounted
            | Code::UnusedInterface
            | Code::PerfectSla
            | Code::DriftUnmodeled
            | Code::Unguarded
            | Code::Untyped
            | Code::UnrestrictedChannel
            | Code::UnusedMaxLag
            | Code::MaxRepairBelowMttr
            | Code::NoHardRequirement
            | Code::NotFailover
            | Code::NeverConnects
            | Code::ConnectsToFunction
            | Code::Unattached
            | Code::PermissionsNotRead
            | Code::SlaConditionUnmet
            | Code::OrderNotRead
            | Code::UnmatchedPattern
            | Code::VacuousSubject
            | Code::HeldFromStart
            | Code::VacuousClaim
            | Code::RequiresMissing
            | Code::NotShareable
            | Code::AdmitsNoAccount
            | Code::KeyNotRequired => Severity::Warning,
            _ => Severity::Error,
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

#[derive(Clone, Debug)]
pub struct Diagnostic {
    pub code: Code,
    pub message: String,
    pub span: Span,
}

impl Diagnostic {
    pub fn new(code: Code, span: Span, message: impl Into<String>) -> Self {
        Diagnostic {
            code,
            message: message.into(),
            span,
        }
    }

    pub fn severity(&self) -> Severity {
        self.code.severity()
    }

    /// `path:line:col: error[Code]: message`
    pub fn render(&self, sources: &SourceMap) -> String {
        let sev = match self.severity() {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        format!(
            "{}: {sev}[{}]: {}",
            sources.location(self.span),
            self.code,
            self.message
        )
    }
}

pub fn has_errors(diags: &[Diagnostic]) -> bool {
    diags.iter().any(|d| d.severity() == Severity::Error)
}
