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
    UnknownKind,
    UnknownClause,
    InvalidClause,
    UnknownPredicate,
    UnknownMethod,
    UnknownReference,
    UnknownModule,
    WrongKind,
    BadArity,
    DuplicateDeclaration,
    RequiresCycle,
    WithinCycle,
    RoleUnderfilled,
    PrimaryMissing,
    PrimaryAmbiguous,
    SwitchoverMissing,
    MaxLagMissing,
    BackupIntervalMissing,
    DetectionMissing,
    RetentionMissing,
    FailoverNeedsOne,
    UnplacedComponent,
    OrphanComponent,
    UnusedBackupClause,
    VacuousScenario,
}

impl Code {
    pub fn severity(self) -> Severity {
        match self {
            Code::UnplacedComponent
            | Code::OrphanComponent
            | Code::UnusedBackupClause
            | Code::VacuousScenario => Severity::Warning,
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
