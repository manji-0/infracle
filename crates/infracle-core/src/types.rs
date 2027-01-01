//! The type registry: every `interface` by name, with its root kind, parent, and the defaults
//! and constraints it carries once its parents' are merged in.
//!
//! Types are nominal. `Zone` and `Region` have the same fields, and a name of one is never
//! accepted where the other is asked for; a subtype is found by walking the parent chain.

use infracle_syntax::{Kind, Span, TypeExpr, Value, ValueKind};
use std::collections::HashMap;

/// The built-in kind every type descends from, and so which model nodes its declarations make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Root {
    Domain,
    Component,
    Role,
    Service,
    Scenario,
    Property,
    Network,
    Link,
    Flow,
    /// A rule that admits connections (docs/compromise.md). Not a basic event.
    Firewall,
    /// One identity and what it may do (docs/permissions.md). Not a basic event.
    PermissionSet,
    /// A unit of IAM scope (docs/grant-scope.md). Not a basic event.
    Account,
    /// A document attached to a permission set (docs/grant-scope.md). Not a basic event.
    Policy,
    /// A deny that binds sets from outside them (docs/grant-scope.md). Not a basic event.
    Guardrail,
}

impl Root {
    pub const ALL: [Root; 14] = [
        Root::Domain,
        Root::Component,
        Root::Role,
        Root::Service,
        Root::Scenario,
        Root::Property,
        Root::Network,
        Root::Link,
        Root::Flow,
        Root::Firewall,
        Root::PermissionSet,
        Root::Account,
        Root::Policy,
        Root::Guardrail,
    ];

    /// The name of the built-in type, as written after `extends`.
    pub fn type_name(self) -> &'static str {
        match self {
            Root::Domain => "Domain",
            Root::Component => "Component",
            Root::Role => "Role",
            Root::Service => "Service",
            Root::Scenario => "Scenario",
            Root::Property => "Property",
            Root::Network => "Network",
            Root::Link => "Link",
            Root::Flow => "Flow",
            Root::Firewall => "Firewall",
            Root::PermissionSet => "PermissionSet",
            Root::Account => "Account",
            Root::Policy => "Policy",
            Root::Guardrail => "Guardrail",
        }
    }

    /// The word the diagnostics use for a declaration of this root.
    pub fn word(self) -> &'static str {
        match self {
            Root::Domain => "domain",
            Root::Component => "component",
            Root::Role => "role",
            Root::Service => "service",
            Root::Scenario => "scenario",
            Root::Property => "property",
            Root::Network => "network",
            Root::Link => "link",
            Root::Flow => "flow",
            Root::Firewall => "firewall",
            Root::PermissionSet => "permission set",
            Root::Account => "account",
            Root::Policy => "policy",
            Root::Guardrail => "guardrail",
        }
    }

    pub fn fields(self) -> &'static [FieldSpec] {
        match self {
            Root::Domain => DOMAIN,
            Root::Component => COMPONENT,
            Root::Role => ROLE,
            Root::Service => SERVICE,
            Root::Scenario => SCENARIO,
            Root::Property => PROPERTY,
            Root::Network => NETWORK,
            Root::Link => LINK,
            Root::Flow => FLOW,
            Root::Firewall => FIREWALL,
            Root::PermissionSet => PERMISSION_SET,
            Root::Account => ACCOUNT,
            Root::Policy => POLICY,
            Root::Guardrail => GUARDRAIL,
        }
    }

    pub fn field(self, name: &str) -> Option<&'static FieldSpec> {
        self.fields().iter().find(|f| f.name == name)
    }
}

/// How the value of a field is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// Any string.
    Text,
    /// One of these strings.
    Words(&'static [&'static str]),
    /// A number from 0 to 100.
    Percent,
    /// A number of at least 1, or above 0.
    Number,
    /// A number of 0 or more, decimals allowed.
    Amount,
    Duration,
    Flag,
    /// Names of declarations of these roots. A name may be wrapped in one of `words`, as in
    /// `word(...)`.
    Relation {
        to: &'static [Root],
        words: &'static [&'static str],
    },
    /// The form of a property.
    Form,
    /// The route table of a network: `{ OnPrem: [Dx1, Dx2], default: NatA }`.
    Routes,
    /// The statements of a permission set, `[read(Orders), assume(Deployer).from(CorpLan)]`, or
    /// the entries of a component's `admits`, `[read(App), any(Prod)]`.
    Statements,
    /// The sets a guardrail binds: permission sets, accounts and patterns, `[Org, "Ci*"]`.
    Bounds,
}

impl Shape {
    /// The kind of literal a field of this shape takes, or `None` for a relation or a form.
    pub fn kind(self) -> Option<Kind> {
        match self {
            Shape::Text | Shape::Words(_) => Some(Kind::String),
            Shape::Percent | Shape::Number | Shape::Amount => Some(Kind::Number),
            Shape::Duration => Some(Kind::Duration),
            Shape::Flag => Some(Kind::Boolean),
            Shape::Relation { .. }
            | Shape::Form
            | Shape::Routes
            | Shape::Statements
            | Shape::Bounds => None,
        }
    }

    pub fn is_relation(self) -> bool {
        matches!(self, Shape::Relation { .. })
    }

    /// Whether the value is names of declarations, read when the relations are, and so not
    /// a literal a constraint or a default can hold.
    pub fn is_read_with_relations(self) -> bool {
        matches!(
            self,
            Shape::Relation { .. } | Shape::Routes | Shape::Statements | Shape::Bounds
        )
    }
}

#[derive(Debug)]
pub struct FieldSpec {
    pub name: &'static str,
    pub shape: Shape,
    /// Only an `interface` may set it: a declaration takes it from its type.
    pub interface_only: bool,
    /// Every declaration of the root must give it, unless its type has a default for it.
    pub required: bool,
}

impl FieldSpec {
    /// The `MissingField` message for the declaration `decl` that does not give this field.
    pub fn missing(&self, decl: &str) -> String {
        let name = self.name;
        match self.shape {
            Shape::Form => {
                format!("`{decl}` needs a `{name}` form such as `{name}: singleActive(Role)`")
            }
            Shape::Relation { .. } | Shape::Routes | Shape::Statements | Shape::Bounds => {
                format!("`{decl}` needs `{name}`")
            }
            _ => format!("`{decl}` needs a `{name}`"),
        }
    }
}

const fn field(name: &'static str, shape: Shape) -> FieldSpec {
    FieldSpec {
        name,
        shape,
        interface_only: false,
        required: false,
    }
}

/// A field every declaration of the root must give (`MissingField` otherwise).
const fn needed(name: &'static str, shape: Shape) -> FieldSpec {
    FieldSpec {
        required: true,
        ..field(name, shape)
    }
}

const fn relation(
    name: &'static str,
    to: &'static [Root],
    words: &'static [&'static str],
) -> FieldSpec {
    field(name, Shape::Relation { to, words })
}

const DOMAIN: &[FieldSpec] = &[
    needed("label", Shape::Text),
    field("description", Shape::Text),
    FieldSpec {
        name: "level",
        shape: Shape::Text,
        interface_only: true,
        required: false,
    },
    field("estimate", Shape::Percent),
    field("mtbf", Shape::Duration),
    field("mttr", Shape::Duration),
    field("maxRepair", Shape::Duration),
    relation("in", &[Root::Domain], &[]),
];

const COMPONENT: &[FieldSpec] = &[
    needed("label", Shape::Text),
    field("description", Shape::Text),
    field("type", Shape::Text),
    field("scope", Shape::Words(&["global", "external"])),
    field("sla", Shape::Percent),
    field("estimate", Shape::Percent),
    field("mtbf", Shape::Duration),
    field("mttr", Shape::Duration),
    field("maxRepair", Shape::Duration),
    field("backupInterval", Shape::Duration),
    field("maxRestore", Shape::Duration),
    field("retention", Shape::Duration),
    field("flushes", Shape::Flag),
    field("monthlyCost", Shape::Amount),
    relation("in", &[Root::Domain], &["oneOf"]),
    relation("fulfils", &[Root::Role], &["primary", "share"]),
    relation("requires", &[Root::Role, Root::Flow], &["soft", "start"]),
    relation("backsUp", &[Root::Role], &[]),
    relation("attaches", &[Root::Network], &["uncertain"]),
    relation("guardedBy", &[Root::Firewall], &[]),
    relation("forwardsTo", &[Root::Role], &[]),
    field("keepsSource", Shape::Flag),
    field("passthrough", Shape::Flag),
    relation("deliversTo", &[Root::Role], &[]),
    relation("senders", &[Root::Component, Root::Role], &[]),
    field("sendersAll", Shape::Flag),
    // Somebody may send whom the state does not name (docs/callers.md, Decision 3).
    field("sendersUnread", Shape::Flag),
    // The user's word that the model names whoever calls it (docs/callers.md, Decision 4).
    field("noUnseenCallers", Shape::Flag),
    field("compromisable", Shape::Flag),
    relation("runsAs", &[Root::PermissionSet], &["uncertain"]),
    field("shareable", Shape::Flag),
    field("admits", Shape::Statements),
    relation(
        "encryptedWith",
        &[Root::Component],
        &["caller", "uncertain"],
    ),
    relation("unlocks", &[Root::PermissionSet], &["uncertain"]),
    relation("codeFrom", &[Root::Component], &["uncertain"]),
    relation("account", &[Root::Account], &[]),
    field("address", Shape::Text),
    field("marked", Shape::Flag),
    field("terraform", Shape::Text),
];

const ROLE: &[FieldSpec] = &[
    needed("label", Shape::Text),
    field("description", Shape::Text),
    field("sla", Shape::Percent),
    field("needs", Shape::Number),
    field("degradedBelow", Shape::Number),
    field("replicas", Shape::Number),
    field("spreadOver", Shape::Text),
    field("acks", Shape::Number),
    field("interchangeable", Shape::Flag),
    field("slaAcross", Shape::Text),
    field("apart", Shape::Text),
    field("mode", Shape::Words(&["failover", "consensus", "shards"])),
    field("switchover", Shape::Duration),
    field("failback", Shape::Duration),
    field("withoutStandby", Shape::Words(&["async", "block"])),
    field("fencing", Shape::Flag),
    field("replication", Shape::Words(&["sync", "async", "none"])),
    field("maxLag", Shape::Duration),
    field("quorum", Shape::Words(&["majority"])),
    relation("fulfils", &[Root::Role], &["share"]),
    relation("requires", &[Root::Role, Root::Flow], &["soft", "start"]),
    field("terraform", Shape::Text),
];

const SERVICE: &[FieldSpec] = &[
    needed("label", Shape::Text),
    field("description", Shape::Text),
    field("slo", Shape::Percent),
    field("window", Shape::Duration),
    field("rto", Shape::Duration),
    field("rpo", Shape::Duration),
    field("maxOutages", Shape::Number),
    field("downtimeCost", Shape::Amount),
    relation("requires", &[Root::Role, Root::Flow], &["soft"]),
];

const SCENARIO: &[FieldSpec] = &[
    needed("label", Shape::Text),
    field("description", Shape::Text),
    field("maxDetection", Shape::Duration),
    relation(
        "fails",
        &[Root::Domain, Root::Component, Root::Network, Root::Link],
        &["after"],
    ),
    relation(
        "destroys",
        &[Root::Domain, Root::Component, Root::Network, Root::Link],
        &["after"],
    ),
    relation("corrupts", &[Root::Role], &[]),
];

const PROPERTY: &[FieldSpec] = &[needed("label", Shape::Text), needed("holds", Shape::Form)];

const NETWORK: &[FieldSpec] = &[
    needed("label", Shape::Text),
    field("description", Shape::Text),
    field("sla", Shape::Percent),
    field("estimate", Shape::Percent),
    field("mtbf", Shape::Duration),
    field("mttr", Shape::Duration),
    field("maxRepair", Shape::Duration),
    field("monthlyCost", Shape::Amount),
    relation("in", &[Root::Domain], &[]),
    relation("partOf", &[Root::Network], &[]),
    field("routes", Shape::Routes),
    field("cidr", Shape::Text),
    field("terraform", Shape::Text),
];

const LINK: &[FieldSpec] = &[
    needed("label", Shape::Text),
    field("description", Shape::Text),
    field("type", Shape::Text),
    field("sla", Shape::Percent),
    field("estimate", Shape::Percent),
    field("mtbf", Shape::Duration),
    field("mttr", Shape::Duration),
    field("maxRepair", Shape::Duration),
    field("monthlyCost", Shape::Amount),
    relation("in", &[Root::Domain], &[]),
    FieldSpec {
        required: true,
        ..relation("between", &[Root::Network], &[])
    },
    relation("entersAt", &[Root::Network], &[]),
    relation("partOf", &[Root::Network], &[]),
    field("terraform", Shape::Text),
];

const FLOW: &[FieldSpec] = &[
    needed("label", Shape::Text),
    field("description", Shape::Text),
    FieldSpec {
        required: true,
        ..relation("from", &[Root::Component, Root::Network], &[])
    },
    FieldSpec {
        required: true,
        ..relation("to", &[Root::Component, Root::Network], &[])
    },
];

const FIREWALL: &[FieldSpec] = &[
    needed("label", Shape::Text),
    field("description", Shape::Text),
    relation(
        "allows",
        &[Root::Firewall, Root::Component, Root::Network],
        &[],
    ),
    field("allowsAll", Shape::Flag),
    field("terraform", Shape::Text),
];

const PERMISSION_SET: &[FieldSpec] = &[
    needed("label", Shape::Text),
    field("description", Shape::Text),
    field("allow", Shape::Statements),
    field("deny", Shape::Statements),
    relation(
        "trusts",
        &[Root::PermissionSet, Root::Account],
        &["uncertain"],
    ),
    relation("account", &[Root::Account], &[]),
    relation("policies", &[Root::Policy], &[]),
    field("anyone", Shape::Flag),
    relation("createdBy", &[Root::PermissionSet], &[]),
    // What has to be up to use the set (docs/permission-questions.md, Decision 5).
    relation("requires", &[Root::Role, Root::Flow], &[]),
    field("marked", Shape::Flag),
    field("terraform", Shape::Text),
];

const ACCOUNT: &[FieldSpec] = &[
    needed("label", Shape::Text),
    field("description", Shape::Text),
    relation("partOf", &[Root::Account], &[]),
    // The user's word that no denial is missing there (docs/permission-questions.md, Decision 12).
    field("noUnseenDenials", Shape::Flag),
    // The same for whoever calls a function or a service there (docs/callers.md, Decision 4).
    field("noUnseenCallers", Shape::Flag),
    field("terraform", Shape::Text),
];

const POLICY: &[FieldSpec] = &[
    needed("label", Shape::Text),
    field("description", Shape::Text),
    field("allow", Shape::Statements),
    field("deny", Shape::Statements),
    relation("account", &[Root::Account], &[]),
    field("marked", Shape::Flag),
    field("terraform", Shape::Text),
];

const GUARDRAIL: &[FieldSpec] = &[
    needed("label", Shape::Text),
    field("description", Shape::Text),
    field("deny", Shape::Statements),
    field("allow", Shape::Statements),
    field("bounds", Shape::Bounds),
    relation("over", &[Root::Account], &[]),
    relation("account", &[Root::Account], &[]),
    // The accounts that administer it (docs/guardrail-import.md, Decision 4).
    relation("managedFrom", &[Root::Account], &[]),
    // The accounts of the denials it stands for (docs/permission-questions.md, Decision 12).
    relation("unseenIn", &[Root::Account], &[]),
    field("marked", Shape::Flag),
    field("terraform", Shape::Text),
];

/// The fields an `interface` may set on its own account, whatever its root: they describe the
/// interface, are listed by `infracle presets`, and are never inherited.
pub const NOTES: [&str; 3] = ["label", "source", "asOf"];

/// A default an interface sets, with the interface that wrote it.
#[derive(Clone, Debug)]
pub struct FieldDefault {
    pub name: String,
    pub name_span: Span,
    pub value: Value,
    pub origin: String,
}

/// A constraint an interface states, with the interface that wrote it.
#[derive(Clone, Debug)]
pub struct Constraint {
    pub name: String,
    pub name_span: Span,
    pub ty: TypeExpr,
    /// For a constraint that names a type, the key of that type.
    pub named: Option<String>,
    pub origin: String,
}

/// An interface after its parents are merged in: a child's default replaces a parent's, and a
/// child's constraint replaces a parent's only when it is at least as strict.
#[derive(Clone, Debug)]
pub struct TypeEntry {
    /// The name in messages: `Zone`, or `aws.Ec2Instance` for a built-in module's.
    pub name: String,
    pub root: Root,
    /// The key of the type it extends. `None` for a root.
    pub parent: Option<String>,
    pub defaults: Vec<FieldDefault>,
    pub constraints: Vec<Constraint>,
    /// Where it is declared. `None` for a built-in type.
    pub decl: Option<Span>,
    /// Whether the registry holds the finished entry. A type whose `extends` chain is broken
    /// is declared but unusable, and says nothing more.
    pub usable: bool,
}

impl TypeEntry {
    pub fn default(&self, name: &str) -> Option<&FieldDefault> {
        self.defaults.iter().find(|d| d.name == name)
    }

    pub fn constraint(&self, name: &str) -> Option<&Constraint> {
        self.constraints.iter().find(|c| c.name == name)
    }
}

/// The span of a type that has no source text.
pub const BUILTIN_SPAN: Span = Span {
    file: infracle_syntax::FileId(u32::MAX),
    start: 0,
    end: 0,
};

#[derive(Default)]
pub struct Registry {
    /// Every type by key: the bare name for a built-in or local one, `module.Name` for a
    /// type of a built-in module.
    pub types: HashMap<String, TypeEntry>,
    /// The names a file can write, and the key each one stands for.
    pub scope: HashMap<String, String>,
}

impl Registry {
    /// The built-in types: the nine roots, and `Region` and `Zone` under `Domain`.
    pub fn with_builtins() -> Registry {
        let mut r = Registry::default();
        for root in Root::ALL {
            r.insert_builtin(root.type_name(), root, None, &[]);
        }
        r.insert_builtin("Region", Root::Domain, Some("Domain"), &["region"]);
        r.insert_builtin("Zone", Root::Domain, Some("Domain"), &["zone"]);
        r
    }

    fn insert_builtin(&mut self, name: &str, root: Root, parent: Option<&str>, level: &[&str]) {
        let constraints = level
            .iter()
            .map(|l| Constraint {
                name: "level".into(),
                name_span: BUILTIN_SPAN,
                ty: TypeExpr::Literal(Value {
                    kind: ValueKind::Str((*l).into()),
                    span: BUILTIN_SPAN,
                }),
                named: None,
                origin: name.into(),
            })
            .collect();
        self.types.insert(
            name.into(),
            TypeEntry {
                name: name.into(),
                root,
                parent: parent.map(String::from),
                defaults: Vec::new(),
                constraints,
                decl: None,
                usable: true,
            },
        );
        self.scope.insert(name.into(), name.into());
    }

    /// The type a name stands for in a file.
    pub fn lookup(&self, name: &str) -> Option<&TypeEntry> {
        self.types.get(self.scope.get(name)?)
    }

    pub fn key(&self, name: &str) -> Option<&str> {
        self.scope.get(name).map(String::as_str)
    }

    /// Nominal subtyping: `key` is `ancestor`, or its parent chain reaches it.
    pub fn is_a(&self, key: &str, ancestor: &str) -> bool {
        let mut at = Some(key);
        let mut hops = 0;
        while let Some(k) = at {
            if k == ancestor {
                return true;
            }
            hops += 1;
            if hops > self.types.len() {
                return false;
            }
            at = self.types.get(k).and_then(|t| t.parent.as_deref());
        }
        false
    }
}

/// Whether two literals are the same value: numbers and durations by value, so that `1m` is
/// `60s` and `99.900` is `99.9` (audit P4), anything else as written.
pub fn same_literal(a: &Value, b: &Value) -> bool {
    use crate::num::{parse_decimal, parse_hours};
    match (&a.kind, &b.kind) {
        (ValueKind::Num(x), ValueKind::Num(y)) => match (parse_decimal(x), parse_decimal(y)) {
            (Some(x), Some(y)) => x == y,
            _ => x == y,
        },
        (ValueKind::Dur(x), ValueKind::Dur(y)) => match (parse_hours(x), parse_hours(y)) {
            (Some(x), Some(y)) => x == y,
            _ => x == y,
        },
        _ => a.kind == b.kind,
    }
}

/// Whether a value of this kind of literal is of the given kind.
pub fn has_kind(value: &Value, kind: Kind) -> bool {
    matches!(
        (&value.kind, kind),
        (ValueKind::Dur(_), Kind::Duration)
            | (ValueKind::Num(_), Kind::Number)
            | (ValueKind::Str(_), Kind::String)
            | (ValueKind::Bool(_), Kind::Boolean)
    )
}

/// The members of a constraint that lists literals.
fn literals(ty: &TypeExpr) -> Option<Vec<&Value>> {
    match ty {
        TypeExpr::Literal(v) => Some(vec![v]),
        TypeExpr::Union(vs) => Some(vs.iter().collect()),
        _ => None,
    }
}

/// Whether a literal value satisfies a constraint that is not a reference.
pub fn satisfies(ty: &TypeExpr, value: &Value) -> bool {
    match ty {
        TypeExpr::Literal(_) | TypeExpr::Union(_) => literals(ty)
            .into_iter()
            .flatten()
            .any(|l| same_literal(l, value)),
        TypeExpr::Kind(k, _) => has_kind(value, *k),
        TypeExpr::Named(_) => false,
    }
}

/// Whether every value `child` allows is one `parent` allows, so that `child` does not loosen
/// `parent`. A type is below another when its parent chain reaches it.
pub fn implies(child: &Constraint, parent: &Constraint, registry: &Registry) -> bool {
    match (&child.ty, &parent.ty) {
        (TypeExpr::Named(_), TypeExpr::Named(_)) => match (&child.named, &parent.named) {
            (Some(c), Some(p)) => registry.is_a(c, p),
            _ => false,
        },
        (TypeExpr::Kind(c, _), TypeExpr::Kind(p, _)) => c == p,
        (TypeExpr::Kind(..), _) | (_, TypeExpr::Named(_)) | (TypeExpr::Named(_), _) => false,
        (child, parent) => literals(child)
            .into_iter()
            .flatten()
            .all(|l| satisfies(parent, l)),
    }
}

/// A constraint as it is written, for a message.
pub fn describe(ty: &TypeExpr) -> String {
    fn lit(v: &Value) -> String {
        match &v.kind {
            ValueKind::Str(s) => format!("\"{}\"", infracle_syntax::escape(s)),
            ValueKind::Num(s) | ValueKind::Dur(s) | ValueKind::Name(s) => s.clone(),
            ValueKind::Bool(b) => b.to_string(),
            ValueKind::List(_) | ValueKind::Call(_) | ValueKind::Object(_) => "...".into(),
        }
    }
    match ty {
        TypeExpr::Literal(v) => lit(v),
        TypeExpr::Union(vs) => vs.iter().map(lit).collect::<Vec<_>>().join(" | "),
        TypeExpr::Named(i) => i.name.clone(),
        TypeExpr::Kind(k, _) => k.word().into(),
    }
}

/// A value as it is written, for a message.
pub fn show(v: &Value) -> String {
    match &v.kind {
        ValueKind::Str(s) => format!("\"{}\"", infracle_syntax::escape(s)),
        ValueKind::Num(s) | ValueKind::Dur(s) | ValueKind::Name(s) => s.clone(),
        ValueKind::Bool(b) => b.to_string(),
        ValueKind::List(items) => format!(
            "[{}]",
            items.iter().map(show).collect::<Vec<_>>().join(", ")
        ),
        ValueKind::Object(entries) => format!(
            "{{ {} }}",
            entries
                .iter()
                .map(|(k, v)| format!("{}: {}", k.name, show(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        ValueKind::Call(p) => {
            let args: Vec<String> = p
                .call
                .args
                .iter()
                .map(|a| match a {
                    infracle_syntax::Arg::Call(_) => "...".into(),
                    infracle_syntax::Arg::Ident(i) => i.name.clone(),
                    infracle_syntax::Arg::Num { text, .. }
                    | infracle_syntax::Arg::Dur { text, .. } => text.clone(),
                    infracle_syntax::Arg::Str { text, .. } => format!("\"{text}\""),
                    infracle_syntax::Arg::Expr(_) => "...".into(),
                })
                .collect();
            format!("{}({})", p.call.name.name, args.join(", "))
        }
    }
}
