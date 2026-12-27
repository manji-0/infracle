use crate::span::{FileId, Span};

#[derive(Clone, Debug, PartialEq)]
pub struct Ident {
    pub name: String,
    pub span: Span,
}

/// A value as written. A number keeps its source text so that percentages can be converted to
/// exact rationals without passing through a float.
#[derive(Clone, Debug, PartialEq)]
pub struct Value {
    pub kind: ValueKind,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ValueKind {
    Str(String),
    Num(String),
    /// A duration as written, such as `45m`.
    Dur(String),
    Bool(bool),
    /// A reference to a declaration.
    Name(String),
    /// `[A, B]`
    List(Vec<Value>),
    /// `primary(Database)`, `soft(Session)` or the form of a property, such as
    /// `recovers(Checkout).over("zone")`.
    Call(Predicate),
    /// `{ OnPrem: [Dx1, Dx2], default: NatA }`: the route table of a network. Only `routes`
    /// reads one; any other field that gets one has a value of the wrong kind.
    Object(Vec<(Ident, Value)>),
}

/// The value kinds an `interface` can require of a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Duration,
    Number,
    String,
    Boolean,
}

impl Kind {
    pub fn word(self) -> &'static str {
        match self {
            Kind::Duration => "Duration",
            Kind::Number => "number",
            Kind::String => "string",
            Kind::Boolean => "boolean",
        }
    }

    pub fn parse(word: &str) -> Option<Kind> {
        Some(match word {
            "Duration" => Kind::Duration,
            "number" => Kind::Number,
            "string" => Kind::String,
            "boolean" => Kind::Boolean,
            _ => return None,
        })
    }
}

/// What a constraint `name: T` of an `interface` asks of a field.
#[derive(Clone, Debug, PartialEq)]
pub enum TypeExpr {
    /// `"vm"`: the value must equal it, and a declaration that omits the field gets it.
    Literal(Value),
    /// `"sync" | "async"`: the value must be one of them.
    Union(Vec<Value>),
    /// `Zone`: a reference to a declaration whose type is `Zone` or extends it.
    Named(Ident),
    /// `Duration`, `number`, `string` or `boolean`: the field is required and has this kind.
    Kind(Kind, Span),
}

impl TypeExpr {
    pub fn span(&self) -> Span {
        match self {
            TypeExpr::Literal(v) => v.span,
            TypeExpr::Union(vs) => vs[0].span.to(vs[vs.len() - 1].span),
            TypeExpr::Named(i) => i.span,
            TypeExpr::Kind(_, span) => *span,
        }
    }
}

/// One line of an `interface` body: `name = value` or `name: type`.
#[derive(Clone, Debug, PartialEq)]
pub enum Field {
    Default(Ident, Value),
    Constraint(Ident, TypeExpr),
}

impl Field {
    pub fn name(&self) -> &Ident {
        match self {
            Field::Default(n, _) | Field::Constraint(n, _) => n,
        }
    }
}

/// `[export] interface Id extends Parent { fields }`
#[derive(Clone, Debug)]
pub struct Interface {
    pub id: Ident,
    pub extends: Ident,
    pub exported: bool,
    pub fields: Vec<Field>,
    pub span: Span,
}

/// `const Id: Type = { name: value, ... }`
#[derive(Clone, Debug)]
pub struct Const {
    /// Written `override const`: it replaces a declaration of the model this file extends.
    pub overrides: bool,
    pub id: Ident,
    pub ty: Ident,
    pub fields: Vec<(Ident, Value)>,
    pub span: Span,
}

/// A condition over node states, the argument of `always`.
#[derive(Clone, Debug, PartialEq)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ExprKind {
    Up(Ident),
    Down(Ident),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Arg {
    Ident(Ident),
    Num {
        text: String,
        span: Span,
    },
    /// A duration, `1h`, as the lexer reads it: the number with its unit.
    Dur {
        text: String,
        span: Span,
    },
    Str {
        text: String,
        span: Span,
    },
    Expr(Expr),
    /// `both(write(Repo), hold(Admin))` of a `cannot` and each deed in it, and `caller(K)` in
    /// `uncertain(caller(K))`.
    Call(Predicate),
}

impl Arg {
    pub fn span(&self) -> Span {
        match self {
            Arg::Ident(i) => i.span,
            Arg::Num { span, .. } | Arg::Dur { span, .. } | Arg::Str { span, .. } => *span,
            Arg::Expr(e) => e.span,
            Arg::Call(p) => p.span,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Call {
    pub name: Ident,
    pub args: Vec<Arg>,
    pub span: Span,
}

/// `name(A, B)` followed by zero or more `.method(...)` calls.
#[derive(Clone, Debug, PartialEq)]
pub struct Predicate {
    pub call: Call,
    pub chain: Vec<Call>,
    pub span: Span,
}

/// What a `delete` removes from the model a file extends.
#[derive(Clone, Debug)]
pub enum DeleteTarget {
    /// `delete Egress`: a declaration, by name.
    Name(Ident),
    /// `delete meetsRto(Checkout, LoseApps)`: every check call that reads the same.
    Check(Predicate),
}

/// `delete Name` or `delete check(...)`
#[derive(Clone, Debug)]
pub struct Delete {
    pub target: DeleteTarget,
    pub span: Span,
}

impl Delete {
    /// The span the diagnostics about the clause point at: the name or the call.
    pub fn target_span(&self) -> Span {
        match &self.target {
            DeleteTarget::Name(id) => id.span,
            DeleteTarget::Check(p) => p.span,
        }
    }
}

/// `override Name { field: value, ... }`: the fields of a declaration of the model this file
/// extends that change. Every other field stays.
#[derive(Clone, Debug)]
pub struct Patch {
    pub id: Ident,
    pub fields: Vec<(Ident, Value)>,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub enum Item {
    Interface(Interface),
    Const(Const),
    Predicate(Predicate),
    Delete(Delete),
    Patch(Patch),
}

#[derive(Clone, Debug)]
pub struct ModuleDecl {
    pub path: String,
    pub span: Span,
}

/// `import { A, B } from "module"`
#[derive(Clone, Debug)]
pub struct Import {
    pub names: Vec<Ident>,
    pub module: String,
    pub module_span: Span,
    pub span: Span,
}

/// `extends "./base.infra"`: this file is a variant of the model at the path.
#[derive(Clone, Debug)]
pub struct Extends {
    pub path: String,
    /// The span of the quoted path.
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct File {
    pub id: FileId,
    pub module: Option<ModuleDecl>,
    pub imports: Vec<Import>,
    pub extends: Option<Extends>,
    pub items: Vec<Item>,
}
