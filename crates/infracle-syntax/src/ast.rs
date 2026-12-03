use crate::span::{FileId, Span};

#[derive(Clone, Debug, PartialEq)]
pub struct Ident {
    pub name: String,
    pub span: Span,
}

/// A clause value as written: the number keeps its source text so that percentages can be
/// converted to exact rationals without passing through a float.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Str(String),
    Num(String),
    /// A duration as written, such as `45m`.
    Dur(String),
    Ident(String),
    /// A dotted path such as `aws.RdsMultiAz`.
    Path(String),
    /// The names of a relation clause (`in`, `fulfils`, `requires`, `backs_up`, `fails`,
    /// `destroys`), separated by commas.
    List(Vec<ListItem>),
}

/// One name in a relation clause, with the word that may follow it: `primary` after a
/// `fulfils` item, `soft` after a `requires` item.
#[derive(Clone, Debug, PartialEq)]
pub struct ListItem {
    pub name: Ident,
    pub word: Option<Ident>,
}

impl ListItem {
    /// The name and its word.
    pub fn span(&self) -> Span {
        match &self.word {
            Some(w) => self.name.span.to(w.span),
            None => self.name.span,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Clause {
    pub name: Ident,
    pub value: Value,
    pub value_span: Span,
}

/// `<kind> <Id> "Label" [clause value]...`
#[derive(Clone, Debug)]
pub struct Decl {
    pub kind: Ident,
    pub id: Ident,
    pub label: String,
    pub clauses: Vec<Clause>,
    pub span: Span,
}

/// A condition over node states, the argument of `always`.
#[derive(Clone, Debug)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub enum ExprKind {
    Up(Ident),
    Down(Ident),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

#[derive(Clone, Debug)]
pub enum Arg {
    Ident(Ident),
    Num { text: String, span: Span },
    Expr(Expr),
}

impl Arg {
    pub fn span(&self) -> Span {
        match self {
            Arg::Ident(i) => i.span,
            Arg::Num { span, .. } => *span,
            Arg::Expr(e) => e.span,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Call {
    pub name: Ident,
    pub args: Vec<Arg>,
    pub span: Span,
}

/// `name(A, B)` followed by zero or more `.method(...)` calls.
#[derive(Clone, Debug)]
pub struct Predicate {
    pub call: Call,
    pub chain: Vec<Call>,
    pub span: Span,
}

/// `property <Id> "Label"` and the form on the lines after it.
#[derive(Clone, Debug)]
pub struct PropertyDecl {
    pub id: Ident,
    pub label: String,
    pub form: Predicate,
}

#[derive(Clone, Debug)]
pub enum Item {
    Decl(Decl),
    Predicate(Predicate),
    Property(PropertyDecl),
}

#[derive(Clone, Debug)]
pub struct ModuleDecl {
    pub path: String,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct Import {
    pub path: String,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct File {
    pub id: FileId,
    pub module: Option<ModuleDecl>,
    pub imports: Vec<Import>,
    pub items: Vec<Item>,
}
