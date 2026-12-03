//! Lexer, recursive-descent parser and AST for `.infra` files.
//!
//! The syntax layer is generic: it does not know which declaration kinds, clauses or
//! predicates exist. `infracle-core` validates those names and reports them with spans.

mod ast;
mod lexer;
mod parser;
mod span;

pub use ast::{
    Arg, Call, Clause, Decl, Expr, ExprKind, File, Ident, Import, Item, ListItem, ModuleDecl,
    Predicate, PropertyDecl, Value,
};
pub use parser::{parse, ParseError, RELATION_CLAUSES};
pub use span::{FileId, Location, SourceMap, Span};
