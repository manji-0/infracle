//! Lexer, recursive-descent parser and AST for `.infra` files.
//!
//! The syntax layer is generic: it does not know which types, fields or checks exist.
//! `infracle-core` validates those names and reports them with spans.

mod ast;
mod lexer;
mod parser;
mod span;

pub use ast::{
    Arg, Call, Const, Delete, DeleteTarget, Expr, ExprKind, Extends, Field, File, Ident, Import,
    Interface, Item, Kind, ModuleDecl, Patch, Predicate, TypeExpr, Value, ValueKind,
};
pub use lexer::{escape, lex, Tok, Token};
pub use parser::{parse, ParseError, OLD_DECLARATION_WORDS};
pub use span::{FileId, Location, SourceMap, Span};
