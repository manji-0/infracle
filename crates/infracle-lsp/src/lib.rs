//! A language server for `.infra` files: the diagnostics of `infracle check` as the file is
//! edited, go to definition, find references, hover, the outline, completion, rename, and
//! files that change on disk (docs/lsp.md).

pub mod complete;
pub mod features;
pub mod paths;
pub mod position;
pub mod rename;
pub mod server;
pub mod workspace;

pub use server::{run_stdio, serve};
