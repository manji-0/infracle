//! Every use of a name, across the models that can see it, and renaming it (docs/lsp.md).
//!
//! A name of the model is used inside the model's scope. The name of a library's interface is
//! also written by every model that imports it, opened or not, so for those the search reads
//! every model under the workspace folders. A name declared in a file that a variant extends is
//! also written by the variants (`override const`, `delete`, plain uses), opened or not, so
//! for those the search reads the variants under the workspace folders as well.

use crate::features::ref_at;
use crate::paths::path_to_uri;
use crate::position::LineIndex;
use crate::workspace::{scope_of, Overlay, Resolved, Scope, Workspace};
use infracle_core::diag::Code;
use infracle_core::model::{Model, RefTarget};
use infracle_core::presets::is_module_path;
use infracle_core::resolve::is_library;
use infracle_syntax::Span;
use infracle_syntax::{lex, FileId, Tok};
use lsp_types::{Position, Range, TextEdit, Uri, WorkspaceEdit};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::str::FromStr;

/// What a name stands for, in a way that holds across models: a model numbers its files on its
/// own, so a declaration is known by its file's path and the bytes of its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Identity {
    Decl {
        path: String,
        start: u32,
        end: u32,
    },
    /// A built-in kind, by the key of its type.
    Builtin(String),
}

/// Where each declaration that replaces another leads: a variant's `override const X` names the
/// declaration of `X` it replaces, one step down a chain of `override`s. The model records
/// that as a reference from the name of the replacing declaration.
pub struct Lineage(HashMap<Span, Span>);

impl Lineage {
    pub fn new(model: &Model) -> Self {
        Lineage(
            model
                .refs
                .iter()
                .filter_map(|r| match r.to {
                    RefTarget::Decl(to) if to != r.at => Some((r.at, to)),
                    _ => None,
                })
                .collect(),
        )
    }

    /// The first declaration of the name: the one no `override` replaces.
    fn root(&self, mut span: Span) -> Span {
        // A chain has one link per file that extends another, so it ends; the bound is only
        // there so that a malformed table cannot loop.
        for _ in 0..self.0.len() {
            match self.0.get(&span) {
                Some(&next) => span = next,
                None => break,
            }
        }
        span
    }
}

/// What a reference stands for. The declarations a variant replaces stand for the declaration
/// they replace, so a name is the same name in the base's model and in every variant's.
pub fn identity(model: &Model, lineage: &Lineage, to: &RefTarget) -> Identity {
    let decl = |span: Span| {
        let span = lineage.root(span);
        Identity::Decl {
            path: model.sources.path(span.file).to_string(),
            start: span.start,
            end: span.end,
        }
    };
    match to {
        RefTarget::Decl(span) => decl(*span),
        RefTarget::Type {
            span: Some(span), ..
        } => decl(*span),
        RefTarget::Type { key, span: None } => Identity::Builtin(key.clone()),
    }
}

/// A place a name is written.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Site {
    pub path: String,
    pub start: u32,
    pub end: u32,
    pub range: RangeKey,
}

/// A range as plain numbers, so that a site orders.
pub type RangeKey = (u32, u32, u32, u32);

fn range_of(key: RangeKey) -> Range {
    Range {
        start: Position {
            line: key.0,
            character: key.1,
        },
        end: Position {
            line: key.2,
            character: key.3,
        },
    }
}

impl Site {
    pub fn range(&self) -> Range {
        range_of(self.range)
    }
}

pub struct Found {
    pub identity: Identity,
    /// The name as written at the cursor.
    pub name: String,
    pub at: Range,
    /// Every place the name is written, with the scopes that hold them.
    pub sites: BTreeSet<Site>,
    pub scopes: Vec<Scope>,
}

/// The name at a position, and everything that writes the same name for the same declaration.
pub fn find(ws: &Workspace, path: &str, at: Position) -> Option<Found> {
    let (home, r) = ref_at(ws, path, at)?;
    let model = &home.model;
    let identity = self::identity(model, &Lineage::new(model), &r.to);
    let name_range = |model: &Model, span: infracle_syntax::Span| {
        let index = LineIndex::new(model.sources.text(span.file), ws.encoding());
        index.range(span.start as usize, span.end as usize)
    };
    let name = model.sources.text(r.at.file)[r.at.start as usize..r.at.end as usize].to_string();
    let at_range = name_range(model, r.at);
    let home_scope = ws.scope_of_open(path)?.clone();
    // Models this one does not read write a name too: every model that imports a library's
    // name, and every variant of the file that declares a name.
    let mut scopes = vec![home_scope.clone()];
    let mut more = BTreeSet::new();
    if let Identity::Decl { path, .. } = &identity {
        if !is_module_path(path) {
            let file = model.sources.file_id(path)?;
            let (parsed, _) = infracle_syntax::parse(file, model.sources.text(file));
            if is_library(&parsed) {
                more = ws.workspace_scopes();
            } else {
                more = ws.variant_scopes();
                // The model of the declaring file, which a variant's model reads as a base and
                // so does not hold the whole of: a member of a directory has its siblings.
                more.insert(scope_of(path, model.sources.text(file)));
            }
        }
    }
    scopes.extend(more.into_iter().filter(|s| *s != home_scope));
    let mut sites = BTreeSet::new();
    let mut holding = Vec::new();
    for scope in scopes {
        let fresh;
        let resolved = if scope == home_scope {
            home
        } else {
            fresh = ws.resolve(&scope, &Overlay::new());
            &fresh
        };
        let model = &resolved.model;
        let mut matched = false;
        let lineage = Lineage::new(model);
        for x in &model.refs {
            let file_path = model.sources.path(x.at.file);
            if is_module_path(file_path) || self::identity(model, &lineage, &x.to) != identity {
                continue;
            }
            matched = true;
            let range = name_range(model, x.at);
            sites.insert(Site {
                path: file_path.to_string(),
                start: x.at.start,
                end: x.at.end,
                range: (
                    range.start.line,
                    range.start.character,
                    range.end.line,
                    range.end.character,
                ),
            });
        }
        if matched || scope == home_scope {
            holding.push(scope);
        }
    }
    Some(Found {
        identity,
        name,
        at: at_range,
        sites,
        scopes: holding,
    })
}

/// Where a declaration is, if it is written in a file.
pub fn declaration_site(found: &Found) -> Option<(&str, u32, u32)> {
    match &found.identity {
        Identity::Decl { path, start, end } => Some((path, *start, *end)),
        Identity::Builtin(_) => None,
    }
}

pub fn location(site: &Site) -> Option<lsp_types::Location> {
    Some(lsp_types::Location {
        uri: Uri::from_str(&path_to_uri(&site.path)).ok()?,
        range: site.range(),
    })
}

/// Whether a name can be renamed, and the range and text of it. `Ok(None)` where there is no
/// name.
pub fn prepare(
    ws: &Workspace,
    path: &str,
    at: Position,
) -> Result<Option<(Range, String)>, String> {
    let Some((home, r)) = ref_at(ws, path, at) else {
        return Ok(None);
    };
    let model = &home.model;
    let name = &model.sources.text(r.at.file)[r.at.start as usize..r.at.end as usize];
    match identity(model, &Lineage::new(model), &r.to) {
        Identity::Builtin(_) => Err(format!("`{name}` is a built-in kind and cannot be renamed")),
        Identity::Decl { path, .. } if is_module_path(&path) => Err(format!(
            "`{name}` belongs to a built-in module and cannot be renamed"
        )),
        Identity::Decl { .. } => {
            let index = LineIndex::new(model.sources.text(r.at.file), ws.encoding());
            Ok(Some((
                index.range(r.at.start as usize, r.at.end as usize),
                name.to_string(),
            )))
        }
    }
}

/// Whether `name` is written as one identifier of the notation.
fn is_name(name: &str) -> bool {
    let (tokens, errors) = lex(FileId(0), name);
    errors.is_empty()
        && matches!(tokens.as_slice(), [t] if matches!(&t.tok, Tok::Ident(w) if w == name))
}

/// The edits that rename the name at a position everywhere it is written. An error says why
/// not: the name is built in, the new name is no identifier, or the models would report more
/// diagnostics with it.
// `lsp_types::WorkspaceEdit` keys its changes by `Uri`, which clippy takes for a mutable key.
#[allow(clippy::mutable_key_type)]
pub fn rename(
    ws: &Workspace,
    path: &str,
    at: Position,
    new_name: &str,
) -> Result<WorkspaceEdit, String> {
    prepare(ws, path, at)?.ok_or("there is no name here")?;
    if !is_name(new_name) {
        return Err(format!("`{new_name}` is not an identifier"));
    }
    let found = find(ws, path, at).ok_or("there is no name here")?;
    if found.name == new_name {
        return Ok(WorkspaceEdit::default());
    }
    let befores: Vec<_> = found
        .scopes
        .iter()
        .map(|scope| ws.resolve(scope, &Overlay::new()))
        .collect();
    let edited: BTreeSet<&str> = found.sites.iter().map(|s| s.path.as_str()).collect();
    for before in &befores {
        // A use in text that does not parse is in no reference, so it would keep the old name.
        if let Some(d) = before
            .diagnostics
            .iter()
            .find(|d| matches!(d.code, Code::Syntax | Code::OldForm))
        {
            let model = &before.model;
            let at = model
                .sources
                .files()
                .nth(d.span.file.0 as usize)
                .map_or("", |(_, p)| p);
            return Err(format!(
                "`{at}` has a syntax error, and a model there writes `{}`; fix it before renaming",
                found.name
            ));
        }
        // The new name already written anywhere, declared, used or left undeclared, would
        // stand for something else after the rename: a dangling use would be captured, and a
        // declaration would merge with the renamed one (audit X3).
        if let Some(at) = written(before, new_name, &edited) {
            let model = &before.model;
            let line = LineIndex::new(model.sources.text(at.file), ws.encoding())
                .range(at.start as usize, at.end as usize)
                .start
                .line;
            return Err(format!(
                "`{new_name}` is already written at {}:{}; renaming `{}` to it would change what it stands for",
                model.sources.path(at.file),
                line + 1,
                found.name
            ));
        }
    }
    let mut overlay = Overlay::new();
    let mut by_path: BTreeMap<&str, Vec<&Site>> = BTreeMap::new();
    for site in &found.sites {
        by_path.entry(&site.path).or_default().push(site);
    }
    let mut changes: HashMap<Uri, Vec<TextEdit>> = HashMap::new();
    for (file, sites) in by_path {
        let mut text = ws
            .read(file, &Overlay::new())
            .ok_or_else(|| format!("cannot read `{file}`"))?;
        // From the back, so that an edit does not move the ones before it.
        for site in sites.iter().rev() {
            let (start, end) = (site.start as usize, site.end as usize);
            if text.get(start..end) != Some(found.name.as_str()) {
                return Err(format!("`{file}` changed under the rename; try again"));
            }
            text.replace_range(start..end, new_name);
        }
        overlay.insert(file.to_string(), text);
        changes.insert(
            Uri::from_str(&path_to_uri(file)).map_err(|e| e.to_string())?,
            sites
                .iter()
                .map(|s| TextEdit {
                    range: s.range(),
                    new_text: new_name.to_string(),
                })
                .collect(),
        );
    }
    for (scope, before) in found.scopes.iter().zip(&befores) {
        let before = before.counts();
        let after = ws.resolve(scope, &overlay).counts();
        if let Some((code, _)) = after
            .iter()
            .find(|(code, n)| **n > before.get(*code).copied().unwrap_or(0))
        {
            return Err(format!(
                "renaming `{}` to `{new_name}` would add a {code} diagnostic",
                found.name
            ));
        }
    }
    Ok(WorkspaceEdit {
        changes: Some(changes),
        ..Default::default()
    })
}

/// Where `name` is written in a resolved model: as a name that resolved, a declaration's own
/// name, or a name a diagnostic is about: a reference to nothing or a second declaration.
/// Only the files whose names the renamed one shares count: the model's own, and of the
/// libraries, which each have names of their own, those the rename edits. A built-in module's
/// names reach a model only through an `import`, which the model's own file writes.
fn written(resolved: &Resolved, name: &str, edited: &BTreeSet<&str>) -> Option<Span> {
    let model = &resolved.model;
    let files = model.sources.files().count();
    let mut shares: HashMap<FileId, bool> = HashMap::new();
    let mut is = |span: Span| {
        if span.file.0 as usize >= files {
            return false;
        }
        let text = model.sources.text(span.file);
        if text.get(span.start as usize..span.end as usize) != Some(name) {
            return false;
        }
        *shares.entry(span.file).or_insert_with(|| {
            let path = model.sources.path(span.file);
            if is_module_path(path) {
                return false;
            }
            edited.contains(path) || !is_library(&infracle_syntax::parse(span.file, text).0)
        })
    };
    model
        .refs
        .iter()
        .map(|r| r.at)
        .chain(
            resolved
                .diagnostics
                .iter()
                .filter(|d| names_a_declaration(&d.code))
                .map(|d| d.span),
        )
        .find(|&span| is(span))
}

/// Whether a diagnostic of this code sits on a name that stands, or would stand, for a
/// declaration. Others can sit on a field's name, which a rename does not touch.
fn names_a_declaration(code: &Code) -> bool {
    matches!(
        code,
        Code::UnknownReference
            | Code::UnknownKind
            | Code::DuplicateDeclaration
            | Code::NotInBase
            | Code::NameOverlap
    )
}
