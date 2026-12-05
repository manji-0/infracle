//! Every use of a name, across the models that can see it, and renaming it (docs/lsp.md).
//!
//! A name of the model is used inside the model's scope. The name of a library's interface is
//! also written by every model that imports it, opened or not, so for those the search reads
//! every model under the workspace folders.

use crate::features::ref_at;
use crate::paths::path_to_uri;
use crate::position::LineIndex;
use crate::workspace::{Overlay, Scope, Workspace};
use infracle_core::model::{Model, RefTarget};
use infracle_core::presets::is_module_path;
use infracle_core::resolve::is_library;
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

pub fn identity(model: &Model, to: &RefTarget) -> Identity {
    let decl = |span: infracle_syntax::Span| Identity::Decl {
        path: model.sources.path(span.file).to_string(),
        start: span.start,
        end: span.end,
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
    let identity = self::identity(model, &r.to);
    let name_range = |model: &Model, span: infracle_syntax::Span| {
        let index = LineIndex::new(model.sources.text(span.file), ws.encoding());
        index.range(span.start as usize, span.end as usize)
    };
    let name = model.sources.text(r.at.file)[r.at.start as usize..r.at.end as usize].to_string();
    let at_range = name_range(model, r.at);
    let home_scope = ws.scope_of_open(path)?.clone();
    // Only a library's name is written by models this one does not read.
    let library_name = match &identity {
        Identity::Decl { path, .. } if !is_module_path(path) => {
            let file = model.sources.file_id(path)?;
            let (parsed, _) = infracle_syntax::parse(file, model.sources.text(file));
            is_library(&parsed)
        }
        _ => false,
    };
    let mut scopes = vec![home_scope.clone()];
    if library_name {
        scopes.extend(
            ws.workspace_scopes()
                .into_iter()
                .filter(|s| *s != home_scope),
        );
    }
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
        let before = sites.len();
        for x in &model.refs {
            let file_path = model.sources.path(x.at.file);
            if is_module_path(file_path) || self::identity(model, &x.to) != identity {
                continue;
            }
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
        if sites.len() > before || scope == home_scope {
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
    match identity(model, &r.to) {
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

const KEYWORDS: [&str; 9] = [
    "const",
    "interface",
    "import",
    "export",
    "module",
    "extends",
    "from",
    "true",
    "false",
];

/// Whether `name` is written as one identifier of the notation.
fn is_name(name: &str) -> bool {
    let (tokens, errors) = lex(FileId(0), name);
    errors.is_empty()
        && matches!(tokens.as_slice(), [t] if matches!(&t.tok, Tok::Ident(w) if w == name && !KEYWORDS.contains(&w.as_str())))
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
    for scope in &found.scopes {
        let before = ws.resolve(scope, &Overlay::new()).counts();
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
