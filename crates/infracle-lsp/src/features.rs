//! Definition, references, hover and the outline, read from the model a document belongs to.

use crate::paths::path_to_uri;
use crate::position::LineIndex;
use crate::rename;
use crate::workspace::{Resolved, Workspace};
use infracle_core::model::{Ref, RefTarget};
use infracle_core::presets::is_module_path;
use infracle_core::types::{describe, show, TypeEntry};
use infracle_core::Model;
use infracle_syntax::{FileId, Item, Span};
use lsp_types::{
    DocumentSymbol, Hover, HoverContents, Location, MarkupContent, MarkupKind, Position,
    SymbolKind, Uri,
};
use std::str::FromStr;

/// The reference under the cursor and the model that holds it.
pub(crate) fn ref_at<'w>(
    ws: &'w Workspace,
    path: &str,
    at: Position,
) -> Option<(&'w Resolved, &'w Ref)> {
    let resolved = ws.model_of(path)?;
    let model = &resolved.model;
    let file = model.sources.file_id(path)?;
    let index = LineIndex::new(model.sources.text(file), ws.encoding());
    let offset = index.offset(at) as u32;
    let here = |r: &&Ref| r.at.file == file;
    let inside = model
        .refs
        .iter()
        .filter(here)
        .find(|r| r.at.start <= offset && offset < r.at.end);
    // The cursor right after a name is still on it.
    let touching = || {
        model
            .refs
            .iter()
            .filter(here)
            .find(|r| r.at.start <= offset && offset == r.at.end)
    };
    Some((resolved, inside.or_else(touching)?))
}

/// The span of the name that declares what a reference stands for.
fn declaration(to: &RefTarget) -> Option<Span> {
    match to {
        RefTarget::Decl(span) => Some(*span),
        RefTarget::Type { span, .. } => *span,
    }
}

/// Where a span is. A built-in module has no file, so no location.
fn location(model: &Model, span: Span, ws: &Workspace) -> Option<Location> {
    let path = model.sources.path(span.file);
    if is_module_path(path) {
        return None;
    }
    let index = LineIndex::new(model.sources.text(span.file), ws.encoding());
    Some(Location {
        uri: Uri::from_str(&path_to_uri(path)).ok()?,
        range: index.range(span.start as usize, span.end as usize),
    })
}

pub fn definition(ws: &Workspace, path: &str, at: Position) -> Option<Location> {
    let (resolved, r) = ref_at(ws, path, at)?;
    location(&resolved.model, declaration(&r.to)?, ws)
}

pub fn references(
    ws: &Workspace,
    path: &str,
    at: Position,
    include_declaration: bool,
) -> Vec<Location> {
    let Some(found) = rename::find(ws, path, at) else {
        return Vec::new();
    };
    let declaration = rename::declaration_site(&found).map(|(p, s, e)| (p.to_string(), s, e));
    found
        .sites
        .iter()
        .filter(|s| {
            include_declaration || declaration.as_ref() != Some(&(s.path.clone(), s.start, s.end))
        })
        .filter_map(rename::location)
        .collect()
}

pub fn hover(ws: &Workspace, path: &str, at: Position) -> Option<Hover> {
    let (resolved, r) = ref_at(ws, path, at)?;
    let model = &resolved.model;
    let text = match &r.to {
        // The name of an `override const X` refers to the declaration it replaces; what the
        // model reads is the replacing one, written right there (audit X3).
        RefTarget::Decl(span) => const_text(model, r.at).or_else(|| const_text(model, *span))?,
        RefTarget::Type { key, span } => type_text(model, key, *span)?,
    };
    let file = r.at.file;
    let index = LineIndex::new(model.sources.text(file), ws.encoding());
    Some(Hover {
        contents: HoverContents::Markup(MarkupContent {
            kind: MarkupKind::Markdown,
            value: format!("```infra\n{text}\n```"),
        }),
        range: Some(index.range(r.at.start as usize, r.at.end as usize)),
    })
}

fn slice(model: &Model, span: Span) -> &str {
    &model.sources.text(span.file)[span.start as usize..span.end as usize]
}

/// The `const` whose name is at `decl`, with its type's defaults laid under the fields it
/// writes. The fields are the ones the model reads: those of the declaration, with every
/// `override X { ... }` of it applied.
fn const_text(model: &Model, decl: Span) -> Option<String> {
    let (file, _) = infracle_syntax::parse(decl.file, model.sources.text(decl.file));
    let c = file.items.iter().find_map(|item| match item {
        Item::Const(c) if c.id.span == decl => Some(c),
        _ => None,
    })?;
    let fields: Vec<(&str, &str)> = match model.field_overrides.get(&decl) {
        Some(overrides) => overrides
            .fields
            .iter()
            .map(|(name, value)| (slice(model, *name), slice(model, *value)))
            .collect(),
        None => c
            .fields
            .iter()
            .map(|(name, value)| (name.name.as_str(), slice(model, value.span)))
            .collect(),
    };
    let mut out = format!("const {}: {} = {{\n", c.id.name, c.ty.name);
    for (name, value) in &fields {
        out.push_str(&format!("  {name}: {value},\n"));
    }
    let key = model.refs.iter().find_map(|r| match &r.to {
        RefTarget::Type { key, .. } if r.at == c.ty.span => Some(key),
        _ => None,
    });
    if let Some(entry) = key.and_then(|k| model.registry.types.get(k)) {
        for (name, value, origin) in folded(entry) {
            if fields.iter().all(|(written, _)| *written != name) {
                let from = type_name(model, origin);
                out.push_str(&format!("  {name}: {value},  // from {from}\n"));
            }
        }
    }
    out.push('}');
    Some(out)
}

/// What a declaration of the type gets without writing it: the defaults, and the literals the
/// constraints fix, each with the key of the interface that wrote it.
pub(crate) fn folded(entry: &TypeEntry) -> Vec<(&str, String, &str)> {
    let defaults = entry
        .defaults
        .iter()
        .map(|d| (d.name.as_str(), show(&d.value), d.origin.as_str()));
    let literals = entry.constraints.iter().filter_map(|c| match &c.ty {
        infracle_syntax::TypeExpr::Literal(v) => {
            Some((c.name.as_str(), show(v), c.origin.as_str()))
        }
        _ => None,
    });
    let mut all: Vec<_> = defaults.chain(literals).collect();
    all.sort_by_key(|(name, _, _)| *name);
    all.dedup_by_key(|(name, _, _)| *name);
    all
}

/// The name a type is written with, or its key if the registry has no such type.
pub(crate) fn type_name<'a>(model: &'a Model, key: &'a str) -> &'a str {
    model
        .registry
        .types
        .get(key)
        .map_or(key, |t| t.name.as_str())
}

/// An interface: what it extends, the fields a declaration of it gets, and what it requires.
/// For a built-in module's interface, which has no file to go to, the text of it as well.
fn type_text(model: &Model, key: &str, decl: Option<Span>) -> Option<String> {
    let entry = model.registry.types.get(key)?;
    let name_of = |key| type_name(model, key);
    let Some(decl) = decl else {
        return Some(format!(
            "built-in type {}: the root of every {}",
            entry.name,
            entry.root.word()
        ));
    };
    let parent = entry
        .parent
        .as_deref()
        .map_or(String::new(), |p| format!(" extends {}", name_of(p)));
    let mut out = format!("interface {}{parent}\n", entry.name);
    for (name, value, origin) in folded(entry) {
        let from = if origin == key {
            String::new()
        } else {
            format!("  // from {}", name_of(origin))
        };
        out.push_str(&format!("  {name} = {value}{from}\n"));
    }
    for c in entry
        .constraints
        .iter()
        .filter(|c| !matches!(c.ty, infracle_syntax::TypeExpr::Literal(_)))
    {
        let from = if c.origin == key {
            String::new()
        } else {
            format!("  // from {}", name_of(&c.origin))
        };
        out.push_str(&format!("  {}: {}{from}\n", c.name, describe(&c.ty)));
    }
    if is_module_path(model.sources.path(decl.file)) {
        let (file, _) = infracle_syntax::parse(decl.file, model.sources.text(decl.file));
        let source = file.items.iter().find_map(|item| match item {
            Item::Interface(i) if i.id.span == decl => Some(slice(model, i.span)),
            _ => None,
        });
        if let Some(source) = source {
            out.push_str(&format!("\n{source}\n"));
        }
    }
    Some(out.trim_end().to_string())
}

/// The interfaces and constants of a file, from its text as the editor holds it.
pub fn symbols(ws: &Workspace, path: &str) -> Option<Vec<DocumentSymbol>> {
    let text = ws.text(path)?;
    let (file, _) = infracle_syntax::parse(FileId(0), text);
    let index = LineIndex::new(text, ws.encoding());
    let symbol = |name: &str, detail: String, kind, span: Span, id: Span| {
        #[allow(deprecated)]
        DocumentSymbol {
            name: name.to_string(),
            detail: Some(detail),
            kind,
            tags: None,
            deprecated: None,
            range: index.range(span.start as usize, span.end as usize),
            selection_range: index.range(id.start as usize, id.end as usize),
            children: None,
        }
    };
    Some(
        file.items
            .iter()
            .filter_map(|item| match item {
                Item::Interface(i) => Some(symbol(
                    &i.id.name,
                    format!("extends {}", i.extends.name),
                    SymbolKind::INTERFACE,
                    i.span,
                    i.id.span,
                )),
                Item::Const(c) => Some(symbol(
                    &c.id.name,
                    c.ty.name.clone(),
                    SymbolKind::CONSTANT,
                    c.span,
                    c.id.span,
                )),
                Item::Predicate(_) | Item::Delete(_) | Item::Patch(_) => None,
            })
            .collect(),
    )
}
