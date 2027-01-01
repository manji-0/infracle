//! Completion. The text being typed is broken, so it is not resolved again: the context comes
//! from the tokens before the cursor, read backwards, and the candidates from the last
//! resolution of the document's model in which every file parsed (docs/lsp.md).

use crate::features::{folded, type_name};
use crate::position::LineIndex;
use crate::workspace::{Overlay, Workspace};
use infracle_core::model::Model;
use infracle_core::presets::MODULES;
use infracle_core::resolve::{is_library, normalize_path};
use infracle_core::types::{describe, Root, Shape, TypeEntry};
use infracle_syntax::{lex, FileId, Item, Tok, Token, TypeExpr};
use lsp_types::{
    CompletionItem, CompletionItemKind, CompletionTextEdit, Position, Range, TextEdit,
};
use std::collections::BTreeSet;
use std::fs;

/// The type of the body around the cursor.
#[derive(Debug, PartialEq, Eq)]
enum Body {
    /// `const X: T = {` and `override const X: T = {`: the type as written.
    Written(String),
    /// `override X {`: the type of the declaration `X`.
    Of(String),
}

impl Body {
    fn entry<'m>(&self, model: &'m Model) -> Option<&'m TypeEntry> {
        match self {
            Body::Written(ty) => model.registry.lookup(ty),
            Body::Of(name) => model.registry.types.get(model.types.get(name)?),
        }
    }
}

/// What the cursor is asking for.
#[derive(Debug, PartialEq, Eq)]
enum Context {
    /// `const X: |`
    Type,
    /// A field name in a body; `open` is the token of its `{`.
    Fields { ty: Body, open: usize },
    /// A name in a relation field of a body, inside `wrap(` if there is one.
    Relation {
        ty: Body,
        field: String,
        wrap: Option<String>,
    },
    /// `import { | } from "module"`; `open` is the token of the `{`.
    ImportNames { open: usize },
    /// `from "<typed>|`
    ImportPath { typed: String },
}

/// Candidates at a position of an open document. Empty when the context is not one of those
/// the design names (docs/lsp.md, Completion).
pub fn complete(ws: &Workspace, path: &str, at: Position) -> Vec<CompletionItem> {
    let Some(text) = ws.text(path) else {
        return Vec::new();
    };
    let index = LineIndex::new(text, ws.encoding());
    let offset = index.offset(at);
    let Some(context) = context_at(text, offset) else {
        return Vec::new();
    };
    let model = ws.good_model_of(path).map(|r| &r.model);
    match context {
        Context::Type => model.map(types).unwrap_or_default(),
        Context::Fields { ty, open } => model
            .and_then(|m| Some(fields(m, ty.entry(m)?, &written(text, open))))
            .unwrap_or_default(),
        Context::Relation { ty, field, wrap } => model
            .and_then(|m| Some(relation(m, ty.entry(m)?, &field, wrap.as_deref())))
            .unwrap_or_default(),
        Context::ImportNames { open } => import_names(ws, path, text, offset, open),
        Context::ImportPath { typed } => import_paths(ws, path, &typed, offset, &index),
    }
}

// ---- the context ---------------------------------------------------------------------------

/// What one line is at the cursor.
enum Lexical {
    Code,
    Comment,
    /// Inside a string that started this many bytes into the line.
    Str(usize),
}

fn lexical_state(line: &str) -> Lexical {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut open = None;
    while i < bytes.len() {
        match (open, bytes[i]) {
            (None, b'/') if bytes.get(i + 1) == Some(&b'/') => return Lexical::Comment,
            (None, b'"') => open = Some(i),
            (Some(_), b'\\') if matches!(bytes.get(i + 1), Some(b'"' | b'\\')) => i += 1,
            (Some(_), b'"') => open = None,
            _ => {}
        }
        i += 1;
    }
    open.map_or(Lexical::Code, Lexical::Str)
}

/// The statements a backward read stops at: nothing before one of them belongs to the cursor's.
const STATEMENT_WORDS: [&str; 6] = [
    "const",
    "interface",
    "import",
    "export",
    "module",
    "override",
];

/// One thing of a segment, for matching the shape of what precedes the cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Mark {
    Word(String),
    Colon,
    Eq,
    /// The bracket that opens the frame inside this one.
    Open,
    /// A bracketed group that closes before the cursor.
    Group,
    Other,
}

/// What encloses the cursor: a bracket, or the statement itself, with the marks since the last
/// separator at its level.
struct Frame {
    open: Option<Tok>,
    /// The token index of the bracket.
    at: usize,
    seg: Vec<Mark>,
}

fn context_at(text: &str, offset: usize) -> Option<Context> {
    let line_start = text[..offset].rfind('\n').map_or(0, |i| i + 1);
    match lexical_state(&text[line_start..offset]) {
        Lexical::Comment => return None,
        Lexical::Str(quote) => {
            let before = text[line_start..line_start + quote].trim_end();
            let typed = &text[line_start + quote + 1..offset];
            return before.ends_with("from").then(|| Context::ImportPath {
                typed: typed.into(),
            });
        }
        Lexical::Code => {}
    }
    let (all, _) = lex(FileId(0), text);
    let mut tokens: Vec<&Token> = all
        .iter()
        .filter(|t| t.span.end as usize <= offset)
        .collect();
    // A name being typed is not yet part of the context.
    if tokens
        .last()
        .is_some_and(|t| matches!(t.tok, Tok::Ident(_)) && t.span.end as usize == offset)
    {
        tokens.pop();
    }
    let cursor_line = text[..offset].matches('\n').count();
    let mut frames = frames(text, &tokens, cursor_line);
    // `uncertain(caller(` asks for what `caller(` does.
    if let [_, caller, marked, ..] = frames.as_mut_slice() {
        let word = |f: &Frame, w: &str| matches!(f.seg.as_slice(), [.., Mark::Word(x), Mark::Open] if x == w);
        if caller.seg.len() == 2 && word(caller, "caller") && word(marked, "uncertain") {
            let at = marked.seg.len() - 2;
            marked.seg[at] = Mark::Word("caller".to_string());
            frames.remove(1);
        }
    }
    let inner = &frames[0];
    let const_body = |frame: usize| -> Option<(Body, usize)> {
        let f = frames.get(frame)?;
        let outer = frames.get(frame + 1)?;
        if f.open != Some(Tok::LBrace) || outer.open.is_some() {
            return None;
        }
        let body = match (outer.seg.as_slice(), without_override(&outer.seg)) {
            ([Mark::Word(kw), ..], [Mark::Word(name), Mark::Open]) if kw == "override" => {
                Body::Of(name.clone())
            }
            (
                _,
                [Mark::Word(kw), Mark::Word(_), Mark::Colon, Mark::Word(ty), Mark::Eq, Mark::Open],
            ) if kw == "const" => Body::Written(ty.clone()),
            _ => return None,
        };
        Some((body, f.at))
    };
    match inner.open {
        None => matches!(
            without_override(&inner.seg),
            [Mark::Word(kw), Mark::Word(_), Mark::Colon] if kw == "const"
        )
        .then_some(Context::Type),
        Some(Tok::LBrace) => {
            if let Some((ty, open)) = const_body(0) {
                return match inner.seg.as_slice() {
                    [] => Some(Context::Fields { ty, open }),
                    [Mark::Word(field), Mark::Colon] => Some(Context::Relation {
                        ty,
                        field: field.clone(),
                        wrap: None,
                    }),
                    _ => None,
                };
            }
            let import = frames.len() == 2
                && inner.seg.is_empty()
                && frames[1].seg == [Mark::Word("import".into()), Mark::Open];
            import.then_some(Context::ImportNames { open: inner.at })
        }
        Some(Tok::LBracket | Tok::LParen) if inner.seg.is_empty() => {
            // `field: [`, `field: [soft(` and `field: soft(`: the field, and the word around
            // the list, if any.
            let (outer, wrap) = match inner.open {
                Some(Tok::LBracket) => (1, None),
                _ => match (&frames.get(1)?.open, frames[1].seg.as_slice()) {
                    (Some(Tok::LBracket), [Mark::Word(w), Mark::Open]) => (2, Some(w.clone())),
                    (
                        Some(Tok::LBrace),
                        [Mark::Word(_), Mark::Colon, Mark::Word(w), Mark::Open],
                    ) => (1, Some(w.clone())),
                    _ => return None,
                },
            };
            let field = match (&frames.get(outer)?.open, frames[outer].seg.as_slice()) {
                (Some(Tok::LBrace), [Mark::Word(f), Mark::Colon, Mark::Open])
                | (Some(Tok::LBrace), [Mark::Word(f), Mark::Colon, Mark::Word(_), Mark::Open]) => {
                    f.clone()
                }
                _ => return None,
            };
            let (ty, _) = const_body(outer)?;
            Some(Context::Relation { ty, field, wrap })
        }
        _ => None,
    }
}

/// A statement's marks after its leading `override`, if it has one.
fn without_override(seg: &[Mark]) -> &[Mark] {
    match seg {
        [Mark::Word(kw), rest @ ..] if kw == "override" => rest,
        _ => seg,
    }
}

/// The frames around the end of `tokens`, innermost first, the last the statement.
fn frames(text: &str, tokens: &[&Token], cursor_line: usize) -> Vec<Frame> {
    fn opener(tok: &Tok) -> Option<Tok> {
        match tok {
            Tok::RParen => Some(Tok::LParen),
            Tok::RBracket => Some(Tok::LBracket),
            Tok::RBrace => Some(Tok::LBrace),
            _ => None,
        }
    }
    let mut frames = Vec::new();
    let mut seg: Vec<Mark> = Vec::new();
    let mut closed = false;
    let mut skip: Vec<Tok> = Vec::new();
    for idx in (0..tokens.len()).rev() {
        let t = tokens[idx];
        if let Some(want) = skip.last() {
            if t.tok == *want {
                skip.pop();
            } else if let Some(o) = opener(&t.tok) {
                skip.push(o);
            }
            continue;
        }
        let statement_start = t.first_on_line
            && matches!(&t.tok, Tok::Ident(w) if STATEMENT_WORDS.contains(&w.as_str()));
        match &t.tok {
            Tok::RParen | Tok::RBracket | Tok::RBrace => {
                skip.push(opener(&t.tok).expect("a closer has an opener"));
                if !closed {
                    seg.push(Mark::Group);
                }
            }
            Tok::LParen | Tok::LBracket | Tok::LBrace => {
                seg.reverse();
                frames.push(Frame {
                    open: Some(t.tok.clone()),
                    at: idx,
                    seg: std::mem::take(&mut seg),
                });
                seg.push(Mark::Open);
                closed = false;
            }
            Tok::Comma => closed = true,
            tok => {
                if !closed {
                    // A field on its own line starts a segment, and the one before it, whose
                    // value is written whole above the cursor's line, is finished: the comma
                    // may be missing.
                    let field_line = t.first_on_line
                        && matches!(tok, Tok::Ident(_))
                        && tokens.get(idx + 1).is_some_and(|n| n.tok == Tok::Colon);
                    let line = text[..t.span.start as usize].matches('\n').count();
                    if field_line
                        && seg.len() > 1
                        && !seg.contains(&Mark::Open)
                        && line < cursor_line
                    {
                        seg.clear();
                    } else {
                        seg.push(match tok {
                            Tok::Ident(w) => Mark::Word(w.clone()),
                            Tok::Colon => Mark::Colon,
                            Tok::Eq => Mark::Eq,
                            _ => Mark::Other,
                        });
                    }
                    if field_line {
                        closed = true;
                    }
                }
            }
        }
        if statement_start {
            break;
        }
    }
    seg.reverse();
    frames.push(Frame {
        open: None,
        at: 0,
        seg,
    });
    frames
}

/// The names of the fields a `const` body already writes, whether before the cursor or after.
fn written(text: &str, open: usize) -> BTreeSet<String> {
    let (tokens, _) = lex(FileId(0), text);
    let mut names = BTreeSet::new();
    let mut depth = 0usize;
    for (i, t) in tokens.iter().enumerate().skip(open + 1) {
        match &t.tok {
            Tok::LParen | Tok::LBracket | Tok::LBrace => depth += 1,
            Tok::RParen | Tok::RBracket => depth = depth.saturating_sub(1),
            Tok::RBrace if depth == 0 => break,
            Tok::RBrace => depth -= 1,
            Tok::Ident(w) if depth == 0 => {
                if t.first_on_line && STATEMENT_WORDS.contains(&w.as_str()) {
                    break;
                }
                if tokens.get(i + 1).is_some_and(|n| n.tok == Tok::Colon) {
                    names.insert(w.clone());
                }
            }
            _ => {}
        }
    }
    names
}

// ---- the candidates ------------------------------------------------------------------------

fn item(
    label: &str,
    kind: CompletionItemKind,
    detail: Option<String>,
    sort: String,
) -> CompletionItem {
    CompletionItem {
        label: label.to_string(),
        kind: Some(kind),
        detail,
        sort_text: Some(sort),
        ..Default::default()
    }
}

/// `const X: |`: the types of the model's scope, written the way a file writes them.
fn types(model: &Model) -> Vec<CompletionItem> {
    let mut names: Vec<_> = model.registry.scope.iter().collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|(name, key)| {
            let entry = model.registry.types.get(key)?;
            let (rank, detail) = if entry.decl.is_none() {
                (2, format!("built-in {}", entry.root.word()))
            } else if key.contains('.') || key.contains('#') {
                (1, format!("imported, {}", entry.root.word()))
            } else {
                (0, format!("interface, {}", entry.root.word()))
            };
            Some(item(
                name,
                if entry.decl.is_none() {
                    CompletionItemKind::CLASS
                } else {
                    CompletionItemKind::INTERFACE
                },
                Some(detail),
                format!("{rank}{name}"),
            ))
        })
        .collect()
}

/// How a field's value is written, for the detail of a field with no default.
fn shape_detail(shape: Shape) -> String {
    match shape {
        Shape::Text => "string".into(),
        Shape::Words(words) => words
            .iter()
            .map(|w| format!("\"{w}\""))
            .collect::<Vec<_>>()
            .join(" | "),
        Shape::Percent => "percentage, 0 to 100".into(),
        Shape::Number => "number".into(),
        Shape::Amount => "number, 0 or more".into(),
        Shape::Duration => "Duration".into(),
        Shape::Flag => "true | false".into(),
        Shape::Relation { to, .. } => to.iter().map(|r| r.word()).collect::<Vec<_>>().join(" | "),
        Shape::Form => "form".into(),
        Shape::Routes => "route table".into(),
        Shape::Statements => "statements".into(),
        Shape::Bounds => "permission sets, accounts and patterns".into(),
    }
}

/// The fields of the type's root kind that the body has not written, required ones first.
fn fields(model: &Model, entry: &TypeEntry, written: &BTreeSet<String>) -> Vec<CompletionItem> {
    let folded = folded(entry);
    let mut out = Vec::new();
    for (i, spec) in entry.root.fields().iter().enumerate() {
        if spec.interface_only || written.contains(spec.name) {
            continue;
        }
        let default = folded.iter().find(|(name, _, _)| *name == spec.name);
        let constraint = entry.constraint(spec.name);
        let kind_required = constraint.is_some_and(|c| matches!(c.ty, TypeExpr::Kind(..)));
        let required = (spec.required || kind_required) && default.is_none();
        let detail = match (default, constraint) {
            (Some((_, value, origin)), _) => {
                format!("{value}  (default, from {})", type_name(model, origin))
            }
            (None, Some(c)) => format!(
                "{} (required by {})",
                describe(&c.ty),
                type_name(model, &c.origin)
            ),
            (None, None) => shape_detail(spec.shape),
        };
        let mut completion = item(
            spec.name,
            CompletionItemKind::FIELD,
            Some(detail),
            format!("{}{i:02}", if required { 0 } else { 1 }),
        );
        completion.insert_text = Some(format!("{}: ", spec.name));
        out.push(completion);
    }
    out
}

/// A relation field's values: the declarations of the kinds the field accepts, by the table
/// the resolver checks the field with, and of the type the field's constraint names, if any.
fn relation(
    model: &Model,
    entry: &TypeEntry,
    field: &str,
    wrap: Option<&str>,
) -> Vec<CompletionItem> {
    let Some(Shape::Relation { to, words }) = entry.root.field(field).map(|f| f.shape) else {
        return Vec::new();
    };
    // `primary(` and `share(` are the wrappers of `fulfils`, and `soft(` and `start(` of
    // `requires`; any other is no context. `uncertain(` of a key takes `caller(K)` and no name.
    let of_key = |w: &str| w == "uncertain" && words.contains(&"caller");
    if wrap.is_some_and(|w| !words.contains(&w) || of_key(w)) {
        return Vec::new();
    }
    let want = entry.constraint(field).and_then(|c| c.named.as_deref());
    let fits = |name: &str| {
        want.is_none_or(|want| {
            model.types.get(name).is_some_and(|have| {
                // In `oneOf` a region stands for a zone in it (docs/unknown-placement.md).
                let zone_of = wrap == Some("oneOf") && want == "Zone";
                model.registry.is_a(have, want) || (zone_of && model.registry.is_a(have, "Region"))
            })
        })
    };
    model
        .declarations()
        .into_iter()
        .filter(|(name, root): &(&str, Root)| to.contains(root) && fits(name))
        .map(|(name, root)| {
            item(
                name,
                CompletionItemKind::VARIABLE,
                Some(root.word().to_string()),
                name.to_string(),
            )
        })
        .collect()
}

/// The interfaces a module exports, with what each extends.
fn exports(source: &str) -> Vec<(String, String)> {
    let (file, _) = infracle_syntax::parse(FileId(0), source);
    file.items
        .iter()
        .filter_map(|i| match i {
            Item::Interface(i) if i.exported => Some((i.id.name.clone(), i.extends.name.clone())),
            _ => None,
        })
        .collect()
}

/// The text from the cursor on: the module the braces around it import from.
fn module_after(text: &str, offset: usize) -> Option<String> {
    let rest = &text[offset..];
    let rest = rest[rest.find('}')? + 1..]
        .trim_start()
        .strip_prefix("from")?;
    let rest = rest.trim_start().strip_prefix('"')?;
    let end = rest.find(['"', '\n']).unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn import_names(
    ws: &Workspace,
    path: &str,
    text: &str,
    offset: usize,
    open: usize,
) -> Vec<CompletionItem> {
    let Some(module) = module_after(text, offset) else {
        return Vec::new();
    };
    let source = if module.starts_with("./") || module.starts_with("../") {
        let target = normalize_path(&format!("{}/{module}", dir_of(path)));
        ws.read(&target, &Overlay::new())
    } else {
        MODULES
            .iter()
            .find(|m| m.name == module)
            .map(|m| m.source.to_string())
    };
    let Some(source) = source else {
        return Vec::new();
    };
    let (tokens, _) = lex(FileId(0), text);
    let taken: BTreeSet<&str> = tokens
        .iter()
        .skip(open + 1)
        .take_while(|t| t.tok != Tok::RBrace)
        .filter_map(|t| match &t.tok {
            Tok::Ident(w) => Some(w.as_str()),
            _ => None,
        })
        .collect();
    exports(&source)
        .into_iter()
        .filter(|(name, _)| !taken.contains(name.as_str()))
        .map(|(name, extends)| {
            item(
                &name,
                CompletionItemKind::INTERFACE,
                Some(format!("extends {extends}")),
                name.clone(),
            )
        })
        .collect()
}

/// `from "./|`: the directories and libraries next to the file, from what has been typed.
fn import_paths(
    ws: &Workspace,
    path: &str,
    typed: &str,
    offset: usize,
    index: &LineIndex,
) -> Vec<CompletionItem> {
    if !typed.starts_with('.') {
        return Vec::new();
    }
    let (dir_part, leaf) = typed
        .rsplit_once('/')
        .map_or(("", typed), |(d, l)| (&typed[..d.len() + 1], l));
    let range = Range {
        start: index.position(offset - leaf.len()),
        end: index.position(offset),
    };
    let edit = |name: &str, new_text: String, kind, detail: &str| CompletionItem {
        label: name.to_string(),
        kind: Some(kind),
        detail: Some(detail.to_string()),
        sort_text: Some(name.to_string()),
        text_edit: Some(CompletionTextEdit::Edit(TextEdit { range, new_text })),
        ..Default::default()
    };
    if dir_part.is_empty() {
        // Nothing but dots so far: the way up and the way down.
        return ["./", "../"]
            .into_iter()
            .filter(|d| d.starts_with(leaf))
            .map(|d| edit(d, d.to_string(), CompletionItemKind::FOLDER, "directory"))
            .collect();
    }
    let dir = normalize_path(&format!("{}/{dir_part}", dir_of(path)));
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || !name.starts_with(leaf) {
            continue;
        }
        let full = normalize_path(&format!("{dir}/{name}"));
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            out.push(edit(
                &name,
                format!("{name}/"),
                CompletionItemKind::FOLDER,
                "directory",
            ));
        } else if name.ends_with(".infra") && full != path {
            let Some(source) = ws.read(&full, &Overlay::new()) else {
                continue;
            };
            let (file, _) = infracle_syntax::parse(FileId(0), &source);
            if is_library(&file) {
                out.push(edit(
                    &name,
                    name.clone(),
                    CompletionItemKind::FILE,
                    "library",
                ));
            }
        }
    }
    out.sort_by(|a, b| a.label.cmp(&b.label));
    out
}
