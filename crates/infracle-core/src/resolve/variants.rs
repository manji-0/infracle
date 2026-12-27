//! Variants: a file that `extends` another model (docs/variants.md).
//!
//! The base model's items are built first (recursively for a chain), the file's `delete` and
//! `override` clauses are applied to them, and the file's own items follow. The result is a list
//! of files, base first, that the resolver reads as one model. Items keep their own `FileId` and
//! spans, so a diagnostic points at the file that wrote it.

use super::modules::{join, normalize, Library};
use super::{is_library, Reader, Resolver};
use crate::diag::Code;
use crate::model::{FieldOverride, Model, RefTarget};
use infracle_syntax::{
    self as syntax, Arg, Const, Delete, DeleteTarget, Extends, FileId, Ident, Item, Patch,
    Predicate, Span, Tok,
};
use std::collections::{HashMap, HashSet};

/// A name `delete` removed, and the places that still use it.
pub(super) struct Deleted {
    pub name: String,
    /// The name after `delete`.
    pub at: Span,
    /// Where each remaining use of the name is written, and what writes it.
    pub uses: Vec<(Span, String)>,
}

type Files = Vec<(String, syntax::File)>;

/// The tokens of a check call as written, without spaces and comments.
fn tokens(model: &Model, span: Span) -> Vec<Tok> {
    let text = &model.sources.text(span.file)[span.start as usize..span.end as usize];
    syntax::lex(FileId(0), text)
        .0
        .into_iter()
        .map(|t| t.tok)
        .collect()
}

/// A declaration of the base: which file and item, and the span of its name.
fn find_const(base: &Files, name: &str) -> Option<(usize, usize, Span)> {
    base.iter().enumerate().find_map(|(f, (_, file))| {
        file.items
            .iter()
            .enumerate()
            .find_map(|(i, item)| match item {
                Item::Const(c) if c.id.name == name => Some((f, i, c.id.span)),
                _ => None,
            })
    })
}

fn declares_interface(base: &Files, name: &str) -> bool {
    base.iter().any(|(_, file)| {
        file.items
            .iter()
            .any(|item| matches!(item, Item::Interface(i) if i.id.name == name))
    })
}

/// What a file's clauses did to its base so far.
#[derive(Default)]
struct Touched {
    /// Names with an `override` or a `delete`.
    names: HashSet<String>,
    /// Names `delete` removed.
    deleted: HashSet<String>,
    /// The checks `delete` removed, as tokens.
    checks: Vec<Vec<Tok>>,
    /// The name of each declaration the base had before this file's clauses.
    originals: HashMap<String, Span>,
}

impl Resolver {
    /// The files of the model the members make, with every `extends` applied. A variant is a
    /// model of one file: a member of a model of several files may not extend.
    pub(super) fn assemble(&mut self, members: Files, read: Reader) -> Files {
        let single = members.len() == 1;
        let mut out = Vec::new();
        for (path, file) in members {
            if let Some(ext) = file.extends.as_ref().filter(|_| !single) {
                self.err(
                    Code::InvalidClause,
                    ext.span,
                    "`extends` is for a model of one file; a member of a `MODEL` directory cannot extend",
                );
                out.push((path, without_deletes(file)));
                continue;
            }
            let mut stack = vec![self.spelling(&normalize(&path), read)];
            out.extend(self.apply(path, file, &mut stack, read));
        }
        out
    }

    /// The files `file` stands for: those of its base, changed by its clauses, then itself.
    fn apply(
        &mut self,
        path: String,
        file: syntax::File,
        stack: &mut Vec<String>,
        read: Reader,
    ) -> Files {
        let Some(ext) = file.extends.clone() else {
            for item in &file.items {
                match item {
                    Item::Const(c) if c.overrides => self.err(
                        Code::NotInBase,
                        c.id.span,
                        format!(
                            "`override` needs an `extends` line: this file has no base model, so `{}` has nothing to replace",
                            c.id.name
                        ),
                    ),
                    Item::Delete(d) => self.err(
                        Code::NotInBase,
                        d.target_span(),
                        "`delete` needs an `extends` line: this file has no base model",
                    ),
                    Item::Patch(p) => self.err(
                        Code::NotInBase,
                        p.id.span,
                        format!(
                            "`override` needs an `extends` line: this file has no base model, so `{}` has no fields to override",
                            p.id.name
                        ),
                    ),
                    _ => {}
                }
            }
            return vec![(path, without_deletes(file))];
        };
        match self.load_base(&path, &ext, stack, read) {
            Some(base) => self.vary(base, path, file),
            None => vec![(path, without_deletes(file))],
        }
    }

    /// Reads and builds the base model `ext` names, or says why there is none.
    fn load_base(
        &mut self,
        from: &str,
        ext: &Extends,
        stack: &mut Vec<String>,
        read: Reader,
    ) -> Option<Files> {
        let name = ext.path.as_str();
        if name.starts_with('/') {
            self.err(
                Code::UnknownModule,
                ext.span,
                format!("`{name}` is an absolute path; a base model is named relative to the file that extends it"),
            );
            return None;
        }
        if !(name.starts_with("./") || name.starts_with("../")) {
            self.err(
                Code::UnknownModule,
                ext.span,
                format!("`{name}` is not a path; a base model is named like `./base.infra`, relative to the file that extends it"),
            );
            return None;
        }
        let path = self.spelling(&join(from, name), read);
        if stack.contains(&path) {
            self.err(
                Code::ImportCycle,
                ext.span,
                format!("`{path}` extends this file again, directly or through other models"),
            );
            return None;
        }
        let Some(text) = read.read(&path) else {
            self.err(
                Code::UnknownModule,
                ext.span,
                format!("cannot read `{path}`"),
            );
            return None;
        };
        let file = self.parse(&path, text);
        if is_library(&file) {
            self.err(
                Code::UnknownModule,
                ext.span,
                format!("`{path}` is a library, not a model: it has an `export interface`"),
            );
            return None;
        }
        self.model.base_files.push(file.id);
        self.libraries.insert(path.clone(), Library::Plain);
        stack.push(path.clone());
        let files = self.apply(path, file, stack, read);
        stack.pop();
        Some(files)
    }

    /// Applies the clauses of `file` to `base`, and puts its own items after it.
    fn vary(&mut self, mut base: Files, path: String, mut file: syntax::File) -> Files {
        let in_base: HashSet<String> = base
            .iter()
            .flat_map(|(_, f)| &f.items)
            .filter_map(|item| match item {
                Item::Const(c) => Some(c.id.name.clone()),
                _ => None,
            })
            .collect();
        let mut touched = Touched {
            originals: base
                .iter()
                .flat_map(|(_, f)| &f.items)
                .filter_map(|item| match item {
                    Item::Const(c) => Some((c.id.name.clone(), c.id.span)),
                    _ => None,
                })
                .collect(),
            ..Touched::default()
        };
        let mut own = Vec::new();
        for item in std::mem::take(&mut file.items) {
            match item {
                Item::Const(c) if c.overrides => {
                    self.override_const(&mut base, c, &mut touched, &mut own)
                }
                Item::Const(c) if in_base.contains(&c.id.name) => {
                    self.redeclared(&base, &c, &touched)
                }
                Item::Delete(d) => self.delete(&mut base, d, &mut touched),
                Item::Patch(p) => self.patch(&mut base, p, &mut touched),
                other => own.push(other),
            }
        }
        file.items = own;
        base.push((path, file));
        base
    }

    /// `const X` where the base has an `X`, or had one this file deleted.
    fn redeclared(&mut self, base: &Files, c: &Const, touched: &Touched) {
        let name = &c.id.name;
        let message = if touched.deleted.contains(name) {
            format!(
                "`{name}` is deleted above, and its name stays taken; to replace the declaration write `override const {name}: ...` and no `delete {name}`"
            )
        } else {
            let at = find_const(base, name)
                .map(|(_, _, span)| format!(" at {}", self.model.sources.location(span)))
                .unwrap_or_default();
            format!(
                "`{name}` is already declared{at} in the base model; to replace it write `override const {name}: ...`"
            )
        };
        self.err(Code::DuplicateDeclaration, c.id.span, message);
    }

    fn override_const(
        &mut self,
        base: &mut Files,
        c: Const,
        touched: &mut Touched,
        own: &mut Vec<Item>,
    ) {
        let name = c.id.name.clone();
        if !touched.names.insert(name.clone()) {
            self.twice(&name, c.id.span);
            return;
        }
        match find_const(base, &name) {
            Some((f, i, base_name)) => {
                self.override_bases.insert(c.id.span, base_name);
                self.model.replaced.insert(c.id.span);
                self.note_replaced(base_name);
                base[f].1.items[i] = Item::Const(c);
            }
            None => {
                self.not_in_base(base, &name, c.id.span);
                own.push(Item::Const(c));
            }
        }
    }

    /// `override X { ... }`: the written fields replace those of the base's `X` where it has
    /// them, and follow them where it has not. A field written twice is left twice, for the
    /// resolver to report in the body.
    fn patch(&mut self, base: &mut Files, p: Patch, touched: &mut Touched) {
        let Patch { id, fields, .. } = p;
        if !touched.names.insert(id.name.clone()) {
            self.twice(&id.name, id.span);
            return;
        }
        let Some((f, i, base_name)) = find_const(base, &id.name) else {
            self.not_in_base(base, &id.name, id.span);
            return;
        };
        self.refer(id.span, RefTarget::Decl(base_name));
        self.note_replaced(base_name);
        let clause = FieldOverride {
            at: id.span,
            fields: fields.iter().map(|(k, _)| k.name.clone()).collect(),
        };
        let Item::Const(c) = &mut base[f].1.items[i] else {
            unreachable!("find_const found a const");
        };
        let mut replaced = HashSet::new();
        let base_fields = c.fields.len();
        for (key, value) in fields {
            let slot = c.fields[..base_fields]
                .iter_mut()
                .find(|(k, _)| k.name == key.name);
            match slot {
                Some(slot) if replaced.insert(key.name.clone()) => *slot = (key, value),
                _ => c.fields.push((key, value)),
            }
        }
        let overrides = self.model.field_overrides.entry(base_name).or_default();
        overrides.clauses.push(clause);
        overrides.fields = c.fields.iter().map(|(k, v)| (k.span, v.span)).collect();
    }

    /// A declaration of a base that an earlier file's `override` had put there is no longer
    /// declared once this file replaces or deletes it, so nothing else would say which
    /// declaration it replaced. Records that: the chain of `override`s leads back to the first
    /// declaration of the name, from whichever link a rename starts.
    fn note_replaced(&mut self, replaced: Span) {
        if let Some(&earlier) = self.override_bases.get(&replaced) {
            self.refer(replaced, RefTarget::Decl(earlier));
        }
    }

    fn twice(&mut self, name: &str, at: Span) {
        self.err(
            Code::InvalidClause,
            at,
            format!("`{name}` is already overridden or deleted in this file; write one clause for a name"),
        );
    }

    fn not_in_base(&mut self, base: &Files, name: &str, at: Span) {
        let why = if declares_interface(base, name) {
            format!(
                "`{name}` is an interface; only a declaration (`const`) can be overridden or deleted"
            )
        } else {
            format!("the base model declares no `{name}`")
        };
        self.err(Code::NotInBase, at, why);
    }

    fn delete(&mut self, base: &mut Files, d: Delete, touched: &mut Touched) {
        match d.target {
            DeleteTarget::Name(id) => {
                if !touched.names.insert(id.name.clone()) {
                    self.twice(&id.name, id.span);
                    return;
                }
                let Some((f, i, base_name)) = find_const(base, &id.name) else {
                    self.not_in_base(base, &id.name, id.span);
                    return;
                };
                base[f].1.items.remove(i);
                self.refer(id.span, RefTarget::Decl(base_name));
                self.note_replaced(base_name);
                touched.deleted.insert(id.name.clone());
                self.deleted.push(Deleted {
                    name: id.name,
                    at: id.span,
                    uses: Vec::new(),
                });
            }
            DeleteTarget::Check(p) => {
                let want = tokens(&self.model, p.span);
                // The names it writes are the base's, so a cursor on one finds the declaration.
                let mut names = Vec::new();
                names_of(&p, &mut names);
                for id in names {
                    if let Some(&decl) = touched.originals.get(&id.name) {
                        self.refer(id.span, RefTarget::Decl(decl));
                        self.note_replaced(decl);
                    }
                }
                if touched.checks.contains(&want) {
                    self.err(
                        Code::InvalidClause,
                        p.span,
                        "this check is already deleted in this file; write one `delete` for it",
                    );
                    return;
                }
                let mut found = false;
                for (_, file) in base.iter_mut() {
                    let before = file.items.len();
                    let model = &self.model;
                    file.items.retain(
                        |item| !matches!(item, Item::Predicate(q) if tokens(model, q.span) == want),
                    );
                    found |= file.items.len() != before;
                }
                if !found {
                    self.err(
                        Code::NotInBase,
                        p.span,
                        "the base model has no such check; a check is matched by its text, without spaces and comments",
                    );
                }
                touched.checks.push(want);
            }
        }
    }

    /// How far `file` is from the file the model was opened from, along its `extends` chain: 0
    /// for that file (or a file outside any chain), 1 for its base, 2 for the base's base.
    pub(super) fn chain_depth(&self, file: FileId) -> usize {
        self.model
            .base_files
            .iter()
            .position(|&f| f == file)
            .map_or(0, |i| i + 1)
    }

    /// Records that `at`, written by `by`, names a deleted declaration. `false` if `name` is
    /// not one.
    pub(super) fn use_of_deleted(&mut self, name: &str, at: Span) -> bool {
        let by = self.context.clone();
        match self.deleted.iter_mut().find(|d| d.name == name) {
            Some(d) => {
                d.uses.push((at, by));
                true
            }
            None => false,
        }
    }

    /// One `DeletedInUse` for each deleted name that something still refers to.
    pub(super) fn report_deleted(&mut self) {
        for d in std::mem::take(&mut self.deleted) {
            if d.uses.is_empty() {
                continue;
            }
            let mut uses = d.uses;
            uses.sort_by_key(|(span, _)| (span.file.0, span.start));
            uses.dedup();
            let places: Vec<String> = uses
                .iter()
                .map(|(span, by)| format!("{} ({by})", self.model.sources.location(*span)))
                .collect();
            let verb = if places.len() == 1 { "refers" } else { "refer" };
            self.err(
                Code::DeletedInUse,
                d.at,
                format!(
                    "`{}` is deleted, but {} still {verb} to it; override or delete what refers to it",
                    d.name,
                    places.join(", ")
                ),
            );
        }
    }
}

/// The file as plain items: a `delete` or an `override X { ... }` that cannot apply is dropped,
/// and an `override const` is kept as a `const`, so that one mistake is reported once.
fn without_deletes(mut file: syntax::File) -> syntax::File {
    file.items
        .retain(|item| !matches!(item, Item::Delete(_) | Item::Patch(_)));
    file
}

/// The names a check writes, those of its nested calls among them.
fn names_of<'a>(p: &'a Predicate, out: &mut Vec<&'a Ident>) {
    let args = p.call.args.iter();
    for arg in args.chain(p.chain.iter().flat_map(|c| &c.args)) {
        match arg {
            Arg::Ident(id) => out.push(id),
            Arg::Call(q) => names_of(q, out),
            _ => {}
        }
    }
}
