//! Name resolution: syntax trees to a typed [`Model`], with a diagnostic for every name,
//! field, check or reference that does not fit.
//!
//! The passes run in this order, so that a mistake is reported where it is made and not again
//! by a later pass: the names of every file, the types (parents, cycles, merged defaults and
//! constraints, see [`crate::types`]), the declarations, their relations, and last the checks
//! and properties.

use crate::diag::{Code, Diagnostic};
use crate::ids::*;
use crate::model::*;
use crate::presets::{self, Module};
use crate::types::{Registry, Root};
use infracle_syntax::{self as syntax, Interface, Item, Span, Value};
use modules::Library;
use std::collections::{HashMap, HashSet};

/// Parses and resolves a set of `(path, text)` sources into one model. `import` loads the
/// built-in modules of [`presets::MODULES`]; a path import finds no file to read, so a library
/// is only seen if it is among `sources`.
pub fn load(sources: Vec<(String, String)>) -> (Model, Vec<Diagnostic>) {
    load_with(sources, presets::MODULES)
}

fn syntax_error(e: syntax::ParseError) -> Diagnostic {
    let code = if e.old_form {
        Code::OldForm
    } else {
        Code::Syntax
    };
    Diagnostic::new(code, e.span, e.message)
}

/// What a caller gives `load` to read the library a path `import` or the base an `extends`
/// names that is not among its sources.
pub trait Files {
    /// The text of the file at a normalized path, if there is one.
    fn read(&self, path: &str) -> Option<String>;

    /// The file a path names, the same for every path of one file: on a disk, the path with
    /// every symbolic link followed. Two paths of one file are one module and one base, and a
    /// chain of imports or bases that comes back to a file through a link is a cycle. By default
    /// the path itself.
    fn real(&self, path: &str) -> String {
        path.to_string()
    }
}

impl<F: Fn(&str) -> Option<String>> Files for F {
    fn read(&self, path: &str) -> Option<String> {
        self(path)
    }
}

/// The files of a disk: text read with `std::fs`, and links followed for [`Files::real`].
pub struct Disk;

impl Files for Disk {
    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok()
    }

    fn real(&self, path: &str) -> String {
        std::fs::canonicalize(path).map_or_else(|_| path.to_string(), |p| p.display().to_string())
    }
}

pub type Reader<'a> = &'a dyn Files;

/// [`load`] with the built-in modules `import` may name given by the caller.
pub fn load_with(sources: Vec<(String, String)>, modules: &[Module]) -> (Model, Vec<Diagnostic>) {
    load_reading(sources, modules, &|_: &str| None)
}

/// [`load_with`] where a path `import` or an `extends` of a file that is not among `sources`
/// reads it with `read`. Resolving does no I/O of its own: the command passes [`Disk`], a test a
/// table.
pub fn load_reading(
    sources: Vec<(String, String)>,
    modules: &[Module],
    read: Reader,
) -> (Model, Vec<Diagnostic>) {
    let mut model = Model::default();
    let mut diags = Vec::new();
    let mut files = Vec::new();
    for (path, text) in sources {
        let id = model.sources.add(path.clone(), text);
        let (file, errors) = syntax::parse(id, model.sources.text(id));
        diags.extend(errors.into_iter().map(syntax_error));
        files.push((path, file));
    }
    let mut r = Resolver::new(model);
    r.diags = diags;
    let (libraries, members): (Vec<_>, Vec<_>) =
        files.into_iter().partition(|(_, file)| is_library(file));
    for (path, file) in &libraries {
        let key = r.spelling(&modules::normalize(path), read);
        r.given.insert(key, file.clone());
    }
    for (path, _) in &members {
        let key = r.spelling(&modules::normalize(path), read);
        r.libraries.insert(key, Library::Plain);
    }
    // Every file is a library or a member. Libraries load when something imports them, or, in
    // a set of files that has no member, to be checked on their own.
    if members.is_empty() {
        for (path, _) in &libraries {
            let key = r.spelling(&modules::normalize(path), read);
            let _ = r.import_library(&key, modules, read);
        }
    }
    let files = r.assemble(members, read);
    let mut targets = Vec::new();
    for (path, file) in &files {
        for import in &file.imports {
            targets.push(r.resolve_import(import, path, modules, read));
        }
    }
    let mut consts = Vec::new();
    for (_, file) in &files {
        for item in &file.items {
            match item {
                Item::Interface(i) => r.declare_interface(i, None),
                Item::Const(c) => r.declare_const(c, &mut consts),
                Item::Predicate(_) | Item::Delete(_) | Item::Patch(_) => {}
            }
        }
    }
    let mut targets = targets.into_iter();
    for (_, file) in &files {
        for import in &file.imports {
            r.bind_imports(import, targets.next().flatten().as_deref(), None);
        }
    }
    r.resolve_types();
    r.find_link_parents(&consts);
    for c in &consts {
        r.build_const(c);
    }
    r.check_unused_interfaces();
    for c in &consts {
        r.context = format!("`{}`", c.id.name);
        r.relations(c);
    }
    r.settle_one_of();
    r.check_keeps_source();
    r.check_layers();
    r.settle_unseen();
    r.finish_networks();
    for (_, file) in &files {
        for item in &file.items {
            match item {
                Item::Predicate(p) => {
                    r.context = format!("check `{}`", p.call.name.name);
                    r.predicate(p);
                }
                Item::Const(c) if r.properties.contains(&c.id.span) => {
                    r.context = format!("`{}`", c.id.name);
                    r.property(c);
                }
                _ => {}
            }
        }
    }
    r.report_deleted();
    r.model.registry = r.registry;
    let mut seen = HashSet::new();
    r.model.refs.retain(|x| seen.insert((x.at, x.to.clone())));
    (r.model, r.diags)
}

/// A file with an `export interface` and nothing a model is made of is a library, whatever
/// imports it. A file that declares or checks anything (a `const`, a check, an `interface`
/// without `export`, an `override`, a `delete`, an `extends`) is a member of a model whatever it
/// exports, so that its declarations and checks are never dropped as an unimported library's.
pub fn is_library(file: &syntax::File) -> bool {
    let exports = file
        .items
        .iter()
        .any(|item| matches!(item, Item::Interface(i) if i.exported));
    let member = file.extends.is_some()
        || file
            .items
            .iter()
            .any(|item| !matches!(item, Item::Interface(i) if i.exported));
    exports && !member
}

struct Resolver {
    model: Model,
    diags: Vec<Diagnostic>,
    first_decl: HashMap<String, Span>,
    registry: Registry,
    /// The interfaces to resolve, in the order they were declared.
    pending: Vec<Pending>,
    /// The built-in modules some file imports.
    imported: HashSet<String>,
    /// The libraries by normalized path: what was found when something first imported each.
    libraries: HashMap<String, Library>,
    /// The library files among the sources, by normalized path.
    given: HashMap<String, syntax::File>,
    /// The path the model uses for each file it reads, by [`Files::real`]: the first path the
    /// file was reached by.
    spellings: HashMap<String, String>,
    /// The names each module's own interfaces and imports stand for, inside that module.
    module_scopes: HashMap<String, HashMap<String, String>>,
    /// The keys of the types a declaration or another interface builds on.
    used: HashSet<String>,
    /// Names declared with a type that cannot be used. A reference to one says nothing more.
    poisoned: HashSet<String>,
    /// Names an `import` asked for and did not get. Its error is the only one for the name.
    failed_imports: HashSet<String>,
    /// The declarations whose type is `Property`, by the span of their name.
    properties: HashSet<Span>,
    /// A field the network checks read (`routes`, `partOf`, `between`, `from`, `to`) had an
    /// error. The paths of the flows are not searched then.
    network_broken: bool,
    /// The declaration that wrote each `terraform` address first.
    /// Each `terraform` address, with the declaration that wrote it and where.
    /// Each `terraform` address written so far: the first declaration that wrote it, where,
    /// and the network it names in `partOf`, if any.
    terraform_seen: HashMap<String, (String, Span, Option<String>)>,
    /// The network the declaration being built names in `partOf`, as written.
    part_of_written: Option<String>,
    /// The declaration being built stands for guardrails that no state shows.
    unread_written: bool,
    /// The networks some `Link` names in `partOf`, as written: a Transit Gateway in the network
    /// form, whose zone copies share a `terraform` address.
    link_parents: HashSet<String>,
    /// The components that write `keepsSource` or `passthrough`, with the field and the span of
    /// its name: they apply to a relay only, which is known once the relations are read.
    keeps_source: Vec<(ComponentId, &'static str, Span)>,
    /// The names the variant being read deleted.
    deleted: Vec<variants::Deleted>,
    /// The name of each `override const`, and the name of the base declaration it replaces.
    override_bases: HashMap<Span, Span>,
    /// What the references being resolved are written by, for `DeletedInUse`.
    context: String,
}

#[derive(Clone)]
struct Pending {
    key: String,
    decl: Interface,
    /// The module the interface belongs to: a built-in module's name, or a library's
    /// normalized path. `None` for one of the model's files.
    module: Option<String>,
}

/// What a declaration's fields are once its type's defaults are laid under them.
#[derive(Default)]
struct Fields {
    map: HashMap<String, Slot>,
}

struct Slot {
    name_span: Span,
    value: Value,
    /// The interface that supplied the value, for a default or a literal constraint.
    origin: Option<String>,
}

impl Fields {
    fn get(&self, name: &str) -> Option<&Slot> {
        self.map.get(name)
    }

    fn put(&mut self, name: &str, name_span: Span, value: Value, origin: Option<String>) {
        self.map.insert(
            name.to_string(),
            Slot {
                name_span,
                value,
                origin,
            },
        );
    }
}

/// The level word that names network partitions in `.over("partition")`, so a domain cannot
/// use it.
const PARTITION: &str = "partition";

/// The spellings of the earlier notation, and what replaced them.
const OLD_FIELDS: [(&str, &str); 8] = [
    ("max_repair", "maxRepair"),
    ("backup_interval", "backupInterval"),
    ("max_restore", "maxRestore"),
    ("max_lag", "maxLag"),
    ("max_outages", "maxOutages"),
    ("max_detection", "maxDetection"),
    ("backs_up", "backsUp"),
    ("as_of", "asOf"),
];
const OLD_CHECKS: [(&str, &str); 3] = [
    ("meets_rto", "meetsRto"),
    ("meets_rpo", "meetsRpo"),
    ("single_active", "singleActive"),
];

fn old_name(table: &[(&str, &'static str)], name: &str) -> Option<&'static str> {
    table
        .iter()
        .find(|(old, _)| *old == name)
        .map(|(_, new)| *new)
}

fn field_names(root: Root) -> String {
    root.fields()
        .iter()
        .filter(|f| !f.interface_only)
        .map(|f| f.name)
        .collect::<Vec<_>>()
        .join(", ")
}

impl Resolver {
    fn err(&mut self, code: Code, span: Span, message: impl Into<String>) {
        self.diags.push(Diagnostic::new(code, span, message));
    }

    /// Records that the name written at `at` stands for `to`.
    pub(super) fn refer(&mut self, at: Span, to: RefTarget) {
        self.model.refs.push(Ref { at, to });
    }

    /// Records that the type name `id` stands for the type `key`.
    pub(super) fn refer_type(&mut self, id: &syntax::Ident, key: &str) {
        let span = self.registry.types.get(key).and_then(|t| t.decl);
        self.refer(
            id.span,
            RefTarget::Type {
                key: key.to_string(),
                span,
            },
        );
    }

    /// The path the model uses for the file at `path`: the first path that reached the same
    /// file. Another path through a symbolic link names the same module or base.
    fn spelling(&mut self, path: &str, files: Reader) -> String {
        self.spellings
            .entry(files.real(path))
            .or_insert_with(|| path.to_string())
            .clone()
    }

    fn new(model: Model) -> Self {
        Resolver {
            model,
            diags: Vec::new(),
            first_decl: HashMap::new(),
            registry: Registry::with_builtins(),
            pending: Vec::new(),
            imported: HashSet::new(),
            libraries: HashMap::new(),
            given: HashMap::new(),
            spellings: HashMap::new(),
            module_scopes: HashMap::new(),
            used: HashSet::new(),
            poisoned: HashSet::new(),
            failed_imports: HashSet::new(),
            properties: HashSet::new(),
            network_broken: false,
            terraform_seen: HashMap::new(),
            part_of_written: None,
            unread_written: false,
            link_parents: HashSet::new(),
            keeps_source: Vec::new(),
            deleted: Vec::new(),
            override_bases: HashMap::new(),
            context: String::new(),
        }
    }
}

mod args;
mod can;
mod checks;
mod declarations;
mod fields;
mod modules;
mod permissions;
pub use modules::normalize as normalize_path;
mod properties;
mod relations;
mod routing;
#[cfg(test)]
mod tests;
mod types;
mod variants;
