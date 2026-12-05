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
use crate::network;
use crate::num::{parse_decimal, parse_hours, parse_percent, Ratio};
use crate::presets::{self, Module};
use crate::types::{
    describe, has_kind, implies, satisfies, show, Constraint, FieldDefault, Registry, Root, Shape,
    TypeEntry, BUILTIN_SPAN, NOTES,
};
use infracle_syntax::{
    self as syntax, Arg, Call, Const, Expr, ExprKind, Field, Ident, Interface, Item, Predicate,
    Span, TypeExpr, Value, ValueKind,
};
use num_traits::{Signed, Zero};
use std::collections::{HashMap, HashSet};

/// Parses and resolves a set of `(path, text)` sources into one model. `import` loads the
/// built-in modules of [`presets::MODULES`].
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

/// [`load`] with the built-in modules `import` may name given by the caller.
pub fn load_with(sources: Vec<(String, String)>, modules: &[Module]) -> (Model, Vec<Diagnostic>) {
    let mut model = Model::default();
    let mut diags = Vec::new();
    let mut files = Vec::new();
    for (path, text) in sources {
        let id = model.sources.add(path, text);
        let (file, errors) = syntax::parse(id, model.sources.text(id));
        diags.extend(errors.into_iter().map(syntax_error));
        files.push(file);
    }
    let mut r = Resolver::new(model);
    r.diags = diags;
    for file in &files {
        for import in &file.imports {
            r.load_module(import, modules);
        }
    }
    let mut consts = Vec::new();
    for file in &files {
        for item in &file.items {
            match item {
                Item::Interface(i) => r.declare_interface(i, None),
                Item::Const(c) => r.declare_const(c, &mut consts),
                Item::Predicate(_) => {}
            }
        }
    }
    for file in &files {
        for import in &file.imports {
            r.bind_imports(import);
        }
    }
    r.resolve_types();
    for c in &consts {
        r.build_const(c);
    }
    r.check_unused_interfaces();
    for c in &consts {
        r.relations(c);
    }
    r.check_keeps_source();
    r.finish_networks();
    for file in &files {
        for item in &file.items {
            match item {
                Item::Predicate(p) => r.predicate(p),
                Item::Const(c) if r.properties.contains(&c.id.span) => r.property(c),
                _ => {}
            }
        }
    }
    (r.model, r.diags)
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
    /// The keys of the types a declaration or another interface builds on.
    used: HashSet<String>,
    /// The type of each declaration, by name, for the types a relation asks for.
    node_types: HashMap<String, String>,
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
    terraform_seen: HashMap<String, String>,
    /// The components that write `keepsSource` or `passthrough`, with the field and the span of
    /// its name: they apply to a relay only, which is known once the relations are read.
    keeps_source: Vec<(ComponentId, &'static str, Span)>,
}

#[derive(Clone)]
struct Pending {
    key: String,
    decl: Interface,
    /// The built-in module the interface belongs to. `None` for one of the model's files.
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

/// One name in a relation field, with the word that wraps it (`primary(Db)`, `soft(Net)`).
struct RelItem {
    name: Ident,
    word: Option<Ident>,
    span: Span,
}

/// Names that cannot be a declaration or an interface: the primitive kinds of constraints.
const RESERVED: [&str; 4] = ["Duration", "number", "string", "boolean"];
/// The level word that names network partitions in `.over("partition")`, so a domain cannot
/// use it.
const PARTITION: &str = "partition";
/// The `type`s of the components that run code, which an attacker can take over by default
/// (docs/compromise.md, 部品の役割).
const COMPUTE_TYPES: [&str; 3] = ["vm", "container", "function"];
/// The network the attacker of a `resistsCompromise` without `.from` starts on.
const INTERNET: &str = "Internet";
/// The forms of a property.
const FORMS: [&str; 3] = ["singleActive", "always", "recovers"];
const STATE_KINDS: &[Root] = &[
    Root::Domain,
    Root::Component,
    Root::Role,
    Root::Service,
    Root::Network,
    Root::Link,
    Root::Flow,
];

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

/// Whether `text` is a calendar date written `YYYY-MM-DD`.
fn valid_date(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| {
        text.get(r)
            .filter(|t| t.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|t| t.parse::<u32>().ok())
    };
    let (Some(y), Some(m), Some(d)) = (digits(0..4), digits(5..7), digits(8..10)) else {
        return false;
    };
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u32::from(leap),
        _ => return false,
    };
    (1..=days).contains(&d)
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

    fn new(model: Model) -> Self {
        Resolver {
            model,
            diags: Vec::new(),
            first_decl: HashMap::new(),
            registry: Registry::with_builtins(),
            pending: Vec::new(),
            imported: HashSet::new(),
            used: HashSet::new(),
            node_types: HashMap::new(),
            poisoned: HashSet::new(),
            failed_imports: HashSet::new(),
            properties: HashSet::new(),
            network_broken: false,
            terraform_seen: HashMap::new(),
            keeps_source: Vec::new(),
        }
    }

    // ---- names and imports -----------------------------------------------------------

    /// Loads the built-in module an `import` names, once per model, and registers its
    /// interfaces as `module.Name`.
    fn load_module(&mut self, import: &syntax::Import, modules: &[Module]) {
        let Some(module) = modules.iter().find(|m| m.name == import.module) else {
            let known: Vec<_> = modules.iter().map(|m| m.name).collect();
            self.err(
                Code::UnknownModule,
                import.module_span,
                format!(
                    "unknown module `{}`; the built-in modules are {}",
                    import.module,
                    known.join(", ")
                ),
            );
            return;
        };
        if !self.imported.insert(module.name.to_string()) {
            return;
        }
        let id = self
            .model
            .sources
            .add(presets::module_path(module.name), module.source.to_string());
        let (file, errors) = syntax::parse(id, self.model.sources.text(id));
        self.diags.extend(errors.into_iter().map(syntax_error));
        const ONLY: &str = "a built-in module holds only `module` and `export interface`";
        for import in &file.imports {
            self.err(Code::UnknownKind, import.span, ONLY);
        }
        for item in file.items {
            match item {
                Item::Interface(i) if i.exported => self.declare_interface(&i, Some(module.name)),
                Item::Interface(i) => self.err(Code::UnknownKind, i.id.span, ONLY),
                Item::Const(c) => self.err(Code::UnknownKind, c.id.span, ONLY),
                Item::Predicate(p) => self.err(Code::UnknownKind, p.span, ONLY),
            }
        }
    }

    /// Whether `name` may not be declared because a built-in type or kind has it.
    fn reserved(&mut self, id: &Ident) -> bool {
        let builtin = self
            .registry
            .types
            .get(&id.name)
            .is_some_and(|t| t.decl.is_none());
        if builtin || RESERVED.contains(&id.name.as_str()) {
            self.err(
                Code::NameOverlap,
                id.span,
                format!("`{}` is the name of a built-in type", id.name),
            );
        }
        builtin || RESERVED.contains(&id.name.as_str())
    }

    /// Registers an interface by name. The first of two with one name wins.
    fn declare_interface(&mut self, i: &Interface, module: Option<&str>) {
        let name = &i.id.name;
        if module.is_none() {
            if i.exported {
                self.err(
                    Code::InvalidClause,
                    i.id.span,
                    "`export` is for the interfaces of a built-in module; an interface of a model is visible to every file of it",
                );
            }
            if self.reserved(&i.id) {
                return;
            }
        }
        let key = match module {
            Some(m) => format!("{m}.{name}"),
            None => name.clone(),
        };
        if let Some(&first) = self.first_decl.get(&key) {
            let at = self.model.sources.location(first);
            self.err(
                Code::DuplicateDeclaration,
                i.id.span,
                format!("`{name}` is already declared at {at}"),
            );
            return;
        }
        self.first_decl.insert(key.clone(), i.id.span);
        let display = key.clone();
        // A placeholder: its root and parent are filled in by `resolve_types`.
        self.registry.types.insert(
            key.clone(),
            TypeEntry {
                name: display,
                root: Root::Domain,
                parent: None,
                defaults: Vec::new(),
                constraints: Vec::new(),
                decl: Some(i.id.span),
                usable: false,
            },
        );
        if module.is_none() {
            self.registry.scope.insert(name.clone(), key.clone());
        }
        self.pending.push(Pending {
            key,
            decl: i.clone(),
            module: module.map(String::from),
        });
    }

    /// Registers a declaration by name. The first of two with one name wins.
    fn declare_const<'a>(&mut self, c: &'a Const, consts: &mut Vec<&'a Const>) {
        let name = &c.id.name;
        if self.reserved(&c.id) {
            self.poisoned.insert(name.clone());
            return;
        }
        if let Some(&first) = self.first_decl.get(name) {
            let at = self.model.sources.location(first);
            self.err(
                Code::DuplicateDeclaration,
                c.id.span,
                format!("`{name}` is already declared at {at}"),
            );
            return;
        }
        self.first_decl.insert(name.clone(), c.id.span);
        consts.push(c);
    }

    /// Brings the names of an `import { ... } from "module"` into scope.
    fn bind_imports(&mut self, import: &syntax::Import) {
        if !self.imported.contains(&import.module) {
            self.failed_imports
                .extend(import.names.iter().map(|id| id.name.clone()));
            return;
        }
        for id in &import.names {
            let key = format!("{}.{}", import.module, id.name);
            if !self.registry.types.contains_key(&key) {
                self.failed_imports.insert(id.name.clone());
                self.err(
                    Code::UnknownReference,
                    id.span,
                    format!("module `{}` has no type `{}`", import.module, id.name),
                );
                continue;
            }
            match self.registry.scope.get(&id.name) {
                Some(existing) if *existing == key => {}
                Some(_) => self.err(
                    Code::NameOverlap,
                    id.span,
                    format!("`{}` is already the name of another type", id.name),
                ),
                None if self.first_decl.contains_key(&id.name) => self.err(
                    Code::NameOverlap,
                    id.span,
                    format!("`{}` is already declared in the model", id.name),
                ),
                None => {
                    self.registry.scope.insert(id.name.clone(), key);
                }
            }
        }
    }

    // ---- types -------------------------------------------------------------------------

    /// The key of the type `name` stands for in an interface of `module`: its own module's
    /// types first, then the names every file sees.
    fn find_type(&self, module: Option<&str>, name: &str) -> Option<String> {
        if let Some(m) = module {
            let key = format!("{m}.{name}");
            if self.registry.types.contains_key(&key) {
                return Some(key);
            }
        }
        self.registry.scope.get(name).cloned()
    }

    /// Links every interface to its parent, finds the cycles, then merges each one's defaults
    /// and constraints over its parent's, checking them as it goes.
    fn resolve_types(&mut self) {
        for p in self.pending.clone() {
            match self.find_type(p.module.as_deref(), &p.decl.extends.name) {
                Some(parent) => {
                    self.registry.types.get_mut(&p.key).unwrap().parent = Some(parent);
                }
                None if self.failed_imports.contains(&p.decl.extends.name) => {}
                None => self.err(
                    Code::UnknownReference,
                    p.decl.extends.span,
                    format!("no type is named `{}`", p.decl.extends.name),
                ),
            }
        }
        let mut roots: HashMap<String, Option<Root>> = HashMap::new();
        for p in self.pending.clone() {
            self.root_of(&p.key, &mut Vec::new(), &mut roots);
        }
        for p in self.pending.clone() {
            if let Some(Some(root)) = roots.get(&p.key) {
                let entry = self.registry.types.get_mut(&p.key).unwrap();
                entry.root = *root;
                entry.usable = true;
            }
        }
        let mut merged = HashSet::new();
        for p in self.pending.clone() {
            if self.registry.types[&p.key].usable {
                self.merge(&p.key, &mut merged);
            }
        }
    }

    /// The root a type descends from, or `None` when its chain is broken or loops. A loop is
    /// reported once, at the member declared first.
    fn root_of(
        &mut self,
        key: &str,
        path: &mut Vec<String>,
        roots: &mut HashMap<String, Option<Root>>,
    ) -> Option<Root> {
        if let Some(known) = roots.get(key) {
            return *known;
        }
        let (builtin, root, parent) = {
            let entry = &self.registry.types[key];
            (entry.decl.is_none(), entry.root, entry.parent.clone())
        };
        if builtin {
            return Some(root);
        }
        if let Some(at) = path.iter().position(|k| k == key) {
            let members: Vec<String> = path[at..].to_vec();
            let first = self
                .pending
                .iter()
                .find(|p| members.contains(&p.key))
                .expect("a member of a cycle is pending");
            let span = first.decl.id.span;
            let cycle = members
                .iter()
                .chain(std::iter::once(&members[0]))
                .map(|k| self.registry.types[k].name.clone())
                .collect::<Vec<_>>()
                .join(" -> ");
            self.err(
                Code::ExtendsCycle,
                span,
                format!("interfaces extend each other in a cycle: {cycle}"),
            );
            for m in members {
                roots.insert(m, None);
            }
            return None;
        }
        let Some(parent) = parent else {
            roots.insert(key.to_string(), None);
            return None;
        };
        path.push(key.to_string());
        let root = self.root_of(&parent, path, roots);
        path.pop();
        roots.entry(key.to_string()).or_insert(root);
        roots[key]
    }

    fn merge(&mut self, key: &str, merged: &mut HashSet<String>) {
        if !merged.insert(key.to_string()) {
            return;
        }
        let Some(p) = self.pending.iter().find(|p| p.key == key).cloned() else {
            return;
        };
        let parent_key = self.registry.types[key]
            .parent
            .clone()
            .expect("a usable interface has a parent");
        if self.pending.iter().any(|q| q.key == parent_key) {
            self.merge(&parent_key, merged);
        }
        let parent = self.registry.types[&parent_key].clone();
        let root = parent.root;
        let mut defaults = parent.defaults;
        let mut constraints = parent.constraints;
        let name = &p.decl.id.name;
        let mut seen: HashMap<String, bool> = HashMap::new();
        for field in &p.decl.fields {
            let id = field.name();
            let fname = id.name.as_str();
            let is_default = matches!(field, Field::Default(..));
            match seen.insert(fname.to_string(), is_default) {
                Some(before) if before != is_default => {
                    self.err(
                        Code::InvalidClause,
                        id.span,
                        format!("`{fname}` has a default and a constraint in `{name}`; a field takes one"),
                    );
                    continue;
                }
                Some(_) => {
                    self.err(
                        Code::InvalidClause,
                        id.span,
                        format!("field `{fname}` is given twice"),
                    );
                    continue;
                }
                None => {}
            }
            if NOTES.contains(&fname) {
                self.note(field);
                continue;
            }
            if let Some(new) = old_name(&OLD_FIELDS, fname) {
                self.err(
                    Code::OldForm,
                    id.span,
                    format!("`{fname}` is now written `{new}`"),
                );
                continue;
            }
            let Some(spec) = root.field(fname) else {
                self.err(
                    Code::UnknownClause,
                    id.span,
                    format!(
                        "field `{fname}` is not valid on `{}`; expected one of {}",
                        root.type_name(),
                        field_names(root)
                    ),
                );
                continue;
            };
            match field {
                Field::Default(_, value) => {
                    if spec.shape == Shape::Routes {
                        self.err(
                            Code::InvalidClause,
                            id.span,
                            "`routes` is set by a declaration; an interface gives no route table",
                        );
                        continue;
                    }
                    if spec.shape.is_relation() {
                        self.err(
                            Code::InvalidClause,
                            id.span,
                            format!(
                                "`{fname}` is a relation; an interface constrains it, as in `{fname}: Zone`, and a declaration sets it"
                            ),
                        );
                        continue;
                    }
                    let broken = constraints
                        .iter()
                        .find(|c| c.name == fname)
                        .filter(|c| !satisfies(&c.ty, value));
                    if let Some(c) = broken {
                        let message = format!(
                            "default `{fname} = {}` does not satisfy `{fname}: {}` of `{}`",
                            show(value),
                            describe(&c.ty),
                            self.registry.types[&c.origin].name
                        );
                        self.err(Code::ConstraintViolation, value.span, message);
                        continue;
                    }
                    let new = FieldDefault {
                        name: fname.to_string(),
                        name_span: id.span,
                        value: value.clone(),
                        origin: key.to_string(),
                    };
                    match defaults.iter_mut().find(|d| d.name == fname) {
                        Some(d) => *d = new,
                        None => defaults.push(new),
                    }
                }
                Field::Constraint(_, ty) => {
                    let Some(named) = self.fit(p.module.as_deref(), fname, spec.shape, ty) else {
                        continue;
                    };
                    let new = Constraint {
                        name: fname.to_string(),
                        name_span: id.span,
                        ty: ty.clone(),
                        named,
                        origin: key.to_string(),
                    };
                    if let Some(old) = constraints.iter().find(|c| c.name == fname) {
                        if !implies(&new, old, &self.registry) {
                            let message = format!(
                                "`{fname}: {}` loosens `{fname}: {}` of `{}`",
                                describe(ty),
                                describe(&old.ty),
                                self.registry.types[&old.origin].name
                            );
                            self.err(Code::ConstraintViolation, ty.span(), message);
                            continue;
                        }
                    }
                    let broken = defaults
                        .iter()
                        .find(|d| d.name == fname)
                        .filter(|d| !spec.shape.is_relation() && !satisfies(ty, &d.value));
                    if let Some(d) = broken {
                        let message = format!(
                            "the default `{fname} = {}` of `{}` does not satisfy `{fname}: {}`",
                            show(&d.value),
                            self.registry.types[&d.origin].name,
                            describe(ty)
                        );
                        self.err(Code::ConstraintViolation, ty.span(), message);
                        continue;
                    }
                    match constraints.iter_mut().find(|c| c.name == fname) {
                        Some(c) => *c = new,
                        None => constraints.push(new),
                    }
                }
            }
        }
        let entry = self.registry.types.get_mut(key).unwrap();
        entry.defaults = defaults;
        entry.constraints = constraints;
    }

    /// An interface's own `label`, `source` and `asOf`: a string, and for `asOf` a date.
    fn note(&mut self, field: &Field) {
        let id = field.name();
        let Field::Default(_, value) = field else {
            let Field::Constraint(_, ty) = field else {
                return;
            };
            self.err(
                Code::InvalidClause,
                ty.span(),
                format!(
                    "`{0}` describes the interface; write `{0} = \"...\"`",
                    id.name
                ),
            );
            return;
        };
        let ok = match (&value.kind, id.name.as_str()) {
            (ValueKind::Str(s), "asOf") => valid_date(s),
            (ValueKind::Str(_), _) => true,
            _ => false,
        };
        if !ok {
            let what = if id.name == "asOf" {
                "a quoted date such as \"2026-12-03\""
            } else {
                "a quoted string"
            };
            self.err(
                Code::InvalidClause,
                value.span,
                format!("`{}` takes {what}", id.name),
            );
        }
    }

    /// Whether a constraint `name: ty` fits the field it constrains. Returns the key of the
    /// type a reference constraint names, `Some(None)` for any other fit, and `None` after
    /// reporting a misfit.
    fn fit(
        &mut self,
        module: Option<&str>,
        name: &str,
        shape: Shape,
        ty: &TypeExpr,
    ) -> Option<Option<String>> {
        match (shape, ty) {
            (Shape::Relation { to, .. }, TypeExpr::Named(id)) => {
                let Some(key) = self.find_type(module, &id.name) else {
                    self.err(
                        Code::UnknownReference,
                        id.span,
                        format!("no type is named `{}`", id.name),
                    );
                    return None;
                };
                let entry = &self.registry.types[&key];
                if !entry.usable {
                    return None;
                }
                if !to.contains(&entry.root) {
                    let wants: Vec<_> = to.iter().map(|r| r.word()).collect();
                    let message = format!(
                        "`{name}` refers to a {}, and `{}` is a {} type",
                        wants.join(" or a "),
                        id.name,
                        entry.root.word()
                    );
                    self.err(Code::ConstraintViolation, id.span, message);
                    return None;
                }
                Some(Some(key))
            }
            (Shape::Relation { .. }, _) => {
                self.err(
                    Code::ConstraintViolation,
                    ty.span(),
                    format!(
                        "`{name}` is a relation; its constraint names a type, as in `{name}: Zone`"
                    ),
                );
                None
            }
            (Shape::Form, _) => {
                self.err(
                    Code::ConstraintViolation,
                    ty.span(),
                    format!("`{name}` is the form of a property; it takes no constraint"),
                );
                None
            }
            (Shape::Routes, _) => {
                self.err(
                    Code::ConstraintViolation,
                    ty.span(),
                    format!("`{name}` is a route table; it takes no constraint"),
                );
                None
            }
            (shape, TypeExpr::Named(id)) => {
                let kind = shape.kind().expect("a value field has a kind").word();
                self.err(
                    Code::ConstraintViolation,
                    id.span,
                    format!("`{name}` holds a {kind}, not a reference to a declaration"),
                );
                None
            }
            (shape, TypeExpr::Kind(k, span)) => {
                if shape.kind() == Some(*k) {
                    Some(None)
                } else {
                    let kind = shape.kind().expect("a value field has a kind").word();
                    self.err(
                        Code::ConstraintViolation,
                        *span,
                        format!("`{name}` holds a {kind}, which `{}` does not fit", k.word()),
                    );
                    None
                }
            }
            (shape, TypeExpr::Literal(_) | TypeExpr::Union(_)) => {
                let literals: Vec<&Value> = match ty {
                    TypeExpr::Literal(v) => vec![v],
                    TypeExpr::Union(vs) => vs.iter().collect(),
                    _ => unreachable!(),
                };
                let kind = shape.kind().expect("a value field has a kind");
                let mut fits = true;
                for v in literals {
                    let word_ok = match (shape, &v.kind) {
                        (Shape::Words(words), ValueKind::Str(s)) => words.contains(&s.as_str()),
                        _ => true,
                    };
                    if !has_kind(v, kind) || !word_ok {
                        let hint = match shape {
                            Shape::Words(words) => format!(
                                "one of {}",
                                words
                                    .iter()
                                    .map(|w| format!("\"{w}\""))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ),
                            _ => format!("a {}", kind.word()),
                        };
                        self.err(
                            Code::ConstraintViolation,
                            v.span,
                            format!(
                                "`{name}` takes {hint}, so `{}` cannot be required of it",
                                show(v)
                            ),
                        );
                        fits = false;
                    }
                }
                fits.then_some(None)
            }
        }
    }

    /// Marks a type and every type above it as used.
    fn use_type(&mut self, key: &str) {
        let mut at = Some(key.to_string());
        while let Some(k) = at {
            if !self.used.insert(k.clone()) {
                return;
            }
            at = self.registry.types.get(&k).and_then(|t| t.parent.clone());
        }
    }

    /// A model's interface that nothing builds on is warned about, and its values are checked
    /// here, since no declaration will.
    /// `keepsSource` or `passthrough` on a component with no `forwardsTo` (docs/compromise.md,
    /// S2a, S2b): it says what a relay passes on, and the component relays nothing. And
    /// `passthrough: true` with `keepsSource: true`: the relay either is a source itself or is
    /// not.
    fn check_keeps_source(&mut self) {
        for (c, field, span) in std::mem::take(&mut self.keeps_source) {
            let comp = self.model.component(c);
            if comp.forwards_to.is_empty() {
                let message = format!(
                    "component `{}` has `{field}` and no `forwardsTo`; only a relay keeps the source of what it passes on",
                    comp.name
                );
                self.err(Code::InvalidClause, span, message);
            } else if field == "passthrough" && comp.passthrough && comp.keeps_source {
                let message = format!(
                    "component `{}` has both `keepsSource: true` and `passthrough: true`; a passthrough relay is never a source itself",
                    comp.name
                );
                self.err(Code::InvalidClause, span, message);
            }
        }
    }

    fn check_unused_interfaces(&mut self) {
        let extended: HashSet<String> = self
            .registry
            .types
            .values()
            .filter_map(|t| t.parent.clone())
            .collect();
        for p in self.pending.clone() {
            let entry = self.registry.types[&p.key].clone();
            if p.module.is_some()
                || !entry.usable
                || self.used.contains(&p.key)
                || extended.contains(&p.key)
            {
                continue;
            }
            self.err(
                Code::UnusedInterface,
                p.decl.id.span,
                format!(
                    "interface `{}` is not used: no declaration has it as its type and no interface extends it",
                    p.decl.id.name
                ),
            );
            if entry.root == Root::Property {
                continue;
            }
            let mut fields = Fields::default();
            self.lay_type_values(&entry, &mut fields);
            let mut scratch = Resolver::new(Model::default());
            scratch.build(
                entry.root,
                &p.decl.id.name,
                p.decl.id.name.clone(),
                p.decl.id.span,
                &fields,
            );
            self.diags.extend(scratch.diags);
        }
    }

    // ---- declarations ------------------------------------------------------------------

    /// The defaults of a type, and the literals its constraints fix, as a declaration's base.
    fn lay_type_values(&self, entry: &TypeEntry, fields: &mut Fields) {
        for d in &entry.defaults {
            fields.put(
                &d.name,
                d.name_span,
                d.value.clone(),
                Some(d.origin.clone()),
            );
        }
        for c in &entry.constraints {
            if let TypeExpr::Literal(v) = &c.ty {
                fields.put(&c.name, c.name_span, v.clone(), Some(c.origin.clone()));
            }
        }
    }

    /// The fields of a declaration: its type's defaults and literals, with the written fields
    /// over them. Checks each written field against the type's field table and constraints.
    fn effective(&mut self, c: &Const, entry: &TypeEntry) -> Fields {
        let root = entry.root;
        let mut fields = Fields::default();
        self.lay_type_values(entry, &mut fields);
        let mut seen = HashSet::new();
        // Fields whose written value broke a constraint: one error, and the field is not
        // missing, nor is the value read again by the checks of the kind.
        let mut rejected = HashSet::new();
        for (id, value) in &c.fields {
            let name = id.name.as_str();
            if name == "from" && root.field("from").is_none() {
                self.err(
                    Code::OldForm,
                    id.span,
                    "a type is written as the annotation, as in `const A: Type = { ... }`",
                );
                continue;
            }
            if let Some(new) = old_name(&OLD_FIELDS, name) {
                self.err(
                    Code::OldForm,
                    id.span,
                    format!("`{name}` is now written `{new}`"),
                );
                continue;
            }
            let Some(spec) = root.field(name) else {
                self.err(
                    Code::UnknownClause,
                    id.span,
                    format!(
                        "field `{name}` is not valid on `{}`; expected one of {}",
                        entry.name,
                        field_names(root)
                    ),
                );
                continue;
            };
            if !seen.insert(name) {
                self.err(
                    Code::InvalidClause,
                    id.span,
                    format!("field `{name}` is given twice"),
                );
                continue;
            }
            if spec.interface_only {
                self.err(
                    Code::InvalidClause,
                    id.span,
                    format!("`{name}` comes from the type; declare it as `Zone`, `Region` or a type that extends Domain"),
                );
                continue;
            }
            if spec.shape.is_read_with_relations() {
                continue;
            }
            if let Some(k) = entry.constraint(name) {
                let broken = match &k.ty {
                    TypeExpr::Kind(kind, _) => (!has_kind(value, *kind)).then(|| {
                        format!(
                            "`{name}` must be a {}, found `{}`",
                            kind.word(),
                            show(value)
                        )
                    }),
                    ty => (!satisfies(ty, value)).then(|| {
                        format!(
                            "`{name}` must be {} (required by `{}`), found `{}`",
                            describe(ty),
                            self.registry.types[&k.origin].name,
                            show(value)
                        )
                    }),
                };
                if let Some(message) = broken {
                    self.err(Code::ConstraintViolation, value.span, message);
                    rejected.insert(name);
                    continue;
                }
            }
            fields.put(name, id.span, value.clone(), None);
        }
        for k in &entry.constraints {
            if let TypeExpr::Kind(kind, _) = &k.ty {
                if fields.get(&k.name).is_none() && !rejected.contains(k.name.as_str()) {
                    self.err(
                        Code::MissingField,
                        c.id.span,
                        format!(
                            "`{}` needs `{}`, a {} (required by `{}`)",
                            c.id.name,
                            k.name,
                            kind.word(),
                            self.registry.types[&k.origin].name
                        ),
                    );
                }
            }
        }
        fields
    }

    /// Builds the node of a declaration whose type is known, or says why it cannot.
    fn build_const(&mut self, c: &Const) {
        let name = c.id.name.clone();
        let Some(key) = self.registry.key(&c.ty.name).map(String::from) else {
            if !self.failed_imports.contains(&c.ty.name) {
                self.err(
                    Code::UnknownReference,
                    c.ty.span,
                    format!("no type is named `{}`", c.ty.name),
                );
            }
            self.poisoned.insert(name);
            return;
        };
        let entry = self.registry.types[&key].clone();
        if !entry.usable {
            self.poisoned.insert(name);
            return;
        }
        self.use_type(&key);
        let before = self.diags.len();
        let fields = self.effective(c, &entry);
        let label = match fields.get("label").map(|s| &s.value.kind) {
            Some(ValueKind::Str(s)) => s.clone(),
            Some(_) => {
                let at = fields.get("label").unwrap().value.span;
                self.err(Code::InvalidClause, at, "`label` takes a quoted string");
                name.clone()
            }
            None => {
                self.err(
                    Code::MissingField,
                    c.id.span,
                    format!("`{name}` needs a `label`"),
                );
                name.clone()
            }
        };
        self.node_types.insert(name.clone(), key.clone());
        if entry.root == Root::Property {
            self.properties.insert(c.id.span);
            self.relocate(before, &fields, &c.ty);
            return;
        }
        let node = self.build(entry.root, &name, label, c.id.span, &fields);
        self.record_types(node, &key);
        self.relocate(before, &fields, &c.ty);
        self.model.names.insert(name, node);
    }

    /// The type of a declaration and the types it extends, for the `terraform` address it
    /// writes: `drift` asks whether a type is among them.
    fn record_types(&mut self, node: Node, key: &str) {
        let mut names = Vec::new();
        let mut at = Some(key);
        while let Some(k) = at {
            let Some(entry) = self.registry.types.get(k) else {
                break;
            };
            names.push(entry.name.clone());
            at = entry.parent.as_deref();
        }
        let slot = match node {
            Node::Network(n) => &mut self.model.networks[n.index()].terraform,
            Node::Link(l) => &mut self.model.links[l.index()].terraform,
            Node::Component(c) => &mut self.model.components[c.index()].terraform,
            Node::Role(r) => &mut self.model.roles[r.index()].terraform,
            Node::Firewall(f) => &mut self.model.firewalls[f.index()].terraform,
            _ => return,
        };
        if let Some(t) = slot {
            t.types = names;
        }
    }

    /// An error in a value the type supplied is shown at the annotation that brought it in.
    fn relocate(&mut self, before: usize, fields: &Fields, ty: &Ident) {
        let from: HashMap<Span, String> = fields
            .map
            .values()
            .filter_map(|s| s.origin.clone().map(|o| (s, o)))
            .flat_map(|(s, o)| [(s.name_span, o.clone()), (s.value.span, o)])
            .filter(|(span, _)| *span != BUILTIN_SPAN)
            .collect();
        for diag in &mut self.diags[before..] {
            if let Some(origin) = from.get(&diag.span) {
                let origin = &self.registry.types[origin].name;
                diag.span = ty.span;
                diag.message
                    .push_str(&format!(" (inherited from `{origin}`)"));
            }
        }
    }

    /// Reads a declaration's fields into the model.
    fn build(&mut self, root: Root, name: &str, label: String, span: Span, c: &Fields) -> Node {
        let name = name.to_string();
        match root {
            Root::Domain => {
                let level = self.word(c, "level", None);
                if let (Some(l), Some(slot)) = (&level, c.get("level")) {
                    if l == PARTITION {
                        self.err(
                            Code::InvalidClause,
                            slot.value.span,
                            "`partition` is reserved for network partitions in `.over(\"partition\")`",
                        );
                    }
                }
                let domain = Domain {
                    name: name.clone(),
                    label,
                    span,
                    level,
                    figures: self.figures(c, false),
                    parents: Vec::new(),
                };
                self.model.domains.push(domain);
                Node::Domain(DomainId(self.model.domains.len() as u32 - 1))
            }
            Root::Component => {
                let scope = self
                    .word(c, "scope", Some(&["global", "external"]))
                    .map(|s| {
                        if s == "global" {
                            Scope::Global
                        } else {
                            Scope::External
                        }
                    });
                let ty = self.word(c, "type", None);
                let written = self.flag(c, "compromisable");
                let untyped = ty.is_none() && written.is_none();
                let compromisable = written
                    .unwrap_or_else(|| ty.as_deref().is_some_and(|t| COMPUTE_TYPES.contains(&t)));
                let component = Component {
                    name: name.clone(),
                    label,
                    span,
                    ty,
                    scope,
                    figures: self.figures(c, true),
                    placed: Vec::new(),
                    requires: Vec::new(),
                    attaches: Vec::new(),
                    backup_interval_hours: self.hours(c, "backupInterval", false),
                    max_restore_hours: self.hours(c, "maxRestore", false),
                    retention_hours: self.hours(c, "retention", false),
                    address: self.word(c, "address", None),
                    terraform: self.terraform(c, &name),
                    guarded_by: Vec::new(),
                    forwards_to: Vec::new(),
                    keeps_source: self.flag(c, "keepsSource") == Some(true),
                    passthrough: self.flag(c, "passthrough") == Some(true),
                    compromisable,
                    untyped,
                };
                self.model.components.push(component);
                let id = ComponentId(self.model.components.len() as u32 - 1);
                for field in ["keepsSource", "passthrough"] {
                    if let Some(slot) = c.get(field) {
                        self.keeps_source.push((id, field, slot.name_span));
                    }
                }
                Node::Component(id)
            }
            Root::Role => {
                let needs = self.needs(c);
                let failover = self.word(c, "mode", Some(&["failover"])).is_some();
                let fencing = self.flag(c, "fencing");
                if let (Some(_), Some(slot)) = (fencing, c.get("fencing")) {
                    if !failover {
                        self.err(
                            Code::InvalidClause,
                            slot.name_span,
                            "`fencing` applies to a role with mode \"failover\"",
                        );
                    }
                }
                let replication = self.replication(c);
                if let Some(slot) = c.get("maxLag") {
                    let applies = match &replication {
                        Some(r) => matches!(r.mode, Replication::Async { .. }),
                        // An async role with a bad `maxLag` already has its error.
                        None => c.get("replication").is_some(),
                    };
                    if !applies {
                        self.err(
                            Code::InvalidClause,
                            slot.name_span,
                            "`maxLag` applies to a role with `replication: \"async\"`",
                        );
                    }
                }
                let role = Role {
                    name: name.clone(),
                    label,
                    span,
                    needs,
                    failover,
                    switchover_hours: self.hours(c, "switchover", false),
                    sla: self.percent(c, "sla"),
                    fencing: fencing == Some(true),
                    members: Vec::new(),
                    primaries: Vec::new(),
                    requires: Vec::new(),
                    replication,
                    backups: Vec::new(),
                    terraform: self.terraform(c, &name),
                };
                self.model.roles.push(role);
                Node::Role(RoleId(self.model.roles.len() as u32 - 1))
            }
            Root::Service => {
                let service = Service {
                    name: name.clone(),
                    label,
                    span,
                    slo: self.percent(c, "slo"),
                    window_hours: self.hours(c, "window", true),
                    rto_hours: self.hours(c, "rto", false),
                    rpo_hours: self.hours(c, "rpo", false),
                    max_outages: self.positive(c, "maxOutages"),
                    requires: Vec::new(),
                };
                self.model.services.push(service);
                Node::Service(ServiceId(self.model.services.len() as u32 - 1))
            }
            Root::Scenario => {
                let scenario = Scenario {
                    name: name.clone(),
                    label,
                    span,
                    fails: Vec::new(),
                    destroys: Vec::new(),
                    corrupts: Vec::new(),
                    max_detection: self.hours(c, "maxDetection", false),
                };
                self.model.scenarios.push(scenario);
                Node::Scenario(ScenarioId(self.model.scenarios.len() as u32 - 1))
            }
            Root::Network => {
                if name == "default" {
                    self.err(
                        Code::InvalidClause,
                        span,
                        "`default` is the route key for every destination; a network cannot be named so",
                    );
                }
                let network = Network {
                    name: name.clone(),
                    label,
                    span,
                    figures: self.figures(c, true),
                    placed: Vec::new(),
                    part_of: None,
                    routes: Vec::new(),
                    cidr: self.word(c, "cidr", None),
                    terraform: self.terraform(c, &name),
                };
                self.model.networks.push(network);
                Node::Network(NetworkId(self.model.networks.len() as u32 - 1))
            }
            Root::Link => {
                let link = Link {
                    name: name.clone(),
                    label,
                    span,
                    ty: self.word(c, "type", None),
                    figures: self.figures(c, true),
                    placed: Vec::new(),
                    between: None,
                    terraform: self.terraform(c, &name),
                };
                self.model.links.push(link);
                Node::Link(LinkId(self.model.links.len() as u32 - 1))
            }
            Root::Flow => {
                let flow = Flow {
                    name: name.clone(),
                    label,
                    span,
                    from: None,
                    to: None,
                    paths: Vec::new(),
                };
                self.model.flows.push(flow);
                Node::Flow(FlowId(self.model.flows.len() as u32 - 1))
            }
            Root::Firewall => {
                let firewall = Firewall {
                    name: name.clone(),
                    label,
                    span,
                    allows_all: self.flag(c, "allowsAll") == Some(true),
                    allows: Vec::new(),
                    terraform: self.terraform(c, &name),
                };
                self.model.firewalls.push(firewall);
                Node::Firewall(FirewallId(self.model.firewalls.len() as u32 - 1))
            }
            Root::Property => unreachable!("a property is not a node"),
        }
    }

    fn figures(&mut self, c: &Fields, has_sla: bool) -> Figures {
        let mtbf = self.hours(c, "mtbf", true);
        Figures {
            sla: if has_sla {
                self.percent(c, "sla")
            } else {
                None
            },
            estimate: self.percent(c, "estimate"),
            mtbf_hours: mtbf,
            mttr_hours: self.hours(c, "mttr", false),
            max_repair_hours: self.hours(c, "maxRepair", false),
        }
    }

    fn percent(&mut self, c: &Fields, name: &str) -> Option<Ratio> {
        let slot = c.get(name)?;
        let parsed = match &slot.value.kind {
            ValueKind::Num(text) => parse_percent(text),
            _ => None,
        };
        if parsed.is_none() {
            self.err(
                Code::InvalidClause,
                slot.value.span,
                format!("`{name}` takes a percentage between 0 and 100, such as 99.95"),
            );
        }
        parsed
    }

    /// A number greater than 0, such as 4 or 0.5.
    fn positive(&mut self, c: &Fields, name: &str) -> Option<Ratio> {
        let slot = c.get(name)?;
        let parsed = match &slot.value.kind {
            ValueKind::Num(text) => parse_decimal(text),
            _ => None,
        }
        .filter(|n| !n.is_zero());
        if parsed.is_none() {
            self.err(
                Code::InvalidClause,
                slot.value.span,
                format!("`{name}` takes a number greater than 0, such as 4 or 0.5"),
            );
        }
        parsed
    }

    fn hours(&mut self, c: &Fields, name: &str, nonzero: bool) -> Option<Ratio> {
        let slot = c.get(name)?;
        let parsed = match &slot.value.kind {
            ValueKind::Dur(text) => parse_hours(text),
            _ => None,
        }
        .filter(|h| !h.is_negative() && (!nonzero || !h.is_zero()));
        if parsed.is_none() {
            self.err(
                Code::InvalidClause,
                slot.value.span,
                format!("`{name}` takes a duration such as 45m, 60s, 8760h or 30d"),
            );
        }
        parsed
    }

    /// The `replication` field with its `maxLag`. A mode that is wrong for the role's members
    /// is for `check`, which knows them.
    fn replication(&mut self, c: &Fields) -> Option<ReplicationClause> {
        let slot = c.get("replication")?;
        let word = self.word(c, "replication", Some(&["sync", "async", "none"]))?;
        let mode = match word.as_str() {
            "sync" => Replication::Sync,
            "none" => Replication::None,
            _ => match self.hours(c, "maxLag", false) {
                Some(max_lag) => Replication::Async { max_lag },
                None => {
                    if c.get("maxLag").is_none() {
                        self.err(
                            Code::MaxLagMissing,
                            slot.name_span,
                            "`replication: \"async\"` needs a `maxLag`",
                        );
                    }
                    return None;
                }
            },
        };
        Some(ReplicationClause {
            mode,
            span: slot.name_span,
        })
    }

    fn needs(&mut self, c: &Fields) -> u32 {
        let Some(slot) = c.get("needs") else {
            return 1;
        };
        let n = match &slot.value.kind {
            ValueKind::Num(text) if !text.contains('.') => {
                text.parse::<u32>().ok().filter(|&n| n >= 1)
            }
            _ => None,
        };
        n.unwrap_or_else(|| {
            self.err(
                Code::InvalidClause,
                slot.value.span,
                "`needs` takes a whole number of at least 1",
            );
            1
        })
    }

    /// A string field, optionally one of a fixed set.
    fn word(&mut self, c: &Fields, name: &str, allowed: Option<&[&str]>) -> Option<String> {
        let slot = c.get(name)?;
        let word = match &slot.value.kind {
            ValueKind::Str(s) => Some(s.clone()),
            _ => None,
        }
        .filter(|w| allowed.is_none_or(|a| a.contains(&w.as_str())));
        if word.is_none() {
            let hint = allowed.map_or("a quoted string".to_string(), |a| {
                format!(
                    "one of {}",
                    a.iter()
                        .map(|w| format!("\"{w}\""))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            });
            self.err(
                Code::InvalidClause,
                slot.value.span,
                format!("`{name}` takes {hint}"),
            );
        }
        word
    }

    /// The `terraform` address of a declaration. An address one declaration already wrote is an
    /// error on the second, which then has none: `drift` reads each address once.
    fn terraform(&mut self, c: &Fields, owner: &str) -> Option<TerraformRef> {
        let address = self.word(c, "terraform", None)?;
        let span = c.get("terraform")?.value.span;
        if let Some(first) = self.terraform_seen.get(&address) {
            let message = format!(
                "`{}` is already the `terraform` address of `{first}`",
                infracle_syntax::escape(&address)
            );
            self.err(Code::InvalidClause, span, message);
            return None;
        }
        self.terraform_seen
            .insert(address.clone(), owner.to_string());
        Some(TerraformRef {
            address,
            span,
            types: Vec::new(),
        })
    }

    fn flag(&mut self, c: &Fields, name: &str) -> Option<bool> {
        let slot = c.get(name)?;
        let flag = match &slot.value.kind {
            ValueKind::Bool(b) => Some(*b),
            _ => None,
        };
        if flag.is_none() {
            self.err(
                Code::InvalidClause,
                slot.value.span,
                format!("`{name}` takes true or false"),
            );
        }
        flag
    }

    // ---- relations ---------------------------------------------------------------------

    /// Reads the relation fields of one declaration into the model, in the order they are
    /// written. Only the declaration that owns its name does, and declarations go in the order
    /// of the files, so a role's members are in the order of the components that name it.
    fn relations(&mut self, c: &Const) {
        if self.first_decl.get(&c.id.name) != Some(&c.id.span) {
            return;
        }
        let Some(subject) = self.model.lookup(&c.id.name) else {
            return;
        };
        let Some(key) = self.node_types.get(&c.id.name).cloned() else {
            return;
        };
        let entry = self.registry.types[&key].clone();
        let mut seen = HashSet::new();
        for (id, value) in &c.fields {
            let Some(spec) = entry.root.field(&id.name) else {
                continue;
            };
            if spec.shape == Shape::Routes {
                if seen.insert(id.name.as_str()) {
                    self.routes(subject, value);
                }
                continue;
            }
            let Shape::Relation { to, word } = spec.shape else {
                continue;
            };
            if !seen.insert(id.name.as_str()) {
                continue;
            }
            let items = self.items(id, value, word);
            let constraint = entry.constraint(&id.name).cloned();
            self.relation(subject, id, &items, to, constraint.as_ref(), &entry.name);
        }
        let required: &[&str] = match subject {
            Node::Link(_) => &["between"],
            Node::Flow(_) => &["from", "to"],
            _ => &[],
        };
        for name in required {
            if !seen.contains(name) {
                self.network_broken = true;
                self.err(
                    Code::MissingField,
                    c.id.span,
                    format!("`{}` needs `{name}`", c.id.name),
                );
            }
        }
    }

    /// The route table of a network: `{ OnPrem: [Dx1, Dx2], default: NatA }`. A key is a
    /// network or `default`, and each is given once; a hop is a component or a link.
    fn routes(&mut self, subject: Node, value: &Value) {
        let Node::Network(n) = subject else { return };
        let ValueKind::Object(entries) = &value.kind else {
            self.network_broken = true;
            self.err(
                Code::InvalidClause,
                value.span,
                "`routes` takes a route table such as `{ default: NatA, OnPrem: [Dx1, Dx2] }`",
            );
            return;
        };
        let mut routes: Vec<Route> = Vec::new();
        for (key, hops) in entries {
            let route_key = if key.name == "default" {
                Some(RouteKey::Default)
            } else {
                match self.node(&Arg::Ident(key.clone()), &[Root::Network]) {
                    Some(Node::Network(k)) => Some(RouteKey::Network(k)),
                    _ => None,
                }
            };
            let Some(route_key) = route_key else {
                self.network_broken = true;
                continue;
            };
            if routes.iter().any(|r| r.key == route_key) {
                self.network_broken = true;
                self.err(
                    Code::InvalidClause,
                    key.span,
                    format!(
                        "`{}` has a route for `{}` twice",
                        self.model.node_name(subject),
                        key.name
                    ),
                );
                continue;
            }
            let hops = self.hops(hops);
            if hops.is_empty() {
                self.network_broken = true;
                continue;
            }
            routes.push(Route {
                key: route_key,
                span: key.span,
                hops,
            });
        }
        self.model.networks[n.index()].routes = routes;
    }

    /// The hops of one route entry: a name, or a list of names, each a component or a link.
    fn hops(&mut self, value: &Value) -> Vec<RouteHop> {
        let list: Vec<&Value> = match &value.kind {
            ValueKind::List(vs) => vs.iter().collect(),
            _ => vec![value],
        };
        let mut out: Vec<RouteHop> = Vec::new();
        for v in &list {
            let ValueKind::Name(name) = &v.kind else {
                self.network_broken = true;
                self.err(
                    Code::InvalidClause,
                    v.span,
                    "a route takes a component or a link, or a list of them, as in `OnPrem: [Dx1, Dx2]`",
                );
                continue;
            };
            let ident = Ident {
                name: name.clone(),
                span: v.span,
            };
            let hop = match self.node(&Arg::Ident(ident), &[Root::Component, Root::Link]) {
                Some(Node::Component(c)) => Hop::Component(c),
                Some(Node::Link(l)) => Hop::Link(l),
                _ => {
                    self.network_broken = true;
                    continue;
                }
            };
            if out.iter().any(|h| h.hop == hop) {
                self.network_broken = true;
                self.err(
                    Code::InvalidClause,
                    v.span,
                    format!("`{name}` is listed twice in one route"),
                );
                continue;
            }
            out.push(RouteHop { hop, span: v.span });
        }
        if list.is_empty() {
            self.network_broken = true;
            self.err(
                Code::InvalidClause,
                value.span,
                "a route needs at least one hop",
            );
        }
        out
    }

    /// Checks the networks against each other and finds the paths of every flow.
    fn finish_networks(&mut self) {
        network::finish(&mut self.model, &mut self.diags, self.network_broken);
    }

    /// The names in the value of a relation field: one name, or a list of them, each possibly
    /// wrapped in the word the field takes.
    fn items(&mut self, field: &Ident, value: &Value, word: Option<&str>) -> Vec<RelItem> {
        let mut out = Vec::new();
        let list: Vec<&Value> = match &value.kind {
            ValueKind::List(vs) => vs.iter().collect(),
            _ => vec![value],
        };
        for v in list {
            match &v.kind {
                ValueKind::Name(n) => out.push(RelItem {
                    name: Ident {
                        name: n.clone(),
                        span: v.span,
                    },
                    word: None,
                    span: v.span,
                }),
                ValueKind::Call(p)
                    if p.chain.is_empty()
                        && p.call.args.len() == 1
                        && matches!(p.call.args[0], Arg::Ident(_))
                        && Some(p.call.name.name.as_str()) == word =>
                {
                    let Arg::Ident(target) = &p.call.args[0] else {
                        unreachable!()
                    };
                    out.push(RelItem {
                        name: target.clone(),
                        word: Some(p.call.name.clone()),
                        span: v.span,
                    });
                }
                _ => {
                    let wrap = word.map_or(String::new(), |w| format!(" or `{w}(Name)`"));
                    self.err(
                        Code::InvalidClause,
                        v.span,
                        format!(
                            "`{}` takes a name{wrap}, or a list of them, as in `{0}: [A, B]`",
                            field.name
                        ),
                    );
                }
            }
        }
        out
    }

    /// The nodes a relation field names, with their items. A name that is not declared, has
    /// the wrong kind or repeats an earlier item has its own error and is left out. One of the
    /// wrong type has its own error too, but stays: the reference is well formed, and leaving
    /// it out would add a second diagnostic for the same mistake.
    fn targets<'a>(
        &mut self,
        field: &Ident,
        items: &'a [RelItem],
        kinds: &[Root],
        constraint: Option<&Constraint>,
        owner: &str,
    ) -> Vec<(Node, &'a RelItem)> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for item in items {
            if !seen.insert(item.name.name.as_str()) {
                self.err(
                    Code::InvalidClause,
                    item.name.span,
                    format!("`{}` is listed twice in `{}`", item.name.name, field.name),
                );
                continue;
            }
            let Some(node) = self.node(&Arg::Ident(item.name.clone()), kinds) else {
                continue;
            };
            if let Some(want) = constraint.and_then(|c| c.named.as_deref()) {
                let have = &self.node_types[&item.name.name];
                if !self.registry.is_a(have, want) {
                    let message = format!(
                        "`{}` is a {}, but `{}` of `{owner}` asks for a {}",
                        item.name.name,
                        self.registry.types[have].name,
                        field.name,
                        self.registry.types[want].name
                    );
                    self.err(Code::TypeMismatch, item.name.span, message);
                }
            }
            out.push((node, item));
        }
        out
    }

    fn relation(
        &mut self,
        subject: Node,
        field: &Ident,
        items: &[RelItem],
        kinds: &[Root],
        constraint: Option<&Constraint>,
        owner: &str,
    ) {
        match (subject, field.name.as_str()) {
            (Node::Domain(d), "in") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Domain(parent) = target {
                        self.model.domains[d.index()].parents.push(parent);
                    }
                }
            }
            (Node::Component(c), "in") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Domain(domain) = target {
                        self.model.components[c.index()].placed.push(domain);
                    }
                }
            }
            (Node::Component(c), "fulfils") => {
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let Node::Role(r) = target else { continue };
                    let role = &mut self.model.roles[r.index()];
                    if !role.members.contains(&c) {
                        role.members.push(c);
                    }
                    if item.word.is_some() && !role.primaries.contains(&c) {
                        role.primaries.push(c);
                    }
                }
            }
            (subject, "requires") => {
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let target = match target {
                        Node::Role(r) => Target::Role(r),
                        Node::Flow(f) => Target::Flow(f),
                        _ => continue,
                    };
                    let dep = Dep {
                        target,
                        soft: item.word.is_some(),
                        span: item.span,
                    };
                    match subject {
                        Node::Component(c) => self.model.components[c.index()].requires.push(dep),
                        Node::Role(r) => self.model.roles[r.index()].requires.push(dep),
                        Node::Service(s) => self.model.services[s.index()].requires.push(dep),
                        _ => {}
                    }
                }
            }
            (Node::Component(c), "backsUp") => {
                let mut interval_checked = false;
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let Node::Role(r) = target else { continue };
                    if !std::mem::replace(&mut interval_checked, true)
                        && self.model.component(c).backup_interval_hours.is_none()
                    {
                        self.err(
                            Code::BackupIntervalMissing,
                            field.span,
                            format!(
                                "`backsUp` needs component `{}` to have a `backupInterval` field",
                                self.model.component(c).name
                            ),
                        );
                    }
                    let role = &self.model.roles[r.index()];
                    if role.replication.is_none() {
                        let message = format!(
                            "`backsUp` needs role `{}` to have a `replication` field",
                            role.name
                        );
                        self.err(Code::InvalidClause, item.name.span, message);
                    }
                    let role = &mut self.model.roles[r.index()];
                    if !role.backups.contains(&c) {
                        role.backups.push(c);
                    }
                }
            }
            (Node::Network(n), "in") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Domain(domain) = target {
                        self.model.networks[n.index()].placed.push(domain);
                    }
                }
            }
            (Node::Link(l), "in") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Domain(domain) = target {
                        self.model.links[l.index()].placed.push(domain);
                    }
                }
            }
            (Node::Component(c), "attaches") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Network(n) = target {
                        self.model.components[c.index()].attaches.push(n);
                    }
                }
            }
            (Node::Component(c), "guardedBy") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Firewall(f) = target {
                        self.model.components[c.index()].guarded_by.push(f);
                    }
                }
            }
            (Node::Component(c), "forwardsTo") => {
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    if let Node::Role(r) = target {
                        self.model.components[c.index()].forwards_to.push(r);
                    }
                }
            }
            (Node::Firewall(f), "allows") => {
                if self.model.firewall(f).allows_all {
                    let message = format!(
                        "firewall `{}` has `allowsAll: true`, which admits every source; it takes no `allows` besides",
                        self.model.firewall(f).name
                    );
                    self.err(Code::InvalidClause, field.span, message);
                }
                for (target, _) in self.targets(field, items, kinds, constraint, owner) {
                    let source = match target {
                        Node::Component(c) => Source::Component(c),
                        Node::Firewall(g) => Source::Firewall(g),
                        Node::Network(n) => Source::Network(n),
                        _ => continue,
                    };
                    self.model.firewalls[f.index()].allows.push(source);
                }
            }
            (Node::Network(n), "partOf") => {
                let targets = self.targets(field, items, kinds, constraint, owner);
                if items.len() != 1 || targets.len() != 1 {
                    self.network_broken = true;
                }
                if items.len() > 1 {
                    self.err(
                        Code::InvalidClause,
                        items[1].span,
                        "`partOf` takes one network",
                    );
                } else if let Some((Node::Network(parent), _)) = targets.first() {
                    self.model.networks[n.index()].part_of = Some(*parent);
                }
            }
            (Node::Link(l), "between") => {
                let targets = self.targets(field, items, kinds, constraint, owner);
                let ends: Vec<NetworkId> = targets
                    .iter()
                    .filter_map(|(t, _)| match t {
                        Node::Network(n) => Some(*n),
                        _ => None,
                    })
                    .collect();
                if items.len() != 2 {
                    self.err(
                        Code::InvalidClause,
                        field.span,
                        "`between` takes the two networks the link joins",
                    );
                }
                match ends[..] {
                    [a, b] if items.len() == 2 => {
                        self.model.links[l.index()].between = Some((a, b));
                    }
                    _ => self.network_broken = true,
                }
            }
            (Node::Flow(f), name @ ("from" | "to")) => {
                let targets = self.targets(field, items, kinds, constraint, owner);
                if items.len() != 1 {
                    self.err(
                        Code::InvalidClause,
                        field.span,
                        format!("`{name}` takes one component or network"),
                    );
                }
                let end = match targets.first() {
                    Some((Node::Component(c), _)) if items.len() == 1 => {
                        Some(Endpoint::Component(*c))
                    }
                    Some((Node::Network(n), _)) if items.len() == 1 => Some(Endpoint::Network(*n)),
                    _ => None,
                };
                if end.is_none() {
                    self.network_broken = true;
                }
                let flow = &mut self.model.flows[f.index()];
                if name == "from" {
                    flow.from = end;
                } else {
                    flow.to = end;
                }
            }
            (Node::Scenario(s), name @ ("fails" | "destroys")) => {
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let basic = match target {
                        Node::Domain(d) => Basic::Domain(d),
                        Node::Component(c) => Basic::Component(c),
                        Node::Network(n) if self.model.network(n).has_event() => Basic::Network(n),
                        Node::Network(n) => {
                            // Without a figure a network has no event of its own to fail.
                            let message = format!(
                                "network `{}` has no `sla`, `estimate`, `mtbf` or `mttr`, so it has no event of its own and `{name}` cannot stop it; name the domain it is in",
                                self.model.network(n).name
                            );
                            self.err(Code::VacuousScenario, item.name.span, message);
                            continue;
                        }
                        Node::Link(l) => Basic::Link(l),
                        _ => continue,
                    };
                    let scenario = &mut self.model.scenarios[s.index()];
                    // A destroyed event is down too.
                    if !scenario.fails.contains(&basic) {
                        scenario.fails.push(basic);
                    }
                    if name == "destroys" && !scenario.destroys.contains(&basic) {
                        scenario.destroys.push(basic);
                    }
                }
            }
            (Node::Scenario(s), "corrupts") => {
                for (target, item) in self.targets(field, items, kinds, constraint, owner) {
                    let Node::Role(r) = target else { continue };
                    let role = self.model.role(r);
                    if role.replication.is_none() {
                        let message = format!(
                            "`corrupts` needs role `{}` to have a `replication` field",
                            role.name
                        );
                        self.err(Code::InvalidClause, item.name.span, message);
                    }
                    let scenario = &mut self.model.scenarios[s.index()];
                    if !scenario.corrupts.contains(&r) {
                        scenario.corrupts.push(r);
                    }
                }
            }
            _ => {}
        }
    }

    // ---- checks and properties ---------------------------------------------------------

    fn predicate(&mut self, p: &Predicate) {
        let call = &p.call;
        let name = call.name.name.as_str();
        if let Some(new) = old_name(&OLD_CHECKS, name) {
            self.err(
                Code::OldForm,
                call.name.span,
                format!("`{name}` is now written `{new}`"),
            );
            return;
        }
        let (arity, methods): (usize, &[(&str, usize)]) = match name {
            "survives" | "meetsRto" | "meetsRpo" => (2, &[]),
            "tolerates" => (2, &[("over", 1)]),
            "resistsCompromise" => (2, &[("from", 1)]),
            _ if FORMS.contains(&name) => {
                self.err(
                    Code::UnknownPredicate,
                    call.name.span,
                    format!(
                        "`{name}` is a property form; write it as `holds: {name}(...)` of a `Property`"
                    ),
                );
                return;
            }
            _ => {
                self.err(
                    Code::UnknownPredicate,
                    call.name.span,
                    format!(
                        "unknown check `{name}`; expected survives, meetsRto, meetsRpo, tolerates or resistsCompromise"
                    ),
                );
                return;
            }
        };
        if !self.arity(call, arity) {
            return;
        }
        for m in &p.chain {
            match methods.iter().find(|(n, _)| *n == m.name.name) {
                None => self.err(
                    Code::UnknownMethod,
                    m.name.span,
                    format!("`{name}` has no method `.{}`", m.name.name),
                ),
                Some(&(_, n)) => {
                    self.arity(m, n);
                }
            }
        }
        match name {
            "meetsRpo" => {
                if let (Some(Node::Service(service)), Some(Node::Scenario(scenario))) = (
                    self.node(&call.args[0], &[Root::Service]),
                    self.node(&call.args[1], &[Root::Scenario]),
                ) {
                    if self.model.service(service).rpo_hours.is_none() {
                        self.err(
                            Code::InvalidClause,
                            p.span,
                            format!(
                                "`meetsRpo` needs service `{}` to have an `rpo` field",
                                self.model.service(service).name
                            ),
                        );
                    } else {
                        self.model.assertions.push(Assertion::MeetsRpo {
                            service,
                            scenario,
                            span: p.span,
                        });
                    }
                }
            }
            "meetsRto" => {
                if let (Some(Node::Service(service)), Some(Node::Scenario(scenario))) = (
                    self.node(&call.args[0], &[Root::Service]),
                    self.node(&call.args[1], &[Root::Scenario]),
                ) {
                    if self.model.service(service).rto_hours.is_none() {
                        self.err(
                            Code::InvalidClause,
                            p.span,
                            format!(
                                "`meetsRto` needs service `{}` to have an `rto` field",
                                self.model.service(service).name
                            ),
                        );
                    } else {
                        self.model.assertions.push(Assertion::MeetsRto {
                            service,
                            scenario,
                            span: p.span,
                        });
                    }
                }
            }
            "resistsCompromise" => self.resists_compromise(p),
            "survives" => {
                if let (Some(subject), Some(Node::Scenario(scenario))) = (
                    self.subject(&call.args[0]),
                    self.node(&call.args[1], &[Root::Scenario]),
                ) {
                    self.model.assertions.push(Assertion::Survives {
                        subject,
                        scenario,
                        span: p.span,
                    });
                }
            }
            _ => {
                let subject = self.subject(&call.args[0]);
                let n = match &call.args[1] {
                    Arg::Num { text, .. } if !text.contains('.') => text.parse::<u32>().ok(),
                    _ => None,
                };
                if n.is_none() {
                    self.err(
                        Code::WrongKind,
                        call.args[1].span(),
                        "`tolerates` takes a whole number of failures",
                    );
                }
                let over = p
                    .chain
                    .iter()
                    .find(|c| c.name.name == "over" && c.args.len() == 1)
                    .and_then(|c| self.level_arg(&c.args[0]));
                if let (Some(subject), Some(n)) = (subject, n) {
                    if let Some((level, span)) = &over {
                        if !self.has_level(level) {
                            self.err(
                                Code::UnknownReference,
                                *span,
                                format!("no domain declares level `{level}`"),
                            );
                        }
                    }
                    self.model.assertions.push(Assertion::Tolerates {
                        subject,
                        n,
                        over: over.map(|(level, _)| level),
                        span: p.span,
                    });
                }
            }
        }
    }

    /// `resistsCompromise(T, n).from(N)` (docs/compromise.md): `T` a component or a role, `n` a
    /// whole number, `N` a network, `Internet` when `.from` is left out.
    fn resists_compromise(&mut self, p: &Predicate) {
        let call = &p.call;
        let target = match self.node(&call.args[0], &[Root::Component, Root::Role]) {
            Some(Node::Component(c)) => Some(Asset::Component(c)),
            Some(Node::Role(r)) => Some(Asset::Role(r)),
            _ => None,
        };
        let n = match &call.args[1] {
            Arg::Num { text, .. } if !text.contains('.') => text.parse::<u32>().ok(),
            _ => None,
        };
        if n.is_none() {
            self.err(
                Code::WrongKind,
                call.args[1].span(),
                "`resistsCompromise` takes a whole number of compromised components",
            );
        }
        let froms: Vec<&Call> = p.chain.iter().filter(|c| c.name.name == "from").collect();
        if let Some(second) = froms.get(1) {
            self.err(
                Code::InvalidClause,
                second.name.span,
                "`.from` is given twice",
            );
            return;
        }
        let origin = match froms.first() {
            Some(from) if from.args.len() == 1 => {
                match self.node(&from.args[0], &[Root::Network]) {
                    Some(Node::Network(net)) => Some(net),
                    _ => return,
                }
            }
            Some(_) => return,
            None => match self.model.lookup(INTERNET) {
                Some(Node::Network(net)) => Some(net),
                _ => {
                    self.err(
                        Code::NoAttackerOrigin,
                        p.span,
                        format!(
                            "`resistsCompromise` without `.from` puts the attacker on the network `{INTERNET}`, and no network is named so; declare it or write `.from(Network)`"
                        ),
                    );
                    None
                }
            },
        };
        if let (Some(target), Some(n), Some(origin)) = (target, n, origin) {
            self.model.compromise.push(CompromiseCheck {
                target,
                n,
                origin,
                span: p.span,
            });
        }
    }

    /// Whether some domain has this level, which its type decides.
    fn has_level(&self, level: &str) -> bool {
        self.model
            .domains
            .iter()
            .any(|d| d.level.as_deref() == Some(level))
    }

    /// The level a `.over("...")` names, with where it is written. A bare word is the earlier
    /// form.
    fn level_arg(&mut self, arg: &Arg) -> Option<(String, Span)> {
        match arg {
            Arg::Str { text, span } => Some((text.clone(), *span)),
            Arg::Ident(i) => {
                self.err(
                    Code::OldForm,
                    i.span,
                    format!("a level is a string; write `.over(\"{}\")`", i.name),
                );
                None
            }
            other => {
                self.err(
                    Code::WrongKind,
                    other.span(),
                    "`.over` takes a level name in quotes, such as `.over(\"zone\")`",
                );
                None
            }
        }
    }

    /// A declaration of type `Property`: its `label` and the form in `holds`.
    fn property(&mut self, c: &Const) {
        let name = c.id.name.clone();
        let label = c
            .fields
            .iter()
            .find_map(|(n, v)| match (&n.name[..], &v.kind) {
                ("label", ValueKind::Str(s)) => Some(s.clone()),
                _ => None,
            });
        let holds = c.fields.iter().find(|(n, _)| n.name == "holds");
        let Some((_, form)) = holds else {
            self.err(
                Code::MissingField,
                c.id.span,
                format!("`{name}` needs a `holds` form such as `holds: singleActive(Role)`"),
            );
            return;
        };
        let ValueKind::Call(form) = &form.kind else {
            self.err(
                Code::InvalidClause,
                form.span,
                "`holds` takes a form such as `singleActive(Role)`",
            );
            return;
        };
        let call = &form.call;
        let form_name = call.name.name.as_str();
        if let Some(new) = old_name(&OLD_CHECKS, form_name) {
            self.err(
                Code::OldForm,
                call.name.span,
                format!("`{form_name}` is now written `{new}`"),
            );
            return;
        }
        let methods: &[&str] = match form_name {
            "singleActive" | "always" | "recovers" => &["faults", "over"],
            _ => {
                self.err(
                    Code::UnknownPredicate,
                    call.name.span,
                    format!("unknown property form `{form_name}`; expected singleActive, always or recovers"),
                );
                return;
            }
        };
        let mut ok = self.arity(call, 1);
        let (mut faults, mut over) = (None, None);
        let mut seen: Vec<&str> = Vec::new();
        for m in &form.chain {
            let method = m.name.name.as_str();
            if !methods.contains(&method) {
                let expected = methods
                    .iter()
                    .map(|m| format!(".{m}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let hint = if method == "without" && form_name == "recovers" {
                    "; `recovers` already excludes repair, so `.without(repair)` is not needed"
                } else {
                    ""
                };
                self.err(
                    Code::UnknownMethod,
                    m.name.span,
                    format!("`{form_name}` has no method `.{method}`; expected {expected}{hint}"),
                );
                ok = false;
            } else if seen.contains(&method) {
                self.err(
                    Code::InvalidClause,
                    m.name.span,
                    format!("`.{method}` is given twice"),
                );
                ok = false;
            } else if !self.arity(m, 1) {
                ok = false;
            } else {
                seen.push(method);
                let good = match method {
                    "faults" => self.faults_arg(&m.args[0]).map(|n| faults = Some(n)),
                    _ => self.over_arg(&m.args[0]).map(|o| over = Some(o)),
                };
                ok &= good.is_some();
            }
        }
        if !ok || call.args.len() != 1 {
            return;
        }
        let parsed = match form_name {
            "singleActive" => self.failover_role(&call.args[0]).map(Form::SingleActive),
            "always" => match &call.args[0] {
                Arg::Expr(e) => self.cond(e).map(Form::Always),
                other => {
                    self.err(
                        Code::WrongKind,
                        other.span(),
                        "`always` takes a condition such as `up(Node)`",
                    );
                    None
                }
            },
            _ => self.node(&call.args[0], STATE_KINDS).map(Form::Recovers),
        };
        if let Some(form_value) = parsed {
            self.model.properties.push(Property {
                name,
                label: label.unwrap_or_else(|| c.id.name.clone()),
                span: c.id.span,
                form_span: form.span,
                form: form_value,
                faults,
                over,
            });
        }
    }

    fn faults_arg(&mut self, arg: &Arg) -> Option<u32> {
        let n = match arg {
            Arg::Num { text, .. } if !text.contains('.') => text.parse::<u32>().ok(),
            _ => None,
        };
        if n.is_none() {
            self.err(
                Code::WrongKind,
                arg.span(),
                "`.faults` takes a whole number of failures",
            );
        }
        n
    }

    fn over_arg(&mut self, arg: &Arg) -> Option<Over> {
        let (level, span) = self.level_arg(arg)?;
        if level == PARTITION {
            return Some(Over::Partition);
        }
        if !self.has_level(&level) {
            self.err(
                Code::UnknownReference,
                span,
                format!("no domain declares level `{level}`"),
            );
            return None;
        }
        Some(Over::Level(level))
    }

    fn failover_role(&mut self, arg: &Arg) -> Option<RoleId> {
        let Some(Node::Role(r)) = self.node(arg, &[Root::Role]) else {
            return None;
        };
        if !self.model.role(r).failover {
            self.err(
                Code::WrongKind,
                arg.span(),
                format!(
                    "role `{}` has no mode \"failover\", so no member can be the active one",
                    self.model.role(r).name
                ),
            );
            return None;
        }
        Some(r)
    }

    fn cond(&mut self, e: &Expr) -> Option<Cond> {
        match &e.kind {
            ExprKind::Up(i) => self.state_node(i).map(Cond::Up),
            ExprKind::Down(i) => self.state_node(i).map(Cond::Down),
            ExprKind::Not(x) => self.cond(x).map(|c| Cond::Not(Box::new(c))),
            ExprKind::And(a, b) | ExprKind::Or(a, b) => {
                let (a, b) = (self.cond(a), self.cond(b));
                let (a, b) = (Box::new(a?), Box::new(b?));
                Some(if matches!(e.kind, ExprKind::And(..)) {
                    Cond::And(a, b)
                } else {
                    Cond::Or(a, b)
                })
            }
        }
    }

    fn state_node(&mut self, id: &Ident) -> Option<Node> {
        self.node(&Arg::Ident(id.clone()), STATE_KINDS)
    }

    /// The first argument of `survives` and `tolerates`: a service or a flow.
    fn subject(&mut self, arg: &Arg) -> Option<Subject> {
        match self.node(arg, &[Root::Service, Root::Flow])? {
            Node::Service(s) => Some(Subject::Service(s)),
            Node::Flow(f) => Some(Subject::Flow(f)),
            _ => None,
        }
    }

    fn arity(&mut self, call: &Call, want: usize) -> bool {
        let ok = call.args.len() == want;
        if !ok {
            self.err(
                Code::BadArity,
                call.span,
                format!(
                    "`{}` takes {want} argument(s), found {}",
                    call.name.name,
                    call.args.len()
                ),
            );
        }
        ok
    }

    /// Resolves an argument that must name a declaration of one of the given roots.
    fn node(&mut self, arg: &Arg, roots: &[Root]) -> Option<Node> {
        let Arg::Ident(id) = arg else {
            self.err(Code::WrongKind, arg.span(), "expected a name");
            return None;
        };
        if self.poisoned.contains(&id.name) {
            return None;
        }
        let Some(node) = self.model.lookup(&id.name) else {
            self.err(
                Code::UnknownReference,
                id.span,
                format!("`{}` is not declared", id.name),
            );
            return None;
        };
        let root = match node {
            Node::Domain(_) => Root::Domain,
            Node::Component(_) => Root::Component,
            Node::Role(_) => Root::Role,
            Node::Service(_) => Root::Service,
            Node::Scenario(_) => Root::Scenario,
            Node::Network(_) => Root::Network,
            Node::Link(_) => Root::Link,
            Node::Flow(_) => Root::Flow,
            Node::Firewall(_) => Root::Firewall,
        };
        if roots.contains(&root) {
            Some(node)
        } else {
            self.err(
                Code::WrongKind,
                id.span,
                format!(
                    "`{}` is a {}, expected a {}",
                    id.name,
                    root.word(),
                    roots
                        .iter()
                        .map(|r| r.word())
                        .collect::<Vec<_>>()
                        .join(" or a ")
                ),
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::check;
    use crate::diag::has_errors;

    const BASE: &str = r#"
const Az1: Zone = { label: "a" }
const Az2: Zone = { label: "b" }
const Db1: Component = { label: "db1", type: "vm", in: Az1, fulfils: [primary(Db), Plain] }
const Db2: Component = { label: "db2", type: "vm", in: Az2, fulfils: Db }
const Db: Role = { label: "db", needs: 1, mode: "failover", switchover: 60s, fencing: true }
const Plain: Role = { label: "plain", needs: 1 }
const S: Service = { label: "s", requires: [Db] }
"#;

    /// `code@line` of every error and the model, for a source made of `BASE` and `extra`.
    fn errors(extra: &str) -> (Model, Vec<String>) {
        let (model, mut diags) = load(vec![("t.infra".into(), format!("{BASE}{extra}"))]);
        diags.extend(check(&model));
        let base_lines = BASE.lines().count();
        let out = diags
            .iter()
            .filter(|d| d.severity() == crate::diag::Severity::Error)
            .map(|d| {
                let at = model.sources.location(d.span);
                format!("{}@{}", d.code, at.line.saturating_sub(base_lines))
            })
            .collect();
        (model, out)
    }

    #[test]
    fn the_three_forms_resolve_with_their_chains() {
        let (model, errs) = errors(
            r#"
const A: Property = { label: "a", holds: singleActive(Db) }
const B: Property = { label: "b", holds: always(up(S) and not down(Db1) or up(Az1)) }
const C: Property = { label: "c", holds: recovers(S).over("zone").faults(2) }
const D: Property = { label: "d", holds: singleActive(Db).over("partition") }
"#,
        );
        assert!(errs.is_empty(), "{errs:?}");
        let p = &model.properties;
        assert_eq!(p.len(), 4);
        assert!(matches!(p[0].form, Form::SingleActive(_)));
        assert!(matches!(p[1].form, Form::Always(Cond::Or(..))));
        assert!(matches!(p[2].form, Form::Recovers(Node::Service(_))));
        assert_eq!(p[2].faults, Some(2));
        assert_eq!(p[2].over, Some(Over::Level("zone".into())));
        assert_eq!(p[3].over, Some(Over::Partition));
        assert!(model.role(RoleId(0)).fencing && !model.role(RoleId(1)).fencing);
    }

    #[test]
    fn bad_properties_get_one_error_each() {
        let cases = [
            (r#"const P: Property = { label: "p", holds: never(Db) }"#, "UnknownPredicate@1"),
            (r#"const P: Property = { label: "p", holds: singleActive(Plain) }"#, "WrongKind@1"),
            (r#"const P: Property = { label: "p", holds: singleActive(Db1) }"#, "WrongKind@1"),
            (r#"const P: Property = { label: "p", holds: singleActive(Nope) }"#, "UnknownReference@1"),
            (r#"const P: Property = { label: "p", holds: singleActive(Db, Db) }"#, "BadArity@1"),
            (r#"const P: Property = { label: "p", holds: singleActive(Db).without(repair) }"#, "UnknownMethod@1"),
            (r#"const P: Property = { label: "p", holds: recovers(S).faults(1).faults(2) }"#, "InvalidClause@1"),
            (r#"const P: Property = { label: "p", holds: recovers(S).faults(one) }"#, "WrongKind@1"),
            (r#"const P: Property = { label: "p", holds: recovers(S).over("region") }"#, "UnknownReference@1"),
            (r#"const P: Property = { label: "p", holds: recovers(S).without(repair) }"#, "UnknownMethod@1"),
            (r#"const P: Property = { label: "p", holds: always(up(S) and up(Nope)) }"#, "UnknownReference@1"),
            (
                "const P: Property = { label: \"p\", holds: always(up(Scn)) }\nconst Scn: Scenario = { label: \"x\" }\n",
                "WrongKind@1",
            ),
            (r#"const S: Property = { label: "p", holds: recovers(S) }"#, "DuplicateDeclaration@1"),
            (r#"const P: Property = { label: "p" }"#, "MissingField@1"),
            (r#"const P: Property = { label: "p", holds: Db }"#, "InvalidClause@1"),
            ("singleActive(Db)", "UnknownPredicate@1"),
        ];
        for (extra, want) in cases {
            let (_, errs) = errors(&format!("{extra}\n"));
            assert_eq!(errs, [want], "{extra}");
        }
    }

    #[test]
    fn a_failover_role_needs_one_member() {
        let (_, errs) = errors(
            r#"const Two: Role = { label: "two", needs: 2, mode: "failover", switchover: 1m }
const T1: Component = { label: "t", type: "vm", fulfils: primary(Two) }
const T2: Component = { label: "t", type: "vm", fulfils: Two }
"#,
        );
        assert_eq!(errs, ["FailoverNeedsOne@1"]);
    }

    #[test]
    fn fencing_is_a_failover_field_with_two_values() {
        let (_, errs) = errors(
            r#"const P2: Role = { label: "p", needs: 1, fencing: true }
const P2c: Component = { label: "p", type: "vm", fulfils: P2 }
"#,
        );
        assert_eq!(errs, ["InvalidClause@1"]);
        for bad in [r#""maybe""#, "on"] {
            let (_, errs) = errors(&format!(
                r#"const F: Role = {{ label: "f", needs: 1, mode: "failover", switchover: 1m, fencing: {bad} }}
const Fc: Component = {{ label: "f", type: "vm", fulfils: primary(F) }}
"#
            ));
            assert_eq!(errs, ["InvalidClause@1"], "{bad}");
        }
    }

    #[test]
    fn the_old_role_field_name_is_an_unknown_field() {
        let (_, errs) = errors(
            r#"const Old: Role = { label: "o", needs: 1, mode: "failover", rto: 1m }
const Oc: Component = { label: "o", type: "vm", fulfils: primary(Old) }
"#,
        );
        assert!(
            errs.iter().any(|e| e.starts_with("UnknownClause@")),
            "{errs:?}"
        );
    }

    #[test]
    fn a_quoted_duration_is_one_error_at_the_value() {
        let text = "const A: Component = { label: \"a\", type: \"vm\", mtbf: \"720h\" }\n";
        let (model, diags) = load(vec![("t.infra".into(), text.into())]);
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity() == crate::diag::Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1, "{diags:?}");
        assert_eq!(errors[0].code, Code::InvalidClause);
        assert!(
            errors[0].message.contains("takes a duration"),
            "{}",
            errors[0].message
        );
        assert_eq!(
            model.sources.location(errors[0].span).col,
            text.find("\"720h\"").unwrap() + 1
        );
    }

    #[test]
    fn durations_are_written_with_the_unit_attached() {
        let (_, errs) = errors("const D: Zone = { label: \"d\", mtbf: 1.5h, mttr: 30s }\n");
        assert!(errs.is_empty(), "{errs:?}");
        for bad in ["mtbf: 45min", "mtbf: 45", "mtbf: 45 m", "mtbf: 1h30m"] {
            let (_, errs) = errors(&format!("const D: Zone = {{ label: \"d\", {bad} }}\n"));
            assert!(!errs.is_empty(), "{bad}");
        }
    }

    #[test]
    fn relation_fields_fill_the_model_in_declaration_order() {
        let (model, errs) = errors(
            r#"const Reg: Region = { label: "r" }
const Far: Component = { label: "f", type: "vm", in: [Reg, Az2], fulfils: [Plain, Db],
  requires: [soft(Net)] }
const Nw: Component = { label: "n", type: "vm", in: Az1, fulfils: [Net, Needy] }
const Dm: Component = { label: "d", type: "db", in: Az1, fulfils: Data }
const Nas: Component = { label: "n", type: "s3", backupInterval: 1h, in: Az1, backsUp: Data }
const Net: Role = { label: "n" }
const Data: Role = { label: "d", replication: "none" }
const Needy: Role = { label: "n", requires: [Db, soft(Plain)] }
const Web: Service = { label: "w", requires: [Needy] }
const Gone: Scenario = { label: "g", fails: [Az1], destroys: [Far, Db1] }
"#,
        );
        assert!(errs.is_empty(), "{errs:?}");
        let id = |name: &str| model.lookup(name).unwrap();
        let (Node::Component(far), Node::Component(nas)) = (id("Far"), id("Nas")) else {
            panic!()
        };
        let (Node::Role(db), Node::Role(plain), Node::Role(data), Node::Role(net)) =
            (id("Db"), id("Plain"), id("Data"), id("Net"))
        else {
            panic!()
        };
        assert_eq!(model.component(far).placed.len(), 2);
        // `Db1` is the primary, and `Far` joins `Db` after it and `Db2`.
        let members = |r: RoleId| {
            model
                .role(r)
                .members
                .iter()
                .map(|&c| model.component(c).name.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(members(db), ["Db1", "Db2", "Far"]);
        assert_eq!(members(plain), ["Db1", "Far"]);
        assert_eq!(model.role(db).primaries, [ComponentId(0)]);
        assert_eq!(model.role(data).backups, [nas]);
        let dep = &model.component(far).requires[0];
        assert!(dep.soft && dep.target == Target::Role(net));
        let Node::Role(needy) = id("Needy") else {
            panic!()
        };
        let softs: Vec<_> = model.role(needy).requires.iter().map(|d| d.soft).collect();
        assert_eq!(softs, [false, true]);
        let Node::Scenario(gone) = id("Gone") else {
            panic!()
        };
        let scenario = model.scenario(gone);
        assert_eq!(scenario.fails.len(), 3);
        assert_eq!(scenario.destroys.len(), 2);
    }

    #[test]
    fn a_bad_relation_field_gets_one_error_each() {
        let cases = [
            (
                "a name that is not declared",
                "const X: Component = { label: \"x\", type: \"vm\", fulfils: Nope }\n",
                "UnknownReference@1",
            ),
            (
                "a name of the wrong kind",
                "const X: Component = { label: \"x\", type: \"vm\", in: Db }\n",
                "WrongKind@1",
            ),
            (
                "a role where a domain or component belongs",
                "const Sc: Scenario = { label: \"s\", fails: [Plain] }\n",
                "WrongKind@1",
            ),
            (
                "a name twice in one list",
                "const X: Component = { label: \"x\", type: \"vm\", in: [Az1, Az1] }\n",
                "InvalidClause@1",
            ),
            (
                "an unknown name and a good one",
                "const X: Component = { label: \"x\", type: \"vm\", in: [Nope, Az1] }\n",
                "UnknownReference@1",
            ),
            (
                "a field twice",
                "const X: Component = { label: \"x\", type: \"vm\", in: Az1, in: Az2 }\n",
                "InvalidClause@1",
            ),
            (
                "a field the type does not take",
                "const X: Role = { label: \"x\", in: Az1 }\n",
                "UnknownClause@1",
            ),
            (
                "a zone with a role field",
                "const X: Zone = { label: \"x\", fulfils: Db }\n",
                "UnknownClause@1",
            ),
            (
                "a list on a value field",
                "const X: Component = { label: \"x\", type: \"vm\", sla: [99, 98] }\n",
                "InvalidClause@1",
            ),
            (
                "the level, which only a type sets",
                "const X: Zone = { label: \"x\", level: \"region\" }\n",
                "InvalidClause@1",
            ),
            (
                "a field with no value",
                "const X: Component = { label: \"x\", type: \"vm\", in: }\n",
                "Syntax@1",
            ),
            (
                "backsUp without a backupInterval",
                "const X: Component = { label: \"x\", type: \"vm\", backsUp: Db }\n",
                "BackupIntervalMissing@1",
            ),
        ];
        for (what, extra, want) in cases {
            let (_, mut errs) = errors(extra);
            // A role declared here has no members, and `Db` has no replication to back up: errors
            // that are not the one a case is about.
            errs.retain(|e| {
                !e.starts_with("RoleUnderfilled")
                    && (!e.starts_with("InvalidClause") || want.starts_with("InvalidClause"))
            });
            assert_eq!(errs, [want], "{what}");
        }
    }

    #[test]
    fn a_relation_predicate_is_an_unknown_check() {
        for call in [
            "within(Az1, Az2)",
            "placed(Db1, Az1)",
            "fulfils(Db1, Plain)",
            "requires(S, Plain).soft()",
            "fails(Nope, Az1)",
            "backs_up(Db1, Db)",
        ] {
            let (model, diags) = load(vec![("t.infra".into(), format!("{BASE}{call}\n"))]);
            let errors: Vec<_> = diags
                .iter()
                .filter(|d| d.severity() == crate::diag::Severity::Error)
                .collect();
            assert_eq!(errors.len(), 1, "{call}: {diags:?}");
            assert_eq!(errors[0].code, Code::UnknownPredicate, "{call}");
            assert_eq!(model.sources.location(errors[0].span).col, 1);
        }
    }

    #[test]
    fn the_checks_and_properties_stay_predicates() {
        let (_, errs) = errors(
            "survives(S, Gone)\nconst Gone: Scenario = { label: \"g\", fails: [Az1] }\ntolerates(S, 1).over(\"zone\")\nconst P: Property = { label: \"p\", holds: recovers(S) }\n",
        );
        assert!(errs.is_empty(), "{errs:?}");
    }

    #[test]
    fn partition_is_not_a_level_name() {
        let (_, errs) = errors(
            "interface Net extends Domain { level: \"partition\" }\nconst N: Net = { label: \"n\" }\n",
        );
        // The domain that carries the level reports it, naming the type it came from.
        assert_eq!(errs, ["InvalidClause@2"]);
    }

    #[test]
    fn a_clean_model_has_no_errors() {
        let (model, diags) = load(vec![("t.infra".into(), BASE.into())]);
        assert!(!has_errors(&diags) && !has_errors(&check(&model)));
    }
}
