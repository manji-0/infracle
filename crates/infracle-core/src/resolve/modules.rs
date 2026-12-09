use super::{is_library, syntax_error, Pending, Reader, Resolver};
use crate::diag::Code;
use crate::model::RefTarget;
use crate::presets::{self, Module};
use crate::types::{Root, TypeEntry};
use infracle_syntax::{self as syntax, Const, Ident, Interface, Item};

/// Names that cannot be a declaration or an interface: the primitive kinds of constraints.
const RESERVED: [&str; 4] = ["Duration", "number", "string", "boolean"];

/// What is known of the file a path `import` names. Failures are kept so that the next import
/// of the same path is not read again.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Library {
    /// Nothing could be read at the path.
    Missing,
    /// A file with no `export interface`: a member of a model, or a file that is neither.
    Plain,
    /// Its own imports are being loaded. An import that reaches it again closes a cycle.
    Loading,
    Loaded,
}

/// A path with `.` and `..` folded away by the text alone: `..` after a symbolic link leaves the
/// link, not its target, and nothing is read, so the path the output shows does not depend on
/// the machine. Which file a path is, links followed, is [`super::Files::real`].
pub fn normalize(path: &str) -> String {
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            ".." if rooted => {}
            part => parts.push(part),
        }
    }
    let joined = parts.join("/");
    if rooted {
        format!("/{joined}")
    } else {
        joined
    }
}

/// The path `relative` names, from the directory of the file at `from`.
pub(super) fn join(from: &str, relative: &str) -> String {
    match from.rsplit_once('/') {
        Some((dir, _)) => normalize(&format!("{dir}/{relative}")),
        None => normalize(relative),
    }
}

impl Resolver {
    /// The key of the type `name` of `module`: `aws.Name` for a built-in module's, and the
    /// library's path and the name for a library's.
    pub(super) fn type_key(&self, module: &str, name: &str) -> String {
        if self.libraries.contains_key(module) {
            format!("{module}#{name}")
        } else {
            format!("{module}.{name}")
        }
    }

    /// Finds the module an `import` names, loading it the first time. `from` is the path of the
    /// file that writes it. Returns the key of the module, or `None` after reporting why not.
    pub(super) fn resolve_import(
        &mut self,
        import: &syntax::Import,
        from: &str,
        modules: &[Module],
        read: Reader,
    ) -> Option<String> {
        let name = import.module.as_str();
        if name.starts_with('/') {
            self.err(
                Code::UnknownModule,
                import.module_span,
                format!("`{name}` is an absolute path; a library is named relative to the file that imports it"),
            );
            return None;
        }
        if !(name.starts_with("./") || name.starts_with("../")) {
            return self.load_module(import, modules);
        }
        let path = self.spelling(&join(from, name), read);
        let (code, message) = match self.import_library(&path, modules, read) {
            Ok(()) => return Some(path),
            Err(Library::Missing) => (Code::UnknownModule, format!("cannot read `{path}`")),
            Err(Library::Plain) => (
                Code::UnknownModule,
                format!("`{path}` is not a library: it has no `export interface`"),
            ),
            Err(_) => (
                Code::ImportCycle,
                format!("`{path}` imports this file again, directly or through other libraries"),
            ),
        };
        self.err(code, import.module_span, message);
        None
    }

    /// Loads the library at `path` once per model. `Err` says why there is none, or that it is
    /// being loaded already.
    pub(super) fn import_library(
        &mut self,
        path: &str,
        modules: &[Module],
        read: Reader,
    ) -> Result<(), Library> {
        match self.libraries.get(path) {
            Some(Library::Loaded) => return Ok(()),
            Some(&state) => return Err(state),
            None => {}
        }
        let file = match self.given.remove(path) {
            Some(file) => file,
            None => {
                let Some(text) = read.read(path) else {
                    self.libraries.insert(path.to_string(), Library::Missing);
                    return Err(Library::Missing);
                };
                let file = self.parse(path, text);
                if !is_library(&file) {
                    self.libraries.insert(path.to_string(), Library::Plain);
                    return Err(Library::Plain);
                }
                file
            }
        };
        self.libraries.insert(path.to_string(), Library::Loading);
        self.load_unit(path, file, modules, read);
        self.libraries.insert(path.to_string(), Library::Loaded);
        Ok(())
    }

    pub(super) fn parse(&mut self, path: &str, text: String) -> syntax::File {
        let id = self.model.sources.add(path.to_string(), text);
        let (file, errors) = syntax::parse(id, self.model.sources.text(id));
        self.diags.extend(errors.into_iter().map(syntax_error));
        file
    }

    /// Loads the built-in module an `import` names, once per model, and registers its
    /// interfaces as `module.Name`.
    fn load_module(&mut self, import: &syntax::Import, modules: &[Module]) -> Option<String> {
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
            return None;
        };
        if self.imported.insert(module.name.to_string()) {
            let file = self.parse(
                &presets::module_path(module.name),
                module.source.to_string(),
            );
            self.load_unit(module.name, file, modules, &|_: &str| None);
        }
        Some(module.name.to_string())
    }

    /// Registers the interfaces of a module, built-in or a library, under `key`. Both hold only
    /// `module` and `export interface`; a library may also `import`, and what it imports is
    /// visible inside it alone.
    fn load_unit(&mut self, key: &str, file: syntax::File, modules: &[Module], read: Reader) {
        let library = self.libraries.contains_key(key);
        let exported = file.items.iter().find_map(|item| match item {
            Item::Interface(i) if i.exported => Some(i.id.name.as_str()),
            _ => None,
        });
        let only = match (library, exported) {
            (true, Some(name)) => format!(
                "this file is a library because it has `export interface {name}`; \
                 a library holds only `module`, `import` and `export interface`"
            ),
            (true, None) => "a library holds only `module`, `import` and `export interface`".into(),
            (false, _) => "a built-in module holds only `module` and `export interface`".into(),
        };
        let only = only.as_str();
        let mut targets = Vec::new();
        for import in &file.imports {
            if library {
                targets.push(self.resolve_import(import, key, modules, read));
            } else {
                self.err(Code::UnknownKind, import.span, only);
            }
        }
        for item in file.items {
            match item {
                Item::Interface(i) if i.exported => self.declare_interface(&i, Some(key)),
                Item::Interface(i) => self.err(Code::UnknownKind, i.id.span, only),
                Item::Const(c) => self.err(Code::UnknownKind, c.id.span, only),
                Item::Predicate(p) => self.err(Code::UnknownKind, p.span, only),
                Item::Delete(x) => self.err(Code::UnknownKind, x.span, only),
                Item::Patch(x) => self.err(Code::UnknownKind, x.span, only),
            }
        }
        for (import, target) in file.imports.iter().zip(targets) {
            self.bind_imports(import, target.as_deref(), Some(key));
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

    /// Registers an interface by name. The first of two with one name wins. `module` is the key
    /// of the built-in module or library that declares it, `None` for a file of the model.
    pub(super) fn declare_interface(&mut self, i: &Interface, module: Option<&str>) {
        let name = &i.id.name;
        let library = module.is_some_and(|m| self.libraries.contains_key(m));
        if (module.is_none() || library) && self.reserved(&i.id) {
            return;
        }
        let key = match module {
            Some(m) => self.type_key(m, name),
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
        self.refer(
            i.id.span,
            RefTarget::Type {
                key: key.clone(),
                span: Some(i.id.span),
            },
        );
        // A library's types are named as written; a built-in module's as `module.Name`.
        let display = if library { name.clone() } else { key.clone() };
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
        match module {
            Some(m) => {
                self.module_scopes
                    .entry(m.to_string())
                    .or_default()
                    .insert(name.clone(), key.clone());
            }
            None => {
                self.registry.scope.insert(name.clone(), key.clone());
            }
        }
        self.pending.push(Pending {
            key,
            decl: i.clone(),
            module: module.map(String::from),
        });
    }

    /// Registers a declaration by name. The first of two with one name wins.
    pub(super) fn declare_const<'a>(&mut self, c: &'a Const, consts: &mut Vec<&'a Const>) {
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
        let place = self.model.declaration_order.len() as u32;
        self.model.declaration_order.insert(c.id.span, place);
        if let Some(&base) = self.override_bases.get(&c.id.span) {
            // First, so that the name at the cursor leads to the declaration it replaces.
            self.refer(c.id.span, RefTarget::Decl(base));
        }
        self.refer(c.id.span, RefTarget::Decl(c.id.span));
        consts.push(c);
    }

    /// Brings the names of an `import { ... } from "module"` into scope: the model's for a file
    /// of the model, the library `module`'s own for an import in a library. `target` is the
    /// key of the module it names, if there is one.
    pub(super) fn bind_imports(
        &mut self,
        import: &syntax::Import,
        target: Option<&str>,
        module: Option<&str>,
    ) {
        let Some(target) = target else {
            self.failed_imports
                .extend(import.names.iter().map(|id| id.name.clone()));
            return;
        };
        for id in &import.names {
            let key = self.type_key(target, &id.name);
            if !self.registry.types.contains_key(&key) {
                self.failed_imports.insert(id.name.clone());
                self.err(
                    Code::UnknownReference,
                    id.span,
                    format!("module `{}` has no type `{}`", import.module, id.name),
                );
                continue;
            }
            self.refer_type(id, &key);
            let existing = match module {
                Some(m) => self.module_scopes.get(m).and_then(|s| s.get(&id.name)),
                None => self.registry.scope.get(&id.name),
            };
            match existing {
                Some(existing) if *existing == key => {}
                Some(_) => self.err(
                    Code::NameOverlap,
                    id.span,
                    format!("`{}` is already the name of another type", id.name),
                ),
                None if module.is_none() && self.first_decl.contains_key(&id.name) => self.err(
                    Code::NameOverlap,
                    id.span,
                    format!("`{}` is already declared in the model", id.name),
                ),
                None => match module {
                    Some(m) => {
                        self.module_scopes
                            .entry(m.to_string())
                            .or_default()
                            .insert(id.name.clone(), key);
                    }
                    None => {
                        self.registry.scope.insert(id.name.clone(), key);
                    }
                },
            }
        }
    }
}
