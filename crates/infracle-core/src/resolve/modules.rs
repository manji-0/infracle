use super::{syntax_error, Pending, Resolver};
use crate::diag::Code;
use crate::presets::{self, Module};
use crate::types::{Root, TypeEntry};
use infracle_syntax::{self as syntax, Const, Ident, Interface, Item};

/// Names that cannot be a declaration or an interface: the primitive kinds of constraints.
const RESERVED: [&str; 4] = ["Duration", "number", "string", "boolean"];

impl Resolver {
    /// Loads the built-in module an `import` names, once per model, and registers its
    /// interfaces as `module.Name`.
    pub(super) fn load_module(&mut self, import: &syntax::Import, modules: &[Module]) {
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
    pub(super) fn declare_interface(&mut self, i: &Interface, module: Option<&str>) {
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
        consts.push(c);
    }

    /// Brings the names of an `import { ... } from "module"` into scope.
    pub(super) fn bind_imports(&mut self, import: &syntax::Import) {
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
}
