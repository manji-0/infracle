use super::{field_names, old_name, Fields, Resolver, OLD_FIELDS};
use crate::diag::Code;
use crate::model::*;
use crate::types::{
    describe, has_kind, implies, satisfies, show, Constraint, FieldDefault, Root, Shape, NOTES,
};
use infracle_syntax::{Field, Ident, TypeExpr, Value, ValueKind};
use std::collections::{HashMap, HashSet};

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

impl Resolver {
    /// The key of the type `name` stands for in an interface of `module`: its own module's
    /// interfaces and imports first, then the built-in types. A model's names are not visible
    /// there.
    fn find_type(&mut self, module: Option<&str>, id: &Ident) -> Option<String> {
        let name = &id.name;
        let found = match module {
            None => self.registry.scope.get(name).cloned(),
            Some(m) => {
                let own = self.module_scopes.get(m).and_then(|s| s.get(name));
                let builtin = || {
                    let key = self.registry.scope.get(name)?;
                    self.registry.types[key].decl.is_none().then_some(key)
                };
                own.or_else(builtin).cloned()
            }
        };
        if let Some(key) = &found {
            self.refer_type(id, key);
        }
        found
    }

    /// Links every interface to its parent, finds the cycles, then merges each one's defaults
    /// and constraints over its parent's, checking them as it goes.
    pub(super) fn resolve_types(&mut self) {
        for p in self.pending.clone() {
            match self.find_type(p.module.as_deref(), &p.decl.extends) {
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
                    if spec.shape == Shape::Statements || spec.shape == Shape::Bounds {
                        self.err(
                            Code::InvalidClause,
                            id.span,
                            format!("`{fname}` is set by a declaration; an interface gives no statements"),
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
                let Some(key) = self.find_type(module, id) else {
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
            (Shape::Statements | Shape::Bounds, _) => {
                self.err(
                    Code::ConstraintViolation,
                    ty.span(),
                    format!("`{name}` holds statements; it takes no constraint"),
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
    pub(super) fn use_type(&mut self, key: &str) {
        let mut at = Some(key.to_string());
        while let Some(k) = at {
            if !self.used.insert(k.clone()) {
                return;
            }
            at = self.registry.types.get(&k).and_then(|t| t.parent.clone());
        }
    }

    pub(super) fn check_unused_interfaces(&mut self) {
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
}
