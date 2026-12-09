//! The reference index is filled at a few central lookups, so a lookup that forgets to record
//! fails silently. This reads every sample model and asks of each identifier in a reference
//! position that it has a `Ref` or a diagnostic.

use infracle_core::model::RefTarget;
use infracle_core::presets::MODULES;
use infracle_core::{load_reading, Diagnostic, Model};
use infracle_syntax::{Arg, Expr, ExprKind, Field, Item, Span, TypeExpr, Value, ValueKind};
use std::fs;
use std::path::{Path, PathBuf};

fn infra_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            infra_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "infra") {
            out.push(p);
        }
    }
}

/// The models of `samples`, as `scripts/snap.sh` picks them: a directory with a `MODEL` file is
/// one model, any other `.infra` file is a model of its own.
fn sample_models() -> Vec<Vec<PathBuf>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples");
    let mut all = Vec::new();
    infra_files(&root, &mut all);
    let mut models: Vec<Vec<PathBuf>> = Vec::new();
    for f in &all {
        if !f.parent().unwrap().join("MODEL").exists() {
            models.push(vec![f.clone()]);
        }
    }
    let mut dirs: Vec<_> = all
        .iter()
        .map(|f| f.parent().unwrap().to_path_buf())
        .filter(|d| d.join("MODEL").exists())
        .collect();
    dirs.dedup();
    for d in dirs {
        let mut files = Vec::new();
        infra_files(&d, &mut files);
        models.push(files);
    }
    models
}

fn load(files: &[PathBuf]) -> (Model, Vec<Diagnostic>) {
    let sources = files
        .iter()
        .map(|p| (p.display().to_string(), fs::read_to_string(p).unwrap()))
        .collect();
    load_reading(sources, MODULES, &infracle_core::Disk)
}

#[derive(Default)]
struct Idents(Vec<(Span, String)>);

impl Idents {
    fn value(&mut self, v: &Value) {
        match &v.kind {
            ValueKind::Name(n) => self.0.push((v.span, n.clone())),
            ValueKind::List(vs) => vs.iter().for_each(|v| self.value(v)),
            ValueKind::Call(p) => {
                for c in std::iter::once(&p.call).chain(&p.chain) {
                    c.args.iter().for_each(|a| self.arg(a));
                }
            }
            ValueKind::Object(fields) => {
                for (key, v) in fields {
                    // `default` is the route table's fallback, not a network.
                    if key.name != "default" {
                        self.0.push((key.span, key.name.clone()));
                    }
                    self.value(v);
                }
            }
            _ => {}
        }
    }

    fn arg(&mut self, a: &Arg) {
        match a {
            Arg::Ident(i) => self.0.push((i.span, i.name.clone())),
            Arg::Expr(e) => self.expr(e),
            _ => {}
        }
    }

    fn expr(&mut self, e: &Expr) {
        match &e.kind {
            ExprKind::Up(i) | ExprKind::Down(i) => self.0.push((i.span, i.name.clone())),
            ExprKind::Not(e) => self.expr(e),
            ExprKind::And(a, b) | ExprKind::Or(a, b) => {
                self.expr(a);
                self.expr(b);
            }
        }
    }
}

fn reference_positions(file: &infracle_syntax::File) -> Vec<(Span, String)> {
    let mut ids = Idents::default();
    for import in &file.imports {
        ids.0
            .extend(import.names.iter().map(|n| (n.span, n.name.clone())));
    }
    for item in &file.items {
        match item {
            Item::Interface(i) => {
                ids.0.push((i.extends.span, i.extends.name.clone()));
                for f in &i.fields {
                    match f {
                        Field::Default(_, v) => ids.value(v),
                        Field::Constraint(_, TypeExpr::Named(n)) => {
                            ids.0.push((n.span, n.name.clone()))
                        }
                        Field::Constraint(..) => {}
                    }
                }
            }
            Item::Const(c) => {
                ids.0.push((c.ty.span, c.ty.name.clone()));
                for (_, v) in &c.fields {
                    ids.value(v);
                }
            }
            Item::Predicate(p) => {
                for c in std::iter::once(&p.call).chain(&p.chain) {
                    c.args.iter().for_each(|a| ids.arg(a));
                }
            }
            // The name after `delete` stands for the base's declaration. The call after one is
            // only matched by its text, and refers to nothing.
            Item::Delete(d) => {
                if let infracle_syntax::DeleteTarget::Name(id) = &d.target {
                    ids.0.push((id.span, id.name.clone()));
                }
            }
            // The name after `override` stands for the base's declaration.
            Item::Patch(p) => {
                ids.0.push((p.id.span, p.id.name.clone()));
                for (_, v) in &p.fields {
                    ids.value(v);
                }
            }
        }
    }
    ids.0
}

#[test]
fn every_identifier_in_a_reference_position_has_a_ref_or_a_diagnostic() {
    let mut checked = 0;
    for files in sample_models() {
        let (model, diags) = load(&files);
        for (id, path) in model.sources.files() {
            // A base file holds declarations a variant replaced, which have no references.
            // The base is checked as a model of its own.
            if model.base_files.contains(&id) {
                continue;
            }
            let (file, _) = infracle_syntax::parse(id, model.sources.text(id));
            for (span, name) in reference_positions(&file) {
                let has_ref = model.refs.iter().any(|r| r.at == span);
                let has_diag = diags.iter().any(|d| {
                    d.span.file == span.file && d.span.start <= span.start && span.end <= d.span.end
                });
                assert!(
                    has_ref || has_diag,
                    "`{name}` at {} has neither a Ref nor a diagnostic",
                    model.sources.location(span)
                );
                checked += 1;
            }
            let _ = path;
        }
    }
    assert!(checked > 500, "only {checked} identifiers were looked at");
}

#[test]
fn a_declaration_stands_for_itself_and_a_use_points_at_it() {
    let (model, diags) =
        load(
            &[Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/checkout/checkout.infra")],
        );
    assert!(!infracle_core::diag::has_errors(&diags));
    let used = model.refs.iter().any(|use_| match use_.to {
        RefTarget::Decl(d) if d != use_.at => model
            .refs
            .iter()
            .any(|r| r.at == d && r.to == RefTarget::Decl(d)),
        _ => false,
    });
    assert!(used, "a use points at a declaration that stands for itself");
}
