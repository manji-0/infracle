//! The built-in modules that `import` loads, and the listing behind `infracle presets`.

use crate::types::{describe, show};
use infracle_syntax::{self as syntax, Field, FileId, Item, Value, ValueKind};

/// A built-in module: its name and its embedded source.
#[derive(Clone, Copy, Debug)]
pub struct Module {
    pub name: &'static str,
    pub source: &'static str,
}

/// Every built-in module. The sources live in `presets/<name>.infra` at the repository root.
pub const MODULES: &[Module] = &[
    Module {
        name: "aws",
        source: include_str!("../../../presets/aws.infra"),
    },
    Module {
        name: "gcp",
        source: include_str!("../../../presets/gcp.infra"),
    },
    Module {
        name: "cloudflare",
        source: include_str!("../../../presets/cloudflare.infra"),
    },
];

/// The path a built-in module's diagnostics show.
pub fn module_path(name: &str) -> String {
    format!("{BUILTIN_DIR}{name}.infra")
}

const BUILTIN_DIR: &str = "<builtin>/";

/// Whether a source path is a built-in module's, which has no file.
pub fn is_module_path(path: &str) -> bool {
    path.starts_with(BUILTIN_DIR)
}

/// One built-in interface, as `infracle presets` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preset {
    /// `module.Id`
    pub name: String,
    /// The type it extends, as written.
    pub extends: String,
    pub label: Option<String>,
    /// The defaults and constraints, as written: `type = "vm"`, `in: Zone`.
    pub fields: Vec<String>,
    pub source: Option<String>,
    pub as_of: Option<String>,
}

fn text(v: &Value) -> Option<String> {
    match &v.kind {
        ValueKind::Str(s) => Some(s.clone()),
        _ => None,
    }
}

/// The interfaces of `modules`, in module order and then source order. Reads the syntax only:
/// the module sources are checked by loading them.
pub fn list(modules: &[Module]) -> Vec<Preset> {
    let mut out = Vec::new();
    for m in modules {
        let (file, _) = syntax::parse(FileId(0), m.source);
        for item in &file.items {
            let Item::Interface(i) = item else { continue };
            if !i.exported {
                continue;
            }
            let mut preset = Preset {
                name: format!("{}.{}", m.name, i.id.name),
                extends: i.extends.name.clone(),
                label: None,
                fields: Vec::new(),
                source: None,
                as_of: None,
            };
            for field in &i.fields {
                match field {
                    Field::Default(n, v) if n.name == "label" => preset.label = text(v),
                    Field::Default(n, v) if n.name == "source" => preset.source = text(v),
                    Field::Default(n, v) if n.name == "asOf" => preset.as_of = text(v),
                    Field::Default(n, v) => preset.fields.push(format!("{} = {}", n.name, show(v))),
                    Field::Constraint(n, t) => {
                        preset.fields.push(format!("{}: {}", n.name, describe(t)));
                    }
                }
            }
            out.push(preset);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// The names a module exports, without the module.
    fn exported(m: &Module) -> BTreeSet<String> {
        list(std::slice::from_ref(m))
            .into_iter()
            .map(|p| p.name.split_once('.').expect("module.Id").1.to_string())
            .collect()
    }

    /// A model may import from every built-in module at once, with no alias syntax: so no two
    /// modules export a type of one name (docs/terraform.md, Type name clash).
    #[test]
    fn no_two_built_in_modules_export_a_type_of_one_name() {
        for (i, a) in MODULES.iter().enumerate() {
            let names = exported(a);
            assert!(!names.is_empty(), "{} exports nothing", a.name);
            for b in &MODULES[i + 1..] {
                let shared: Vec<String> = names.intersection(&exported(b)).cloned().collect();
                assert!(
                    shared.is_empty(),
                    "`{}` and `{}` both export {shared:?}",
                    a.name,
                    b.name
                );
            }
        }
    }
}
