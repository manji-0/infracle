//! The built-in modules that `import` loads, and the listing behind `infracle presets`.

use infracle_syntax::{self as syntax, FileId, Item, Value};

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
];

/// The path a built-in module's diagnostics show.
pub fn module_path(name: &str) -> String {
    format!("<builtin>/{name}.infra")
}

/// One built-in profile, as `infracle presets` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preset {
    /// `module.Id`
    pub name: String,
    /// The `of` value as written.
    pub of: String,
    pub label: String,
    /// The clauses other than `of`, `source` and `as_of`, as `(name, value as written)`.
    pub clauses: Vec<(String, String)>,
    pub source: Option<String>,
    pub as_of: Option<String>,
}

fn show(v: &Value) -> String {
    match v {
        Value::Str(s) => format!("\"{s}\""),
        Value::Num(s) | Value::Dur(s) | Value::Ident(s) | Value::Path(s) => s.clone(),
        Value::List(items) => items
            .iter()
            .map(|i| match &i.word {
                Some(w) => format!("{} {}", i.name.name, w.name),
                None => i.name.name.clone(),
            })
            .collect::<Vec<_>>()
            .join(", "),
    }
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::Str(s) => Some(s.clone()),
        _ => None,
    }
}

/// The profiles of `modules`, in module order and then source order. Reads the syntax only:
/// the module sources are checked by loading them.
pub fn list(modules: &[Module]) -> Vec<Preset> {
    let mut out = Vec::new();
    for m in modules {
        let (file, _) = syntax::parse(FileId(0), m.source);
        for item in &file.items {
            let Item::Decl(d) = item else { continue };
            if d.kind.name != "profile" {
                continue;
            }
            let mut preset = Preset {
                name: format!("{}.{}", m.name, d.id.name),
                of: String::new(),
                label: d.label.clone(),
                clauses: Vec::new(),
                source: None,
                as_of: None,
            };
            for c in &d.clauses {
                match c.name.name.as_str() {
                    "of" => preset.of = show(&c.value),
                    "source" => preset.source = text(&c.value),
                    "as_of" => preset.as_of = text(&c.value),
                    other => preset.clauses.push((other.to_string(), show(&c.value))),
                }
            }
            out.push(preset);
        }
    }
    out
}
