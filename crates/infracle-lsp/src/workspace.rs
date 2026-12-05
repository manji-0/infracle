//! The open documents, the models they belong to, and the diagnostics of those models.
//!
//! The server reads the result of resolving and holds no checking rule: the diagnostics are the
//! ones `infracle check` prints, composed by [`infracle_core::check::diagnose`].

use crate::paths::path_to_uri;
use crate::position::{Encoding, LineIndex};
use infracle_core::diag::Severity;
use infracle_core::presets::{is_module_path, MODULES};
use infracle_core::resolve::{is_library, normalize_path};
use infracle_core::{check::diagnose, load_reading, Diagnostic, Model};
use infracle_syntax::FileId;
use lsp_types::{DiagnosticSeverity, NumberOrString, PublishDiagnosticsParams, Uri};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::str::FromStr;
use walkdir::WalkDir;

/// The file whose presence marks a directory as one model (docs/cli-reference.md).
pub const MODEL_MARKER: &str = "MODEL";

/// What one resolution reads.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    /// A library, or a file with no `MODEL` above it: the file alone.
    File(String),
    /// The `.infra` files under a directory that holds a `MODEL` file.
    Dir(String),
}

pub struct Resolved {
    pub model: Model,
    /// What `infracle check` prints for the model.
    pub diagnostics: Vec<Diagnostic>,
}

pub struct Workspace {
    encoding: Encoding,
    /// The open documents' text, by absolute path.
    docs: BTreeMap<String, String>,
    /// Each open document's scope, as of the last resolution.
    homes: HashMap<String, Scope>,
    /// The models that have an open document, as of the last resolution.
    resolved: BTreeMap<Scope, Resolved>,
    /// Files the last publication gave a non-empty list.
    published: BTreeSet<String>,
}

impl Workspace {
    pub fn new(encoding: Encoding) -> Self {
        Workspace {
            encoding,
            docs: BTreeMap::new(),
            homes: HashMap::new(),
            resolved: BTreeMap::new(),
            published: BTreeSet::new(),
        }
    }

    pub fn encoding(&self) -> Encoding {
        self.encoding
    }

    pub fn set(&mut self, path: String, text: String) {
        self.docs.insert(path, text);
    }

    pub fn close(&mut self, path: &str) {
        self.docs.remove(path);
    }

    pub fn text(&self, path: &str) -> Option<&str> {
        self.docs.get(path).map(String::as_str)
    }

    /// The model an open document belongs to.
    pub fn model_of(&self, path: &str) -> Option<&Resolved> {
        self.resolved.get(self.homes.get(path)?)
    }

    /// Resolves every model that has an open document again, and returns the diagnostics to send:
    /// every open file, every file of those models that has one, and an empty list for each
    /// file that had diagnostics and has none now.
    pub fn refresh(&mut self) -> Vec<PublishDiagnosticsParams> {
        self.homes = self
            .docs
            .iter()
            .map(|(path, text)| (path.clone(), scope_of(path, text)))
            .collect();
        let scopes: BTreeSet<_> = self.homes.values().cloned().collect();
        self.resolved = scopes
            .into_iter()
            .map(|scope| {
                let resolved = self.resolve(&scope);
                (scope, resolved)
            })
            .collect();
        let mut files: BTreeMap<String, Vec<lsp_types::Diagnostic>> = BTreeMap::new();
        for (scope, resolved) in &self.resolved {
            for (id, path) in resolved.model.sources.files() {
                if is_module_path(path) {
                    continue;
                }
                // An open file belongs to the model its own location picks, which reports it.
                if self.homes.get(path).is_some_and(|home| home != scope) {
                    continue;
                }
                files
                    .entry(path.to_string())
                    .or_insert_with(|| lsp_diagnostics(resolved, id, self.encoding));
            }
        }
        let mut out = Vec::new();
        let now: BTreeSet<_> = files
            .iter()
            .filter(|(_, d)| !d.is_empty())
            .map(|(p, _)| p.clone())
            .collect();
        for (path, diagnostics) in files {
            if !diagnostics.is_empty() || self.docs.contains_key(&path) {
                out.push(publish(&path, diagnostics));
            }
        }
        for gone in self.published.difference(&now) {
            if !self.docs.contains_key(gone) {
                out.push(publish(gone, Vec::new()));
            }
        }
        self.published = now;
        out
    }

    fn resolve(&self, scope: &Scope) -> Resolved {
        let paths = match scope {
            Scope::File(path) => vec![path.clone()],
            Scope::Dir(dir) => self.dir_files(dir),
        };
        let sources: Vec<_> = paths
            .into_iter()
            .filter_map(|p| Some((p.clone(), self.read(&p)?)))
            .collect();
        let read = |path: &str| self.read(path);
        let (model, diags) = load_reading(sources, MODULES, &read);
        let diagnostics = diagnose(&model, diags);
        Resolved { model, diagnostics }
    }

    /// The open buffer if there is one, else the file.
    fn read(&self, path: &str) -> Option<String> {
        self.docs
            .get(path)
            .cloned()
            .or_else(|| fs::read_to_string(path).ok())
    }

    /// Every `.infra` file under `dir` on disk or open, in path order, as `infracle check`
    /// reads a directory.
    fn dir_files(&self, dir: &str) -> Vec<String> {
        let mut files: BTreeSet<String> = WalkDir::new(dir)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_type().is_file() && e.path().extension().is_some_and(|x| x == "infra")
            })
            .map(|e| normalize_path(&e.path().display().to_string()))
            .collect();
        let prefix = format!("{}/", dir.trim_end_matches('/'));
        files.extend(
            self.docs
                .keys()
                .filter(|p| p.starts_with(&prefix) && p.ends_with(".infra"))
                .cloned(),
        );
        files.into_iter().collect()
    }
}

/// The model a file belongs to: itself if it is a library, else the directory of the nearest
/// `MODEL` file above it, else itself.
pub fn scope_of(path: &str, text: &str) -> Scope {
    let (file, _) = infracle_syntax::parse(FileId(0), text);
    if is_library(&file) {
        return Scope::File(path.to_string());
    }
    for dir in Path::new(path).ancestors().skip(1) {
        if dir.join(MODEL_MARKER).is_file() {
            return Scope::Dir(dir.display().to_string());
        }
    }
    Scope::File(path.to_string())
}

fn publish(path: &str, diagnostics: Vec<lsp_types::Diagnostic>) -> PublishDiagnosticsParams {
    PublishDiagnosticsParams {
        uri: Uri::from_str(&path_to_uri(path)).expect("a file URI parses"),
        diagnostics,
        version: None,
    }
}

/// The diagnostics located in one file of a resolved model, errors first and then in source
/// order, as `infracle check` prints them.
fn lsp_diagnostics(
    resolved: &Resolved,
    file: FileId,
    encoding: Encoding,
) -> Vec<lsp_types::Diagnostic> {
    let text = resolved.model.sources.text(file);
    let index = LineIndex::new(text, encoding);
    let mut mine: Vec<&Diagnostic> = resolved
        .diagnostics
        .iter()
        .filter(|d| d.span.file == file)
        .collect();
    mine.sort_by_key(|d| (d.severity() != Severity::Error, d.span.start));
    mine.into_iter()
        .map(|d| lsp_types::Diagnostic {
            range: index.range(d.span.start as usize, d.span.end as usize),
            severity: Some(match d.severity() {
                Severity::Error => DiagnosticSeverity::ERROR,
                Severity::Warning => DiagnosticSeverity::WARNING,
            }),
            code: Some(NumberOrString::String(d.code.to_string())),
            source: Some("infracle".into()),
            message: d.message.clone(),
            ..Default::default()
        })
        .collect()
}
