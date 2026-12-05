//! The open documents, the models they belong to, and the diagnostics of those models.
//!
//! The server reads the result of resolving and holds no checking rule: the diagnostics are the
//! ones `infracle check` prints, composed by [`infracle_core::check::diagnose`].

use crate::paths::path_to_uri;
use crate::position::{Encoding, LineIndex};
use infracle_core::diag::Severity;
use infracle_core::presets::{is_module_path, MODULES};
use infracle_core::resolve::{is_library, normalize_path};
use infracle_core::{check::diagnose, load_reading, Code, Diagnostic, Model};
use infracle_syntax::FileId;
use lsp_types::{DiagnosticSeverity, NumberOrString, PublishDiagnosticsParams, Uri};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use walkdir::WalkDir;

/// The file whose presence marks a directory as one model (docs/cli-reference.md).
pub const MODEL_MARKER: &str = "MODEL";

/// The `.infra` files on disk of the model a `MODEL` directory holds, in path order: every one
/// under it, except under a directory below it that holds a `MODEL` of its own, which is
/// another model. `infracle check <dir>` reads these.
pub fn model_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut files: Vec<_> = WalkDir::new(dir)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !e.path().join(MODEL_MARKER).is_file())
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file() && e.path().extension().is_some_and(|x| x == "infra"))
        .map(|e| e.into_path())
        .collect();
    files.sort();
    files
}

/// The directory of the nearest `MODEL` file above a file, if any.
fn model_dir(path: &str) -> Option<&Path> {
    Path::new(path)
        .ancestors()
        .skip(1)
        .find(|dir| dir.join(MODEL_MARKER).is_file())
}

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

impl Resolved {
    /// Whether any file of the model failed to parse. A model resolved from broken text lacks
    /// the declarations that did not parse.
    pub fn has_syntax_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| matches!(d.code, Code::Syntax | Code::OldForm))
    }

    /// How many diagnostics there are of each code.
    pub fn counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for d in &self.diagnostics {
            *counts.entry(d.code.to_string()).or_insert(0) += 1;
        }
        counts
    }
}

/// Text that stands in for the files of a resolution: what a rename would write.
pub type Overlay = HashMap<String, String>;

pub struct Workspace {
    encoding: Encoding,
    /// The open documents' text, by absolute path.
    docs: BTreeMap<String, String>,
    /// Each open document's scope, as of the last resolution.
    homes: HashMap<String, Scope>,
    /// The models that have an open document, as of the last resolution.
    resolved: BTreeMap<Scope, Arc<Resolved>>,
    /// The last resolution of each scope whose files parsed, which completion reads: the text
    /// being typed is broken and resolves to less than it means.
    good: BTreeMap<Scope, Arc<Resolved>>,
    /// The workspace folders the client opened, as absolute paths.
    folders: Vec<String>,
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
            good: BTreeMap::new(),
            folders: Vec::new(),
            published: BTreeSet::new(),
        }
    }

    pub fn encoding(&self) -> Encoding {
        self.encoding
    }

    pub fn set_folders(&mut self, folders: Vec<String>) {
        self.folders = folders;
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
        self.resolved.get(self.homes.get(path)?).map(Arc::as_ref)
    }

    /// The scope an open document belongs to.
    pub fn scope_of_open(&self, path: &str) -> Option<&Scope> {
        self.homes.get(path)
    }

    /// The last resolution of an open document's model in which every file parsed, or the
    /// latest one if none did.
    pub fn good_model_of(&self, path: &str) -> Option<&Resolved> {
        let scope = self.homes.get(path)?;
        self.good
            .get(scope)
            .or(self.resolved.get(scope))
            .map(Arc::as_ref)
    }

    /// The scopes a rename or a search of references must read: the open documents', and every
    /// model under the workspace folders (a directory with a `MODEL` file, and each other
    /// `.infra` file).
    pub fn workspace_scopes(&self) -> BTreeSet<Scope> {
        let mut scopes: BTreeSet<Scope> = self.homes.values().cloned().collect();
        for folder in &self.folders {
            let walk = WalkDir::new(folder).into_iter().filter_entry(|e| {
                let name = e.file_name().to_string_lossy();
                e.depth() == 0
                    || !(name.starts_with('.') || name == "target" || name == "node_modules")
            });
            for entry in walk.filter_map(Result::ok) {
                if !entry.file_type().is_file()
                    || entry.path().extension().is_none_or(|x| x != "infra")
                {
                    continue;
                }
                let path = normalize_path(&entry.path().display().to_string());
                if let Some(text) = self.read(&path, &Overlay::new()) {
                    scopes.insert(scope_of(&path, &text));
                }
            }
        }
        scopes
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
                let resolved = Arc::new(self.resolve(&scope, &Overlay::new()));
                (scope, resolved)
            })
            .collect();
        for (scope, resolved) in &self.resolved {
            if !resolved.has_syntax_errors() || !self.good.contains_key(scope) {
                self.good.insert(scope.clone(), Arc::clone(resolved));
            }
        }
        let open: BTreeSet<_> = self.resolved.keys().cloned().collect();
        self.good.retain(|scope, _| open.contains(scope));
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
                // A variant's model reads its base as a source. What is wrong there is not
                // shown in the base's own buffer: the base is its own model (docs/variants.md,
                // stage B2 puts it on the `extends` line).
                if resolved.model.base_files.contains(&id) {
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

    /// Resolves a scope as the buffers and the disk hold it, with `overlay` over both.
    pub fn resolve(&self, scope: &Scope, overlay: &Overlay) -> Resolved {
        let paths = match scope {
            Scope::File(path) => vec![path.clone()],
            Scope::Dir(dir) => self.dir_files(dir),
        };
        let sources: Vec<_> = paths
            .into_iter()
            .filter_map(|p| Some((p.clone(), self.read(&p, overlay)?)))
            .collect();
        let read = |path: &str| self.read(path, overlay);
        let (model, diags) = load_reading(sources, MODULES, &read);
        let diagnostics = diagnose(&model, diags);
        Resolved { model, diagnostics }
    }

    /// The overlay if it has the file, else the open buffer, else the file.
    pub fn read(&self, path: &str, overlay: &Overlay) -> Option<String> {
        overlay
            .get(path)
            .or_else(|| self.docs.get(path))
            .cloned()
            .or_else(|| fs::read_to_string(path).ok())
    }

    /// Every `.infra` file under `dir` on disk or open, in path order, as `infracle check`
    /// reads a directory.
    fn dir_files(&self, dir: &str) -> Vec<String> {
        let mut files: BTreeSet<String> = model_files(Path::new(dir))
            .iter()
            .map(|p| normalize_path(&p.display().to_string()))
            .collect();
        files.extend(
            self.docs
                .keys()
                .filter(|p| p.ends_with(".infra") && model_dir(p) == Some(Path::new(dir)))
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
    match model_dir(path) {
        Some(dir) => Scope::Dir(dir.display().to_string()),
        None => Scope::File(path.to_string()),
    }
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
