//! The open documents, the models they belong to, and the diagnostics of those models.
//!
//! The server reads the result of resolving and holds no checking rule: the diagnostics are the
//! ones `infracle check` prints, composed by [`infracle_core::check::diagnose`].

use crate::paths::path_to_uri;
use crate::position::{Encoding, LineIndex};
use crate::verify::Verdicts;
use infracle_core::diag::Severity;
use infracle_core::presets::{is_module_path, MODULES};
use infracle_core::render::Judged;
use infracle_core::resolve::{is_library, normalize_path};
use infracle_core::{check::diagnose, load_reading, Code, Diagnostic, Files, Model};
use infracle_syntax::{FileId, Span};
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
/// another model. `infracle check <dir>` reads these. Symbolic links are followed; a link back
/// to a directory the walk is inside is not, and a file reached by two paths is read once,
/// by the first in path order. A `.infra` path the walk cannot follow, such as a link to no
/// file, is listed, so that the command reading it reports it.
pub fn model_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut files: Vec<_> = WalkDir::new(dir)
        .follow_links(true)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !e.path().join(MODEL_MARKER).is_file())
        .filter_map(|e| match e {
            Ok(e) => (e.file_type().is_file() && is_infra(e.path())).then(|| e.into_path()),
            // A member the walk cannot follow, such as a link to no file, is still a member:
            // it stays listed, so that reading it fails instead of the model losing it.
            Err(err) => err.path().filter(|p| is_infra(p)).map(Path::to_path_buf),
        })
        .collect();
    files.sort();
    let mut seen = BTreeSet::new();
    files.retain(|f| seen.insert(fs::canonicalize(f).unwrap_or_else(|_| f.clone())));
    files
}

fn is_infra(path: &Path) -> bool {
    path.extension().is_some_and(|x| x == "infra")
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
    /// The last `infracle.verify` of each scope, while its text is the scope's text.
    verdicts: BTreeMap<Scope, Verdicts>,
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
            verdicts: BTreeMap::new(),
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

    /// The scope of an open document and its latest resolution.
    pub fn resolution_of(&self, path: &str) -> Option<(Scope, Arc<Resolved>)> {
        let scope = self.homes.get(path)?;
        Some((scope.clone(), Arc::clone(self.resolved.get(scope)?)))
    }

    /// Whether `read` is what the scope reads now: same files, same text.
    pub fn is_current(&self, scope: &Scope, read: &Resolved) -> bool {
        self.resolved
            .get(scope)
            .is_some_and(|now| same_text(now, read))
    }

    /// Keeps the verdicts of a run until the scope's text changes. Send `refresh` to show them.
    pub fn set_verdicts(&mut self, scope: Scope, verdicts: Verdicts) {
        self.verdicts.insert(scope, verdicts);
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
            let walk = WalkDir::new(folder)
                .follow_links(true)
                .into_iter()
                .filter_entry(|e| {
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
                let path = self.spelling(&normalize_path(&entry.path().display().to_string()));
                if let Some(text) = self.read(&path, &Overlay::new()) {
                    scopes.insert(scope_of(&path, &text));
                }
            }
        }
        scopes
    }

    /// The scopes of the workspace's variants: a file with an `extends` line, that is a model of
    /// its own. Opened or not. Open ones are read from their buffer.
    pub fn variant_scopes(&self) -> BTreeSet<Scope> {
        self.workspace_scopes()
            .into_iter()
            .filter(|scope| match scope {
                Scope::File(path) => self.read(path, &Overlay::new()).is_some_and(|text| {
                    infracle_syntax::parse(FileId(0), &text).0.extends.is_some()
                }),
                Scope::Dir(_) => false,
            })
            .collect()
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
        let resolved = &self.resolved;
        self.verdicts.retain(|scope, v| {
            resolved
                .get(scope)
                .is_some_and(|now| same_text(now, &v.read))
        });
        let mut files: BTreeMap<String, Vec<lsp_types::Diagnostic>> = BTreeMap::new();
        let mut alone: BTreeMap<Scope, Arc<Resolved>> = BTreeMap::new();
        for (scope, resolved) in &self.resolved {
            let forwarded = self.forwarded(scope, resolved, &mut alone);
            for (id, path) in resolved.model.sources.files() {
                if is_module_path(path) {
                    continue;
                }
                // An open file belongs to the model its own location picks, which reports it.
                if self.homes.get(path).is_some_and(|home| home != scope) {
                    continue;
                }
                // A variant's model reads its base as a source. What is wrong there is shown on
                // the variant's `extends` line, never in the base's own buffer: the base is
                // its own model, which reports the file.
                if resolved.model.base_files.contains(&id) {
                    continue;
                }
                let mine: &[Forwarded] = match scope {
                    Scope::File(file) if file == path => &forwarded,
                    _ => &[],
                };
                files
                    .entry(path.to_string())
                    .or_insert_with(|| lsp_diagnostics(resolved, id, self.encoding, mine));
            }
        }
        for (scope, v) in &self.verdicts {
            for (path, diagnostic) in verdict_diagnostics(scope, v, self.encoding) {
                // As for the diagnostics: an open file shows its own scope's verdicts only.
                if self.homes.get(&path).is_some_and(|home| home != scope) {
                    continue;
                }
                files.entry(path).or_default().push(diagnostic);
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

    /// What a variant's model reports in the files of its base that the base's own model does
    /// not: the changes the variant's clauses cause (docs/variants.md). When no open document
    /// belongs to the base's own model, nobody publishes that model, so the base's errors are
    /// forwarded too: an error stops the variant's model, and must show somewhere. Each is shown
    /// on the variant's `extends` string. Empty for a model with no base.
    fn forwarded(
        &self,
        scope: &Scope,
        resolved: &Resolved,
        alone: &mut BTreeMap<Scope, Arc<Resolved>>,
    ) -> Vec<Forwarded> {
        let (Scope::File(path), model) = (scope, &resolved.model) else {
            return Vec::new();
        };
        let Some(file) = model.sources.file_id(path) else {
            return Vec::new();
        };
        let Some(extends) = infracle_syntax::parse(file, model.sources.text(file))
            .0
            .extends
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for &base in &model.base_files {
            let base_path = model.sources.path(base);
            let own_scope = scope_of(base_path, model.sources.text(base));
            let shown = self.resolved.contains_key(&own_scope);
            let own = match self.resolved.get(&own_scope) {
                Some(open) => Arc::clone(open),
                None => Arc::clone(
                    alone
                        .entry(own_scope.clone())
                        .or_insert_with(|| Arc::new(self.resolve(&own_scope, &Overlay::new()))),
                ),
            };
            let own_file = own.model.sources.file_id(base_path);
            let known: BTreeSet<_> = own
                .diagnostics
                .iter()
                .filter(|d| Some(d.span.file) == own_file)
                .map(|d| (d.code.to_string(), d.span.start, d.span.end, &d.message))
                .collect();
            for d in resolved.diagnostics.iter().filter(|d| d.span.file == base) {
                let key = (d.code.to_string(), d.span.start, d.span.end, &d.message);
                let unseen_error = !shown && d.severity() == Severity::Error;
                if known.contains(&key) && !unseen_error {
                    continue;
                }
                out.push(Forwarded {
                    at: extends.span,
                    severity: d.severity(),
                    code: key.0,
                    message: format!("in {}: {}", model.sources.location(d.span), d.message),
                });
            }
        }
        out
    }

    /// Resolves a scope as the buffers and the disk hold it, with `overlay` over both.
    pub fn resolve(&self, scope: &Scope, overlay: &Overlay) -> Resolved {
        let paths = match scope {
            Scope::File(path) => vec![path.clone()],
            Scope::Dir(dir) => self.dir_files(dir),
        };
        // A member of a model directory that cannot be read (a dangling link) is loaded empty
        // and reported, as the CLI refuses it, so the model is never checked without it.
        let member = matches!(scope, Scope::Dir(_));
        let mut sources = Vec::new();
        let mut unreadable = Vec::new();
        for p in paths {
            match self.read(&p, overlay) {
                Some(text) => sources.push((p, text)),
                None if member => {
                    unreadable.push(p.clone());
                    sources.push((p, String::new()));
                }
                None => {}
            }
        }
        let (mut model, mut diags) = load_reading(sources, MODULES, &Reading { ws: self, overlay });
        for path in unreadable {
            if let Some(file) = model.sources.file_id(&path) {
                diags.push(Diagnostic::new(
                    Code::UnknownModule,
                    Span {
                        file,
                        start: 0,
                        end: 0,
                    },
                    format!("cannot read `{path}`: the member is left out of the model"),
                ));
            }
        }
        // The model names a file by the first path that reached it, which may be another path
        // of a file this server knows by its own spelling.
        let paths: Vec<_> = model
            .sources
            .files()
            .filter(|(_, path)| !is_module_path(path))
            .map(|(id, path)| (id, self.spelling(path)))
            .collect();
        for (id, path) in paths {
            model.sources.set_path(id, path);
        }
        let diagnostics = diagnose(&model, diags);
        Resolved { model, diagnostics }
    }

    /// The overlay if it has the file, else the open buffer, else the file.
    pub fn read(&self, path: &str, overlay: &Overlay) -> Option<String> {
        let key = self.spelling(path);
        overlay
            .get(&key)
            .or_else(|| self.docs.get(&key))
            .cloned()
            .or_else(|| fs::read_to_string(path).ok())
    }

    /// The one path this server uses for the file at `path`, whatever symbolic links the path
    /// goes through: the path of the open document of the file, else the path under the
    /// workspace folder that holds the file, else the path with every link followed. A path with
    /// no file is itself.
    pub fn spelling(&self, path: &str) -> String {
        if self.docs.contains_key(path) {
            return path.to_string();
        }
        let Ok(real) = fs::canonicalize(path) else {
            return path.to_string();
        };
        let same = |other: &str| fs::canonicalize(other).is_ok_and(|r| r == real);
        if let Some(open) = self.docs.keys().find(|doc| same(doc)) {
            return open.clone();
        }
        for folder in &self.folders {
            let Ok(root) = fs::canonicalize(folder) else {
                continue;
            };
            if let Ok(rest) = real.strip_prefix(&root) {
                return normalize_path(&Path::new(folder).join(rest).display().to_string());
            }
        }
        real.display().to_string()
    }

    /// Every `.infra` file under `dir` on disk or open, in path order, as `infracle check`
    /// reads a directory.
    fn dir_files(&self, dir: &str) -> Vec<String> {
        let mut files: BTreeSet<String> = model_files(Path::new(dir))
            .iter()
            .map(|p| self.spelling(&normalize_path(&p.display().to_string())))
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

/// The files a resolution reads: the overlay and the buffers over the disk, and the disk's
/// links followed to tell which paths are one file.
struct Reading<'a> {
    ws: &'a Workspace,
    overlay: &'a Overlay,
}

impl Files for Reading<'_> {
    fn read(&self, path: &str) -> Option<String> {
        self.ws.read(path, self.overlay)
    }

    fn real(&self, path: &str) -> String {
        infracle_core::Disk.real(path)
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

/// Whether two resolutions read the same files with the same text.
fn same_text(a: &Resolved, b: &Resolved) -> bool {
    let files = |r: &Resolved| -> Vec<(String, String)> {
        r.model
            .sources
            .files()
            .map(|(id, path)| (path.to_string(), r.model.sources.text(id).to_string()))
            .collect()
    };
    files(a) == files(b)
}

/// The verdicts of a run as diagnostics, by file: an unmet one a warning, one not decided
/// information, a met one nothing; and the warnings about the basis that `verify` adds. What is
/// in the base of a variant is shown on the variant's `extends` string, as the variant's
/// diagnostics there are.
fn verdict_diagnostics(
    scope: &Scope,
    v: &Verdicts,
    encoding: Encoding,
) -> Vec<(String, lsp_types::Diagnostic)> {
    let model = &v.read.model;
    let extends = match scope {
        Scope::File(path) => model.sources.file_id(path).and_then(|file| {
            infracle_syntax::parse(file, model.sources.text(file))
                .0
                .extends
                .map(|e| (path.clone(), e.span))
        }),
        Scope::Dir(_) => None,
    };
    let warnings = v.warnings.iter().map(|w| {
        (
            w.span,
            DiagnosticSeverity::WARNING,
            Some(w.code.to_string()),
            w.message.as_str(),
        )
    });
    let verdicts = v.findings.iter().filter_map(|f| {
        let severity = match f.judged {
            Judged::Met => return None,
            Judged::Unmet => DiagnosticSeverity::WARNING,
            Judged::NotDecided => DiagnosticSeverity::INFORMATION,
        };
        Some((f.span, severity, None, f.text.as_str()))
    });
    let mut out = Vec::new();
    for (at, severity, code, text) in warnings.chain(verdicts) {
        let (path, span, message) = match &extends {
            Some((variant, on)) if model.base_files.contains(&at.file) => (
                variant.clone(),
                *on,
                format!("in {}: {text}", model.sources.location(at)),
            ),
            _ => (
                model.sources.path(at.file).to_string(),
                at,
                text.to_string(),
            ),
        };
        if is_module_path(&path) {
            continue;
        }
        let index = LineIndex::new(model.sources.text(span.file), encoding);
        out.push((
            path,
            lsp_types::Diagnostic {
                range: index.range(span.start as usize, span.end as usize),
                severity: Some(severity),
                code: code.map(NumberOrString::String),
                source: Some("infracle verify".into()),
                message,
                ..Default::default()
            },
        ));
    }
    out
}

/// A diagnostic of a base file, shown on the `extends` string of the variant that reads it.
struct Forwarded {
    at: infracle_syntax::Span,
    severity: Severity,
    code: String,
    message: String,
}

fn publish(path: &str, diagnostics: Vec<lsp_types::Diagnostic>) -> PublishDiagnosticsParams {
    PublishDiagnosticsParams {
        uri: Uri::from_str(&path_to_uri(path)).expect("a file URI parses"),
        diagnostics,
        version: None,
    }
}

/// The diagnostics located in one file of a resolved model, with the ones forwarded to it,
/// errors first and then in source order, as `infracle check` prints them.
fn lsp_diagnostics(
    resolved: &Resolved,
    file: FileId,
    encoding: Encoding,
    forwarded: &[Forwarded],
) -> Vec<lsp_types::Diagnostic> {
    let text = resolved.model.sources.text(file);
    let index = LineIndex::new(text, encoding);
    let mut all: Vec<_> = resolved
        .diagnostics
        .iter()
        .filter(|d| d.span.file == file)
        .map(|d| (d.severity(), d.span, d.code.to_string(), d.message.as_str()))
        .chain(
            forwarded
                .iter()
                .map(|f| (f.severity, f.at, f.code.clone(), f.message.as_str())),
        )
        .collect();
    all.sort_by_key(|(severity, span, ..)| (*severity != Severity::Error, span.start));
    all.into_iter()
        .map(|(severity, span, code, message)| lsp_types::Diagnostic {
            range: index.range(span.start as usize, span.end as usize),
            severity: Some(match severity {
                Severity::Error => DiagnosticSeverity::ERROR,
                Severity::Warning => DiagnosticSeverity::WARNING,
            }),
            code: Some(NumberOrString::String(code)),
            source: Some("infracle".into()),
            message: message.to_string(),
            ..Default::default()
        })
        .collect()
}
