//! The JSON-RPC loop: capabilities, document and file notifications, and the requests.

use crate::complete;
use crate::features;
use crate::paths::uri_to_path;
use crate::position::Encoding;
use crate::rename;
use crate::verify::{self, Verdicts};
use crate::workspace::{Resolved, Scope, Workspace};
use infracle_core::stop::Stop;
use infracle_core::Basis;
use lsp_server::{Connection, Message, Notification, Request, RequestId, Response};
use lsp_types::notification::Cancel;
use lsp_types::notification::DidChangeWatchedFiles;
use lsp_types::notification::{
    DidChangeTextDocument, DidCloseTextDocument, DidOpenTextDocument, Notification as _,
    PublishDiagnostics,
};
use lsp_types::request::ExecuteCommand;
use lsp_types::request::{
    Completion, DocumentSymbolRequest, GotoDefinition, HoverRequest, PrepareRenameRequest,
    References, RegisterCapability, Rename, Request as _,
};
use lsp_types::{
    CompletionOptions, CompletionResponse, DidChangeWatchedFilesRegistrationOptions,
    DocumentSymbolResponse, FileSystemWatcher, GlobPattern, GotoDefinitionResponse,
    HoverProviderCapability, InitializeParams, OneOf, PrepareRenameResponse, Registration,
    RegistrationParams, RenameOptions, ServerCapabilities, TextDocumentSyncCapability,
    TextDocumentSyncKind, Uri,
};
use lsp_types::{ExecuteCommandOptions, NumberOrString};
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

type Error = Box<dyn std::error::Error + Sync + Send>;

/// Runs the server on the standard input and output until the client exits.
pub fn run_stdio() -> Result<(), Error> {
    let (connection, io) = crate::transport::stdio();
    serve(connection)?;
    io.join()?;
    Ok(())
}

/// Runs the server on a connection until the client shuts it down.
pub fn serve(connection: Connection) -> Result<(), Error> {
    let (id, params) = connection.initialize_start()?;
    let params: InitializeParams = serde_json::from_value(params)?;
    let offered = params
        .capabilities
        .general
        .and_then(|g| g.position_encodings)
        .unwrap_or_default();
    let encoding = Encoding::choose(&offered);
    let timeout = params
        .initialization_options
        .as_ref()
        .and_then(|o| o.get("verifyTimeoutSeconds"))
        .and_then(serde_json::Value::as_f64)
        .filter(|s| s.is_finite() && *s > 0.0)
        .unwrap_or(verify::DEFAULT_TIMEOUT_SECONDS);
    // Past what a `Duration` holds there is no deadline at all (audit X3).
    let timeout = Duration::try_from_secs_f64(timeout).unwrap_or(Duration::MAX);
    let watches = params
        .capabilities
        .workspace
        .and_then(|w| w.did_change_watched_files)
        .and_then(|w| w.dynamic_registration)
        .unwrap_or(false);
    #[allow(deprecated)]
    let folders: Vec<String> = match params.workspace_folders {
        Some(folders) => folders
            .iter()
            .filter_map(|f| uri_to_path(f.uri.as_str()))
            .collect(),
        None => params
            .root_uri
            .and_then(|u| uri_to_path(u.as_str()))
            .into_iter()
            .collect(),
    };
    let capabilities = ServerCapabilities {
        position_encoding: Some(encoding.kind()),
        text_document_sync: Some(TextDocumentSyncCapability::Kind(TextDocumentSyncKind::FULL)),
        definition_provider: Some(OneOf::Left(true)),
        references_provider: Some(OneOf::Left(true)),
        hover_provider: Some(HoverProviderCapability::Simple(true)),
        document_symbol_provider: Some(OneOf::Left(true)),
        completion_provider: Some(CompletionOptions {
            trigger_characters: Some(
                [":", ",", "[", "(", "{", "/", " "]
                    .map(String::from)
                    .to_vec(),
            ),
            ..Default::default()
        }),
        rename_provider: Some(OneOf::Right(RenameOptions {
            prepare_provider: Some(true),
            work_done_progress_options: Default::default(),
        })),
        execute_command_provider: Some(ExecuteCommandOptions {
            commands: vec![verify::COMMAND.into()],
            work_done_progress_options: Default::default(),
        }),
        ..Default::default()
    };
    connection.initialize_finish(
        id,
        serde_json::json!({
            "capabilities": capabilities,
            "serverInfo": { "name": "infracle" },
        }),
    )?;
    // `initialize_finish` has read the client's `initialized`: the client may be asked now.
    if watches {
        connection
            .sender
            .send(Message::Request(watch_registration()))?;
    }
    let mut ws = Workspace::new(encoding);
    ws.set_folders(folders);
    let mut jobs = Jobs::new(timeout);
    loop {
        let message = crossbeam_channel::select! {
            recv(connection.receiver) -> message => match message {
                Ok(message) => message,
                Err(_) => break,
            },
            recv(jobs.done_rx) -> done => {
                let done = done.expect("the server holds a sender");
                if let Some(response) = jobs.finish(&mut ws, done) {
                    connection.sender.send(Message::Response(response))?;
                    publish(&connection, &mut ws)?;
                }
                continue;
            }
        };
        match message {
            Message::Request(request) => {
                if connection.handle_shutdown(&request)? {
                    jobs.stop_all();
                    return Ok(());
                }
                if request.method == ExecuteCommand::METHOD {
                    if let Some(response) = jobs.start(&ws, request) {
                        connection.sender.send(Message::Response(response))?;
                    }
                    continue;
                }
                let response = respond(&ws, request);
                connection.sender.send(Message::Response(response))?;
            }
            Message::Notification(note) => {
                if note.method == Cancel::METHOD {
                    if let Some(p) = self::params::<lsp_types::CancelParams>(note.params) {
                        jobs.cancel(&match p.id {
                            NumberOrString::Number(n) => RequestId::from(n),
                            NumberOrString::String(s) => RequestId::from(s),
                        });
                    }
                    continue;
                }
                if notify(&mut ws, note) {
                    publish(&connection, &mut ws)?;
                    // A run whose model changed reads text that is gone: its verdicts would be
                    // dropped on arrival, so it stops now.
                    jobs.stop_stale(&ws);
                }
            }
            Message::Response(_) => {}
        }
    }
    jobs.stop_all();
    Ok(())
}

/// Resolves the open models again and sends their diagnostics, verdicts included.
fn publish(connection: &Connection, ws: &mut Workspace) -> Result<(), Error> {
    for params in ws.refresh() {
        connection
            .sender
            .send(Message::Notification(Notification::new(
                PublishDiagnostics::METHOD.into(),
                params,
            )))?;
    }
    Ok(())
}

/// A run of `infracle.verify` on its thread.
struct Running {
    id: RequestId,
    flag: Arc<AtomicBool>,
    read: Arc<Resolved>,
}

/// What a run's thread sends back.
struct Done {
    id: RequestId,
    scope: Scope,
    flag: Arc<AtomicBool>,
    read: Arc<Resolved>,
    result: Result<verify::Ran, String>,
}

/// The runs of `infracle.verify`: at most one per scope. A run stops at the deadline, on
/// `$/cancelRequest`, when its model's text changes, and when a new run of the scope starts.
struct Jobs {
    timeout: Duration,
    running: BTreeMap<Scope, Running>,
    done_tx: crossbeam_channel::Sender<Done>,
    done_rx: crossbeam_channel::Receiver<Done>,
}

impl Jobs {
    fn new(timeout: Duration) -> Self {
        let (done_tx, done_rx) = crossbeam_channel::unbounded();
        Jobs {
            timeout,
            running: BTreeMap::new(),
            done_tx,
            done_rx,
        }
    }

    /// Starts a run, or answers at once when the command cannot run.
    fn start(&mut self, ws: &Workspace, request: Request) -> Option<Response> {
        let Request { id, params, .. } = request;
        let Some(p) = self::params::<lsp_types::ExecuteCommandParams>(params) else {
            return Some(refused(
                id,
                "the parameters of the command are not understood".into(),
            ));
        };
        if p.command != verify::COMMAND {
            return Some(unsupported(id, &p.command));
        }
        let Some(path) = p
            .arguments
            .first()
            .and_then(serde_json::Value::as_str)
            .and_then(uri_to_path)
        else {
            return Some(refused(
                id,
                format!("{} takes the URI of a document", verify::COMMAND),
            ));
        };
        let basis = match p.arguments.get(1).and_then(|o| o.get("basis")) {
            None => Basis::Estimate,
            Some(b) if b == "estimate" => Basis::Estimate,
            Some(b) if b == "sla" => Basis::Sla,
            Some(b) => return Some(refused(id, format!("no basis {b}: estimate or sla"))),
        };
        let Some((scope, read)) = ws.resolution_of(&path) else {
            return Some(refused(id, format!("{path} is not open")));
        };
        if let Some(old) = self.running.get(&scope) {
            old.flag.store(true, Ordering::Relaxed);
        }
        let flag = Arc::new(AtomicBool::new(false));
        // A deadline past what an `Instant` holds is none (audit X3).
        let stop = Stop::new(Instant::now().checked_add(self.timeout), Arc::clone(&flag));
        let done = Done {
            id: id.clone(),
            scope: scope.clone(),
            flag: Arc::clone(&flag),
            read: Arc::clone(&read),
            result: Err(String::new()),
        };
        let tx = self.done_tx.clone();
        // A deep chain of dependencies needs a deep stack (audit X1).
        let spawned = std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn(move || {
                let result = verify::run(&done.read, basis, stop);
                // The server may have exited: nothing waits for the answer then.
                let _ = tx.send(Done { result, ..done });
            });
        if let Err(e) = spawned {
            return Some(refused(id, format!("cannot start the analysis: {e}")));
        }
        self.running.insert(scope, Running { id, flag, read });
        None
    }

    /// The answer to a finished run. Its verdicts are kept when nothing stopped it but the
    /// deadline and its model's text is still the scope's.
    fn finish(&mut self, ws: &mut Workspace, done: Done) -> Option<Response> {
        if self
            .running
            .get(&done.scope)
            .is_some_and(|r| r.id == done.id)
        {
            self.running.remove(&done.scope);
        }
        if done.flag.load(Ordering::Relaxed) || !ws.is_current(&done.scope, &done.read) {
            return Some(Response::new_err(
                done.id,
                lsp_server::ErrorCode::RequestCanceled as i32,
                "cancelled: a newer run or an edit of the model replaced it".into(),
            ));
        }
        match done.result {
            Err(message) => Some(refused(done.id, message)),
            Ok(ran) => {
                let verdicts = Verdicts {
                    read: done.read,
                    findings: ran.findings,
                    warnings: ran.warnings,
                };
                let counts = verdicts.counts();
                ws.set_verdicts(done.scope, verdicts);
                Some(Response::new_ok(done.id, counts))
            }
        }
    }

    fn cancel(&self, id: &RequestId) {
        for r in self.running.values().filter(|r| &r.id == id) {
            r.flag.store(true, Ordering::Relaxed);
        }
    }

    fn stop_stale(&self, ws: &Workspace) {
        for (scope, r) in &self.running {
            if !ws.is_current(scope, &r.read) {
                r.flag.store(true, Ordering::Relaxed);
            }
        }
    }

    fn stop_all(&self) {
        for r in self.running.values() {
            r.flag.store(true, Ordering::Relaxed);
        }
    }
}

/// The request that asks the client to tell us when `.infra` and `MODEL` files change on disk.
/// Its id is a string, which no client request's id is.
fn watch_registration() -> Request {
    let watcher = |glob: &str| FileSystemWatcher {
        glob_pattern: GlobPattern::String(glob.into()),
        kind: None,
    };
    let options = DidChangeWatchedFilesRegistrationOptions {
        watchers: vec![watcher("**/*.infra"), watcher("**/MODEL")],
    };
    Request::new(
        RequestId::from("infracle-watch".to_string()),
        RegisterCapability::METHOD.into(),
        RegistrationParams {
            registrations: vec![Registration {
                id: "infracle-watch".into(),
                method: DidChangeWatchedFiles::METHOD.into(),
                register_options: serde_json::to_value(options).ok(),
            }],
        },
    )
}

fn params<P: DeserializeOwned>(value: serde_json::Value) -> Option<P> {
    serde_json::from_value(value).ok()
}

fn path(uri: &Uri) -> Option<String> {
    uri_to_path(uri.as_str())
}

/// Applies a document notification. Whether the documents changed.
fn notify(ws: &mut Workspace, note: Notification) -> bool {
    match note.method.as_str() {
        DidOpenTextDocument::METHOD => {
            let Some(p) = params::<lsp_types::DidOpenTextDocumentParams>(note.params) else {
                return false;
            };
            let Some(path) = path(&p.text_document.uri) else {
                return false;
            };
            ws.set(path, p.text_document.text);
            true
        }
        DidChangeTextDocument::METHOD => {
            let Some(p) = params::<lsp_types::DidChangeTextDocumentParams>(note.params) else {
                return false;
            };
            // Full synchronization: the last change is the whole text.
            let (Some(path), Some(change)) = (
                path(&p.text_document.uri),
                p.content_changes.into_iter().last(),
            ) else {
                return false;
            };
            ws.set(path, change.text);
            true
        }
        DidCloseTextDocument::METHOD => {
            let Some(p) = params::<lsp_types::DidCloseTextDocumentParams>(note.params) else {
                return false;
            };
            let Some(path) = path(&p.text_document.uri) else {
                return false;
            };
            ws.close(&path);
            true
        }
        // The disk is read afresh by every resolution, so a change on disk needs only one.
        DidChangeWatchedFiles::METHOD => true,
        _ => false,
    }
}

fn respond(ws: &Workspace, request: Request) -> Response {
    let Request { id, method, params } = request;
    let result = match method.as_str() {
        GotoDefinition::METHOD => query(ws, params, |ws, p: lsp_types::GotoDefinitionParams| {
            let at = p.text_document_position_params;
            let location = features::definition(ws, &path(&at.text_document.uri)?, at.position)?;
            Some(GotoDefinitionResponse::Scalar(location))
        }),
        References::METHOD => query(ws, params, |ws, p: lsp_types::ReferenceParams| {
            let at = p.text_document_position;
            Some(features::references(
                ws,
                &path(&at.text_document.uri)?,
                at.position,
                p.context.include_declaration,
            ))
        }),
        HoverRequest::METHOD => query(ws, params, |ws, p: lsp_types::HoverParams| {
            let at = p.text_document_position_params;
            features::hover(ws, &path(&at.text_document.uri)?, at.position)
        }),
        DocumentSymbolRequest::METHOD => {
            query(ws, params, |ws, p: lsp_types::DocumentSymbolParams| {
                let symbols = features::symbols(ws, &path(&p.text_document.uri)?)?;
                Some(DocumentSymbolResponse::Nested(symbols))
            })
        }
        Completion::METHOD => query(ws, params, |ws, p: lsp_types::CompletionParams| {
            let at = p.text_document_position;
            let items = complete::complete(ws, &path(&at.text_document.uri)?, at.position);
            Some(CompletionResponse::Array(items))
        }),
        PrepareRenameRequest::METHOD => {
            let prepared = serde_json::from_value::<lsp_types::TextDocumentPositionParams>(params)
                .ok()
                .and_then(|p| {
                    Some(rename::prepare(
                        ws,
                        &path(&p.text_document.uri)?,
                        p.position,
                    ))
                });
            match prepared {
                Some(Err(message)) => return refused(id, message),
                Some(Ok(Some((range, placeholder)))) => {
                    serde_json::to_value(PrepareRenameResponse::RangeWithPlaceholder {
                        range,
                        placeholder,
                    })
                    .unwrap_or(serde_json::Value::Null)
                }
                _ => serde_json::Value::Null,
            }
        }
        Rename::METHOD => {
            let edit = serde_json::from_value::<lsp_types::RenameParams>(params)
                .ok()
                .and_then(|p| {
                    let at = p.text_document_position;
                    Some(rename::rename(
                        ws,
                        &path(&at.text_document.uri)?,
                        at.position,
                        &p.new_name,
                    ))
                });
            match edit {
                Some(Err(message)) => return refused(id, message),
                Some(Ok(edit)) => serde_json::to_value(edit).unwrap_or(serde_json::Value::Null),
                None => serde_json::Value::Null,
            }
        }
        _ => return unsupported(id, &method),
    };
    Response {
        id,
        result: Some(result),
        error: None,
    }
}

/// The answer to a request, `null` when the parameters or the document are not understood.
fn query<P: DeserializeOwned, R: serde::Serialize>(
    ws: &Workspace,
    value: serde_json::Value,
    answer: impl FnOnce(&Workspace, P) -> Option<R>,
) -> serde_json::Value {
    params::<P>(value)
        .and_then(|p| answer(ws, p))
        .map_or(serde_json::Value::Null, |r| {
            serde_json::to_value(r).unwrap_or(serde_json::Value::Null)
        })
}

/// A request the server understood and will not carry out.
fn refused(id: RequestId, message: String) -> Response {
    Response::new_err(id, lsp_server::ErrorCode::RequestFailed as i32, message)
}

fn unsupported(id: RequestId, method: &str) -> Response {
    Response::new_err(
        id,
        lsp_server::ErrorCode::MethodNotFound as i32,
        format!("no handler for {method}"),
    )
}
