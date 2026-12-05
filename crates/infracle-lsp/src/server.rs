//! The JSON-RPC loop: capabilities, document and file notifications, and the requests.

use crate::complete;
use crate::features;
use crate::paths::uri_to_path;
use crate::position::Encoding;
use crate::rename;
use crate::workspace::Workspace;
use lsp_server::{Connection, Message, Notification, Request, RequestId, Response};
use lsp_types::notification::DidChangeWatchedFiles;
use lsp_types::notification::{
    DidChangeTextDocument, DidCloseTextDocument, DidOpenTextDocument, Notification as _,
    PublishDiagnostics,
};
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
use serde::de::DeserializeOwned;

type Error = Box<dyn std::error::Error + Sync + Send>;

/// Runs the server on the standard input and output until the client exits.
pub fn run_stdio() -> Result<(), Error> {
    let (connection, io) = Connection::stdio();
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
        ..Default::default()
    };
    connection.initialize_finish(
        id,
        serde_json::json!({
            "capabilities": capabilities,
            "serverInfo": { "name": "infracle" },
        }),
    )?;
    let mut ws = Workspace::new(encoding);
    ws.set_folders(folders);
    for message in &connection.receiver {
        match message {
            Message::Request(request) => {
                if connection.handle_shutdown(&request)? {
                    return Ok(());
                }
                let response = respond(&ws, request);
                connection.sender.send(Message::Response(response))?;
            }
            Message::Notification(note) => {
                if watches && note.method == "initialized" {
                    connection
                        .sender
                        .send(Message::Request(watch_registration()))?;
                }
                if notify(&mut ws, note) {
                    for params in ws.refresh() {
                        connection
                            .sender
                            .send(Message::Notification(Notification::new(
                                PublishDiagnostics::METHOD.into(),
                                params,
                            )))?;
                    }
                }
            }
            Message::Response(_) => {}
        }
    }
    Ok(())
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
