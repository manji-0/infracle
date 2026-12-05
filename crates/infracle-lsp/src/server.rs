//! The JSON-RPC loop: capabilities, document notifications and the four requests.

use crate::features;
use crate::paths::uri_to_path;
use crate::position::Encoding;
use crate::workspace::Workspace;
use lsp_server::{Connection, Message, Notification, Request, RequestId, Response};
use lsp_types::notification::{
    DidChangeTextDocument, DidCloseTextDocument, DidOpenTextDocument, Notification as _,
    PublishDiagnostics,
};
use lsp_types::request::{
    DocumentSymbolRequest, GotoDefinition, HoverRequest, References, Request as _,
};
use lsp_types::{
    DocumentSymbolResponse, GotoDefinitionResponse, HoverProviderCapability, InitializeParams,
    OneOf, ServerCapabilities, TextDocumentSyncCapability, TextDocumentSyncKind, Uri,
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
    let capabilities = ServerCapabilities {
        position_encoding: Some(encoding.kind()),
        text_document_sync: Some(TextDocumentSyncCapability::Kind(TextDocumentSyncKind::FULL)),
        definition_provider: Some(OneOf::Left(true)),
        references_provider: Some(OneOf::Left(true)),
        hover_provider: Some(HoverProviderCapability::Simple(true)),
        document_symbol_provider: Some(OneOf::Left(true)),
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

fn unsupported(id: RequestId, method: &str) -> Response {
    Response::new_err(
        id,
        lsp_server::ErrorCode::MethodNotFound as i32,
        format!("no handler for {method}"),
    )
}
