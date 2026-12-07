//! A JSON-RPC client of `infracle lsp` for the integration tests.
#![allow(dead_code)]

use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

pub struct Client {
    child: Child,
    stdin: ChildStdin,
    messages: Receiver<Value>,
    /// Notifications that arrived while a response was awaited.
    queued: VecDeque<Value>,
    next_id: u64,
    /// Requests the server made of the client, such as `client/registerCapability`.
    pub requests: Vec<Value>,
}

impl Client {
    /// Starts the server and initializes it; `encodings` is what the client offers in
    /// `positionEncoding`. Returns the position encoding the server chose.
    pub fn start(encodings: &[&str]) -> (Client, String) {
        Client::start_with(encodings, &[], false)
    }

    /// [`Client::start`] with workspace folders, and with the client able to register file
    /// watchers or not.
    pub fn start_with(encodings: &[&str], folders: &[&Path], watch: bool) -> (Client, String) {
        Client::launch(encodings, folders, watch, Value::Null)
    }

    /// [`Client::start`] with `initializationOptions`.
    pub fn start_with_options(options: Value) -> Client {
        Client::launch(&[], &[], false, options).0
    }

    fn launch(
        encodings: &[&str],
        folders: &[&Path],
        watch: bool,
        options: Value,
    ) -> (Client, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_infracle"))
            .arg("lsp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("infracle lsp starts");
        let stdin = child.stdin.take().unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let (tx, messages) = mpsc::channel();
        std::thread::spawn(move || loop {
            let mut length = None;
            loop {
                let mut line = String::new();
                if out.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let line = line.trim_end();
                if line.is_empty() {
                    break;
                }
                if let Some(n) = line.strip_prefix("Content-Length: ") {
                    length = n.parse::<usize>().ok();
                }
            }
            let mut body = vec![0; length.expect("a Content-Length header")];
            out.read_exact(&mut body).unwrap();
            if tx.send(serde_json::from_slice(&body).unwrap()).is_err() {
                return;
            }
        });
        let mut client = Client {
            child,
            stdin,
            messages,
            queued: VecDeque::new(),
            next_id: 1,
            requests: Vec::new(),
        };
        let mut general = json!({});
        if !encodings.is_empty() {
            general = json!({ "positionEncodings": encodings });
        }
        let folders: Vec<Value> = folders
            .iter()
            .map(|f| json!({ "uri": uri(f), "name": "w" }))
            .collect();
        let workspace = json!({ "didChangeWatchedFiles": { "dynamicRegistration": watch } });
        let init = client.request(
            "initialize",
            json!({ "processId": null, "rootUri": null,
                    "workspaceFolders": if folders.is_empty() { Value::Null } else { json!(folders) },
                    "capabilities": { "general": general, "workspace": workspace },
                    "initializationOptions": options }),
        );
        let chosen = init["capabilities"]["positionEncoding"]
            .as_str()
            .unwrap()
            .to_string();
        client.notify("initialized", json!({}));
        (client, chosen)
    }

    pub fn send(&mut self, message: Value) {
        let body = message.to_string();
        write!(self.stdin, "Content-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        self.stdin.flush().unwrap();
    }

    pub fn notify(&mut self, method: &str, params: Value) {
        self.send(json!({ "jsonrpc": "2.0", "method": method, "params": params }));
    }

    pub fn next_message(&mut self) -> Value {
        self.messages
            .recv_timeout(Duration::from_secs(30))
            .expect("the server answers")
    }

    /// The `result` of the response; panics on an error response.
    pub fn request(&mut self, method: &str, params: Value) -> Value {
        let response = self.request_raw(method, params);
        assert!(response.get("error").is_none(), "{method}: {response}");
        response["result"].clone()
    }

    pub fn request_raw(&mut self, method: &str, params: Value) -> Value {
        let id = self.send_request(method, params);
        self.response(id)
    }

    /// Sends a request without waiting for its answer; [`Client::response`] waits.
    pub fn send_request(&mut self, method: &str, params: Value) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.send(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        id
    }

    /// The response to request `id`, keeping what arrives before it.
    pub fn response(&mut self, id: u64) -> Value {
        if let Some(i) = self
            .queued
            .iter()
            .position(|m| m.get("id") == Some(&json!(id)) && m.get("method").is_none())
        {
            return self.queued.remove(i).unwrap();
        }
        loop {
            let message = self.next_message();
            if message.get("id") == Some(&json!(id)) {
                return message;
            }
            self.queued.push_back(message);
        }
    }

    /// Waits until every message the server sent so far has arrived, and returns the latest
    /// diagnostics it published for each file since the last call. The server handles messages
    /// in order, so the answer to an unknown request comes after what it published before.
    pub fn settle(&mut self) -> BTreeMap<String, Vec<Value>> {
        let reply = self.request_raw("infracle/ping", json!({}));
        assert!(reply.get("error").is_some());
        let mut latest = BTreeMap::new();
        for m in self.queued.drain(..) {
            if m["method"] == "textDocument/publishDiagnostics" {
                let uri = m["params"]["uri"].as_str().unwrap().to_string();
                latest.insert(uri, m["params"]["diagnostics"].as_array().unwrap().clone());
            } else if m.get("id").is_some() && m.get("method").is_some() {
                self.requests.push(m);
            }
        }
        latest
    }

    pub fn open(&mut self, path: &Path, text: &str) {
        self.notify(
            "textDocument/didOpen",
            json!({ "textDocument": { "uri": uri(path), "languageId": "infra", "version": 1, "text": text } }),
        );
    }

    pub fn change(&mut self, path: &Path, text: &str) {
        self.notify(
            "textDocument/didChange",
            json!({ "textDocument": { "uri": uri(path), "version": 2 },
                    "contentChanges": [{ "text": text }] }),
        );
    }

    pub fn at(&mut self, method: &str, path: &Path, line: usize, character: usize) -> Value {
        self.request(
            method,
            json!({ "textDocument": { "uri": uri(path) },
                    "position": { "line": line, "character": character },
                    "context": { "includeDeclaration": true } }),
        )
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn uri(path: &Path) -> String {
    format!("file://{}", path.display())
}

pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

/// A copy of `samples/<name>` in a temporary directory.
pub fn copy_sample(name: &str) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let out = fs::canonicalize(tmp.path()).unwrap();
    for entry in walkdir::WalkDir::new(repo().join("samples").join(name)) {
        let entry = entry.unwrap();
        let rel = entry
            .path()
            .strip_prefix(repo().join("samples").join(name))
            .unwrap();
        if entry.file_type().is_dir() {
            fs::create_dir_all(out.join(rel)).unwrap();
        } else {
            fs::copy(entry.path(), out.join(rel)).unwrap();
        }
    }
    tmp
}

/// The `(line, character)` of the first `needle` at or after `from` in `text`, with the
/// character counted in the given encoding by a method other than the server's.
pub fn position_of(text: &str, needle: &str, from: usize, encoding: &str) -> (usize, usize) {
    let byte = from + text[from..].find(needle).unwrap();
    let line = text[..byte].matches('\n').count();
    let line_start = text[..byte].rfind('\n').map_or(0, |i| i + 1);
    let prefix = &text[line_start..byte];
    let character = if encoding == "utf-8" {
        prefix.len()
    } else {
        prefix.encode_utf16().count()
    };
    (line, character)
}

/// The text after the edits of a `WorkspaceEdit` for one file, with positions in UTF-16.
pub fn apply(text: &str, edits: &[Value]) -> String {
    let offset = |position: &Value| {
        let line = position["line"].as_u64().unwrap() as usize;
        let units = position["character"].as_u64().unwrap() as usize;
        let mut start = 0;
        for _ in 0..line {
            start += text[start..].find('\n').unwrap() + 1;
        }
        let mut seen = 0;
        for (i, c) in text[start..].char_indices() {
            if seen >= units {
                return start + i;
            }
            seen += c.len_utf16();
        }
        text.len()
    };
    let mut spans: Vec<_> = edits
        .iter()
        .map(|e| {
            (
                offset(&e["range"]["start"]),
                offset(&e["range"]["end"]),
                e["newText"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    spans.sort();
    let mut out = text.to_string();
    for (start, end, new) in spans.into_iter().rev() {
        out.replace_range(start..end, &new);
    }
    out
}

pub fn rename(
    server: &mut Client,
    path: &Path,
    line: usize,
    character: usize,
    name: &str,
) -> Value {
    server.request_raw(
        "textDocument/rename",
        json!({ "textDocument": { "uri": uri(path) },
                "position": { "line": line, "character": character },
                "newName": name }),
    )
}

pub fn position(text: &str, needle: &str) -> (usize, usize) {
    position_of(text, needle, 0, "utf-16")
}
