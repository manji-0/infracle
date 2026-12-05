//! `infracle lsp` over JSON-RPC on its standard input and output (docs/lsp.md).

use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

struct Client {
    child: Child,
    stdin: ChildStdin,
    messages: Receiver<Value>,
    /// Notifications that arrived while a response was awaited.
    queued: VecDeque<Value>,
    next_id: u64,
}

impl Client {
    /// Starts the server and initializes it; `encodings` is what the client offers in
    /// `positionEncoding`. Returns the position encoding the server chose.
    fn start(encodings: &[&str]) -> (Client, String) {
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
        };
        let mut general = json!({});
        if !encodings.is_empty() {
            general = json!({ "positionEncodings": encodings });
        }
        let init = client.request(
            "initialize",
            json!({ "processId": null, "rootUri": null, "capabilities": { "general": general } }),
        );
        let chosen = init["capabilities"]["positionEncoding"]
            .as_str()
            .unwrap()
            .to_string();
        client.notify("initialized", json!({}));
        (client, chosen)
    }

    fn send(&mut self, message: Value) {
        let body = message.to_string();
        write!(self.stdin, "Content-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        self.stdin.flush().unwrap();
    }

    fn notify(&mut self, method: &str, params: Value) {
        self.send(json!({ "jsonrpc": "2.0", "method": method, "params": params }));
    }

    fn next_message(&mut self) -> Value {
        self.messages
            .recv_timeout(Duration::from_secs(30))
            .expect("the server answers")
    }

    /// The `result` of the response; panics on an error response.
    fn request(&mut self, method: &str, params: Value) -> Value {
        let response = self.request_raw(method, params);
        assert!(response.get("error").is_none(), "{method}: {response}");
        response["result"].clone()
    }

    fn request_raw(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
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
    fn settle(&mut self) -> BTreeMap<String, Vec<Value>> {
        let reply = self.request_raw("infracle/ping", json!({}));
        assert!(reply.get("error").is_some());
        let mut latest = BTreeMap::new();
        for m in self.queued.drain(..) {
            if m["method"] == "textDocument/publishDiagnostics" {
                let uri = m["params"]["uri"].as_str().unwrap().to_string();
                latest.insert(uri, m["params"]["diagnostics"].as_array().unwrap().clone());
            }
        }
        latest
    }

    fn open(&mut self, path: &Path, text: &str) {
        self.notify(
            "textDocument/didOpen",
            json!({ "textDocument": { "uri": uri(path), "languageId": "infra", "version": 1, "text": text } }),
        );
    }

    fn change(&mut self, path: &Path, text: &str) {
        self.notify(
            "textDocument/didChange",
            json!({ "textDocument": { "uri": uri(path), "version": 2 },
                    "contentChanges": [{ "text": text }] }),
        );
    }

    fn at(&mut self, method: &str, path: &Path, line: usize, character: usize) -> Value {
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

fn uri(path: &Path) -> String {
    format!("file://{}", path.display())
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

/// A copy of `samples/<name>` in a temporary directory.
fn copy_sample(name: &str) -> tempfile::TempDir {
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
fn position_of(text: &str, needle: &str, from: usize, encoding: &str) -> (usize, usize) {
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

const JAPANESE: &str = "const A: Zone = { label: \"注文系 😀 ゾーン\" }\n\
const B: Component = { label: \"注文系 😀 DB\", type: \"vm\", in: A, estimate: 99.9 }\n";

#[test]
fn the_server_offers_utf8_only_when_the_client_does() {
    let (_server, chosen) = Client::start(&["utf-16"]);
    assert_eq!(chosen, "utf-16");
    let (_server, chosen) = Client::start(&[]);
    assert_eq!(chosen, "utf-16");
    let (_server, chosen) = Client::start(&["utf-16", "utf-8"]);
    assert_eq!(chosen, "utf-8");
}

#[test]
fn diagnostics_follow_the_edits_and_a_fixed_one_is_cleared() {
    let tmp = tempfile::tempdir().unwrap();
    let path = fs::canonicalize(tmp.path()).unwrap().join("a.infra");
    let (mut server, _) = Client::start(&[]);
    let broken = "const A: Zone = { label: \"a\" }\nconst B: Component = { label: \"b\", in: Missing, type: \"vm\" }\n";
    server.open(&path, broken);
    let published = server.settle();
    let errors: Vec<_> = published[&uri(&path)]
        .iter()
        .filter(|d| d["severity"] == 1)
        .collect();
    assert_eq!(errors.len(), 1, "{errors:?}");
    let diags = &errors;
    assert_eq!(diags[0]["code"], "UnknownReference");
    assert_eq!(diags[0]["message"], "`Missing` is not declared");
    let (_, start) = position_of(broken, "Missing", 0, "utf-16");
    assert_eq!(
        diags[0]["range"],
        json!({ "start": { "line": 1, "character": start }, "end": { "line": 1, "character": start + 7 } })
    );
    server.change(&path, &broken.replace("Missing", "A"));
    let published = server.settle();
    let codes: Vec<_> = published[&uri(&path)].iter().map(|d| &d["code"]).collect();
    assert!(
        !codes.contains(&&json!("UnknownReference")),
        "the error is gone: {codes:?}"
    );
    assert!(!codes.is_empty(), "the warnings of the model remain");
    server.change(&path, "");
    let published = server.settle();
    assert_eq!(published[&uri(&path)], Vec::<Value>::new());
    server.notify(
        "textDocument/didClose",
        json!({ "textDocument": { "uri": uri(&path) } }),
    );
    server.settle();
}

#[test]
fn positions_after_japanese_text_are_counted_in_the_encoding_the_server_chose() {
    for offered in [&["utf-16"][..], &["utf-8", "utf-16"][..]] {
        let tmp = tempfile::tempdir().unwrap();
        let path = fs::canonicalize(tmp.path()).unwrap().join("a.infra");
        let (mut server, encoding) = Client::start(offered);
        server.open(&path, JAPANESE);
        server.settle();
        let second = JAPANESE.find("const B").unwrap();
        // `A` in `in: A` follows the Japanese label on the same line.
        let (line, col) = position_of(JAPANESE, "A,", second, &encoding);
        let (a_line, a_col) = position_of(JAPANESE, "A:", 0, &encoding);
        assert_eq!((a_line, line), (0, 1));
        let definition = server.at("textDocument/definition", &path, line, col);
        assert_eq!(definition["uri"], uri(&path), "{encoding}");
        assert_eq!(
            definition["range"],
            json!({ "start": { "line": 0, "character": a_col },
                    "end": { "line": 0, "character": a_col + 1 } }),
            "{encoding}"
        );
        // One column to the left is on the space before `A`: nothing there.
        let before = server.at("textDocument/definition", &path, line, col - 2);
        assert_eq!(before, Value::Null, "{encoding}");
    }
}

#[test]
fn a_diagnostic_after_japanese_text_has_the_columns_of_the_encoding() {
    let text = "const A: Zone = { label: \"注文系 😀\", in: Nowhere }\n";
    for offered in [&["utf-16"][..], &["utf-8", "utf-16"][..]] {
        let tmp = tempfile::tempdir().unwrap();
        let path = fs::canonicalize(tmp.path()).unwrap().join("a.infra");
        let (mut server, encoding) = Client::start(offered);
        server.open(&path, text);
        let published = server.settle();
        let (_, start) = position_of(text, "Nowhere", 0, &encoding);
        let unknown: Vec<_> = published[&uri(&path)]
            .iter()
            .filter(|d| d["message"].as_str().unwrap().contains("Nowhere"))
            .collect();
        assert_eq!(unknown.len(), 1, "{published:?}");
        assert_eq!(
            unknown[0]["range"]["start"]["character"], start,
            "{encoding}"
        );
    }
}

#[test]
fn definition_from_a_model_reaches_the_library_it_imports() {
    let (mut server, _) = Client::start(&[]);
    let model = repo().join("samples/library/shop.infra");
    let text = fs::read_to_string(&model).unwrap();
    server.open(&model, &text);
    server.settle();
    // `WebVm` in `const App1: WebVm`.
    let (line, col) = position_of(&text, "WebVm =", 0, "utf-16");
    let location = server.at("textDocument/definition", &model, line, col);
    let web = repo().join("samples/library/lib/web.infra");
    assert_eq!(location["uri"], uri(&web));
    let web_text = fs::read_to_string(&web).unwrap();
    let (decl_line, decl_col) = position_of(&web_text, "WebVm extends", 0, "utf-16");
    assert_eq!(location["range"]["start"]["line"], decl_line);
    assert_eq!(location["range"]["start"]["character"], decl_col);
    // The same from the name in the `import`.
    let (line, col) = position_of(&text, "WebVm,", 0, "utf-16");
    let from_import = server.at("textDocument/definition", &model, line, col);
    assert_eq!(from_import, location);
    // A declaration of the model.
    let (line, col) = position_of(&text, "Az1", text.find("Region").unwrap(), "utf-16");
    let decl = server.at("textDocument/definition", &model, line, col);
    assert_eq!(decl["uri"], uri(&model));
}

#[test]
fn references_list_every_use_and_the_declaration() {
    let (mut server, _) = Client::start(&[]);
    let model = repo().join("samples/library/shop.infra");
    let text = fs::read_to_string(&model).unwrap();
    server.open(&model, &text);
    server.settle();
    let from = text.find("const Az1").unwrap() + 6;
    let (line, col) = position_of(&text, "Az1", from, "utf-16");
    let all = server.at("textDocument/references", &model, line, col);
    let uses = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| *w == "Az1")
        .count();
    assert_eq!(all.as_array().unwrap().len(), uses, "{all}");
    let lines: Vec<_> = all
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["range"]["start"]["line"].as_u64().unwrap())
        .collect();
    assert!(lines.contains(&(line as u64)), "the declaration is listed");
    // Asking from a use gives the same places.
    let (use_line, use_col) = position_of(&text, "Az1", text.find("in: Az1").unwrap(), "utf-16");
    let from_use = server.at("textDocument/references", &model, use_line, use_col);
    assert_eq!(from_use, all);
    // A library's type: the import name and the use in the model.
    let (line, col) = position_of(&text, "ApiVm", 0, "utf-16");
    let refs = server.at("textDocument/references", &model, line, col);
    assert_eq!(refs.as_array().unwrap().len(), 3, "{refs}"); // the declaration, the import and the use
}

fn hover_text(hover: &Value) -> &str {
    hover["contents"]["value"].as_str().unwrap()
}

#[test]
fn hover_folds_the_interface_defaults_into_a_declaration_and_says_where_each_came_from() {
    let (mut server, _) = Client::start(&[]);
    let model = repo().join("samples/library/shop.infra");
    let text = fs::read_to_string(&model).unwrap();
    server.open(&model, &text);
    server.settle();
    let (line, col) = position_of(&text, "App1", text.find("const App1").unwrap(), "utf-16");
    let hover = server.at("textDocument/hover", &model, line, col);
    let shown = hover_text(&hover);
    assert!(shown.contains("const App1: WebVm"), "{shown}");
    assert!(
        shown.contains("in: Az1"),
        "written fields are shown: {shown}"
    );
    // `mtbf` is written by AppVm's parent chain, `sla` by `aws.Ec2Instance`.
    assert!(shown.contains("mtbf: "), "{shown}");
    assert!(
        shown.contains("sla: 99.5,  // from aws.Ec2Instance"),
        "{shown}"
    );
    assert!(
        shown.contains("type: \"vm\",  // from aws.Ec2Instance"),
        "{shown}"
    );
    // On a type name: its fields, and where the inherited ones came from.
    let (line, col) = position_of(&text, "WebVm =", 0, "utf-16");
    let hover = server.at("textDocument/hover", &model, line, col);
    let shown = hover_text(&hover);
    assert!(shown.contains("interface WebVm extends"), "{shown}");
    assert!(shown.contains("// from aws.Ec2Instance"), "{shown}");
    // Nothing under a keyword.
    assert_eq!(server.at("textDocument/hover", &model, 0, 1), Value::Null);
}

#[test]
fn a_built_in_interface_has_no_definition_and_hover_shows_its_text() {
    let (mut server, _) = Client::start(&[]);
    let model = repo().join("samples/presets/checkout-aws.infra");
    let text = fs::read_to_string(&model).unwrap();
    server.open(&model, &text);
    server.settle();
    let at = text.find("const Dns").unwrap();
    let (line, col) = position_of(&text, "Route53HostedZone", at, "utf-16");
    assert_eq!(
        server.at("textDocument/definition", &model, line, col),
        Value::Null
    );
    let hover = server.at("textDocument/hover", &model, line, col);
    let shown = hover_text(&hover);
    assert!(
        shown.contains("interface Route53HostedZone extends Component {"),
        "{shown}"
    );
    assert!(shown.contains("source = \"https://"), "{shown}");
    // The references of a built-in type are its uses in the model, not the module's own text.
    let refs = server.at("textDocument/references", &model, line, col);
    assert!(refs
        .as_array()
        .unwrap()
        .iter()
        .all(|l| l["uri"] == uri(&model)));
}

#[test]
fn the_outline_lists_the_interfaces_and_constants_of_the_file() {
    let (mut server, _) = Client::start(&[]);
    let lib = repo().join("samples/library/lib/data.infra");
    let text = fs::read_to_string(&lib).unwrap();
    server.open(&lib, &text);
    server.settle();
    let symbols = server.request(
        "textDocument/documentSymbol",
        json!({ "textDocument": { "uri": uri(&lib) } }),
    );
    let names: Vec<_> = symbols
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["OrderDb", "SessionStore"]);
    assert_eq!(symbols[0]["kind"], 11, "an interface");
    let model = repo().join("samples/checkout/checkout.infra");
    let text = fs::read_to_string(&model).unwrap();
    server.open(&model, &text);
    server.settle();
    let symbols = server.request(
        "textDocument/documentSymbol",
        json!({ "textDocument": { "uri": uri(&model) } }),
    );
    let consts = symbols
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["kind"] == 14)
        .count();
    assert_eq!(
        consts,
        text.matches("\nconst ").count() + text.starts_with("const ") as usize
    );
}

#[test]
fn editing_an_open_library_republishes_the_open_model_that_imports_it() {
    let tmp = copy_sample("library");
    let dir = fs::canonicalize(tmp.path()).unwrap();
    let model = dir.join("shop.infra");
    let lib = dir.join("lib/web.infra");
    let (mut server, _) = Client::start(&[]);
    let model_text = fs::read_to_string(&model).unwrap();
    let lib_text = fs::read_to_string(&lib).unwrap();
    server.open(&model, &model_text);
    server.open(&lib, &lib_text);
    let published = server.settle();
    assert_eq!(published[&uri(&model)], Vec::<Value>::new());
    assert_eq!(published[&uri(&lib)], Vec::<Value>::new());
    // The buffer of the library, not saved, loses the interface the model imports.
    server.change(&lib, &lib_text.replace("WebVm", "WebVmRenamed"));
    let published = server.settle();
    let messages: Vec<_> = published[&uri(&model)]
        .iter()
        .map(|d| d["message"].as_str().unwrap().to_string())
        .collect();
    assert!(
        messages.iter().any(|m| m.contains("WebVm")),
        "the model reports the missing type: {messages:?}"
    );
    assert_eq!(
        fs::read_to_string(&lib).unwrap(),
        lib_text,
        "nothing was saved"
    );
    server.change(&lib, &lib_text);
    let published = server.settle();
    assert_eq!(published[&uri(&model)], Vec::<Value>::new());
}

/// `scripts/snap.sh`'s targets: a directory with a `MODEL` file is one model, any other
/// `.infra` file is a model of its own.
fn sample_targets() -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                if p.join("MODEL").exists() {
                    out.push(p.clone());
                }
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "infra")
                && !p.parent().unwrap().join("MODEL").exists()
            {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    walk(&repo().join("samples"), &mut out);
    out
}

fn infra_files(path: &Path) -> Vec<PathBuf> {
    if path.is_file() {
        return vec![path.to_path_buf()];
    }
    walkdir::WalkDir::new(path)
        .sort_by_file_name()
        .into_iter()
        .map(|e| e.unwrap().into_path())
        .filter(|p| p.extension().is_some_and(|x| x == "infra"))
        .collect()
}

/// `path:line:col: severity[Code]: message` for each diagnostic line `infracle check` prints.
fn check_lines(target: &Path) -> BTreeSet<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_infracle"))
        .arg("check")
        .arg(target)
        .output()
        .unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .filter(|l| l.contains(": error[") || l.contains(": warning["))
        .map(String::from)
        .collect()
}

/// The same lines from the diagnostics the server published, with the character of each
/// position converted back to the 1-based column in characters that `check` prints.
fn server_lines(
    published: &BTreeMap<String, Vec<Value>>,
    texts: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (uri, diags) in published {
        let path = uri.strip_prefix("file://").unwrap();
        let text = &texts[uri];
        for d in diags {
            let start = &d["range"]["start"];
            let line = start["line"].as_u64().unwrap() as usize;
            let units = start["character"].as_u64().unwrap() as usize;
            let line_text = text.lines().nth(line).unwrap();
            let mut seen = 0;
            let mut chars = 0;
            for c in line_text.chars() {
                if seen >= units {
                    break;
                }
                seen += c.len_utf16();
                chars += 1;
            }
            assert_eq!(seen, units, "{path}:{line}: a position inside a character");
            let severity = if d["severity"] == 1 {
                "error"
            } else {
                "warning"
            };
            out.insert(format!(
                "{path}:{}:{}: {severity}[{}]: {}",
                line + 1,
                chars + 1,
                d["code"].as_str().unwrap(),
                d["message"].as_str().unwrap()
            ));
        }
    }
    out
}

#[test]
fn the_server_publishes_what_check_prints_for_every_sample_model() {
    let (mut server, _) = Client::start(&[]);
    let targets = sample_targets();
    assert!(targets.len() >= 30, "{} targets", targets.len());
    let mut warnings = 0;
    for target in targets {
        let files = infra_files(&target);
        let mut texts = BTreeMap::new();
        for file in &files {
            let text = fs::read_to_string(file).unwrap();
            server.open(file, &text);
            texts.insert(uri(file), text);
        }
        let published = server.settle();
        let expected = check_lines(&target);
        warnings += expected.len();
        assert_eq!(
            server_lines(&published, &texts),
            expected,
            "{}",
            target.display()
        );
        for file in &files {
            server.notify(
                "textDocument/didClose",
                json!({ "textDocument": { "uri": uri(file) } }),
            );
        }
        server.settle();
    }
    assert!(warnings > 0, "the samples have diagnostics to compare");
}

#[test]
fn a_directory_without_a_model_marker_is_resolved_file_by_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = fs::canonicalize(tmp.path()).unwrap();
    fs::write(
        dir.join("zones.infra"),
        "const A: Zone = { label: \"a\" }\n",
    )
    .unwrap();
    let user = dir.join("user.infra");
    let text = "const B: Component = { label: \"b\", in: A, type: \"vm\", estimate: 99.9 }\n";
    let (mut server, _) = Client::start(&[]);
    server.open(&user, text);
    let published = server.settle();
    let has_unknown = |published: &BTreeMap<String, Vec<Value>>| {
        published[&uri(&user)]
            .iter()
            .any(|d| d["code"] == "UnknownReference")
    };
    assert!(has_unknown(&published));
    // With the marker the directory is one model and the name resolves.
    fs::write(dir.join("MODEL"), "").unwrap();
    server.change(&user, text);
    let published = server.settle();
    assert!(!has_unknown(&published), "{published:?}");
}
