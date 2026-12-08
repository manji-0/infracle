//! `infracle.verify`: the verdicts of `infracle verify` as diagnostics (docs/lsp.md, stage 3).

mod lsp_client;

use lsp_client::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const SOURCE: &str = "infracle verify";

fn verify(server: &mut Client, path: &Path, basis: &str) -> Value {
    server.request_raw(
        "workspace/executeCommand",
        json!({ "command": "infracle.verify", "arguments": [uri(path), { "basis": basis }] }),
    )
}

fn send_verify(server: &mut Client, path: &Path) -> u64 {
    server.send_request(
        "workspace/executeCommand",
        json!({ "command": "infracle.verify", "arguments": [uri(path)] }),
    )
}

/// The verdict diagnostics among the latest published ones, by URI.
fn verdicts(published: &BTreeMap<String, Vec<Value>>) -> BTreeMap<String, Vec<Value>> {
    published
        .iter()
        .map(|(u, ds)| {
            let mine: Vec<Value> = ds
                .iter()
                .filter(|d| d["source"] == SOURCE)
                .cloned()
                .collect();
            (u.clone(), mine)
        })
        .filter(|(_, ds)| !ds.is_empty())
        .collect()
}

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
        // A file under a directory with its own MODEL is another model.
        .filter(|p| {
            p.ancestors()
                .skip(1)
                .find(|d| d.join("MODEL").exists())
                .is_some_and(|d| d == path)
        })
        .collect()
}

/// A file whose scope is the whole model: not a library, which is a model of its own.
fn member(files: &[PathBuf]) -> &Path {
    files
        .iter()
        .find(|f| !fs::read_to_string(f).unwrap().contains("export interface"))
        .unwrap_or(&files[0])
}

/// How `verify` judged each check, counted from its output: the `slo` and outage objective
/// lines of each service, and the lines that start a check, a property or a
/// `resistsCompromise`.
fn cli_counts(target: &Path, basis: &str) -> (String, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_infracle"))
        .args(["verify", "--basis", basis])
        .arg(target)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let (mut met, mut unmet, mut undecided) = (0, 0, 0);
    let starts = [
        "survives(",
        "tolerates(",
        "meetsRto(",
        "meetsRpo(",
        "property ",
        "resistsCompromise(",
    ];
    for line in text.lines() {
        let verdict_line = line.starts_with("  slo ")
            || line.starts_with("  outage objective ")
            || starts.iter().any(|s| line.starts_with(s));
        if !verdict_line {
            continue;
        }
        let word = line.split_once(':').unwrap().1.trim_start();
        if word.starts_with("met") {
            met += 1;
        } else if word.starts_with("unmet") || word.starts_with("tool bug") {
            unmet += 1;
        } else if word.starts_with("not decided") {
            undecided += 1;
        } else {
            panic!("{}: no verdict in {line:?}", target.display());
        }
    }
    (
        text,
        json!({ "met": met, "unmet": unmet, "notDecided": undecided }),
    )
}

fn check_output(target: &Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_infracle"))
        .arg("check")
        .arg(target)
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap()
}

/// `Code: message` of each warning line `path:line:col: warning[Code]: message`.
fn warning_lines(output: &str) -> BTreeSet<String> {
    output
        .lines()
        .filter_map(|l| {
            let (_, rest) = l.split_once(": warning[")?;
            let (code, message) = rest.split_once("]: ")?;
            Some(format!("{code}: {message}"))
        })
        .collect()
}

#[test]
fn the_verdicts_are_what_verify_prints_for_every_sample_model_and_basis() {
    let (mut server, _) = Client::start(&[]);
    let mut shown = 0;
    for target in sample_targets() {
        let files = infra_files(&target);
        for file in &files {
            server.open(file, &fs::read_to_string(file).unwrap());
        }
        server.settle();
        for basis in ["estimate", "sla"] {
            let (cli, counts) = cli_counts(&target, basis);
            let answer = verify(&mut server, member(&files), basis);
            assert_eq!(answer["result"], counts, "{} {basis}", target.display());
            let published = verdicts(&server.settle());
            let (warnings, published): (Vec<&Value>, Vec<&Value>) = published
                .values()
                .flatten()
                .partition(|d| d.get("code").is_some());
            let shown_warnings: BTreeSet<String> = warnings
                .iter()
                .map(|d| {
                    let message = d["message"].as_str().unwrap();
                    let message = match message.strip_prefix("in ") {
                        Some(rest) => rest.split_once(": ").unwrap().1,
                        None => message,
                    };
                    format!("{}: {message}", d["code"].as_str().unwrap())
                })
                .collect();
            assert_eq!(
                shown_warnings,
                warning_lines(&cli)
                    .difference(&warning_lines(&check_output(&target)))
                    .cloned()
                    .collect(),
                "{} {basis}: the warnings verify adds to those of check",
                target.display()
            );
            for d in &published {
                let message = d["message"].as_str().unwrap();
                // A verdict in a variant's base is shown on its `extends` line, after where it
                // is written.
                let text = match message.strip_prefix("in ") {
                    Some(rest) if !cli.contains(message) => rest.split_once(": ").unwrap().1,
                    _ => message,
                };
                assert!(
                    cli.contains(text),
                    "{} {basis}: {text:?} is not in\n{cli}",
                    target.display()
                );
                let word = text
                    .lines()
                    .next()
                    .unwrap()
                    .split_once(':')
                    .unwrap()
                    .1
                    .trim_start();
                let severity = if word.starts_with("unmet") || word.starts_with("tool bug") {
                    2
                } else {
                    3
                };
                assert_eq!(d["severity"], severity, "{d}");
                shown += 1;
            }
            let hidden = answer["result"]["unmet"].as_u64().unwrap()
                + answer["result"]["notDecided"].as_u64().unwrap();
            assert_eq!(
                published.len() as u64,
                hidden,
                "{} {basis}: every unmet and undecided verdict is shown, no met one",
                target.display()
            );
        }
        for file in &files {
            server.notify(
                "textDocument/didClose",
                json!({ "textDocument": { "uri": uri(file) } }),
            );
        }
        server.settle();
    }
    assert!(shown > 10, "{shown} verdicts shown");
}

#[test]
fn each_verdict_sits_on_what_asks_for_it_and_an_edit_takes_them_away() {
    let tmp = copy_sample("checkout");
    let dir = fs::canonicalize(tmp.path()).unwrap();
    let path = dir.join("checkout.infra");
    let text = fs::read_to_string(&path).unwrap();
    let (mut server, _) = Client::start(&[]);
    server.open(&path, &text);
    server.settle();
    let answer = verify(&mut server, &path, "estimate");
    assert_eq!(
        answer["result"],
        json!({ "met": 2, "unmet": 4, "notDecided": 1 })
    );
    let published = verdicts(&server.settle());
    // The line that starts with `needle`: the `// expect:` comment on line 1 names the checks too.
    let on = |needle: &str| -> Vec<&str> {
        let line = text.lines().position(|l| l.starts_with(needle)).unwrap();
        published[&uri(&path)]
            .iter()
            .filter(|d| d["range"]["start"]["line"] == line)
            .map(|d| d["message"].as_str().unwrap())
            .collect()
    };
    assert_eq!(on("const Checkout: Service").len(), 1);
    assert!(on("const Checkout: Service")[0].starts_with("slo 99.9% / 30d: unmet"));
    assert!(on("survives(Checkout, LoseAz1)")[0].starts_with("survives(Checkout, LoseAz1): unmet"));
    assert!(on("meetsRto(Checkout, LoseAz1)")[0]
        .starts_with("meetsRto(Checkout, LoseAz1): not decided"));
    assert!(
        on("survives(Checkout, LoseCache)").is_empty(),
        "a met check shows nothing"
    );
    // A comment changes the text: the verdicts read the text before it.
    server.change(&path, &format!("{text}// edited\n"));
    let published = server.settle();
    assert!(verdicts(&published).is_empty(), "{published:?}");
    assert_eq!(
        published[&uri(&path)],
        Vec::<Value>::new(),
        "the file had verdicts only, so an empty list clears them"
    );
}

#[test]
fn a_model_with_an_error_is_not_analyzed() {
    let tmp = tempfile::tempdir().unwrap();
    let path = fs::canonicalize(tmp.path()).unwrap().join("a.infra");
    let (mut server, _) = Client::start(&[]);
    server.open(
        &path,
        "const B: Component = { label: \"b\", in: Missing }\n",
    );
    server.settle();
    let answer = verify(&mut server, &path, "estimate");
    assert!(
        answer["error"]["message"]
            .as_str()
            .unwrap()
            .contains("errors"),
        "{answer}"
    );
    let unopened = tmp.path().join("b.infra");
    let answer = verify(&mut server, &unopened, "estimate");
    assert!(answer["error"]["message"]
        .as_str()
        .unwrap()
        .contains("not open"));
}

/// A model `verify` takes seconds over: 8 zones and `roles` roles of 4 components each, every
/// one with `mtbf` and `mttr`, all required by one service with an `slo` and an outage
/// objective. The availability takes well under a second; the outage frequency, which the
/// objective reads, takes the seconds (docs/lsp.md).
fn slow_model(roles: usize) -> String {
    let mut out = String::from("const Reg: Region = { label: \"r\", mtbf: 43800h, mttr: 2h }\n");
    for z in 0..8 {
        out +=
            &format!("const Z{z}: Zone = {{ label: \"z{z}\", mtbf: 8760h, mttr: 4h, in: Reg }}\n");
    }
    let mut seed = 1u32;
    for r in 0..roles {
        out += &format!("const R{r}: Role = {{ label: \"r{r}\", needs: 2 }}\n");
        for c in 0..4 {
            seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
            let z = (seed >> 16) % 8;
            out += &format!("const C{r}_{c}: Component = {{ label: \"c\", mtbf: 720h, mttr: 1h, in: Z{z}, fulfils: R{r} }}\n");
        }
    }
    let all: Vec<String> = (0..roles).map(|r| format!("R{r}")).collect();
    out += &format!(
        "const S: Service = {{ label: \"s\", slo: 99.9, window: 30d, maxOutages: 4, requires: [{}] }}\n",
        all.join(", ")
    );
    out
}

#[test]
fn a_run_past_its_deadline_gives_what_it_decided_and_stops_the_rest() {
    let tmp = tempfile::tempdir().unwrap();
    let path = fs::canonicalize(tmp.path()).unwrap().join("big.infra");
    let text = slow_model(40);
    fs::write(&path, &text).unwrap();
    // Long enough for the availability to finish, so that the deadline falls inside the
    // outage frequency's loop over the events, which then has to give up by itself.
    let mut server = Client::start_with_options(json!({ "verifyTimeoutSeconds": 3 }));
    server.open(&path, &text);
    server.settle();
    let started = Instant::now();
    let answer = verify(&mut server, &path, "estimate");
    let took = started.elapsed();
    assert!(took < Duration::from_secs(10), "{took:?}");
    assert_eq!(
        answer["result"],
        json!({ "met": 0, "unmet": 1, "notDecided": 1 })
    );
    let published = verdicts(&server.settle());
    let shown: Vec<&str> = published[&uri(&path)]
        .iter()
        .map(|d| d["message"].as_str().unwrap())
        .collect();
    assert!(shown[0].starts_with("slo 99.9% / 30d: unmet"), "{shown:?}");
    assert!(
        shown[1].starts_with("outage objective 4/y:") && shown[1].contains("Stopped"),
        "{shown:?}"
    );
}

#[test]
fn a_run_answers_other_requests_meanwhile_and_stops_on_cancel_or_on_an_edit() {
    let tmp = tempfile::tempdir().unwrap();
    let path = fs::canonicalize(tmp.path()).unwrap().join("big.infra");
    let text = slow_model(40);
    let (mut server, _) = Client::start(&[]);
    server.open(&path, &text);
    server.settle();

    let run = send_verify(&mut server, &path);
    let (line, character) = position(&text, "S: Service");
    let hover = server.send_request(
        "textDocument/hover",
        json!({ "textDocument": { "uri": uri(&path) },
                "position": { "line": line, "character": character } }),
    );
    let answered = server.response(hover);
    assert!(answered["result"]["contents"].is_object(), "{answered}");
    server.notify("$/cancelRequest", json!({ "id": run }));
    let cancelled = server.response(run);
    assert_eq!(cancelled["error"]["code"], -32800, "{cancelled}");

    let run = send_verify(&mut server, &path);
    server.change(&path, &format!("{text}// edited\n"));
    let cancelled = server.response(run);
    assert_eq!(cancelled["error"]["code"], -32800, "{cancelled}");
    assert!(verdicts(&server.settle()).is_empty());
}

/// The verdict diagnostics `infracle.verify` publishes for `file` of the sample `dir`, as
/// (0-based line, message).
fn shown_on(dir: &str, file: &str) -> (String, Vec<(usize, String)>) {
    let tmp = copy_sample(dir);
    let path = fs::canonicalize(tmp.path()).unwrap().join(file);
    let text = fs::read_to_string(&path).unwrap();
    let (mut server, _) = Client::start(&[]);
    server.open(&path, &text);
    server.settle();
    assert!(verify(&mut server, &path, "estimate")
        .get("result")
        .is_some());
    let published = verdicts(&server.settle());
    let shown = published
        .get(&uri(&path))
        .into_iter()
        .flatten()
        .map(|d| {
            (
                d["range"]["start"]["line"].as_u64().unwrap() as usize,
                d["message"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    (text, shown)
}

/// The 0-based line that starts with `needle`.
fn line_of(text: &str, needle: &str) -> usize {
    text.lines().position(|l| l.starts_with(needle)).unwrap()
}

#[test]
fn a_property_a_compromise_check_and_an_outage_objective_sit_on_their_own_lines() {
    let (text, shown) = shown_on("failover", "failover-always.infra");
    let line = line_of(&text, "const OrdersNeverStops");
    assert!(
        shown
            .iter()
            .any(|(l, m)| *l == line && m.starts_with("property OrdersNeverStops: unmet")),
        "{shown:?}"
    );

    let (text, shown) = shown_on("compromise", "shop.infra");
    let line = line_of(&text, "resistsCompromise(Metrics, 1)");
    assert!(
        shown.iter().any(|(l, m)| *l == line
            && m.starts_with("resistsCompromise(Metrics, 1) from Internet: unmet")),
        "{shown:?}"
    );
    let met = line_of(&text, "resistsCompromise(Audit, 3)");
    assert!(
        shown.iter().all(|(l, _)| *l != met),
        "a met check shows nothing"
    );

    let (text, shown) = shown_on("checkout", "checkout-outage.infra");
    let line = line_of(&text, "const Storefront: Service");
    assert!(
        shown.iter().any(|(l, m)| *l == line
            && m.starts_with("outage objective 2/y:")
            && m.ends_with("unmet")),
        "{shown:?}"
    );
}

#[test]
fn a_verdict_written_in_the_base_is_shown_on_the_extends_line_of_the_variant() {
    let tmp = copy_sample("checkout");
    let dir = fs::canonicalize(tmp.path()).unwrap();
    let variant = dir.join("variant.infra");
    let text = "module shop.variant\nextends \"./checkout.infra\"\n";
    fs::write(&variant, text).unwrap();
    let (mut server, _) = Client::start(&[]);
    server.open(&variant, text);
    server.settle();
    assert!(verify(&mut server, &variant, "estimate")
        .get("result")
        .is_some());
    let published = verdicts(&server.settle());
    let shown = &published[&uri(&variant)];
    let survives = shown
        .iter()
        .find(|d| {
            d["message"]
                .as_str()
                .unwrap()
                .contains("survives(Checkout, LoseAz1): unmet")
        })
        .expect("the base's unmet check");
    assert_eq!(survives["range"]["start"]["line"], 1);
    let base = dir.join("checkout.infra");
    assert!(
        survives["message"]
            .as_str()
            .unwrap()
            .starts_with(&format!("in {}:51:1: ", base.display())),
        "{survives}"
    );
    assert!(
        !published.contains_key(&uri(&base)),
        "the base itself is not open"
    );
}

#[test]
fn a_new_run_of_the_same_model_stops_the_one_before() {
    let tmp = tempfile::tempdir().unwrap();
    let path = fs::canonicalize(tmp.path()).unwrap().join("big.infra");
    let text = slow_model(40);
    let (mut server, _) = Client::start(&[]);
    server.open(&path, &text);
    server.settle();
    let first = send_verify(&mut server, &path);
    let second = send_verify(&mut server, &path);
    let cancelled = server.response(first);
    assert_eq!(cancelled["error"]["code"], -32800, "{cancelled}");
    server.notify("$/cancelRequest", json!({ "id": second }));
    let cancelled = server.response(second);
    assert_eq!(cancelled["error"]["code"], -32800, "{cancelled}");
}
