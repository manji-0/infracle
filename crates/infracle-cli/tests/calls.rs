//! Calls through the provider (docs/callers.md, Decisions 2 to 4, Implemented (P54a)), through the binary: a message that a
//! relay passes on, a relay that calls, senders that are not read and callers that no state shows. The verdicts by hand are
//! in `prototype/permissions/language/calls.infra`, the variants of the shop in `prototype/compromise_proto.py`, and the
//! random comparison is `prototype/callers/random_calls.py`.

mod common;
use common::*;
use std::fs;

/// A server on the internet, and a subnet that nothing leads to.
const HEAD: &str = r#"const R: Region = { label: "r" }
const Internet: Network = { label: "internet" }
const Priv: Network = { label: "private" }
const Open: Firewall = { label: "open", allowsAll: true }
const Shut: Firewall = { label: "shut", allows: [] }
const Web: Component = { label: "web", type: "vm", in: R, attaches: [Internet], guardedBy: [Open] }
const Fns: Role = { label: "what is called", needs: 1 }
"#;
const FN: &str = r#"const Fn: Component = { label: "fn", type: "function", in: R, attaches: [Priv], guardedBy: [Shut], fulfils: [Fns] }
"#;

/// `FN` as the import writes it.
fn imported() -> String {
    FN.edit(
        "in: R",
        "in: R, marked: true, terraform: \"aws_lambda_function.fn\"",
    )
}

fn api(fields: &str) -> String {
    format!("const Api: Component = {{ label: \"api\", type: \"gateway\", in: R, {fields}, deliversTo: [Fns] }}\n")
}

fn run(command: &str, text: &str) -> Run {
    let (_dir, path) = fixture(&format!("{HEAD}{text}\n"));
    infracle(&[command, &path])
}

/// `base`, and a file that extends it with `more`.
fn run_over(command: &str, base: &str, more: &[&str]) -> Run {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("f0.infra"), format!("{HEAD}{base}\n")).unwrap();
    for (i, text) in more.iter().enumerate() {
        let text = format!("extends \"./f{i}.infra\"\n{text}\n");
        fs::write(dir.path().join(format!("f{}.infra", i + 1)), text).unwrap();
    }
    let last = dir.path().join(format!("f{}.infra", more.len()));
    infracle(&[command, last.to_str().unwrap()])
}

/// What each check comes to, in order.
fn verdicts(run: &Run) -> Vec<String> {
    assert!(!run.stdout.contains("error["), "{}", run.stdout);
    let checks = run.stdout.lines();
    let checks = checks.filter(|l| l.starts_with("cannot(") || l.starts_with("resistsCompromise("));
    checks
        .map(|l| l.split_once(": ").unwrap().1.to_string())
        .collect()
}

fn asked(text: &str) -> Vec<String> {
    verdicts(&run("verify", text))
}

/// The messages of `check` with `code`.
fn diagnosed(run: &Run, code: &str) -> Vec<String> {
    let lines = run.stdout.lines();
    lines
        .filter_map(|l| Some(l.split_once(&format!("[{code}]: "))?.1.to_string()))
        .collect()
}

/// Every verdict that `calls.infra` derives by hand. An `override` stands in a file of its own.
#[test]
fn the_cases_of_calls_have_the_verdicts_derived_by_hand() {
    let path = repo_root().join("prototype/permissions/language/calls.infra");
    let text = fs::read_to_string(path).unwrap();
    let (base, own): (Vec<&str>, Vec<&str>) = text.lines().partition(|l| {
        let own = ["override ", "resistsCompromise(", "cannot("];
        !own.iter().any(|w| l.starts_with(w))
    });
    let (checks, overrides): (Vec<&str>, Vec<&str>) =
        own.into_iter().partition(|l| !l.starts_with("override "));
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("base.infra"), base.join("\n")).unwrap();
    let mut variant = vec!["extends \"./base.infra\""];
    variant.extend(overrides);
    let (sentences, want): (Vec<&str>, Vec<&str>) =
        checks.iter().map(|l| l.split_once(" // ").unwrap()).unzip();
    // `verify` lists those of one kind and then those of the other.
    let kind = |word: &str| -> Vec<(&str, &str)> {
        let both = sentences.iter().copied().zip(want.iter().copied());
        both.filter(|(s, _)| s.starts_with(word)).collect()
    };
    let asked: Vec<(&str, &str)> = [kind("resists"), kind("cannot")].concat();
    variant.extend(asked.iter().map(|(s, _)| *s));
    let file = dir.path().join("model.infra");
    fs::write(&file, variant.join("\n")).unwrap();
    let got = verdicts(&infracle(&["verify", file.to_str().unwrap()]));
    assert_eq!(got.len(), asked.len());
    assert!(asked.len() > 60, "{}", asked.len());
    for ((sentence, want), got) in asked.iter().zip(&got) {
        assert!(got.starts_with(want), "{sentence}: {want}, not {got}");
    }
}

/// The variants of `compromise_proto.py`, on the shop.
#[test]
fn the_shop_with_calls_answers_as_the_prototype_does() {
    let oracle =
        fs::read_to_string(repo_root().join("crates/infracle-cli/tests/oracle/compromise.txt"))
            .unwrap();
    let shop =
        sample_text("compromise/shop.infra").edit("allows: [BastionSg] }", "allows: [FnSg] }");
    let parts = r#"
const FnSg: Firewall = { label: "f", allows: [] }
const LinkSg: Firewall = { label: "l", allows: [] }
const AppLinkSg: Firewall = { label: "a", allows: [LinkSg] }
const Fns: Role = { label: "r", needs: 1 }
const Links: Role = { label: "r", needs: 1 }
const Behind: Role = { label: "r", needs: 1 }
const Tg: Role = { label: "r", needs: 1 }
const Fn: Component = { label: "f", type: "function", in: Az1, attaches: [PrivateA], guardedBy: [FnSg], fulfils: [Fns] }
const App: Component = { label: "a", type: "vm", in: Az1, attaches: [PrivateA], guardedBy: [AppLinkSg], fulfils: [Behind] }
const VpcLink: Component = { label: "l", type: "link", in: Az1, attaches: [PrivateA], guardedBy: [LinkSg], fulfils: [Links], forwardsTo: [Behind] }
const Api: Component = { label: "a", type: "gateway", in: Tokyo, sendersAll: true, deliversTo: [Links] }
const Call: Component = { label: "c", type: "call", in: Tokyo, senders: [], deliversTo: [Fns], fulfils: [Tg] }
const Lb: Component = { label: "l", type: "lb", in: Az1, attaches: [PublicA], guardedBy: [AlbSg], forwardsTo: [Tg] }
"#;
    let base = format!("{shop}{parts}");
    let keeps = |field: &str, allows: &str| {
        base.edit(
            "forwardsTo: [Behind]",
            &format!("forwardsTo: [Behind], {field}: true"),
        )
        .edit("allows: [LinkSg]", &format!("allows: [{allows}]"))
    };
    let proxy = base
        .edit(
            r#"type: "lb", in: Az1, attaches: [PublicA], guardedBy: [AlbSg], forwardsTo: [Tg]"#,
            r#"type: "vm", in: Az1, attaches: [PrivateA], guardedBy: [FnSg], forwardsTo: [Tg], fulfils: [Proxies]"#,
        )
        + r#"const Proxies: Role = { label: "r", needs: 1 }
const Jobs: Component = { label: "j", type: "queue", in: Tokyo, senders: [AppA], deliversTo: [Proxies] }
"#;
    let marked = |text: &str| text.edit("type: \"function\"", "type: \"function\", marked: true");
    let unread = base.edit("senders: []", "sendersUnread: true");
    let bare = base.edit(
        "attaches: [PublicA], guardedBy: [AlbSg], forwardsTo: [Tg]",
        "attaches: [PublicA], guardedBy: [AlbSg], forwardsTo: [AppRole]",
    );
    let unread_bare = unread.edit(
        "attaches: [PublicA], guardedBy: [AlbSg], forwardsTo: [Tg]",
        "attaches: [PublicA], guardedBy: [AlbSg], forwardsTo: [AppRole]",
    );
    let models = [
        ("an API with a VPC link", base.clone()),
        (
            "an API that nobody may call",
            base.edit("sendersAll: true", "senders: []"),
        ),
        (
            "a link with keepsSource, the app allows the office",
            keeps("keepsSource", "CorpLan"),
        ),
        (
            "a link with keepsSource, the app allows nobody",
            keeps("keepsSource", ""),
        ),
        (
            "a link with passthrough, the app allows the office",
            keeps("passthrough", "CorpLan"),
        ),
        (
            "a link with passthrough, the app allows nobody",
            keeps("passthrough", ""),
        ),
        (
            "a plain link, the app allows the office",
            base.edit("allows: [LinkSg]", "allows: [CorpLan]"),
        ),
        ("a balancer with a function behind it", base.clone()),
        (
            "the balancer admits the office alone",
            base.edit(
                "guardedBy: [AlbSg], forwardsTo: [Tg]",
                "guardedBy: [BastionSg], forwardsTo: [Tg]",
            ),
        ),
        (
            "the balancer as a sender",
            bare.edit("senders: []", "senders: [Lb]"),
        ),
        ("a proxy that reads a queue", proxy),
        ("the senders are unread", unread_bare),
        ("callers that no state shows", marked(&bare)),
        ("nothing in doubt", bare),
    ];
    let mut lines = 0;
    for line in oracle
        .lines()
        .filter_map(|l| l.strip_prefix("variant call, "))
    {
        lines += 1;
        let of = |(label, _): &&(&str, String)| line.starts_with(&format!("{label}: "));
        let (label, model) = models
            .iter()
            .find(of)
            .unwrap_or_else(|| panic!("no model for {line}"));
        // The prototype has no built-in types, of which `Link` is one.
        let rest = line[label.len() + 2..].replace("Link from", "VpcLink from");
        let (check, want) = match rest.split_once(").from(") {
            // resistsCompromise(T, N).from(O): VERDICT
            Some((call, rest)) => {
                let (origin, want) = rest.split_once("): ").unwrap();
                (format!("{call}).from({origin})"), want.to_string())
            }
            // T from O: SETS
            None => {
                let (asked, sets) = rest.split_once(": ").unwrap();
                let (target, origin) = asked.split_once(" from ").unwrap();
                (
                    format!("resistsCompromise({target}, 0).from({origin})"),
                    sets.to_string(),
                )
            }
        };
        let (_dir, path) = fixture(&format!("{model}{check}\n"));
        let run = infracle(&["compromise", &path]);
        assert!(!run.stdout.contains("error["), "{}", run.stdout);
        let blocks: Vec<&str> = run.stdout.split("\n\n").collect();
        let block = blocks.last().unwrap();
        if rest.starts_with("resistsCompromise") {
            let head = block.lines().next().unwrap();
            let got = head.split_once(": ").unwrap().1;
            assert!(got.starts_with(&want), "{line}\n{block}");
        } else {
            let sets: Vec<&str> = block
                .lines()
                .filter(|l| l.starts_with("    {"))
                .map(str::trim)
                .collect();
            let sets = match sets.is_empty() {
                true => "none".to_string(),
                false => sets.join(", "),
            };
            assert_eq!(sets, want, "{line}\n{}", run.stdout);
        }
    }
    assert_eq!(lines, 23);
}

/// The reason names each part once, and each that is named is needed: with one fewer the check would be met.
#[test]
fn a_reason_names_what_the_check_rests_on_and_nothing_else() {
    let store = r#"const Store: Component = { label: "s", type: "s3", in: R }
const Deletes: PermissionSet = { label: "d", allow: [delete(Store)], trusts: [] }
"#;
    let api = api("sendersUnread: true");
    let other = r#"const Other: Component = { label: "o", type: "gateway", in: R, sendersUnread: true, deliversTo: [Elsewhere] }
const Elsewhere: Role = { label: "e", needs: 1 }
const Vm: Component = { label: "v", type: "vm", in: R, attaches: [Priv], guardedBy: [Shut], fulfils: [Elsewhere] }
"#;
    let checks = "resistsCompromise(Fn, 0)\nresistsCompromise(Vm, 0)\nresistsCompromise(Web, 0).from(Internet)";
    assert_eq!(
        asked(&format!("{FN}{api}{other}{checks}")),
        [
            "not decided (the senders of Api are not all read)",
            "not decided (the senders of Other are not all read)",
            "unmet"
        ]
    );
    // A chain of two, of which the second alone is enough, and one of which both are needed.
    let chain = r#"const Mid: Component = { label: "m", type: "queue", in: R, senders: [], sendersUnread: true, deliversTo: [Fns], fulfils: [Mids] }
const Mids: Role = { label: "m", needs: 1 }
const Top: Component = { label: "t", type: "topic", in: R, sendersUnread: true, deliversTo: [Mids] }
"#;
    let found = asked(&format!(
        "{FN}{chain}resistsCompromise(Fn, 0)\nresistsCompromise(Fn, 0).withPermissions()"
    ));
    for got in &found {
        let named = got.contains("Mid") as u8 + got.contains("Top") as u8;
        assert_eq!(named, 1, "{got}");
    }
    let two = format!(
        "{store}{}{}{}",
        FN.edit("fulfils", "runsAs: [Sends], fulfils"),
        api,
        r#"const Sends: PermissionSet = { label: "w", allow: [write(Vm2)], trusts: [] }
const Vm2: Component = { label: "v", type: "vm", in: R, attaches: [Priv], guardedBy: [Shut], runsAs: [Deletes2] }
const Deletes2: PermissionSet = { label: "d", allow: [delete(Store2)], trusts: [] }
const Store2: Component = { label: "s", type: "s3", in: R }
const Run: Component = { label: "r", type: "container", in: R, marked: true, runsAs: [Both] }
const Both: PermissionSet = { label: "b", allow: [delete(Store)], trusts: [] }
const Nil: PermissionSet = { label: "n", trusts: [] }
"#
    );
    // One attacker for both deeds, so both ways have to be open.
    let both = "cannot(Nil, both(delete(Store), delete(Store2))).from(Internet).withFootholds(2)";
    assert_eq!(
        asked(&format!("{two}{both}")),
        ["not decided (the senders of Api are not all read; Run may have callers that the model does not name)"]
    );
    assert_eq!(
        asked(&format!("{two}{both}").edit("withFootholds(2)", "withFootholds(1)")),
        ["met"]
    );
    // On no network as well: it is named for the one that has to be said first.
    let lone = imported().edit("attaches: [Priv], guardedBy: [Shut], ", "");
    assert_eq!(
        asked(&format!(
            "{lone}resistsCompromise(Fn, 0)\nresistsCompromise(Fn, 0).withPermissions()"
        )),
        ["not decided (Fn may have callers that the model does not name)"; 2]
    );
    // Also where a relay is in front of it.
    let lb = "const Lb: Component = { label: \"lb\", type: \"lb\", in: R, attaches: [Priv], guardedBy: [Shut], forwardsTo: [Fns] }\n";
    assert_eq!(
        asked(&format!("{lone}{lb}resistsCompromise(Fn, 0)")),
        ["not decided (Fn may have callers that the model does not name)"]
    );
    let two = lone.edit("Fn:", "Gn:").edit("function.fn", "function.gn") + &lone;
    let asks = "resistsCompromise(Fns, 0)";
    let got = asked(&format!("{two}{asks}"));
    assert_eq!(got[0].matches("n may have").count(), 1, "{got:?}");
    // Either would do, and it is the same one each time.
    for _ in 0..20 {
        assert_eq!(asked(&format!("{two}{asks}")), got);
    }
}

/// The provider calls a Cloud Run service and no task of ECS, though both are containers.
#[test]
fn the_type_says_which_container_is_called() {
    let of = |import: &str, ty: &str, address: &str| {
        let place = if ty == "EcsTask" { "Z" } else { "R" };
        let zone = "const Z: Zone = { label: \"z\", in: R }";
        let fun = format!("const Fn: {ty} = {{ label: \"fn\", in: {place}, attaches: [Priv], guardedBy: [Shut], fulfils: [Fns], marked: true{address} }}\n");
        let text = format!("{import}\n{HEAD}{zone}\n{fun}resistsCompromise(Fn, 0)\n");
        let (_dir, path) = fixture(&text);
        verdicts(&infracle(&["verify", &path])).remove(0)
    };
    let called = "not decided (Fn may have callers that the model does not name)";
    let (aws, gcp) = (
        "import { EcsTask } from \"aws\"",
        "import { CloudRun } from \"gcp\"",
    );
    assert_eq!(of(aws, "EcsTask", ""), "met");
    assert_eq!(of(gcp, "CloudRun", ""), called);
    // The resource counts before the type.
    let service = ", terraform: \"module.api.google_cloud_run_v2_service.fn\"";
    assert_eq!(of(aws, "EcsTask", service), called);
}

#[test]
fn a_check_that_is_not_decided_prints_its_sets_and_exits_with_2() {
    let text = format!(
        "{FN}{}resistsCompromise(Fn, 0)",
        api("senders: [Web], sendersUnread: true")
    );
    let run = run("compromise", &text);
    assert_eq!(run.code, 2, "{}", run.stdout);
    assert!(run.stdout.contains(
        "resistsCompromise(Fn, 0) from Internet: not decided (the senders of Api are not all read)\n  minimal compromise sets (size <= 3): 1\n    {Web}\n"
    ), "{}", run.stdout);
    assert!(run
        .stdout
        .starts_with("bounds: minimal compromise sets up to size 3; routes, firewalls and who may send or call only"));
    let (_dir, path) = fixture(&format!("{HEAD}{text}\n"));
    let one = infracle(&["compromise", &path, "--max-set", "1"]);
    assert!(one.stdout.contains("(size <= 1): 1"), "{}", one.stdout);
}

#[test]
fn each_wide_question_has_an_smt_lib_file() {
    let text = format!(
        "{HEAD}{}resistsCompromise(Fn, 0).withPermissions()\ncannot(Web, \"write\", Fn).withFootholds(0)\n",
        imported()
    );
    let (dir, path) = fixture(&text);
    let out = dir.path().join("smt");
    infracle(&["compromise", &path, "--smt2", out.to_str().unwrap()]);
    let read =
        |name: &str| fs::read_to_string(out.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert!(read("resists-1.smt2").contains("; the goal with at most 0 holes: unsat"));
    assert!(read("resists-1-open.smt2").contains("; the goal with at most 0 holes: sat"));
    assert!(read("cannot-1-open.smt2").contains("; the goal with at most 0 holes: unsat"));
}

/// `noUnseenCallers`, on the function or its account, and in a file that extends the generated one.
#[test]
fn the_claim_settles_an_imported_function_and_not_unread_senders() {
    let check = "resistsCompromise(Fn, 1)";
    let undecided = "not decided (Fn may have callers that the model does not name)";
    let claim = "override Fn { noUnseenCallers: true }\n";
    let over = |base: &str, more: &str| verdicts(&run_over("verify", base, &[more]));
    assert_eq!(over(&imported(), check), [undecided]);
    assert_eq!(over(&imported(), &format!("{claim}{check}")), ["met"]);
    let placed = imported().edit("in: R", "in: R, account: Prod")
        + "const Prod: Account = { label: \"p\", partOf: Org }\nconst Org: Account = { label: \"o\" }\n";
    for account in ["Prod", "Org"] {
        let claim = format!("override {account} {{ noUnseenCallers: true }}\n");
        assert_eq!(over(&placed, &format!("{claim}{check}")), ["met"]);
        // What the function says itself counts first.
        let but = "override Fn { noUnseenCallers: false }\n";
        assert_eq!(over(&placed, &format!("{claim}{but}{check}")), [undecided]);
    }
    let fed = imported() + &api("sendersUnread: true");
    let unread = "not decided (the senders of Api are not all read)";
    assert_eq!(over(&fed, &format!("{claim}{check}")), [unread]);
    let read = "override Api { sendersUnread: false }\n";
    assert_eq!(over(&fed, &format!("{read}{check}")), [undecided]);
    assert_eq!(over(&fed, &format!("{claim}{read}{check}")), ["met"]);
}

/// The later word on who sends settles `sendersUnread`, in whichever file of the chain it stands.
#[test]
fn an_override_of_who_sends_settles_what_was_not_read() {
    let base = |fields: &str| format!("{FN}{}", api(fields));
    let check = "resistsCompromise(Fn, 0)";
    let over = |fields: &str, more: &[&str]| {
        let mut more: Vec<String> = more
            .iter()
            .map(|m| format!("override Api {{ {m} }}"))
            .collect();
        more.last_mut().unwrap().push_str(&format!("\n{check}"));
        let more: Vec<&str> = more.iter().map(String::as_str).collect();
        verdicts(&run_over("verify", &base(fields), &more)).remove(0)
    };
    let open = "not decided (the senders of Api are not all read)";
    let part = "senders: [Web], sendersUnread: true";
    for settled in [
        "sendersUnread: false",
        "senders: []",
        "sendersAll: false",
        "senders: [Web]",
    ] {
        assert_eq!(over("sendersUnread: true", &[settled]), "met", "{settled}");
        assert_eq!(over(part, &[settled]), "met", "{settled}");
    }
    assert_eq!(over("sendersUnread: true", &["sendersAll: true"]), "unmet");
    assert_eq!(over(part, &["sendersAll: true"]), "unmet");
    // An override of something else, or one that says it again, settles nothing.
    assert_eq!(over(part, &["label: \"x\""]), open);
    assert_eq!(over(part, &["senders: [], sendersUnread: true"]), open);
    assert_eq!(over("senders: []", &["sendersUnread: true"]), open);
    assert_eq!(over(part, &["senders: []", "sendersUnread: true"]), open);
    assert_eq!(
        over("senders: []", &["sendersUnread: true", "senders: [Web]"]),
        "met"
    );
}

#[test]
fn what_says_two_things_of_the_senders_is_an_error() {
    let invalid = |text: &str| {
        let run = run("check", text);
        assert_eq!(run.code, 1, "{}", run.stdout);
        diagnosed(&run, "InvalidClause")
    };
    let everyone = "component `Api` has `sendersUnread: true` and `sendersAll: true`; everyone may send, so nobody is left whom the state does not name";
    assert_eq!(
        invalid(&format!(
            "{FN}{}",
            api("sendersAll: true, sendersUnread: true")
        )),
        [everyone]
    );
    let lone = "const Q: Component = { label: \"q\", type: \"queue\", in: R, sendersUnread: true }";
    assert_eq!(
        invalid(lone),
        ["component `Q` has `sendersUnread` and no `deliversTo`; only a channel has senders"]
    );
    let base = format!("{FN}{}", api("sendersAll: true"));
    let run = run_over("check", &base, &["override Api { sendersUnread: true }"]);
    assert_eq!(diagnosed(&run, "InvalidClause"), [everyone]);
    // Beside `senders` alone, `sendersAll` stays the error it was.
    let base = format!("{FN}{}", api("senders: [Web]"));
    let run = run_over("check", &base, &["override Api { sendersAll: true }"]);
    assert_eq!(diagnosed(&run, "InvalidClause").len(), 1);
    for fine in [
        "senders: [Web], sendersUnread: true",
        "sendersAll: false, sendersUnread: true",
        "sendersAll: true, sendersUnread: false",
        "sendersUnread: false",
    ] {
        let run = self::run("check", &format!("{FN}{}", api(fine)));
        assert_eq!(run.code, 0, "{fine}: {}", run.stdout);
        assert!(diagnosed(&run, "UnrestrictedChannel").is_empty(), "{fine}");
    }
}

/// What a taken over machine calls, step by step.
#[test]
fn the_chain_says_who_calls_and_where_a_message_goes_on() {
    let text = r#"const Lb: Component = { label: "lb", type: "lb", in: R, attaches: [Internet], guardedBy: [Open], forwardsTo: [Tg] }
const Tg: Role = { label: "tg", needs: 1 }
const Call: Component = { label: "call", type: "call", in: R, senders: [], deliversTo: [Fns], fulfils: [Tg] }
const Api: Component = { label: "api", type: "gateway", in: R, senders: [Fn], deliversTo: [Links] }
const Links: Role = { label: "links", needs: 1 }
const LinkSg: Firewall = { label: "l", allows: [] }
const VpcLink: Component = { label: "link", type: "link", in: R, attaches: [Priv], guardedBy: [LinkSg], forwardsTo: [Apps], fulfils: [Links] }
const Apps: Role = { label: "apps", needs: 1 }
const AppSg: Firewall = { label: "a", allows: [LinkSg] }
const App: Component = { label: "app", type: "rdbms", in: R, attaches: [Priv], guardedBy: [AppSg], fulfils: [Apps] }
resistsCompromise(App, 1).withPermissions()
"#;
    let run = run("verify", &format!("{FN}{text}"));
    assert_eq!(run.code, 1);
    assert!(
        run.stdout.contains(
            "  exploited: Fn
  Internet connects to Lb
  Lb forwards to Call
  Call delivers to Fn, which is exploited
  Fn puts a message in Api
  Api delivers to VpcLink
  VpcLink forwards to App
"
        ),
        "{}",
        run.stdout
    );
}

/// Nobody needs a network to call what everybody may call. A model of functions alone has none.
#[test]
fn a_model_without_a_network_has_callers_too() {
    let text = r#"const Fns: Role = { label: "f", needs: 1 }
const Api: Component = { label: "api", type: "gateway", scope: "global", sendersAll: true, deliversTo: [Fns] }
const Fn: Component = { label: "fn", type: "function", scope: "global", fulfils: [Fns], runsAs: [Deletes], marked: true, noUnseenCallers: true }
const Store: Component = { label: "s", type: "s3", scope: "global" }
const Deletes: PermissionSet = { label: "d", allow: [delete(Store)], trusts: [] }
const Nil: PermissionSet = { label: "n", trusts: [] }
cannot(Nil, "delete", Store).withFootholds(0)
cannot(Nil, "delete", Store).withFootholds(1)
"#;
    let ask = |text: &str| {
        let (_dir, path) = fixture(text);
        verdicts(&infracle(&["verify", &path]))
    };
    assert_eq!(ask(text), ["met", "unmet"]);
    let nobody = text.edit("sendersAll: true", "senders: []");
    assert_eq!(ask(&nobody), ["met", "met"]);
    let unclaimed = nobody.edit("noUnseenCallers: true", "noUnseenCallers: false");
    let open = "not decided (Fn may have callers that the model does not name)";
    assert_eq!(ask(&unclaimed), ["met", open]);
}

/// A function of an import that somebody made a channel as well: a call runs it.
#[test]
fn a_function_that_sends_on_is_taken_over_by_a_call() {
    let text = r#"const Fn: Component = { label: "fn", type: "function", in: R, fulfils: [Fns], runsAs: [Deletes], senders: [], deliversTo: [Next], marked: true, noUnseenCallers: true }
const Next: Role = { label: "next", needs: 1 }
const Vm: Component = { label: "vm", type: "vm", in: R, attaches: [Priv], guardedBy: [Shut], runsAs: [Reads], fulfils: [Next] }
const Reads: PermissionSet = { label: "d", allow: [], trusts: [] }
const Store: Component = { label: "s", type: "s3", in: R }
const Deletes: PermissionSet = { label: "d", allow: [delete(Store)], trusts: [] }
resistsCompromise(Store, 1).withPermissions()
"#;
    let api = api("sendersAll: true");
    assert_eq!(asked(&format!("{api}{text}")), ["unmet"]);
    // Without permissions its place alone counts.
    let placed = text.edit(
        "fulfils: [Fns], runsAs",
        "attaches: [Priv], fulfils: [Fns], runsAs",
    );
    let db = r#"const DbSg: Firewall = { label: "db", allows: [Fn] }
const Db: Component = { label: "db", type: "rdbms", in: R, attaches: [Priv], guardedBy: [DbSg] }
resistsCompromise(Db, 0)
resistsCompromise(Db, 1)
"#;
    assert_eq!(
        asked(&format!("{api}{placed}{db}")),
        ["unmet", "met", "unmet"]
    );
}

#[test]
fn a_relay_that_connects_to_a_function_is_told_to_call_it() {
    let lb = |to: &str| {
        format!("const Lb: Component = {{ label: \"lb\", type: \"lb\", in: R, attaches: [Internet], guardedBy: [Open], forwardsTo: [{to}] }}\n")
    };
    let check = "resistsCompromise(Fn, 0)\n";
    let told = |text: &str| diagnosed(&run("check", text), "ConnectsToFunction");
    assert_eq!(
        told(&format!("{FN}{}{check}", lb("Fns"))),
        ["`Lb` forwards to `Fn`, which the provider calls: this is read as a connection, which a firewall or a missing route stops, and a call is stopped by neither; let `forwardsTo` name a role that a channel fulfils, with `senders: []` and `deliversTo` the role of what is called"]
    );
    // It warns and changes no verdict: what somebody wrote means what it says.
    assert_eq!(asked(&format!("{FN}{}{check}", lb("Fns"))), ["met"]);
    // Only where a check reads the network.
    assert!(told(&format!("{FN}{}", lb("Fns"))).is_empty());
    let call = "const Tg: Role = { label: \"tg\", needs: 1 }\nconst Call: Component = { label: \"c\", type: \"call\", in: R, senders: [], deliversTo: [Fns], fulfils: [Tg] }\n";
    assert!(told(&format!("{FN}{call}{}{check}", lb("Tg"))).is_empty());
    assert!(told(&format!("{FN}{call}{}{check}", lb("Tg, Fns"))).is_empty());
    // A channel that the balancer does not call is no way from it.
    assert_eq!(told(&format!("{FN}{call}{}{check}", lb("Fns"))).len(), 1);
    // One that the import wrote is called as it stands.
    let text = format!("{}{}{check}", imported(), lb("Fns"));
    assert!(told(&text).is_empty());
    assert_eq!(asked(&text), ["unmet"]);
    let vm = FN.edit("type: \"function\"", "type: \"vm\"");
    assert!(told(&format!("{vm}{}{check}", lb("Fns"))).is_empty());
}

/// The warnings that calls would make false.
#[test]
fn a_warning_stays_true_of_what_is_called() {
    let check = "resistsCompromise(Fn, 0)\n";
    // A relay that calls does send.
    let lb = "const Lb: Component = { label: \"lb\", type: \"lb\", in: R, attaches: [Internet], guardedBy: [Open], forwardsTo: [Tg] }\n\
              const Tg: Role = { label: \"tg\", needs: 1 }\n";
    let call = "const Call: Component = { label: \"c\", type: \"call\", in: R, senders: [Lb], deliversTo: [Fns], fulfils: [Tg] }\n";
    let never = |text: &str| diagnosed(&run("check", text), "NeverConnects").len();
    assert_eq!(never(&format!("{FN}{lb}{call}{check}")), 0);
    let vm = "const Vm: Component = { label: \"v\", type: \"vm\", in: R, attaches: [Priv], guardedBy: [Shut], fulfils: [Tg] }\n";
    let named = call.edit(", fulfils: [Tg]", "") + vm;
    assert_eq!(never(&format!("{FN}{lb}{named}{check}")), 1);

    // A function of an import on no network is called, and `attaches` would not help.
    let unattached = |text: &str| diagnosed(&run("check", text), "Unattached");
    let lone = imported().edit("attaches: [Priv], guardedBy: [Shut], ", "");
    assert!(unattached(&format!("{lone}{check}")).is_empty());
    let guarded = imported().edit("attaches: [Priv], ", "");
    assert_eq!(
        unattached(&format!("{guarded}{check}")),
        ["`Fn` attaches no network, so the compromise checks read it as connecting to nothing; write `attaches`"]
    );
    // One that somebody wrote is told as before.
    let written = FN.edit("attaches: [Priv], guardedBy: [Shut], ", "");
    assert_eq!(unattached(&format!("{written}{check}")).len(), 1);
    // A relay that a message gets to, on no network.
    let link = "const VpcLink: Component = { label: \"l\", type: \"link\", in: R, forwardsTo: [Tg], fulfils: [Links] }\n\
                const Links: Role = { label: \"l\", needs: 1 }\n\
                const Tg: Role = { label: \"tg\", needs: 1 }\n\
                const Gate: Component = { label: \"g\", type: \"gateway\", in: R, sendersAll: true, deliversTo: [Links] }\n";
    let to_vm = format!("{FN}{link}{vm}resistsCompromise(Vm, 0)");
    assert_eq!(
        unattached(&to_vm),
        ["`VpcLink` attaches no network, so nobody knows who connects to it, or to whom it passes on what a message brings, and a check that this decides is not decided; write `attaches`"]
    );
    let to_vm = to_vm.edit(
        "attaches: [Priv], guardedBy: [Shut], fulfils: [Tg]",
        "attaches: [Priv], fulfils: [Tg]",
    );
    assert_eq!(
        asked(&to_vm),
        ["not decided (VpcLink attaches to no network)"]
    );
    // Nor does anybody know who connects to one that only calls, which matters where no message gets to it.
    let calls = call.edit("senders: [Lb]", "senders: []");
    let calls = format!("{FN}{link}{calls}{check}");
    assert_eq!(asked(&calls), ["unmet"]);
    let shut = calls.edit("sendersAll: true", "senders: []");
    assert_eq!(
        asked(&shut),
        ["not decided (VpcLink attaches to no network)"]
    );
    assert_eq!(unattached(&shut).len(), 1);

    // A claim that settles nothing.
    let vacuous = |text: &str| diagnosed(&run("check", text), "VacuousClaim");
    let claim = |text: &str| text.edit("in: R", "in: R, noUnseenCallers: true");
    assert!(vacuous(&claim(&imported())).is_empty());
    assert_eq!(vacuous(&claim(FN)).len(), 1);
    let account = "const Prod: Account = { label: \"p\", noUnseenCallers: true }\n";
    let placed = |text: &str| text.edit("in: R", "in: R, account: Prod");
    assert_eq!(vacuous(&format!("{account}{}", imported())).len(), 1);
    assert_eq!(vacuous(&format!("{account}{}", placed(FN))).len(), 1);
    assert!(vacuous(&format!("{account}{}", placed(&imported()))).is_empty());
    let own = placed(&imported()).edit("in: R", "in: R, noUnseenCallers: false");
    assert_eq!(vacuous(&format!("{account}{own}")).len(), 1);
}

/// Where the origin gets to no component a route may be missing. That anybody may use some channel does not find it.
#[test]
fn an_open_channel_beside_an_import_does_not_hide_a_missing_route() {
    let text = r#"const Far: Network = { label: "far" }
const Db: Component = { label: "db", type: "rdbms", in: R, attaches: [Priv], guardedBy: [Shut] }
resistsCompromise(Db, 0).from(Far)
"#;
    let lost = "not decided (the origin reaches no component)";
    let api = api("sendersAll: true");
    let claimed = imported().edit("in: R", "in: R, noUnseenCallers: true");
    assert_eq!(asked(&format!("{claimed}{text}")), [lost]);
    assert_eq!(asked(&format!("{claimed}{api}{text}")), [lost]);
    // In a model that somebody wrote it says that he thought of the ways in (docs/compromise.md, S3a).
    assert_eq!(asked(&format!("{FN}{api}{text}")), ["met"]);
}

/// Import, an intent, `drift` and `import --check`: a claim is the user's word, and no difference.
#[test]
fn drift_takes_the_claim_as_the_users_word_and_compares_unread_senders() {
    let state = repo_root().join("prototype/terraform/qsecure.tfstate.json");
    let state = state.to_str().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (base, intent) = (
        dir.path().join("generated.infra"),
        dir.path().join("intent.infra"),
    );
    let made = infracle(&["import", "terraform", state, "-o", base.to_str().unwrap()]);
    assert_eq!(made.code, 0, "{}", made.stderr);
    let drift = |more: &str| {
        let text = format!(
            "extends \"./generated.infra\"\nresistsCompromise(LambdaFunctionNotifier, 0)\n{more}\n"
        );
        fs::write(&intent, text).unwrap();
        let run = infracle(&["drift", intent.to_str().unwrap(), state]);
        let bounds = "bounds: declarations with a `terraform` address";
        assert!(
            run.stdout.starts_with(bounds),
            "{}{}",
            run.stdout,
            run.stderr
        );
        diagnosed(&run, "DriftMismatch")
    };
    assert!(drift("").is_empty());
    assert!(drift("override LambdaFunctionNotifier { noUnseenCallers: true }").is_empty());
    assert!(drift("override AwsAccount111122223333 { noUnseenCallers: true }").is_empty());
    // Anyone may send to it, so nobody is left whom the state does not name.
    let open = "override SqsQueueOpen { sendersAll: false, senders: [], sendersUnread: true }";
    let unread = drift(open);
    assert_eq!(unread.len(), 1, "{unread:?}");
    assert!(
        unread[0].contains("sendersUnread: model true, state false"),
        "{unread:?}"
    );
    let check = infracle(&[
        "import",
        "terraform",
        state,
        "--check",
        "-o",
        base.to_str().unwrap(),
    ]);
    assert_eq!(check.code, 0, "{}{}", check.stdout, check.stderr);
}
