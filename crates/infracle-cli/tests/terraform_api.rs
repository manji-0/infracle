//! Who may call through Amazon API Gateway (docs/callers.md, Specification of P54c): a row of the specification each,
//! with the verdict where a wrong `met` is near.
//!
//! What an import writes is compared as one line: `Open[all] > worker; Calls[unread]` says that the open channel of the
//! API has `sendersAll` and delivers to the function `worker`, whose own calls have a trace.

mod common;
use common::*;
use serde_json::{json, Value};

const A: &str = "111111111111";
const B: &str = "222222222222";
const FN: &str = "arn:aws:lambda:ap-northeast-1:111111111111:function:worker";
const JOBS: &str = "arn:aws:sqs:ap-northeast-1:111111111111:jobs";
const QUEUE_URL: &str = "https://sqs.ap-northeast-1.amazonaws.com/111111111111/jobs";
const NEWS: &str = "arn:aws:sns:ap-northeast-1:111111111111:news";
const EXEC: &str = "arn:aws:execute-api:ap-northeast-1:111111111111:a1";

/// Marks an attribute that a table takes away.
const GONE: &str = "(gone)";

fn res(address: &str, mut values: Value) -> Value {
    let (tf_type, name) = address.split_once('.').unwrap();
    let v = values.as_object_mut().unwrap();
    v.entry("id").or_insert(json!(name));
    v.entry("region").or_insert(json!("ap-northeast-1"));
    json!({"address": address, "mode": "managed", "type": tf_type, "name": name, "schema_version": 0, "values": values})
}

fn with(mut r: Value, more: Value) -> Value {
    for (k, v) in more.as_object().unwrap() {
        match v == GONE {
            true => r["values"].as_object_mut().unwrap().remove(k),
            false => r["values"]
                .as_object_mut()
                .unwrap()
                .insert(k.clone(), v.clone()),
        };
    }
    r
}

fn doc(statements: Value) -> String {
    json!({"Version": "2012-10-17", "Statement": statements}).to_string()
}

fn arn_of(name: &str) -> String {
    FN.replace("worker", name)
}

/// The URI by which API Gateway calls a function.
fn invoke(function: &str) -> String {
    format!(
        "arn:aws:apigateway:ap-northeast-1:lambda:path/2015-03-31/functions/{function}/invocations"
    )
}

fn function_as(name: &str, role: &str) -> Value {
    res(
        &format!("aws_lambda_function.{name}"),
        json!({"function_name": name, "arn": arn_of(name), "role": format!("arn:aws:iam::{A}:role/{role}"),
               "environment": [], "vpc_config": [], "kms_key_arn": ""}),
    )
}

fn function(name: &str) -> Value {
    function_as(name, "none")
}

fn role(name: &str, statements: Value) -> Value {
    let trust = json!([{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "lambda.amazonaws.com"}}]);
    res(
        &format!("aws_iam_role.{name}"),
        json!({"name": name, "arn": format!("arn:aws:iam::{A}:role/{name}"), "assume_role_policy": doc(trust),
               "permissions_boundary": "", "managed_policy_arns": [],
               "inline_policy": [{"name": "p", "policy": doc(statements)}]}),
    )
}

fn may(action: &str, on: &str) -> Value {
    json!([{"Effect": "Allow", "Action": action, "Resource": on}])
}

fn permission(more: Value) -> Value {
    let p = res(
        "aws_lambda_permission.api",
        json!({"function_name": "worker", "action": "lambda:InvokeFunction", "principal": "apigateway.amazonaws.com",
               "source_arn": format!("{EXEC}/*/*")}),
    );
    with(p, more)
}

fn api(protocol: &str) -> Value {
    res(
        "aws_apigatewayv2_api.a",
        json!({"id": "a1", "name": "a", "protocol_type": protocol, "execution_arn": EXEC, "body": null, "target": null,
               "arn": "arn:aws:apigateway:ap-northeast-1::/apis/a1"}),
    )
}

fn integration(more: Value) -> Value {
    let i = res(
        "aws_apigatewayv2_integration.i",
        json!({"id": "i1", "api_id": "a1", "integration_type": "AWS_PROXY", "connection_type": "INTERNET",
               "integration_uri": invoke(FN)}),
    );
    with(i, more)
}

fn route(name: &str, more: Value) -> Value {
    let r = res(
        &format!("aws_apigatewayv2_route.{name}"),
        json!({"api_id": "a1", "route_key": format!("GET /{name}"), "authorization_type": "NONE",
               "target": "integrations/i1"}),
    );
    with(r, more)
}

fn stage(more: Value) -> Value {
    let s = res(
        "aws_apigatewayv2_stage.s",
        json!({"api_id": "a1", "name": "$default", "auto_deploy": true}),
    );
    with(s, more)
}

fn imported(resources: &[Value]) -> String {
    let state = json!({"format_version": "1.0", "terraform_version": "1.17.0",
                       "values": {"root_module": {"resources": resources}}});
    let (_dir, path) = fixture(&state.to_string());
    let r = infracle(&["import", "terraform", &path]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    r.stdout
}

/// The names in the list `key` of a declaration.
fn names<'m>(line: &'m str, key: &str) -> Vec<&'m str> {
    let start = format!(" {key}: [");
    let Some(at) = line.find(&start) else {
        return Vec::new();
    };
    let rest = &line[at + start.len()..];
    let list = &rest[..rest.find(']').unwrap()];
    list.split(", ").filter(|n| !n.is_empty()).collect()
}

/// The name of the resource of a declaration, without its type.
fn short(line: &str) -> &str {
    let label = line.split("label: \"").nth(1).unwrap();
    let label = &label[..label.find('"').unwrap()];
    label.split_once('.').map_or(label, |(_, name)| name)
}

/// The channels of the APIs and that of the calls of `worker`, in one line.
fn channels(model: &str) -> String {
    let decls: Vec<&str> = model.lines().filter(|l| l.starts_with("const ")).collect();
    let name = |l: &str| l[6..l.find(':').unwrap()].to_string();
    let find = |n: &str| decls.iter().find(|l| name(l) == n).copied();
    let mut out = Vec::new();
    for l in &decls {
        let is_api = l.contains(" type: \"api\"");
        if !is_api && name(l) != "LambdaFunctionWorkerCalls" {
            continue;
        }
        let kind = ["Open", "Iam", "Token", "Calls"];
        let kind = kind.iter().find(|k| name(l).ends_with(**k)).unwrap();
        let mut who: Vec<&str> = match l.contains("sendersAll: true") {
            true => vec!["all"],
            false => {
                let all = names(l, "senders").into_iter();
                all.map(|n| find(n).map_or("?", short)).collect()
            }
        };
        if l.contains("sendersUnread: true") {
            who.push("unread");
        }
        let mut text = format!("{kind}[{}]", who.join(" "));
        if is_api {
            let to = names(l, "deliversTo");
            let mut members: Vec<&str> = Vec::new();
            for role in to {
                assert!(find(role).is_some(), "{role} dangles in\n{model}");
                let of = decls.iter().filter(|d| names(d, "fulfils").contains(&role));
                members.extend(of.map(|d| short(d)));
            }
            text = format!("{text} > {}", members.join(" "));
        }
        out.push(text);
    }
    // The import declares the channels of the APIs last; a row has them first.
    out.sort_by_key(|t| t.starts_with("Calls"));
    out.join("; ")
}

/// What `resistsCompromise(<part>, <n>)` says once the user knows of every other caller.
fn ask(model: &str, part: &str, n: u32) -> String {
    let mut model = model.replace(": Account = { ", ": Account = { noUnseenCallers: true, ");
    if !model.contains("const Internet: ") {
        model.push_str("\nconst Internet: Network = { label: \"internet\" }\n");
    }
    model.push_str(&format!(
        "const Edge: Component = {{ label: \"edge\", type: \"vm\", attaches: [Internet], compromisable: false }}\n\
         resistsCompromise({part}, {n})\n"
    ));
    let (_dir, path) = fixture(&model);
    let run = infracle(&["compromise", &path]);
    let head = format!("resistsCompromise({part}, {n}) from Internet: ");
    let mut lines = run.stdout.lines();
    let found = lines.find_map(|l| l.strip_prefix(&head));
    let found = found.unwrap_or_else(|| panic!("{}{}", run.stdout, run.stderr));
    found.split(" (").next().unwrap().to_string()
}

fn verdict(model: &str) -> String {
    ask(model, "LambdaFunctionWorker", 0)
}

/// A row: what it is of, the resources beside the function `worker`, the channels, and the verdict on it.
type Row = (&'static str, Vec<Value>, &'static str, &'static str);

fn check(rows: Vec<Row>) {
    let mut wrong = Vec::new();
    for (what, more, want, says) in rows {
        let mut all = vec![function("worker")];
        all.extend(more);
        let model = imported(&all);
        let (got, said) = (channels(&model), verdict(&model));
        if got != want || said != says {
            wrong.push(format!("{what}:\n   {got} | {said}\n   {want} | {says}"));
        }
    }
    assert!(wrong.is_empty(), "got, then wanted\n{}", wrong.join("\n"));
}

// ---- HTTP and WebSocket APIs ---------------------------------------------------------------------------------

#[test]
fn a_route_is_of_the_kind_of_its_authorization() {
    let http = |auth: Value| {
        vec![
            api("HTTP"),
            integration(json!({})),
            route("r", json!({"authorization_type": auth})),
            stage(json!({})),
        ]
    };
    let key = {
        let mut all = http(json!("NONE"));
        all[2]["values"]["api_key_required"] = json!(true);
        all
    };
    let mut both = http(json!("AWS_IAM"));
    both.push(route("health", json!({})));
    check(vec![
        (
            "no authorization",
            http(json!("NONE")),
            "Open[all] > worker",
            "unmet",
        ),
        ("an API key", key, "Open[all] > worker", "unmet"),
        (
            "one that the state does not give",
            http(json!(null)),
            "Open[all] > worker",
            "unmet",
        ),
        (
            "an empty one",
            http(json!("")),
            "Open[all] > worker",
            "unmet",
        ),
        (
            "one of another word",
            http(json!("aws_iam")),
            "Open[all] > worker",
            "unmet",
        ),
        ("IAM", http(json!("AWS_IAM")), "Iam[] > worker", "met"),
        (
            "a token of an issuer",
            http(json!("JWT")),
            "Token[unread] > worker",
            "not decided",
        ),
        (
            "a Lambda authorizer",
            http(json!("CUSTOM")),
            "Token[unread] > worker",
            "not decided",
        ),
        (
            "two routes to one integration",
            both,
            "Open[all] > worker; Iam[] > worker",
            "unmet",
        ),
    ]);
}

/// Only an HTTP or a WebSocket API whose stages deploy by themselves surely runs what the state holds.
#[test]
fn what_is_deployed_may_ask_for_less() {
    let with_stages = |stages: Vec<Value>| {
        let iam = route("r", json!({"authorization_type": "AWS_IAM"}));
        let mut all = vec![api("HTTP"), integration(json!({})), iam];
        all.extend(stages);
        all
    };
    let other = |more: Value| {
        let mut s = stage(more);
        s["address"] = json!("aws_apigatewayv2_stage.other");
        s
    };
    let unread = "Iam[unread] > worker";
    check(vec![
        ("no stage", with_stages(vec![]), unread, "not decided"),
        (
            "one that deploys by itself",
            with_stages(vec![stage(json!({}))]),
            "Iam[] > worker",
            "met",
        ),
        (
            "one that does not",
            with_stages(vec![stage(json!({"auto_deploy": false}))]),
            unread,
            "not decided",
        ),
        (
            "one that does not say",
            with_stages(vec![stage(json!({"auto_deploy": null}))]),
            unread,
            "not decided",
        ),
        (
            "one of the two",
            with_stages(vec![stage(json!({})), other(json!({"auto_deploy": false}))]),
            unread,
            "not decided",
        ),
        (
            "one of another API",
            with_stages(vec![stage(json!({"api_id": "a2"}))]),
            unread,
            "not decided",
        ),
        (
            "one of no API that is given",
            with_stages(vec![stage(json!({"api_id": null}))]),
            unread,
            "not decided",
        ),
        (
            "one more of no API that is given",
            with_stages(vec![
                stage(json!({})),
                other(json!({"api_id": null, "auto_deploy": false})),
            ]),
            unread,
            "not decided",
        ),
    ]);
}

#[test]
fn a_websocket_api_asks_at_connect_alone() {
    let ws = |protocol: &str, routes: Vec<Value>| {
        let mut all = vec![api(protocol), integration(json!({})), stage(json!({}))];
        all.extend(routes);
        all
    };
    let on = |name: &str, key: Value, auth: &str, target: Value| {
        route(
            name,
            json!({"route_key": key, "authorization_type": auth, "target": target}),
        )
    };
    let to = || json!("integrations/i1");
    let connect = |auth: &str| on("connect", json!("$connect"), auth, json!(null));
    check(vec![
        (
            "an open route under a $connect that asks",
            ws(
                "WEBSOCKET",
                vec![connect("AWS_IAM"), on("say", json!("say"), "NONE", to())],
            ),
            // It deploys by hand, so what it runs may ask for nothing.
            "Iam[unread] > worker",
            "not decided",
        ),
        (
            "a route that asks under an open $connect",
            ws(
                "WEBSOCKET",
                vec![connect("NONE"), on("say", json!("say"), "AWS_IAM", to())],
            ),
            "Open[all] > worker",
            "unmet",
        ),
        (
            "no $connect",
            ws("WEBSOCKET", vec![on("say", json!("say"), "AWS_IAM", to())]),
            "Open[all] > worker",
            "unmet",
        ),
        (
            "an integration without a route",
            ws("WEBSOCKET", vec![connect("AWS_IAM")]),
            "Open[all] > worker; Iam[unread] > worker",
            "unmet",
        ),
        (
            "a route without a key, which may be $connect",
            ws(
                "WEBSOCKET",
                vec![connect("AWS_IAM"), on("say", json!(null), "NONE", to())],
            ),
            "Open[all] > worker; Iam[unread] > worker",
            "unmet",
        ),
        (
            "a protocol that the state does not give",
            ws("", vec![on("say", json!("say"), "AWS_IAM", to())]),
            "Open[all] > worker; Iam[unread] > worker",
            "unmet",
        ),
    ]);
}

#[test]
fn what_is_not_matched_is_open_or_a_trace() {
    let iam = |more: Value| with(route("r", json!({"authorization_type": "AWS_IAM"})), more);
    let http = |i: Value, routes: Vec<Value>| {
        let mut all = vec![api("HTTP"), i, stage(json!({}))];
        all.extend(routes);
        all
    };
    let i = || integration(json!({}));
    let same = || iam(json!({}));
    let encoded = invoke(&FN.replace(':', "%3A"));
    check(vec![(
        "a URI that is encoded",
        http(
            integration(json!({"integration_uri": encoded})),
            vec![same()],
        ),
        "Iam[] > worker",
        "met",
    )]);
    check(vec![
        (
            "an integration without a route",
            http(i(), vec![]),
            "Open[all] > worker",
            "unmet",
        ),
        (
            "a route to another integration",
            http(i(), vec![iam(json!({"target": "integrations/i2"}))]),
            "Open[all] > worker",
            "unmet",
        ),
        (
            "a route that does not say to which",
            http(i(), vec![same(), route("x", json!({"target": null}))]),
            "Open[all] > worker; Iam[] > worker",
            "unmet",
        ),
        (
            "the only route does not say to which",
            http(i(), vec![iam(json!({"target": null}))]),
            "Open[all] > worker; Iam[] > worker",
            "unmet",
        ),
        (
            "a route that does not say of which API",
            http(i(), vec![same(), route("x", json!({"api_id": null}))]),
            "Open[all] > worker; Iam[] > worker",
            "unmet",
        ),
        (
            "an integration without its id",
            http(integration(json!({"id": null})), vec![same()]),
            "Open[all] > worker; Iam[] > worker",
            "unmet",
        ),
        (
            "an integration that does not say of which API",
            http(integration(json!({"api_id": null})), vec![same()]),
            "Calls[unread]",
            "not decided",
        ),
        (
            "an integration of an API that the state does not hold",
            http(integration(json!({"api_id": "a2"})), vec![same()]),
            "Calls[unread]",
            "not decided",
        ),
        (
            "an integration without a URI",
            http(integration(json!({"integration_uri": null})), vec![same()]),
            "Calls[unread]",
            "not decided",
        ),
        (
            "an integration without a type",
            http(integration(json!({"integration_type": null})), vec![same()]),
            "Iam[] > worker",
            "met",
        ),
        (
            "a URI of no form that is read",
            http(
                integration(json!({"integration_uri": "mdf3v9m4"})),
                vec![same()],
            ),
            "Calls[unread]",
            "not decided",
        ),
        (
            "a function that the state does not hold",
            http(
                integration(json!({"integration_uri": invoke(&arn_of("gone"))})),
                vec![same()],
            ),
            "",
            "met",
        ),
    ]);
}

/// The forms in which a URI names a function.
#[test]
fn a_uri_names_a_function() {
    let to = |uri: &str| {
        vec![
            api("HTTP"),
            integration(json!({"integration_uri": uri})),
            route("r", json!({})),
        ]
    };
    let open = "Open[all] > worker";
    let variable = |of: &str| invoke(&FN.replace("worker", of));
    let mut rows: Vec<Row> = vec![
        ("its ARN", to(FN), open, "unmet"),
        (
            "the ARN of an alias",
            to(&format!("{FN}:live")),
            open,
            "unmet",
        ),
        (
            "the ARN by which it is invoked",
            to(&invoke(FN)),
            open,
            "unmet",
        ),
        (
            "that of an alias",
            to(&invoke(&format!("{FN}:live"))),
            open,
            "unmet",
        ),
        (
            "that of a version",
            to(&invoke(&format!("{FN}:7"))),
            open,
            "unmet",
        ),
        (
            "an alias by a stage variable",
            to(&variable("worker:${stageVariables.alias}")),
            open,
            "unmet",
        ),
        (
            "that of a stream",
            to(&invoke(FN)
                .replace("2015-03-31", "2021-11-15")
                .replace("/invocations", "/response-streaming-invocations")),
            open,
            "unmet",
        ),
        ("its name alone", to(&invoke("worker")), open, "unmet"),
        (
            "a part of the ARN",
            to(&invoke(&format!("{A}:function:worker"))),
            open,
            "unmet",
        ),
        ("a longer name", to(&invoke(&arn_of("worker-2"))), "", "met"),
        (
            "the name in another Region",
            to(&invoke(FN).replace("ap-northeast-1", "us-east-1")),
            "",
            "met",
        ),
    ];
    // A stage variable names no function, and each that it may name has a trace.
    for (what, of) in [
        ("a function by a stage variable", "${stageVariables.fn}"),
        ("one by a part of its name", "work${stageVariables.rest}"),
        ("an alias of it", "${stageVariables.fn}:live"),
    ] {
        rows.push((what, to(&variable(of)), "Calls[unread]", "not decided"));
    }
    rows.push((
        "a variable that cannot name it",
        to(&variable("mail-${stageVariables.env}")),
        "",
        "met",
    ));
    rows.push((
        "a variable for all of it",
        to("${stageVariables.uri}"),
        "Calls[unread]",
        "not decided",
    ));
    check(rows);

    // The other partitions.
    for partition in ["aws-cn", "aws-us-gov"] {
        let there = |v: Value| -> Value {
            let text = v
                .to_string()
                .replace("arn:aws:", &format!("arn:{partition}:"));
            serde_json::from_str(&text).unwrap()
        };
        let mut all = vec![there(function("worker")), there(permission(json!({})))];
        all.extend(to(&invoke(FN)).into_iter().map(there));
        assert_eq!(channels(&imported(&all)), open, "{partition}");
    }
}

#[test]
fn a_quick_create_and_an_authorizer_are_open() {
    let quick = |target: &str| vec![with(api("HTTP"), json!({"target": target}))];
    let authorizer = |more: Value| {
        let a = res(
            "aws_apigatewayv2_authorizer.z",
            json!({"id": "z1", "api_id": "a1", "authorizer_type": "REQUEST", "authorizer_uri": invoke(FN)}),
        );
        with(a, more)
    };
    let guards = |z: Value| {
        // `worker` says who gets to `other`.
        let to_other = integration(json!({"integration_uri": invoke(&arn_of("other"))}));
        let custom = route(
            "r",
            json!({"authorization_type": "CUSTOM", "authorizer_id": "z1"}),
        );
        vec![api("HTTP"), z, to_other, custom, function("other")]
    };
    check(vec![
        ("a quick create", quick(FN), "Open[all] > worker", "unmet"),
        ("one to an address", quick("https://example.com"), "", "met"),
        (
            "the function of an authorizer",
            guards(authorizer(json!({}))),
            "Open[all] > worker; Token[worker unread] > other",
            "unmet",
        ),
        (
            "an authorizer of no API that is given",
            guards(authorizer(json!({"api_id": null}))),
            "Token[unread] > other; Calls[unread]",
            "not decided",
        ),
        (
            "an authorizer by a stage variable",
            guards(authorizer(
                json!({"authorizer_uri": invoke("${stageVariables.auth}")}),
            )),
            "Token[unread] > other; Calls[unread]",
            "not decided",
        ),
    ]);
}

/// A trace ends for the one resource and the one function that were read, and a permission where a channel of the API
/// that it names delivers to its function.
#[test]
fn which_traces_end() {
    let iam = || route("r", json!({"authorization_type": "AWS_IAM"}));
    let http = |more: Vec<Value>| {
        let mut all = vec![api("HTTP"), integration(json!({})), iam(), stage(json!({}))];
        all.extend(more);
        all
    };
    let source = |arn: &str| http(vec![permission(json!({"source_arn": arn}))]);
    let settled = "Iam[] > worker";
    let traced = "Iam[] > worker; Calls[unread]";
    let mut second =
        integration(json!({"id": "i2", "integration_uri": invoke("${stageVariables.fn}")}));
    second["address"] = json!("aws_apigatewayv2_integration.second");
    let beside = |mut one: Value, of: &str| {
        // It is of no API that it names, or of a function that is not `worker`.
        one["address"] = json!(of);
        http(vec![one, function("pre-x"), permission(json!({}))])
    };
    let to_other = json!({"id": "i2", "api_id": null, "integration_uri": invoke(&arn_of("pre-x"))});
    let authorizer = res(
        "aws_apigatewayv2_authorizer.z",
        json!({"api_id": null, "authorizer_type": "REQUEST", "authorizer_uri": invoke(&arn_of("pre-x"))}),
    );
    let by_variable =
        json!({"id": "i2", "integration_uri": invoke(&arn_of("pre-${stageVariables.fn}"))});
    let elsewhere = {
        // The API of the permission delivers to another function.
        let to_other = integration(json!({"integration_uri": invoke(&arn_of("other"))}));
        vec![
            api("HTTP"),
            to_other,
            iam(),
            stage(json!({})),
            function("other"),
            permission(json!({})),
        ]
    };
    check(vec![
        (
            "the permission of the API",
            http(vec![permission(json!({}))]),
            settled,
            "met",
        ),
        (
            "one for a stage and a path of it",
            source(&format!("{EXEC}/prod/GET/r")),
            settled,
            "met",
        ),
        (
            "one with an account beside",
            http(vec![permission(json!({"source_account": A}))]),
            settled,
            "met",
        ),
        (
            "one for an API that the state does not hold",
            source(&EXEC.replace("a1", "a2")),
            traced,
            "not decided",
        ),
        (
            "one for every API of the account",
            source(&EXEC.replace("a1", "*/*")),
            traced,
            "not decided",
        ),
        (
            "one for APIs whose id begins so",
            source(&format!("{EXEC}*/*")),
            traced,
            "not decided",
        ),
        (
            "one in another account",
            source(&format!("{}/*", EXEC.replace(A, B))),
            traced,
            "not decided",
        ),
        (
            "one in another Region",
            source(&format!(
                "{}/*",
                EXEC.replace("ap-northeast-1", "us-west-2")
            )),
            traced,
            "not decided",
        ),
        (
            "an integration that does not say of which API",
            beside(integration(to_other), "aws_apigatewayv2_integration.second"),
            traced,
            "not decided",
        ),
        (
            "an authorizer that does not say of which API",
            beside(authorizer, "aws_apigatewayv2_authorizer.z"),
            traced,
            "not decided",
        ),
        (
            "an integration by a variable that names another function",
            {
                let mut all = beside(
                    integration(by_variable),
                    "aws_apigatewayv2_integration.second",
                );
                all.push(route("x", json!({"target": "integrations/i2"})));
                all
            },
            traced,
            "not decided",
        ),
        (
            "an integration in another Region than the API of that id",
            {
                let mut all = http(vec![]);
                all[1] = integration(json!({"region": "us-west-2"}));
                all
            },
            "Calls[unread]",
            "not decided",
        ),
        (
            "one of the account alone",
            http(vec![permission(
                json!({"source_arn": null, "source_account": A}),
            )]),
            traced,
            "not decided",
        ),
        (
            "one without a source",
            http(vec![permission(json!({"source_arn": null}))]),
            "Iam[] > worker; Calls[all]",
            "unmet",
        ),
        (
            "one for a function that the API does not call",
            elsewhere,
            "Iam[] > other; Calls[unread]",
            "not decided",
        ),
        (
            "an API of which something else is not read",
            http(vec![
                second,
                route("x", json!({"target": "integrations/i2"})),
                permission(json!({})),
            ]),
            traced,
            "not decided",
        ),
        (
            "a route whose integration is not in the state",
            http(vec![
                route("x", json!({"target": "integrations/i9"})),
                permission(json!({})),
            ]),
            traced,
            "not decided",
        ),
        (
            "a permission by a URL alone",
            http(vec![permission(
                json!({"action": "lambda:InvokeFunctionUrl"}),
            )]),
            traced,
            "not decided",
        ),
        (
            "a stage variable that names it",
            {
                let mut all = http(vec![]);
                all[3]["values"]["stage_variables"] = json!({"fn": FN});
                all
            },
            traced,
            "not decided",
        ),
    ]);
}

/// A permission says by which route, or by which authorizer, the API calls: one that the state does not hold is a trace.
#[test]
fn a_permission_is_of_a_route_or_an_authorizer() {
    let settled = "Iam[] > worker";
    let traced = "Iam[] > worker; Calls[unread]";
    let http = |key: &str, path: &str| {
        vec![
            api("HTTP"),
            integration(json!({})),
            route(
                "r",
                json!({"authorization_type": "AWS_IAM", "route_key": key}),
            ),
            stage(json!({})),
            permission(json!({"source_arn": format!("{EXEC}/{path}")})),
        ]
    };
    let rows = [
        ("GET /r", "*", true),
        ("GET /r", "*/*", true),
        ("GET /r", "*/*/r", true),
        ("GET /r", "prod/GET/r", true),
        ("GET /r", "*/POST/r", false),
        ("GET /r", "*/*/elsewhere", false),
        ("GET /r", "authorizers/z9", false),
        ("ANY /r", "*/POST/r", true),
        ("GET /", "*/GET/", true),
        ("GET /pets/{id}", "*/*/pets/{id}", true),
        ("GET /pets/{id}", "*/GET/pets/*", true),
        ("GET /pets/{id}", "*/GET/pats/*", false),
        ("GET /pets/{id}", "*/GET/pets/*/toys", false),
        ("GET /pets/{proxy+}", "*/GET/pets/*/toys", true),
        ("GET /r", "pr*/G?T/r", true),
        ("ANY /r", "*/pats/*", false),
        ("ANY /{proxy+}", "*/*/{proxy+}", true),
        ("$default", "*/$default", true),
        ("$default", "*/*", true),
    ];
    let row = |(key, path, ends): (&'static str, &'static str, bool)| match ends {
        true => (path, http(key, path), settled, "met"),
        false => (path, http(key, path), traced, "not decided"),
    };
    check(rows.into_iter().map(row).collect());

    // A REST API has the path in a resource of its own, and what it does is unread by its deployment.
    let by_rest = |path: &str, resource: Option<&str>| {
        let mut all = vec![
            rest(json!({"root_resource_id": "r0"})),
            method("m", json!({"authorization": "AWS_IAM"})),
            calls_as("i", json!({})),
            permission(json!({"source_arn": format!("{EXEC}/{path}")})),
        ];
        let of = |p: &str| {
            res(
                "aws_api_gateway_resource.r",
                json!({"id": "r1", "rest_api_id": "a1", "path": p}),
            )
        };
        all.extend(resource.map(of));
        all
    };
    let settled = "Iam[unread] > worker";
    let traced = "Iam[unread] > worker; Calls[unread]";
    let maybe = "not decided";
    check(vec![
        ("its path", by_rest("*/POST/r", Some("/r")), settled, maybe),
        (
            "another path",
            by_rest("*/POST/x", Some("/r")),
            traced,
            maybe,
        ),
        (
            "another method",
            by_rest("*/GET/r", Some("/r")),
            traced,
            maybe,
        ),
        (
            "a path that is not known",
            by_rest("*/POST/r", None),
            traced,
            maybe,
        ),
        ("any path", by_rest("*/POST/*", None), settled, maybe),
    ]);
}

#[test]
fn an_authorizer_that_is_not_read_is_a_trace() {
    let custom = |more: Value| {
        let mut to_other =
            integration(json!({"id": "i2", "integration_uri": invoke(&arn_of("other"))}));
        to_other["address"] = json!("aws_apigatewayv2_integration.second");
        let asks = json!({"authorization_type": "CUSTOM", "authorizer_id": "z1", "target": "integrations/i2"});
        vec![
            api("HTTP"),
            integration(json!({})),
            route("r", json!({"authorization_type": "AWS_IAM"})),
            stage(json!({})),
            function("other"),
            to_other,
            with(route("x", asks), more),
            permission(json!({})),
        ]
    };
    let held = {
        let mut all = custom(json!({}));
        let z = json!({"id": "z1", "api_id": "a1", "authorizer_type": "REQUEST", "authorizer_uri": invoke(&arn_of("other"))});
        all.push(res("aws_apigatewayv2_authorizer.z", z));
        all
    };
    let alone = |ty: &str| {
        let z = json!({"id": "z1", "api_id": "a1", "authorizer_type": ty, "authorizer_uri": null});
        vec![api("HTTP"), res("aws_apigatewayv2_authorizer.z", z)]
    };
    let traced = "Iam[] > worker; Token[unread] > other; Calls[unread]";
    let maybe = "not decided";
    check(vec![
        (
            "one that the state does not hold",
            custom(json!({})),
            traced,
            maybe,
        ),
        (
            "one that the route does not name",
            custom(json!({"authorizer_id": null})),
            traced,
            maybe,
        ),
        (
            "one that it holds",
            held,
            "Open[all] > other; Iam[] > worker; Token[other unread] > other",
            "met",
        ),
        (
            "a token by JWT",
            custom(json!({"authorization_type": "JWT"})),
            "Iam[] > worker; Token[unread] > other",
            "met",
        ),
        (
            "a function that is not given",
            alone("REQUEST"),
            "Calls[unread]",
            maybe,
        ),
        ("one that calls no function", alone("JWT"), "", "met"),
    ]);
}

/// Whoever has `execute-api:Invoke` sends to the IAM channel, and whoever changes the API to each.
#[test]
fn who_sends_by_a_right() {
    let http = |auth: &str, action: &str, on: &str| {
        vec![
            api("HTTP"),
            integration(json!({})),
            route("r", json!({"authorization_type": auth})),
            stage(json!({})),
            function_as("app", "app"),
            role("app", may(action, on)),
        ]
    };
    let mgmt = "arn:aws:apigateway:ap-northeast-1::/apis/a1";
    let iam = |action: &str, on: &str| http("AWS_IAM", action, on);
    let deny = {
        let mut all = iam("execute-api:Invoke", "*");
        all[5] = role(
            "app",
            json!([{"Effect": "Allow", "Action": "execute-api:Invoke", "Resource": "*"},
                   {"Effect": "Deny", "Action": "execute-api:Invoke", "Resource": format!("{EXEC}/*")}]),
        );
        all
    };
    let app = "Iam[app] > worker";
    let nobody = "Iam[] > worker";
    check(vec![
        (
            "the right on the API",
            iam("execute-api:Invoke", &format!("{EXEC}/*")),
            app,
            "met",
        ),
        (
            "on one path of it",
            iam("execute-api:Invoke", &format!("{EXEC}/prod/GET/r")),
            app,
            "met",
        ),
        (
            "on a path with a colon",
            iam("execute-api:Invoke", &format!("{EXEC}/prod/POST/r:batch")),
            app,
            "met",
        ),
        (
            "on every API",
            iam("execute-api:*", "arn:aws:execute-api:*:*:*"),
            app,
            "met",
        ),
        (
            "on another API",
            iam("execute-api:Invoke", &EXEC.replace("a1", "a2/*")),
            nobody,
            "met",
        ),
        (
            "to send to its clients",
            iam("execute-api:ManageConnections", &format!("{EXEC}/*")),
            nobody,
            "met",
        ),
        ("one that a Deny takes away", deny, nobody, "met"),
        (
            "the right to patch it",
            iam("apigateway:PATCH", mgmt),
            app,
            "met",
        ),
        (
            "to add to it",
            iam("apigateway:POST", &format!("{mgmt}/integrations")),
            app,
            "met",
        ),
        (
            "to put it",
            iam("apigateway:PUT", "arn:aws:apigateway:*::/*"),
            app,
            "met",
        ),
        ("to read it", iam("apigateway:GET", mgmt), nobody, "met"),
        (
            "to patch a REST API of that id",
            iam("apigateway:PATCH", &mgmt.replace("/apis", "/restapis")),
            nobody,
            "met",
        ),
        (
            "the right to call for a token",
            http("JWT", "execute-api:Invoke", "*"),
            "Token[unread] > worker",
            "not decided",
        ),
        (
            "the right to patch for a token",
            http("JWT", "apigateway:PATCH", mgmt),
            "Token[app unread] > worker",
            "not decided",
        ),
    ]);
    // A role that no part takes is a trace, as for a function.
    let mut all = iam("execute-api:Invoke", "*");
    all.remove(4);
    let mut loose = all.clone();
    loose[4] = res(
        "aws_iam_role_policy.p",
        json!({"name": "p", "role": "elsewhere", "policy": doc(may("execute-api:Invoke", "*"))}),
    );
    check(vec![(
        "a policy of a role that the state does not hold",
        loose,
        "Iam[unread] > worker",
        "not decided",
    )]);
    check(vec![(
        "a role that nobody is seen to take",
        all,
        "Iam[unread] > worker",
        "not decided",
    )]);
}

#[test]
fn the_permission_sets_hold_the_deeds_on_the_channels() {
    let of = |auth: &str, statements: Value| {
        imported(&[
            function("worker"),
            api("HTTP"),
            integration(json!({})),
            route("r", json!({"authorization_type": auth})),
            stage(json!({})),
            role("app", statements),
        ])
    };
    let set = |model: &str, name: &str| {
        let start = format!("const {name}: ");
        let found = model.lines().find(|l| l.starts_with(&start));
        found
            .unwrap_or_else(|| panic!("no {name} in\n{model}"))
            .to_string()
    };
    let invokes = of("AWS_IAM", may("execute-api:Invoke", "*"));
    let app = set(&invokes, "IamRoleApp");
    assert!(
        app.contains("allow: [write(Apigatewayv2ApiAIam).uncertain()]"),
        "{app}"
    );
    let patches = of("JWT", may("apigateway:PATCH", "*"));
    let app = set(&patches, "IamRoleApp");
    assert!(
        app.contains("allow: [grant(Apigatewayv2ApiAToken).uncertain()]"),
        "{app}"
    );
    // The right to call gives nothing on a channel that does not ask for it.
    let open = of("NONE", may("execute-api:Invoke", "*"));
    assert!(set(&open, "IamRoleApp").contains("allow: []"), "{open}");
    let anyone = set(&open, "IdentityAnyone");
    assert!(
        anyone.contains("write(Apigatewayv2ApiAOpen).uncertain()"),
        "{anyone}"
    );
    // A Deny takes the deed away.
    let denied = of(
        "AWS_IAM",
        json!([{"Effect": "Allow", "Action": "*", "Resource": "*"},
               {"Effect": "Deny", "Action": ["execute-api:Invoke", "apigateway:*"], "Resource": "*"}]),
    );
    assert!(
        denied.contains("deny: [write(Apigatewayv2ApiAIam), grant(Apigatewayv2ApiAIam)"),
        "{denied}"
    );
}

#[test]
fn an_api_is_written_as_the_specification_says() {
    let model = imported(&[
        function("worker"),
        api("HTTP"),
        integration(json!({})),
        route("r", json!({})),
        permission(json!({})),
        res(
            "aws_apigatewayv2_api.idle",
            json!({"id": "a7", "protocol_type": "HTTP"}),
        ),
    ]);
    let line = |n: &str| {
        let start = format!("const {n}: ");
        model.lines().find(|l| l.starts_with(&start)).unwrap()
    };
    assert_eq!(
        line("Apigatewayv2ApiAOpen"),
        "const Apigatewayv2ApiAOpen: Component = { label: \"aws_apigatewayv2_api.a (open)\", type: \"api\", \
         in: ApNortheast1, sendersAll: true, deliversTo: [Apigatewayv2ApiAOpenReaders], \
         account: AwsAccount111111111111, shareable: true, marked: true }"
    );
    assert_eq!(
        line("Apigatewayv2ApiAOpenReaders"),
        "const Apigatewayv2ApiAOpenReaders: Role = { label: \"aws_apigatewayv2_api.a (open) (readers)\", needs: 1 }"
    );
    assert!(
        !model.contains("not modeled: aws_apigatewayv2_api.a "),
        "{model}"
    );
    assert!(
        !model.contains("not modeled: aws_apigatewayv2_route"),
        "{model}"
    );
    // One that delivers to nothing of the state is not modeled.
    assert!(
        model.contains("// not modeled: aws_apigatewayv2_api.idle (aws_apigatewayv2_api)"),
        "{model}"
    );
}

/// A model that the import wrote is no drift from its state, and one whose way in is gone is.
#[test]
fn drift_compares_the_channels() {
    let resources = |auth: &str| {
        vec![
            function("worker"),
            api("HTTP"),
            integration(json!({})),
            route("r", json!({"authorization_type": auth})),
            stage(json!({})),
        ]
    };
    let state = |all: &[Value]| {
        json!({"format_version": "1.0", "terraform_version": "1.17.0", "values": {"root_module": {"resources": all}}})
            .to_string()
    };
    let model = imported(&resources("AWS_IAM"))
        + "\nconst Internet: Network = { label: \"internet\" }\nresistsCompromise(LambdaFunctionWorker, 0)\n";
    let (_m, model) = fixture(&model);
    let drift = |all: &[Value]| {
        let (_s, path) = fixture(&state(all));
        infracle(&["drift", &model, &path])
    };
    let same = drift(&resources("AWS_IAM"));
    assert_eq!(same.code, 0, "{}{}", same.stdout, same.stderr);
    let open = drift(&resources("NONE"));
    assert_ne!(open.code, 0);
    let said = format!("{}{}", open.stdout, open.stderr);
    assert!(said.contains("aws_apigatewayv2_api.a (open)"), "{said}");
}

// ---- REST APIs -----------------------------------------------------------------------------------------------

fn rest(more: Value) -> Value {
    let a = res(
        "aws_api_gateway_rest_api.a",
        json!({"id": "a1", "name": "a", "execution_arn": EXEC, "body": null, "policy": "",
               "arn": "arn:aws:apigateway:ap-northeast-1::/restapis/a1",
               "endpoint_configuration": [{"types": ["REGIONAL"], "vpc_endpoint_ids": []}]}),
    );
    with(a, more)
}

fn method(name: &str, more: Value) -> Value {
    let m = res(
        &format!("aws_api_gateway_method.{name}"),
        json!({"rest_api_id": "a1", "resource_id": "r1", "http_method": "POST", "authorization": "NONE",
               "authorizer_id": null, "api_key_required": false}),
    );
    with(m, more)
}

fn calls_as(name: &str, more: Value) -> Value {
    let i = res(
        &format!("aws_api_gateway_integration.{name}"),
        json!({"rest_api_id": "a1", "resource_id": "r1", "http_method": "POST", "type": "AWS_PROXY",
               "uri": invoke(FN), "connection_type": "INTERNET", "connection_id": ""}),
    );
    with(i, more)
}

fn doing(statement: Value) -> String {
    doc(json!([statement]))
}

#[test]
fn a_rest_api_is_read_by_its_methods() {
    let api = |auth: Value, i: Value| {
        vec![
            rest(json!({})),
            method("m", json!({"authorization": auth})),
            calls_as("i", i),
            permission(json!({})),
        ]
    };
    let one = |auth: &str| api(json!(auth), json!({}));
    let iam = |i: Value| api(json!("AWS_IAM"), i);
    let mut two = one("AWS_IAM");
    two.push(method("n", json!({"http_method": "GET"})));
    let mut both = two.clone();
    both.push(calls_as("n", json!({"http_method": "GET"})));
    check(vec![
        (
            "no authorization",
            one("NONE"),
            "Open[all] > worker",
            "unmet",
        ),
        (
            "null",
            api(json!(null), json!({})),
            "Open[all] > worker",
            "unmet",
        ),
        // A REST API runs the deployment of its stage, and nothing says what that holds.
        ("IAM", one("AWS_IAM"), "Iam[unread] > worker", "not decided"),
        (
            "a user pool",
            one("COGNITO_USER_POOLS"),
            "Token[unread] > worker",
            "not decided",
        ),
        (
            "a Lambda authorizer that it does not name",
            one("CUSTOM"),
            "Token[unread] > worker; Calls[unread]",
            "not decided",
        ),
        (
            "one that is not a proxy",
            iam(json!({"type": "AWS"})),
            "Iam[unread] > worker",
            "not decided",
        ),
        (
            "an integration of another method",
            iam(json!({"http_method": "PUT"})),
            "Open[all] > worker; Calls[unread]",
            "unmet",
        ),
        (
            "an integration that does not say of which resource",
            iam(json!({"resource_id": null})),
            "Open[all] > worker; Iam[unread] > worker",
            "unmet",
        ),
        (
            "an integration that does not say of which method",
            iam(json!({"http_method": null})),
            "Open[all] > worker; Iam[unread] > worker",
            "unmet",
        ),
        (
            "a method without an integration",
            two,
            "Iam[unread] > worker; Calls[unread]",
            "not decided",
        ),
        (
            "two methods",
            both,
            "Open[all] > worker; Iam[unread] > worker",
            "unmet",
        ),
        (
            "an answer of its own",
            api(json!("NONE"), json!({"type": "MOCK", "uri": null})),
            "Calls[unread]",
            "not decided",
        ),
        (
            "an address",
            api(
                json!("NONE"),
                json!({"type": "HTTP", "uri": "https://example.com"}),
            ),
            "Calls[unread]",
            "not decided",
        ),
    ]);
}

#[test]
fn a_private_api_is_not_read_as_closed() {
    let private =
        json!({"endpoint_configuration": [{"types": ["PRIVATE"], "vpc_endpoint_ids": ["vpce-1"]}]});
    let api = |auth: &str| {
        vec![
            rest(private.clone()),
            method("m", json!({"authorization": auth})),
            calls_as("i", json!({})),
            function_as("app", "app"),
            role("app", may("apigateway:PATCH", "*")),
        ]
    };
    check(vec![
        (
            "open",
            api("NONE"),
            "Open[app unread] > worker",
            "not decided",
        ),
        (
            "IAM",
            api("AWS_IAM"),
            "Iam[app unread] > worker",
            "not decided",
        ),
    ]);
}

/// With IAM, an `Allow` of the resource policy lets in without a right of the caller's own.
#[test]
fn the_policy_of_an_api_adds_callers() {
    let api = |auth: &str, policy: Value| {
        vec![
            rest(json!({"policy": policy})),
            method("m", json!({"authorization": auth})),
            calls_as("i", json!({})),
            function_as("app", "app"),
            role("app", json!([])),
        ]
    };
    let allow = |principal: Value, on: &str| {
        json!(doing(
            json!({"Effect": "Allow", "Principal": principal, "Action": "execute-api:Invoke", "Resource": on})
        ))
    };
    let app = json!({"AWS": format!("arn:aws:iam::{A}:role/app")});
    let iam = |p: Value| api("AWS_IAM", p);
    let short_form = "execute-api:/*";
    let own = |policy: Value| {
        let mut all = iam(json!(null));
        let p = res(
            "aws_api_gateway_rest_api_policy.p",
            json!({"rest_api_id": "a1", "policy": policy}),
        );
        all.push(p);
        all
    };
    let in_a_document = {
        let mut d = swagger(json!({"get": operation(json!([{"sigv4": []}]), &invoke(FN))}));
        let anyone = doing(
            json!({"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke", "Resource": short_form}),
        );
        d["x-amazon-apigateway-policy"] = serde_json::from_str(&anyone).unwrap();
        vec![rest(json!({"body": d.to_string()}))]
    };
    let changes_it = {
        let mut all = iam(json!(""));
        let on = "arn:aws:apigateway:ap-northeast-1::/restapis/a1";
        all[4] = role("app", may("apigateway:UpdateRestApiPolicy", on));
        all
    };
    check(vec![
        (
            "one in a document",
            in_a_document,
            "Iam[all] > worker",
            "unmet",
        ),
        (
            "the right to change it",
            changes_it,
            "Iam[app unread] > worker",
            "not decided",
        ),
    ]);
    check(vec![
        (
            "no policy",
            iam(json!("")),
            "Iam[unread] > worker",
            "not decided",
        ),
        (
            "anyone",
            iam(allow(json!("*"), short_form)),
            "Iam[all] > worker",
            "unmet",
        ),
        (
            "anyone, on another API",
            iam(allow(json!("*"), &EXEC.replace("a1", "a2/*"))),
            "Iam[unread] > worker",
            "not decided",
        ),
        (
            "anyone, by the whole ARN",
            iam(allow(json!("*"), &format!("{EXEC}/*"))),
            "Iam[all] > worker",
            "unmet",
        ),
        (
            "a role",
            iam(allow(app.clone(), short_form)),
            "Iam[app unread] > worker",
            "not decided",
        ),
        (
            "a resource of its own",
            own(allow(json!("*"), short_form)),
            "Iam[all] > worker",
            "unmet",
        ),
        // Where no route asks for IAM, a policy only narrows.
        (
            "anyone may call as it is",
            api("NONE", allow(app, short_form)),
            "Open[all] > worker",
            "unmet",
        ),
        (
            "a token is asked for as well",
            api("CUSTOM", allow(json!("*"), short_form)),
            "Token[unread] > worker",
            "not decided",
        ),
    ]);
    // A Deny in it is not read, and a note says so.
    let mut all = vec![function("worker")];
    all.extend(iam(json!(doing(
        json!({"Effect": "Deny", "Principal": "*", "Action": "execute-api:Invoke", "Resource": short_form})
    ))));
    let model = imported(&all);
    let denies =
        |l: &&str| l.starts_with("// note: aws_api_gateway_rest_api.a") && l.contains("Deny");
    assert!(model.lines().any(|l| denies(&l)), "{model}");
    let outside = iam(allow(
        json!({"AWS": format!("arn:aws:iam::{B}:root")}),
        short_form,
    ));
    let mut all = vec![function("worker")];
    all.extend(outside);
    let model = imported(&all);
    assert!(model.contains("sendersUnread: true"), "{model}");
    assert!(model.contains("senders: [Account222222222222"), "{model}");
}

// ---- queues and topics ---------------------------------------------------------------------------------------

fn queue(name: &str) -> Value {
    res(
        &format!("aws_sqs_queue.{name}"),
        json!({"name": name, "arn": JOBS.replace("jobs", name), "url": QUEUE_URL.replace("jobs", name),
               "policy": "", "kms_master_key_id": ""}),
    )
}

fn topic(name: &str) -> Value {
    res(
        &format!("aws_sns_topic.{name}"),
        json!({"name": name, "arn": NEWS.replace("news", name), "kms_master_key_id": "",
               "policy": doc(json!([{"Effect": "Allow", "Principal": {"AWS": A}, "Action": "sns:Publish", "Resource": "*"}]))}),
    )
}

fn component<'m>(model: &'m str, name: &str) -> &'m str {
    let start = format!("const {name}: ");
    let found = model.lines().find(|l| l.starts_with(&start));
    found.unwrap_or_else(|| panic!("no {name} in\n{model}"))
}

/// Of a queue or a topic: whether the open channel of the API delivers to it, or it has a trace.
fn reach(model: &str, name: &str) -> &'static str {
    let c = component(model, name);
    let fulfils = names(c, "fulfils");
    let open = model.lines().find(|l| l.contains("Open: Component"));
    let to = open.map(|l| names(l, "deliversTo")).unwrap_or_default();
    let is_reached = to.iter().any(|t| fulfils.contains(t));
    match (is_reached, c.contains("sendersUnread: true")) {
        (true, false) => "reached",
        (true, true) => "reached, traced",
        (false, true) => "traced",
        (false, false) => "-",
    }
}

#[test]
fn an_integration_sends_to_a_queue_or_a_topic() {
    let v2 = |subtype: &str, params: Value| {
        vec![
            api("HTTP"),
            integration(
                json!({"integration_subtype": subtype, "integration_uri": null, "request_parameters": params}),
            ),
            route("r", json!({})),
        ]
    };
    let v1 = |uri: &str, params: Value, templates: Value| {
        let uri = format!("arn:aws:apigateway:ap-northeast-1:{uri}");
        let i = json!({"type": "AWS", "uri": uri, "request_parameters": params, "request_templates": templates});
        vec![rest(json!({})), method("m", json!({})), calls_as("i", i)]
    };
    let none = || json!({});
    let encoded = |s: &str| s.replace(':', "%3A").replace('/', "%2F");
    let body = |s: String| json!({"application/json": s});
    let send = |url: &str| {
        body(format!(
            "Action=SendMessage&QueueUrl={}&MessageBody=$input.body",
            encoded(url)
        ))
    };
    let publish = |arn: &str| {
        body(format!(
            "Action=Publish&TopicArn=$util.urlEncode('{arn}')&Message=$input.body"
        ))
    };
    let other = QUEUE_URL.replace("jobs", "other");
    // What it is, the resources, and what is reached of the queues `jobs` and `other` and of the topic `news`.
    let rows: Vec<(&str, Vec<Value>, [&str; 3])> = vec![
        (
            "SQS-SendMessage",
            v2(
                "SQS-SendMessage",
                json!({"QueueUrl": QUEUE_URL, "MessageBody": "x"}),
            ),
            ["reached", "-", "-"],
        ),
        (
            "without a URL",
            v2("SQS-SendMessage", none()),
            ["traced", "traced", "-"],
        ),
        (
            "the URL by the request",
            v2("SQS-SendMessage", json!({"QueueUrl": "$request.header.q"})),
            ["traced", "traced", "-"],
        ),
        (
            "a queue outside the state",
            v2(
                "SQS-SendMessage",
                json!({"QueueUrl": other.replace("other", "gone")}),
            ),
            ["-", "-", "-"],
        ),
        (
            // It is named, and not read as sent to: its trace stays.
            "a receive",
            v2("SQS-ReceiveMessage", json!({"QueueUrl": QUEUE_URL})),
            ["traced", "-", "-"],
        ),
        (
            "a path",
            v1(&format!("sqs:path/{A}/jobs"), none(), none()),
            ["reached", "-", "-"],
        ),
        (
            "a path with a query",
            v1(
                &format!("sqs:path/{A}/jobs?Action=SendMessage"),
                none(),
                none(),
            ),
            ["reached", "-", "-"],
        ),
        (
            "a path by a stage variable",
            v1(
                &format!("sqs:path/{A}/${{stageVariables.q}}"),
                none(),
                none(),
            ),
            ["traced", "traced", "-"],
        ),
        (
            "a path of another account",
            v1(&format!("sqs:path/{B}/jobs"), none(), none()),
            ["-", "-", "-"],
        ),
        (
            "an action with a template",
            v1("sqs:action/SendMessage", none(), send(QUEUE_URL)),
            ["reached", "-", "-"],
        ),
        (
            "an action with a parameter",
            v1(
                "sqs:action/SendMessage",
                json!({"integration.request.querystring.QueueUrl": format!("'{QUEUE_URL}'")}),
                none(),
            ),
            ["reached", "-", "-"],
        ),
        (
            "an action that does not say",
            v1("sqs:action/SendMessage", none(), none()),
            ["traced", "traced", "-"],
        ),
        (
            "an empty path",
            v1("sqs:path//", none(), send(&other)),
            ["-", "reached", "-"],
        ),
        (
            "two templates, and one does not say",
            v1(
                "sqs:path//",
                none(),
                json!({"application/json": format!("QueueUrl={QUEUE_URL}"), "text/plain": "QueueUrl=$input.params('q')"}),
            ),
            ["reached, traced", "traced", "-"],
        ),
        (
            "an action that takes from it",
            v1("sqs:action/DeleteMessage", none(), send(QUEUE_URL)),
            ["-", "-", "-"],
        ),
        (
            "a topic",
            v1("sns:path//", none(), publish(NEWS)),
            ["-", "-", "reached"],
        ),
        (
            "a topic by a parameter",
            v1(
                "sns:action/Publish",
                json!({"integration.request.querystring.TopicArn": format!("'{NEWS}'")}),
                none(),
            ),
            ["-", "-", "reached"],
        ),
        (
            "a topic that it does not say",
            v1("sns:action/Publish", none(), none()),
            ["-", "-", "traced"],
        ),
        (
            "another service",
            v1("dynamodb:action/PutItem", none(), none()),
            ["-", "-", "-"],
        ),
        (
            "a service by a variable",
            v1("${stageVariables.s}:action/X", none(), none()),
            ["traced", "traced", "traced"],
        ),
    ];
    let mut wrong = Vec::new();
    for (what, more, want) in rows {
        let mut all = vec![queue("jobs"), queue("other"), topic("news")];
        all.extend(more);
        let model = imported(&all);
        let got = ["SqsQueueJobs", "SqsQueueOther", "SnsTopicNews"].map(|n| reach(&model, n));
        if got != want {
            wrong.push(format!("{what}: {got:?}, wanted {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---- VPC links -----------------------------------------------------------------------------------------------

const ELB: &str = "arn:aws:elasticloadbalancing:ap-northeast-1:111111111111";

fn balancer_arn(ty: &str) -> String {
    let short = if ty == "network" { "net" } else { "app" };
    format!("{ELB}:loadbalancer/{short}/{ty}/50dc6c49")
}

fn listener_arn(ty: &str) -> String {
    balancer_arn(ty).replace(":loadbalancer/", ":listener/") + "/f2f7dc8e"
}

/// A load balancer in private subnets, which only the group `link` may enter, before the instance `app`.
fn behind(ty: &str, listener: Value) -> Vec<Value> {
    let subnet = |name: &str| {
        res(
            &format!("aws_subnet.{name}"),
            json!({"id": format!("subnet-{name}"), "vpc_id": "vpc-1", "availability_zone": "ap-northeast-1a",
                   "cidr_block": format!("10.0.{}.0/24", name.len()), "map_public_ip_on_launch": false}),
        )
    };
    let group = |name: &str, from: Value| {
        res(
            &format!("aws_security_group.{name}"),
            json!({"id": format!("sg-{name}"), "vpc_id": "vpc-1", "name": name, "description": "", "ingress": from,
                   "egress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"],
                               "ipv6_cidr_blocks": [], "prefix_list_ids": [], "security_groups": [], "self": false}]}),
        )
    };
    let from = |group: &str| {
        json!([{"from_port": 80, "to_port": 80, "protocol": "tcp", "cidr_blocks": [], "ipv6_cidr_blocks": [],
                "prefix_list_ids": [], "security_groups": [format!("sg-{group}")], "self": false}])
    };
    let target_group = format!("{ELB}:targetgroup/app/73e2d6bc");
    let mut all = vec![
        res(
            "aws_vpc.main",
            json!({"id": "vpc-1", "cidr_block": "10.0.0.0/16"}),
        ),
        subnet("a"),
        subnet("link"),
        group("lb", from("link")),
        group("app", from("lb")),
        res(
            "aws_lb.front",
            json!({"id": balancer_arn(ty), "arn": balancer_arn(ty), "name": ty, "internal": true, "vpc_id": "vpc-1",
                   "load_balancer_type": ty, "subnets": ["subnet-a"], "security_groups": ["sg-lb"],
                   "subnet_mapping": [], "enable_cross_zone_load_balancing": true, "ip_address_type": "ipv4"}),
        ),
        res(
            "aws_lb_target_group.app",
            json!({"id": target_group, "arn": target_group, "vpc_id": "vpc-1", "target_type": "instance", "port": 80,
                   "name": "app", "protocol": "TCP", "preserve_client_ip": "true"}),
        ),
        res(
            "aws_lb_target_group_attachment.app",
            json!({"target_group_arn": target_group, "target_id": "i-app"}),
        ),
        res(
            "aws_instance.app",
            json!({"id": "i-app", "subnet_id": "subnet-a", "availability_zone": "ap-northeast-1a", "private_ip": "10.0.1.9",
                   "arn": format!("arn:aws:ec2:ap-northeast-1:{A}:instance/i-app"), "vpc_security_group_ids": ["sg-app"]}),
        ),
    ];
    if listener != json!(null) {
        let l = json!({"arn": listener, "id": listener, "load_balancer_arn": balancer_arn(ty), "port": 80, "protocol": "TCP",
                       "default_action": [{"type": "forward", "target_group_arn": target_group, "forward": []}]});
        all.push(res("aws_lb_listener.front", l));
    }
    all
}

fn link_v2(more: Value) -> Value {
    let l = res(
        "aws_apigatewayv2_vpc_link.l",
        json!({"id": "l1", "name": "l", "subnet_ids": ["subnet-link"], "security_group_ids": ["sg-link"],
               "arn": "arn:aws:apigateway:ap-northeast-1::/vpclinks/l1"}),
    );
    with(l, more)
}

fn link_v1(more: Value) -> Value {
    let l = res(
        "aws_api_gateway_vpc_link.l",
        json!({"id": "v1", "name": "l", "target_arns": [balancer_arn("network")]}),
    );
    with(l, more)
}

fn group_of_link() -> Value {
    res(
        "aws_security_group.link",
        json!({"id": "sg-link", "vpc_id": "vpc-1", "name": "link", "description": "", "ingress": [],
               "egress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"],
                           "ipv6_cidr_blocks": [], "prefix_list_ids": [], "security_groups": [], "self": false}]}),
    )
}

#[test]
fn a_vpc_link_leads_to_the_load_balancer() {
    let http = |more: Value| {
        let through = json!({"integration_type": "HTTP_PROXY", "connection_type": "VPC_LINK", "connection_id": "l1",
                             "integration_uri": listener_arn("application")});
        vec![
            api("HTTP"),
            with(integration(through), more),
            route("r", json!({})),
        ]
    };
    let by_rest = |more: Value| {
        let through = json!({"type": "HTTP_PROXY", "connection_type": "VPC_LINK", "connection_id": "v1",
                             "uri": "http://internal.example.com/"});
        vec![
            rest(json!({})),
            method("m", json!({})),
            with(calls_as("i", through), more),
        ]
    };
    let balancers = |ty: &str| behind(ty, json!(listener_arn(ty)));
    let with_link = |mut all: Vec<Value>, more: Vec<Value>| {
        all.extend(more);
        all
    };
    let front = "LbFrontEntry";
    let network = "LbFrontEntry";
    let link = "Apigatewayv2VpcLinkLEntry";
    let both = || vec![link_v2(json!({})), group_of_link()];
    // What it is, the resources, what the channel delivers to, what the link forwards to, and the verdict on `app`.
    type Case = (
        &'static str,
        Vec<Value>,
        Vec<&'static str>,
        Vec<&'static str>,
        &'static str,
    );
    let app = |i: Vec<Value>, lb: Vec<Value>, links: Vec<Value>| with_link(with_link(i, lb), links);
    let alb = || balancers("application");
    let nlb = || balancers("network");
    let v2_rest = json!({"connection_id": "l1", "integration_target": balancer_arn("application")});
    let cases: Vec<Case> = vec![
        (
            "a listener",
            app(http(json!({})), alb(), both()),
            vec![link],
            vec![front],
            "unmet",
        ),
        (
            "a listener that is not in the state, of a load balancer that is",
            app(
                http(
                    json!({"integration_uri": listener_arn("application").replace("f2f7", "aaaa")}),
                ),
                alb(),
                both(),
            ),
            vec![link],
            vec![front],
            "unmet",
        ),
        (
            "a group of the link that is not in the state",
            app(http(json!({})), alb(), vec![link_v2(json!({}))]),
            vec![link],
            vec![front],
            "unmet",
        ),
        (
            "a listener that the state does not give",
            app(http(json!({"integration_uri": null})), alb(), both()),
            vec![link],
            vec![front],
            "unmet",
        ),
        (
            "a link that the state does not give",
            app(http(json!({"connection_id": null})), alb(), both()),
            vec![front],
            vec![],
            "unmet",
        ),
        (
            "a listener without a word of a link",
            app(
                http(json!({"connection_type": null, "connection_id": null})),
                alb(),
                both(),
            ),
            vec![front],
            vec![],
            "unmet",
        ),
        (
            "a link that the state does not hold",
            app(http(json!({"connection_id": "l9"})), alb(), both()),
            vec![front],
            vec![],
            "unmet",
        ),
        (
            "a REST API by a link of the second version",
            app(by_rest(v2_rest), alb(), both()),
            vec![link],
            vec![front],
            "unmet",
        ),
        (
            "one that does not say to which load balancer",
            app(by_rest(json!({"connection_id": "l1"})), alb(), both()),
            vec![link],
            vec![front],
            "unmet",
        ),
        (
            "a link of the first version",
            app(by_rest(json!({})), nlb(), vec![link_v1(json!({}))]),
            vec![network],
            vec![],
            "unmet",
        ),
        (
            "one that does not say to which load balancer",
            app(
                by_rest(json!({})),
                nlb(),
                vec![link_v1(json!({"target_arns": null}))],
            ),
            vec![network],
            vec![],
            "unmet",
        ),
        (
            "one that the state does not hold",
            app(
                by_rest(json!({"connection_id": "${stageVariables.link}"})),
                nlb(),
                vec![],
            ),
            vec![network],
            vec![],
            "unmet",
        ),
        (
            "an integration of no API of the state",
            app(http(json!({"api_id": "a9"})), alb(), both()),
            vec![link],
            vec![front],
            "not decided",
        ),
        (
            "a service of Cloud Map",
            app(
                http(
                    json!({"integration_uri": "arn:aws:servicediscovery:ap-northeast-1:111111111111:service/srv-1"}),
                ),
                alb(),
                both(),
            ),
            vec![link],
            vec![],
            "met",
        ),
        (
            "a link that nothing uses",
            app(vec![], alb(), both()),
            vec![],
            vec![],
            "met",
        ),
        (
            "a load balancer that forwards nowhere",
            app(http(json!({})), behind("application", json!(null)), both()),
            vec![link],
            vec![],
            "met",
        ),
    ];
    let mut wrong = Vec::new();
    for (what, all, to, forwards, says) in cases {
        let model = imported(&all);
        let find = |of: &str| {
            model
                .lines()
                .find(|l| l.starts_with("const ") && l.contains(of))
        };
        let sent = find(" type: \"api\"")
            .map(|l| names(l, "deliversTo"))
            .unwrap_or_default();
        let link = find(" type: \"vpc-link\"")
            .map(|l| names(l, "forwardsTo"))
            .unwrap_or_default();
        for role in sent.iter().chain(&link) {
            component(&model, role);
        }
        let said = ask(&model, "InstanceApp", 0);
        if sent != to || link != forwards || said != says {
            wrong.push(format!(
                "{what}: {sent:?} {link:?} {said}, wanted {to:?} {forwards:?} {says}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What another state holds is no part of this one, and neither an API nor a link by it is silence.
#[test]
fn a_data_source_is_not_the_resource() {
    let data = |mut r: Value| {
        r["mode"] = json!("data");
        r["address"] = json!(format!("data.{}", r["address"].as_str().unwrap()));
        r
    };
    let model = imported(&[
        function("worker"),
        data(rest(json!({}))),
        method("m", json!({"authorization": "AWS_IAM"})),
        calls_as("i", json!({})),
    ]);
    assert_eq!(channels(&model), "Calls[unread]", "{model}");
    assert!(!model.contains("data.aws_api_gateway"), "{model}");

    let through = json!({"integration_type": "HTTP_PROXY", "connection_type": "VPC_LINK", "connection_id": "l1",
                         "integration_uri": listener_arn("application")});
    let mut all = behind("application", json!(listener_arn("application")));
    all.extend([
        api("HTTP"),
        integration(through),
        route("r", json!({})),
        data(link_v2(json!({}))),
    ]);
    let model = imported(&all);
    assert!(!model.contains("vpc-link"), "{model}");
    assert_eq!(
        names(component(&model, "Apigatewayv2ApiAOpen"), "deliversTo"),
        ["LbFrontEntry"]
    );
    assert_eq!(ask(&model, "InstanceApp", 0), "unmet");
    // One that nothing uses changes no import.
    let link = data(link_v2(json!({})));
    assert_eq!(
        imported(&[function("worker"), link]),
        imported(&[function("worker")])
    );
}

#[test]
fn a_vpc_link_is_written_as_a_part() {
    let through = json!({"integration_type": "HTTP_PROXY", "connection_type": "VPC_LINK", "connection_id": "l1",
                         "integration_uri": listener_arn("application")});
    let mut all = behind("application", json!(listener_arn("application")));
    all.extend([
        api("HTTP"),
        integration(through),
        route("r", json!({})),
        link_v2(json!({})),
        group_of_link(),
    ]);
    let model = imported(&all);
    assert_eq!(
        component(&model, "Apigatewayv2VpcLinkL"),
        "const Apigatewayv2VpcLinkL: Component = { label: \"aws_apigatewayv2_vpc_link.l\", type: \"vpc-link\", \
         in: ApNortheast1, attaches: [SubnetLink], guardedBy: [SecurityGroupLink], forwardsTo: [LbFrontEntry], \
         fulfils: [Apigatewayv2VpcLinkLEntry], marked: true, terraform: \"aws_apigatewayv2_vpc_link.l\" }"
    );
    // Its rule names the group of the link, and drift compares what it leads to.
    let state = |all: &[Value]| {
        json!({"format_version": "1.0", "terraform_version": "1.17.0", "values": {"root_module": {"resources": all}}}).to_string()
    };
    let (_m, path) = fixture(&(model + "\nconst Internet: Network = { label: \"internet\" }\nresistsCompromise(InstanceApp, 0)\n"));
    let drift = |all: &[Value]| {
        let (_s, state) = fixture(&state(all));
        infracle(&["drift", &path, &state])
    };
    let same = drift(&all);
    assert_eq!(same.code, 0, "{}{}", same.stdout, same.stderr);
    let i = all
        .iter()
        .position(|r| r["type"] == "aws_apigatewayv2_integration")
        .unwrap();
    all[i] = with(all[i].clone(), json!({"integration_type": "MOCK"}));
    let gone = drift(&all);
    assert_ne!(gone.code, 0, "{}", gone.stdout);
    assert!(
        format!("{}{}", gone.stdout, gone.stderr).contains("aws_apigatewayv2_vpc_link.l"),
        "{}",
        gone.stdout
    );
}

// ---- OpenAPI documents ---------------------------------------------------------------------------------------

fn operation(security: Value, uri: &str) -> Value {
    let mut o = json!({"x-amazon-apigateway-integration": {"type": "aws_proxy", "httpMethod": "POST", "uri": uri}});
    if security != json!(null) {
        o["security"] = security;
    }
    o
}

fn schemes() -> Value {
    json!({
        "key": {"type": "apiKey", "name": "x-api-key", "in": "header"},
        "sigv4": {"type": "apiKey", "name": "Authorization", "in": "header", "x-amazon-apigateway-authtype": "awsSigv4"},
        "jwt": {"type": "oauth2", "x-amazon-apigateway-authorizer": {"type": "jwt"}},
        "pool": {"type": "apiKey", "name": "Authorization", "in": "header",
                 "x-amazon-apigateway-authtype": "cognito_user_pools", "x-amazon-apigateway-authorizer": {"type": "cognito_user_pools"}}
    })
}

fn openapi(path: Value) -> Value {
    json!({"openapi": "3.0.1", "info": {}, "paths": {"/r": path}, "components": {"securitySchemes": schemes()}})
}

fn swagger(path: Value) -> Value {
    json!({"swagger": "2.0", "info": {}, "paths": {"/r": path}, "securityDefinitions": schemes()})
}

#[test]
fn a_document_holds_routes() {
    let http = |doc: Value| {
        vec![
            with(api("HTTP"), json!({"body": doc.to_string()})),
            stage(json!({})),
        ]
    };
    let get = |security: Value| http(openapi(json!({"get": operation(security, &invoke(FN))})));
    let open = "Open[all] > worker";
    let iam = "Iam[] > worker";
    let token = "Token[unread] > worker";
    let with_root = {
        let mut d = openapi(json!({"get": operation(json!(null), &invoke(FN))}));
        d["security"] = json!([{"sigv4": []}]);
        http(d)
    };
    let referred = {
        let mut d = openapi(json!({"$ref": "#/components/pathItems/r"}));
        d["components"]["pathItems"] =
            json!({"r": {"get": operation(json!([{"sigv4": []}]), &invoke(FN))}});
        http(d)
    };
    let elsewhere = {
        let mut o = operation(json!([{"sigv4": []}]), "x");
        o["x-amazon-apigateway-integration"] = json!({"$ref": "other.json#/i"});
        http(openapi(json!({"get": o})))
    };
    let beside = |more: Vec<Value>| {
        let mut all = get(json!([{"sigv4": []}]));
        all.extend(more);
        all
    };
    let outside = http(openapi(json!({"$ref": "other.json#/r"})));
    check(vec![(
        "a path that another document holds",
        outside,
        "Calls[unread]",
        "not decided",
    )]);
    // "API Gateway resolves the variables when the API is imported."
    let by_variables = |auth: Value| {
        let uri =
            invoke("arn:${AWS::Partition}:lambda:${AWS::Region}:${AWS::AccountId}:function:worker");
        let uri = uri.replace(
            "arn:aws:apigateway:ap-northeast-1",
            "arn:${AWS::Partition}:apigateway:${AWS::Region}",
        );
        openapi(json!({"get": operation(auth, &uri)}))
    };
    let mut named = openapi(json!({"get": operation(json!([{"sigv4": []}]), &invoke(FN))}));
    named["x-callback"] = json!("arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:worker");
    let nowhere = {
        let mut all = http(by_variables(json!(null)));
        all[0] = with(
            all[0].clone(),
            json!({"region": null, "arn": null, "execution_arn": null}),
        );
        all
    };
    // "Values are case insensitive."
    let says = |auth: &str| {
        let mut o = operation(json!([{"sigv4": []}]), &invoke(FN));
        o["x-amazon-apigateway-auth"] = json!({"type": auth});
        http(openapi(json!({"get": o})))
    };
    let mut unsaid = openapi(json!({"get": operation(json!([{"sigv4": []}]), &invoke(FN))}));
    unsaid["components"]["securitySchemes"]["own"] =
        json!({"type": "apiKey", "x-amazon-apigateway-authorizer": {"type": "request"}});
    check(vec![
        (
            "variables of AWS",
            http(by_variables(json!(null))),
            open,
            "unmet",
        ),
        (
            "variables, and IAM",
            http(by_variables(json!([{"sigv4": []}]))),
            iam,
            "met",
        ),
        (
            "a name by variables elsewhere in it",
            http(named),
            "Iam[] > worker; Calls[unread]",
            "not decided",
        ),
        (
            "variables of an unknown place",
            nowhere,
            "Calls[unread]",
            "not decided",
        ),
        ("no authorization", says("NONE"), open, "unmet"),
        (
            "no authorization, in small letters",
            says("none"),
            open,
            "unmet",
        ),
        ("IAM by both", says("aws_iam"), iam, "met"),
        (
            "an authorizer without a function",
            http(unsaid),
            "Iam[] > worker; Calls[unread]",
            "not decided",
        ),
    ]);
    let twice = {
        // The function is named by a part of the document that is not read.
        let mut d = openapi(json!({"get": operation(json!([{"sigv4": []}]), &invoke(FN))}));
        d["x-callback"] = json!(FN);
        http(d)
    };
    let authorizer = {
        let mut d =
            openapi(json!({"get": operation(json!([{"fn": []}]), &invoke(&arn_of("other")))}));
        d["components"]["securitySchemes"]["fn"] = json!({"type": "apiKey", "name": "Authorization", "in": "header",
            "x-amazon-apigateway-authtype": "custom", "x-amazon-apigateway-authorizer": {"type": "token", "authorizerUri": invoke(FN)}});
        let mut all = http(d);
        all.push(function("other"));
        all
    };
    let put = |body: Value| {
        let p = res(
            "aws_api_gateway_rest_api_put.p",
            json!({"rest_api_id": "a1", "body": body}),
        );
        vec![rest(json!({})), p]
    };
    let doc_of = |security: Value| {
        json!(swagger(json!({"get": operation(security, &invoke(FN))})).to_string())
    };
    check(vec![
        ("no security", get(json!(null)), open, "unmet"),
        ("an empty one", get(json!([])), open, "unmet"),
        ("one that asks for nothing", get(json!([{}])), open, "unmet"),
        ("only that of the document", with_root, open, "unmet"),
        ("an API key", get(json!([{"key": []}])), open, "unmet"),
        ("IAM", get(json!([{"sigv4": []}])), iam, "met"),
        (
            "IAM and an API key",
            get(json!([{"sigv4": [], "key": []}])),
            iam,
            "met",
        ),
        (
            "IAM or an API key",
            get(json!([{"sigv4": []}, {"key": []}])),
            open,
            "unmet",
        ),
        (
            "IAM or nothing",
            get(json!([{"sigv4": []}, {}])),
            open,
            "unmet",
        ),
        (
            "IAM or a token",
            get(json!([{"sigv4": []}, {"jwt": []}])),
            token,
            "not decided",
        ),
        ("a token", get(json!([{"jwt": []}])), token, "not decided"),
        (
            "a user pool",
            get(json!([{"pool": []}])),
            token,
            "not decided",
        ),
        (
            "a scheme that it does not hold",
            get(json!([{"gone": []}])),
            open,
            "unmet",
        ),
        (
            "a scheme that is another one in the place of the other version",
            {
                let mut d = swagger(json!({"get": operation(json!([{"sigv4": []}]), &invoke(FN))}));
                d["securityDefinitions"]["sigv4"] = schemes()["key"].clone();
                d["components"]["securitySchemes"] = schemes();
                http(d)
            },
            open,
            "unmet",
        ),
        (
            "IAM with an authorizer",
            {
                let mut d = openapi(json!({"get": operation(json!([{"sigv4": []}]), &invoke(FN))}));
                d["components"]["securitySchemes"]["sigv4"]["x-amazon-apigateway-authorizer"] =
                    json!({"type": "jwt"});
                http(d)
            },
            token,
            "not decided",
        ),
        (
            "any method",
            http(openapi(
                json!({"x-amazon-apigateway-any-method": operation(json!([]), &invoke(FN))}),
            )),
            open,
            "unmet",
        ),
        (
            "the schemes of version 2",
            http(swagger(
                json!({"get": operation(json!([{"sigv4": []}]), &invoke(FN))}),
            )),
            iam,
            "met",
        ),
        ("a path elsewhere in it", referred, iam, "met"),
        (
            "an integration outside of it",
            elsewhere,
            "Calls[unread]",
            "not decided",
        ),
        (
            "the function of an authorizer",
            authorizer,
            "Open[all] > worker; Token[worker unread] > other",
            "unmet",
        ),
        (
            "a function that it names elsewhere too",
            twice,
            "Iam[] > worker; Calls[unread]",
            "not decided",
        ),
        (
            "the permission of the API",
            beside(vec![permission(json!({}))]),
            iam,
            "met",
        ),
        (
            "a route of a resource beside it",
            beside(vec![integration(json!({})), route("x", json!({}))]),
            "Open[all] > worker; Iam[] > worker",
            "unmet",
        ),
        (
            "one that is no JSON",
            {
                let mut all = http(json!({}));
                all[0]["values"]["body"] =
                    json!(format!("openapi: 3.0.1\npaths:\n  /r:\n    get: {FN}\n"));
                all
            },
            "Calls[unread]",
            "not decided",
        ),
        (
            "a document of a resource of its own",
            put(doc_of(json!([{"sigv4": []}]))),
            "Iam[unread] > worker",
            "not decided",
        ),
        ("an open one", put(doc_of(json!([]))), open, "unmet"),
        (
            "one that the state does not give",
            put(json!(null)),
            "Calls[unread]",
            "not decided",
        ),
    ]);
}

/// Every form in one state, made with `terraform` and mock providers. The answers are in the header of the intent, which
/// every sample's test reads.
#[test]
fn the_sample_is_what_the_import_writes() {
    let state = "prototype/terraform/patterns/aws-api-gateway/state.json";
    let r = infracle(&["import", "terraform", state]);
    assert_eq!(
        r.stdout,
        sample_text("terraform-api-gateway/generated.infra")
    );
    // Of the 24 functions, the one behind a stage variable and the one of a lost API have a trace left.
    let traced = r.stdout.matches(" type: \"call\"").count();
    assert_eq!(traced, 2, "{}", r.stdout);
    let calls = [
        "LambdaFunctionFnGoneCalls",
        "LambdaFunctionFnStageBlueCalls",
    ];
    for c in calls {
        component(&r.stdout, c);
    }
    let model = sample("terraform-api-gateway/intent.infra");
    let r = infracle(&["drift", &model, state]);
    assert_eq!(r.code, 0, "{}{}", r.stdout, r.stderr);
}
