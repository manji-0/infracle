//! The OpenAPI document of an API (docs/callers.md, Specification of P54c): its operations with their integrations,
//! and the functions that authorize. It may be of version 2 or 3, and each keeps its schemes in a place of its own.

use super::{Integration, Kind};
use serde_json::{Map, Value};

/// One operation that has an integration.
pub(super) struct Operation<'v> {
    /// As a note names it, and as a route key has it: `GET /orders`.
    pub name: String,
    pub kind: Kind,
    /// Why it is read as open, where the document does not say so.
    pub open: Option<String>,
    pub integration: Integration<'v>,
}

#[derive(Default)]
pub(super) struct Body<'v> {
    pub operations: Vec<Operation<'v>>,
    /// The URI of each authorizer that has one.
    pub authorizers: Vec<&'v str>,
    /// Something of it is not read.
    pub unread: bool,
}

type Object = Map<String, Value>;

/// What a `$ref` in the document leads to, or the value itself. `None`: it leads out of the document.
fn follow<'v>(doc: &'v Value, mut v: &'v Value) -> Option<&'v Object> {
    for _ in 0..8 {
        match v.get("$ref") {
            Some(to) => v = doc.pointer(to.as_str()?.strip_prefix('#')?)?,
            None => return v.as_object(),
        }
    }
    None
}

fn text<'v>(of: &'v Object, key: &str) -> Option<&'v str> {
    of.get(key)?.as_str().filter(|t| !t.is_empty())
}

/// What the scheme of that name asks for. A document that holds it in the place of the other version too is read by the
/// more open one.
fn scheme(doc: &Value, name: &str) -> Option<Kind> {
    let places = [
        doc.pointer("/components/securitySchemes"),
        doc.get("securityDefinitions"),
    ];
    let all = places.into_iter().flatten().filter_map(|p| p.get(name));
    all.map(|s| follow(doc, s).map_or(Kind::Open, kind_of))
        .max()
}

const AUTHORIZER: &str = "x-amazon-apigateway-authorizer";
const AUTHTYPE: &str = "x-amazon-apigateway-authtype";

/// What a scheme asks for.
fn kind_of(scheme: &Object) -> Kind {
    if text(scheme, AUTHTYPE) == Some("awsSigv4") && !scheme.contains_key(AUTHORIZER) {
        return Kind::Iam;
    }
    let plain = !scheme.contains_key(AUTHTYPE) && !scheme.contains_key(AUTHORIZER);
    match plain && text(scheme, "type") == Some("apiKey") {
        // It asks for a key of a usage plan, which is no authorization.
        true => Kind::Open,
        false => Kind::Token,
    }
}

/// The most open of the alternatives of an operation, and why that is a guess.
fn security(doc: &Value, operation: &Object) -> (Kind, Option<String>) {
    let auth = operation.get("x-amazon-apigateway-auth");
    let auth = auth.and_then(|a| a.get("type")?.as_str());
    // "Values are case insensitive."
    if auth.is_some_and(|a| a.eq_ignore_ascii_case("NONE")) {
        return (Kind::Open, None);
    }
    let alternatives = match operation.get("security") {
        Some(Value::Array(all)) if !all.is_empty() => all,
        Some(_) => return (Kind::Open, None),
        // "API Gateway doesn't use root level security defined in the OpenAPI specification."
        None => {
            let why = "only the document names a security, which API Gateway does not use";
            let why = doc.get("security").map(|_| why.to_string());
            return (Kind::Open, why);
        }
    };
    let of_one = |one: &Value| {
        let names = one.as_object().into_iter().flat_map(Object::keys);
        let mut asked = Vec::new();
        for name in names {
            match scheme(doc, name) {
                Some(s) => asked.push(s),
                None => {
                    let why = format!("the document does not hold its scheme {name}");
                    return (Kind::Open, Some(why));
                }
            }
        }
        // All that it names are asked for, and a key is no authorization.
        let asked = asked.into_iter().filter(|k| *k != Kind::Open).max();
        (asked.unwrap_or(Kind::Open), None)
    };
    let all = alternatives.iter().map(of_one);
    all.max_by_key(|(kind, _)| *kind)
        .unwrap_or((Kind::Open, None))
}

fn texts_of<'v>(of: &'v Object, key: &str) -> Vec<&'v str> {
    let all = of.get(key).and_then(Value::as_object);
    all.into_iter()
        .flat_map(|o| o.values())
        .filter_map(Value::as_str)
        .collect()
}

fn integration(of: &Object) -> Integration<'_> {
    let parameters = of.get("requestParameters").and_then(Value::as_object);
    Integration {
        ty: text(of, "type"),
        subtype: text(of, "integrationSubtype"),
        uri: text(of, "uri"),
        by_link: text(of, "connectionType") == Some("VPC_LINK") || of.contains_key("connectionId"),
        link: text(of, "connectionId"),
        target: text(of, "integrationTarget"),
        queue: parameters.and_then(|p| text(p, "QueueUrl")),
        params: texts_of(of, "requestParameters"),
        templates: texts_of(of, "requestTemplates"),
    }
}

/// The text with the variables of AWS that `place` gives, the partition, the Region and the account: "API Gateway
/// resolves the variables when the API is imported." One that is not known is left as any other variable.
pub(super) fn resolved(text: &str, place: [Option<&str>; 3]) -> String {
    let names = ["Partition", "Region", "AccountId"];
    let mut out = text.to_string();
    for (name, value) in names.iter().zip(place) {
        let value = value.unwrap_or("${unknown}");
        out = out.replace(&format!("${{AWS::{name}}}"), value);
    }
    out
}

/// Reads a document. `None`: it is no OpenAPI document in JSON.
pub(super) fn read(doc: &Value) -> Option<Body<'_>> {
    let paths = doc.get("paths")?.as_object()?;
    let mut out = Body::default();
    for (path, item) in paths {
        let Some(item) = follow(doc, item) else {
            out.unread = true;
            continue;
        };
        for (method, operation) in item {
            let Some(operation) = operation.as_object() else {
                continue;
            };
            let Some(asked) = operation.get("x-amazon-apigateway-integration") else {
                // Whatever has none here may have one elsewhere.
                out.unread |= operation.contains_key("$ref");
                continue;
            };
            let Some(asked) = follow(doc, asked) else {
                out.unread = true;
                continue;
            };
            let (kind, open) = security(doc, operation);
            let method = match method.as_str() {
                "x-amazon-apigateway-any-method" => "ANY".to_string(),
                m => m.to_uppercase(),
            };
            out.operations.push(Operation {
                name: format!("{method} {path}"),
                kind,
                open,
                integration: integration(asked),
            });
        }
    }
    for place in [
        doc.pointer("/components/securitySchemes"),
        doc.get("securityDefinitions"),
    ] {
        for s in place
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|o| o.values())
        {
            let Some(s) = follow(doc, s) else {
                out.unread = true;
                continue;
            };
            let authorizer = s.get(AUTHORIZER).and_then(|a| follow(doc, a));
            let uri = authorizer.and_then(|a| text(a, "authorizerUri"));
            let calls = authorizer.and_then(|a| text(a, "type"));
            let calls = calls.is_some_and(|t| ["token", "request"].contains(&&*t.to_lowercase()));
            out.unread |= calls && uri.is_none();
            out.authorizers.extend(uri);
        }
    }
    Some(out)
}

/// Every text of the document, with its place in memory: a text that was read is told from the same one elsewhere.
pub(super) fn texts<'v>(v: &'v Value, out: &mut Vec<&'v str>) {
    match v {
        Value::String(s) => out.push(s),
        Value::Array(all) => all.iter().for_each(|v| texts(v, out)),
        Value::Object(o) => o.values().for_each(|v| texts(v, out)),
        _ => {}
    }
}
