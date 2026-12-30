//! What names a service, a function or a topic and may call or fill it by that (docs/callers.md, Specification of P54d,
//! What calls a service without a grant in the state). The import reads no such resource, so that it names it is all
//! there is: a trace.

use super::super::build::Ids;
use super::super::gcp_names::{self, Same, Thing, FUNCTION};
use super::super::secrets::base64_bytes;
use super::super::state::{Attr, Attrs, Resource};
use super::callees::{self, Callee};
use super::first;
use std::borrow::Cow;
use std::collections::BTreeSet;

pub(super) const SUBSCRIPTION: &str = "google_pubsub_subscription";
pub(super) const EVENTARC: &str = "google_eventarc_trigger";
pub(in super::super) const GROUP: &str = "google_compute_region_network_endpoint_group";

/// The types whose resources name a service or a topic and give it nothing, those of the grants beside them. One that
/// ends with `_` is each type that starts so. A type beside these that is no caller costs a trace too many, one here
/// that is a caller a wrong `met`.
const INERT: [&str; 8] = [
    "google_monitoring_dashboard",
    "google_cloud_run_domain_mapping",
    GROUP,
    "google_compute_network_endpoint_group",
    "google_compute_global_network_endpoint_group",
    "google_clouddeploy_",
    "google_network_management_connectivity_test",
    "local_",
];

/// Whether the type is of a grant, an allow policy or a deny policy.
pub(in super::super) fn is_iam(ty: &str) -> bool {
    ty.starts_with("google_") && (ty.contains("_iam_") || ty == "google_service_account")
}

fn is_inert(ty: &str) -> bool {
    is_iam(ty)
        || INERT.iter().any(|t| match t.ends_with('_') {
            true => ty.starts_with(t),
            false => ty == *t,
        })
}

/// A text as it may be read: itself, with its `%2F` as `/`, or what it encodes in Base64.
fn forms(text: &str) -> Vec<Cow<'_, str>> {
    let mut out = vec![Cow::Borrowed(text)];
    if text.contains("%2F") || text.contains("%2f") {
        out.push(Cow::Owned(text.replace("%2F", "/").replace("%2f", "/")));
    }
    if text.len() >= 12 {
        let decoded = base64_bytes(text).and_then(|b| String::from_utf8(b).ok());
        out.extend(decoded.map(Cow::Owned));
    }
    out
}

/// Whether what the Base64 in `text` encodes is a text.
fn is_read(text: Option<&str>) -> bool {
    text.is_some_and(|t| match base64_bytes(t) {
        Some(bytes) => std::str::from_utf8(&bytes)
            .is_ok_and(|t| !t.chars().any(|c| c.is_control() && !c.is_whitespace())),
        // It is written as it is.
        None => true,
    })
}

/// Each text of the attributes, with the name of the attribute that holds it.
fn texts<'t>(attrs: &'t Attrs, out: &mut Vec<(&'t str, &'t str)>) {
    fn of<'t>(key: &'t str, value: &'t Attr, out: &mut Vec<(&'t str, &'t str)>) {
        match value {
            Attr::Text(t) => out.push((key, t)),
            Attr::List(all) => all.iter().for_each(|a| of(key, a, out)),
            Attr::Block(b) => texts(b, out),
            Attr::Flag(_) | Attr::Int(_) => {}
        }
    }
    for (key, value) in attrs.iter() {
        of(key, value, out);
    }
}

/// The texts of a resource by which it may name what it calls. The triggers of a function are read by themselves.
pub(in super::super) fn texts_of(r: &Resource) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    for (key, value) in r.attrs.iter() {
        if r.tf_type == FUNCTION && key == "event_trigger" {
            continue;
        }
        match value {
            Attr::Text(t) => out.push((key, t.as_str())),
            Attr::List(all) => {
                for a in all {
                    match a {
                        Attr::Text(t) => out.push((key, t)),
                        Attr::Block(b) => texts(b, &mut out),
                        _ => {}
                    }
                }
            }
            Attr::Block(b) => texts(b, &mut out),
            Attr::Flag(_) | Attr::Int(_) => {}
        }
    }
    out
}

/// A character of a host.
fn is_of_host(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '.'
}

/// The parts of a text that may be addresses: each host in it, with the path behind it.
fn addresses(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(start) = text[at..].find(is_of_host) {
        let start = at + start;
        let end = text[start..].find(|c| !is_of_host(c));
        let end = end.map_or(text.len(), |e| start + e);
        if text[start..end].contains('.') {
            let is_end = |c: char| c.is_whitespace() || "\"'`<>()[]{},;\\|".contains(c);
            let path = match text[end..].starts_with(['/', ':', '?', '#']) {
                true => text[end..].find(is_end).unwrap_or(text.len() - end),
                false => 0,
            };
            out.push(&text[start..end + path]);
        }
        at = end;
    }
    out
}

/// A segment of a name as a text gives it. `None`: it is of whatever the text puts there.
fn segment(text: &str) -> Option<&str> {
    let end = text.find(|c: char| !(c.is_ascii_alphanumeric() || "-_.:".contains(c)));
    // The end of a sentence is no part of it.
    let part = text[..end.unwrap_or(text.len())].trim_end_matches(['.', ':']);
    (!part.is_empty() && part != "-").then_some(part)
}

/// The full names in a text: `projects/P/locations/L/services/S`, or of a function, and `namespaces/P/services/S`.
fn full_names(text: &str) -> Vec<(Thing, gcp_names::Name<'_>)> {
    let mut out = Vec::new();
    for (at, _) in text.match_indices("projects/") {
        let parts: Vec<&str> = text[at..].splitn(7, '/').collect();
        if let ["projects", p, "locations", l, what, name, ..] = parts[..] {
            let thing = match what {
                "services" => Thing::Service,
                "functions" => Thing::Function,
                _ => continue,
            };
            let parts = vec![segment(l), segment(name)];
            out.push((thing, gcp_names::name(segment(p), parts)));
        }
    }
    for (at, _) in text.match_indices("namespaces/") {
        let parts: Vec<&str> = text[at..].splitn(5, '/').collect();
        if let ["namespaces", p, "services", name, ..] = parts[..] {
            let name = gcp_names::name(segment(p), vec![None, segment(name)]);
            out.push((Thing::Service, name));
        }
    }
    out
}

/// The services and the functions that a text names, by their full names and their addresses.
fn found_in<'a>(ids: &'a Ids<'a>, all: &[Callee<'a>], text: &'a str) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    for (thing, name) in full_names(text) {
        let names = [name];
        out.extend(callees::which(all, |c| match thing {
            Thing::Function => c.is_named(ids, &names),
            _ => c.is_service(ids, &names),
        }));
    }
    for a in addresses(text) {
        out.extend(callees::which(all, |c| c.has(ids, a)));
    }
    out
}

/// A short name of a service in an attribute that is known to hold one.
pub(super) struct Short<'a> {
    pub thing: Thing,
    /// `None`: the state does not give it.
    pub name: Option<&'a str>,
    pub region: Option<&'a str>,
    pub project: Option<&'a str>,
}

impl<'a> Short<'a> {
    pub(super) fn is(&self, ids: &Ids<'a>, c: &Callee<'a>) -> Same {
        let is = |names: &[gcp_names::Name<'a>]| match self.thing {
            Thing::Function => c.is_named(ids, names),
            _ => c.is_service(ids, names),
        };
        let Some(text) = self.name else {
            // Any of that place.
            let none = gcp_names::name(self.project, vec![self.region, None]);
            return is(&[none]).min(Same::Maybe);
        };
        let mut name = gcp_names::Name::given(self.thing, text, self.project, None);
        name.place_if_none(self.region);
        is(&[name])
    }
}

fn shorts(r: &Resource) -> Vec<Short<'_>> {
    let a = &r.attrs;
    let mut out = Vec::new();
    if r.tf_type == "google_firebase_hosting_version" {
        let rewrites = a.blocks("config").into_iter();
        for w in rewrites.flat_map(|c| c.blocks("rewrites")) {
            out.extend(w.blocks("run").into_iter().map(|run| Short {
                thing: Thing::Service,
                name: run.text("service_id"),
                region: run.text("region").or(Some("us-central1")),
                project: None,
            }));
            out.extend(w.text("function").map(|name| Short {
                thing: Thing::Function,
                name: Some(name),
                region: None,
                project: None,
            }));
        }
    }
    for of in a.blocks("monitored_resource") {
        let labels = of.block("labels");
        let text = |key: &str| labels.and_then(|l| l.text(key));
        let is_there = labels.map_or(of.is_null("labels"), |l| {
            l.has("service_name") || l.is_null("service_name")
        });
        if is_there {
            out.push(Short {
                thing: Thing::Service,
                name: text("service_name"),
                region: text("location"),
                project: text("project_id"),
            });
        }
    }
    out
}

/// The attributes of the resources that call an address, whose host may be a domain of the service.
fn calls_at(r: &Resource) -> Vec<Option<&str>> {
    let a = &r.attrs;
    match r.tf_type.as_str() {
        "google_cloud_scheduler_job" => {
            let all = a.blocks("http_target").into_iter();
            all.map(|b| b.text("uri")).collect()
        }
        "google_cloud_tasks_queue" => {
            let all = a.blocks("http_target").into_iter();
            let all = all.flat_map(|b| b.blocks("uri_override"));
            all.filter_map(|u| u.text("host")).map(Some).collect()
        }
        "google_monitoring_uptime_check_config" => {
            let all = a.blocks("monitored_resource").into_iter();
            let labels = all.filter_map(|m| m.block("labels"));
            labels.filter_map(|l| l.text("host")).map(Some).collect()
        }
        "google_dialogflow_cx_webhook" => {
            let all = a.blocks("generic_web_service").into_iter();
            all.map(|b| b.text("uri")).collect()
        }
        _ => Vec::new(),
    }
}

/// The documents of the resource by which an API of Google may call a service, where one is not read.
fn hides_a_document(r: &Resource) -> bool {
    let a = &r.attrs;
    match r.tf_type.as_str() {
        "google_api_gateway_api_config" => {
            let mut found: Vec<Option<&str>> = Vec::new();
            for of in a.blocks("openapi_documents") {
                found.extend(of.blocks("document").iter().map(|d| d.text("contents")));
            }
            for of in a.blocks("grpc_services") {
                let all = of.blocks("file_descriptor_set").into_iter();
                let all = all.chain(of.blocks("source"));
                found.extend(all.map(|d| d.text("contents")));
            }
            let all = a.blocks("managed_service_configs").into_iter();
            found.extend(all.map(|d| d.text("contents")));
            let keys = [
                "openapi_documents",
                "grpc_services",
                "managed_service_configs",
            ];
            found.is_empty()
                || found.into_iter().any(|t| !is_read(t))
                || keys.iter().any(|k| a.is_partial(k))
        }
        "google_endpoints_service" => ["openapi_config", "grpc_config"]
            .iter()
            .any(|k| !is_read(a.text(k))),
        _ => false,
    }
}

/// For each of the services and the functions, the resources that name it, each as a trace says it.
pub(super) fn callers<'a>(ids: &'a Ids<'a>, all: &[Callee<'a>]) -> Vec<BTreeSet<String>> {
    let mut out = vec![BTreeSet::new(); all.len()];
    let searched = Searched::new(ids);
    for s in &searched.0 {
        let r = s.r;
        let mut found = BTreeSet::new();
        for t in &s.texts {
            found.extend(found_in(ids, all, t));
        }
        for s in shorts(r) {
            found.extend(callees::which(all, |c| s.is(ids, c)));
        }
        for at in calls_at(r) {
            found.extend(callees::which(all, |c| {
                at.map_or(Same::Maybe, |a| c.is_at(ids, a))
            }));
        }
        for (i, c) in all.iter().enumerate() {
            // Its own names, and those that another resource of the same service gives itself.
            let is_itself = r.tf_type == c.of.tf_type
                && gcp_names::same(ids, &gcp_names::names_of(r), &gcp_names::names_of(c.of))
                    == Same::Yes;
            if r.address == c.of.address || is_itself {
                continue;
            }
            if found.contains(&i) {
                out[i].insert(format!("{} names it", r.address));
            } else if s.hidden {
                out[i].insert(format!(
                    "{} holds a document that is not read, which may name it",
                    r.address
                ));
            }
        }
    }
    out
}

/// The resources that may name a service, with their texts that may hold a name of one.
struct Searched<'a>(Vec<Suspect<'a>>);

struct Suspect<'a> {
    r: &'a Resource,
    texts: Vec<Cow<'a, str>>,
    hidden: bool,
}

/// What may stand in a text that names a service: the hosts that Google gives, a full name, or a domain of the state.
const SIGNS: [&str; 4] = [
    ".run.app",
    ".cloudfunctions.net",
    "/services/",
    "/functions/",
];

impl<'a> Searched<'a> {
    fn new(ids: &'a Ids<'a>) -> Self {
        let domains = ids.of_type("google_cloud_run_domain_mapping").iter();
        let domains: Vec<String> = domains
            .filter_map(|m| m.attrs.text("name"))
            .map(str::to_lowercase)
            .collect();
        let has_sign = |t: &str| {
            SIGNS.iter().any(|s| t.contains(s)) || {
                let t = t.to_lowercase();
                [".run.app", ".cloudfunctions.net"]
                    .iter()
                    .any(|s| t.contains(s))
                    || domains.iter().any(|d| t.contains(d))
            }
        };
        let mut out = Vec::new();
        for r in ids.resources() {
            let ty = r.tf_type.as_str();
            if r.address.is_made() || is_inert(ty) || [SUBSCRIPTION, EVENTARC].contains(&ty) {
                continue;
            }
            let all = texts_of(r).into_iter().flat_map(|(_, t)| forms(t));
            let texts: Vec<Cow<'a, str>> = all.filter(|t| has_sign(t)).collect();
            let hidden = hides_a_document(r);
            if hidden || !texts.is_empty() || !shorts(r).is_empty() || !calls_at(r).is_empty() {
                out.push(Suspect { r, texts, hidden });
            }
        }
        Searched(out)
    }
}

// ---- topics -------------------------------------------------------------------------------------------------------

/// The attributes that are known to name a topic, by its short name too.
const TOPIC_KEYS: [&str; 5] = [
    "topic",
    "topic_name",
    "pubsub_topic",
    "notification_pubsub_topic",
    "topic_id",
];

/// The attributes without which a resource gives nothing to a topic, so that a null may be any.
const FILLS: [(&str, &[&str]); 7] = [
    ("google_storage_notification", &["topic"]),
    (
        "google_cloud_scheduler_job",
        &["pubsub_target", "topic_name"],
    ),
    ("google_logging_project_sink", &["destination"]),
    ("google_logging_folder_sink", &["destination"]),
    ("google_logging_organization_sink", &["destination"]),
    ("google_logging_billing_account_sink", &["destination"]),
    ("google_scc_notification_config", &["pubsub_topic"]),
];

/// The resources that name the topic `t`, but for its subscriptions, the triggers and the grants, which are read by
/// themselves.
pub(super) fn fill<'a>(ids: &'a Ids<'a>, t: &'a Resource) -> Vec<String> {
    let mut out = Vec::new();
    if t.attrs.is_set("ingestion_data_source_settings")
        || t.attrs.is_partial("ingestion_data_source_settings")
    {
        out.push("it takes messages from a source outside of it".to_string());
    }
    for r in ids.resources() {
        let ty = r.tf_type.as_str();
        if r.address.is_made()
            || is_inert(ty)
            || [SUBSCRIPTION, EVENTARC, "google_pubsub_topic"].contains(&ty)
        {
            continue;
        }
        let project = r.attrs.text("project");
        let names = |(key, text): (&str, &str)| {
            let short = TOPIC_KEYS.contains(&key) && !text.contains('/');
            let is = |t2: &str| callees::is_topic(ids, Some(t2), project, t) != Same::No;
            (short && !text.is_empty() && is(text))
                || (text.contains("topics/") || text.contains("topics%2") || text.len() >= 24)
                    && forms(text).iter().any(|f| {
                        f.match_indices("projects/").any(|(at, _)| {
                            let parts: Vec<&str> = f[at..].splitn(5, '/').collect();
                            matches!(parts[..], ["projects", p, "topics", name, ..] if {
                                let name = segment(name).unwrap_or_default();
                                match segment(p) {
                                    Some(p) => is(&format!("projects/{p}/topics/{name}")),
                                    None => callees::is_topic(ids, Some(name), None, t) != Same::No,
                                }
                            })
                        })
                    })
        };
        let missing = FILLS.iter().any(|(of, path)| {
            *of == ty
                && match path {
                    [block, key] => {
                        let all = r.attrs.blocks(block);
                        all.iter().any(|b| b.text(key).is_none())
                    }
                    [key] => r.attrs.text(key).is_none(),
                    _ => false,
                }
        });
        if texts_of(r).into_iter().any(names) {
            out.push(format!("{} names it", r.address));
        } else if missing {
            out.push(format!(
                "{} does not say to which topic it sends",
                r.address
            ));
        }
    }
    out
}

// ---- what is read by itself ---------------------------------------------------------------------------------------

/// The services and the functions that an Eventarc trigger gives its events to, and whether it surely does.
pub(super) fn destinations<'a>(
    ids: &'a Ids<'a>,
    all: &[Callee<'a>],
    trigger: &'a Resource,
) -> (Vec<usize>, bool) {
    let every = || ((0..all.len()).collect(), false);
    let project = trigger.attrs.text("project");
    let Some(to) = first(&trigger.attrs, "destination") else {
        return every();
    };
    let is = |s: &Short<'a>| {
        let found = callees::which(all, |c| s.is(ids, c));
        let sure = found.iter().all(|i| s.is(ids, &all[*i]) == Same::Yes);
        (found, sure)
    };
    if let Some(run) = first(to, "cloud_run_service") {
        return is(&Short {
            thing: Thing::Service,
            name: run.text("service"),
            region: run.text("region"),
            project,
        });
    }
    if let Some(http) = first(to, "http_endpoint") {
        let same = |c: &Callee<'a>| match http.text("uri") {
            Some(uri) => c.is_at(ids, uri),
            None => Same::Maybe,
        };
        let found = callees::which(all, same);
        let sure = found.iter().all(|i| same(&all[*i]) == Same::Yes);
        return (found, sure);
    }
    // The provider gives it for a trigger that a function made.
    if let Some(name) = to.text("cloud_function") {
        return is(&Short {
            thing: Thing::Function,
            name: Some(name),
            region: None,
            project,
        });
    }
    match to.is_set("gke") || to.is_set("workflow") {
        true => (Vec::new(), true),
        false => every(),
    }
}

// ---- who else may act as an account -------------------------------------------------------------------------------

/// The resources that hold the email of a service account and are not read as running as it, by the email. `is_read`:
/// what the import reads as running as the account.
pub(super) struct Emails<'a>(Vec<(&'a Resource, Vec<&'a str>)>);

impl<'a> Emails<'a> {
    pub(super) fn new(ids: &'a Ids<'a>) -> Self {
        let mut out = Vec::new();
        for r in ids.resources() {
            let ty = r.tf_type.as_str();
            let by_itself = [SUBSCRIPTION, EVENTARC, KEY].contains(&ty);
            if r.address.is_made() || is_inert(ty) || by_itself {
                continue;
            }
            let texts = texts_of(r).into_iter().map(|(_, t)| t);
            let texts: Vec<&str> = texts
                .filter(|t| t.contains("gserviceaccount.com") || t.len() >= 24)
                .collect();
            if !texts.is_empty() {
                out.push((r, texts));
            }
        }
        Emails(out)
    }

    pub(super) fn holding(&self, email: &str, is_read: impl Fn(&Resource) -> bool) -> Vec<String> {
        let holds = |t: &str| {
            t.match_indices(email).any(|(at, _)| {
                let before = t[..at].chars().next_back();
                !before.is_some_and(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
            })
        };
        let all = self.0.iter().filter(|(r, texts)| {
            texts.iter().any(|t| forms(t).iter().any(|t| holds(t))) && !is_read(r)
        });
        all.map(|(r, _)| r.address.to_string()).collect()
    }
}

/// A key of a service account.
pub(super) const KEY: &str = "google_service_account_key";
