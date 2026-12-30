//! The Cloud Run services and the functions of the 2nd generation of a state, each of which runs as such a service
//! (docs/callers.md, Specification of P54d): the resource that stands for the calls of each, what the state gives of its
//! ingress, and by which names a grant or an address may mean it.

use super::super::build::{base_name, Ids};
use super::super::gcp_names::{
    self, is_number, names_of, number_of, same_project, Name, Same, Thing, FUNCTION, SERVICE,
};
use super::super::state::{Address, Attrs, Resource, State};
use super::{first, full_name, project_of};

/// The types of the resources that [`complete`] adds for the calls of a service and of a function.
pub(in super::super) const CALLS: [&str; 2] = [
    "google_cloud_run_v2_service_calls",
    "google_cloudfunctions2_function_calls",
];
/// The attribute of both that holds the address of the service or the function.
const OF: &str = "the service it calls";
/// The attributes of the calls of a function that hold the name of the service below it, and the names that it may have.
const BELOW: &str = "the service below it";
const MAY_BE: [&str; 2] = [
    "the service that may be below it",
    "the other that may be below it",
];
const DOMAIN_MAPPING: &str = "google_cloud_run_domain_mapping";

/// The project that the full name of a resource gives.
pub(in super::super) fn project_in_id(r: &Resource) -> Option<&str> {
    let id = r.id().filter(|id| id.starts_with("projects/"))?;
    Some(project_of(id)).filter(|p| !p.is_empty())
}

/// The state with a resource for the calls of each of its services and functions. `None`: it holds none.
pub(in super::super) fn complete(state: &State) -> Option<State> {
    let called = |r: &&Resource| [SERVICE, FUNCTION].contains(&r.tf_type.as_str());
    let made: Vec<Resource> = state
        .resources
        .iter()
        .filter(called)
        .map(calls_of)
        .collect();
    if made.is_empty() {
        return None;
    }
    let mut full = state.clone();
    full.resources.extend(made);
    Some(full)
}

fn calls_of(r: &Resource) -> Resource {
    let is_function = r.tf_type == FUNCTION;
    let mut calls = Resource {
        address: Address::made(format!("{} (calls)", r.address)),
        tf_type: CALLS[usize::from(is_function)].to_string(),
        name: format!("{}Calls", base_name(r)),
        index: None,
        attrs: Attrs::default(),
    }
    .with_text(OF, r.address.to_string());
    let project = r.attrs.text("project").or_else(|| project_in_id(r));
    for (key, text) in [("project", project), ("location", r.attrs.text("location"))] {
        if let Some(text) = text {
            calls = calls.with_text(key, text.to_string());
        }
    }
    if !is_function {
        return calls;
    }
    let config = first(&r.attrs, "service_config");
    if let Some(name) = config.and_then(|c| c.text("service")) {
        return calls.with_text(BELOW, name.to_string());
    }
    let own = r.attrs.text("name").unwrap_or_default().to_string();
    let as_service = own.replace('_', "-").to_lowercase();
    match own == as_service {
        true if own.is_empty() => calls,
        true => calls.with_text(BELOW, own),
        false => calls
            .with_text(MAY_BE[0], own)
            .with_text(MAY_BE[1], as_service),
    }
}

/// The service or the function of which the resource at `calls` are the calls.
pub(in super::super) fn of<'a>(ids: &Ids<'a>, calls: &Address) -> Option<&'a Resource> {
    let mut all = CALLS.iter().flat_map(|t| ids.of_type(t));
    let of = all.find(|c| c.address == *calls)?.attrs.text(OF)?;
    let mut all = [SERVICE, FUNCTION]
        .into_iter()
        .flat_map(|t| ids.of_type(t))
        .copied();
    all.find(|r| r.address.as_str() == of)
}

/// Whether the names `these` are those of the service below the function whose calls are `calls`.
pub(in super::super) fn is_below<'a>(
    ids: &Ids<'a>,
    these: &[Name<'a>],
    calls: &'a Resource,
) -> Same {
    let is = |keys: &[&str]| {
        let below = gcp_names::below(calls, keys);
        let all = below.into_iter();
        all.map(|n| gcp_names::same(ids, these, &[n])).max()
    };
    match is(&[BELOW]) {
        Some(same) => same,
        // A name that differs by what Cloud Run Functions makes of it.
        None => is(&MAY_BE).unwrap_or(Same::Maybe).min(Same::Maybe),
    }
}

// ---- the ingress --------------------------------------------------------------------------------------------------

/// What gets to a service before anybody asks who it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum Ingress {
    /// Everybody, or a word that is not known.
    Open,
    /// The networks of the project and the load balancers.
    Balancers,
    /// The networks of the project.
    Internal,
}

fn ingress_word(r: &Resource) -> Option<&str> {
    match r.tf_type.as_str() {
        FUNCTION => first(&r.attrs, "service_config")?.text("ingress_settings"),
        _ => r.attrs.text("ingress"),
    }
}

pub(in super::super) fn ingress(r: &Resource) -> Ingress {
    match ingress_word(r) {
        Some("INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER" | "ALLOW_INTERNAL_AND_GCLB") => {
            Ingress::Balancers
        }
        Some("INGRESS_TRAFFIC_INTERNAL_ONLY" | "ALLOW_INTERNAL_ONLY") => Ingress::Internal,
        _ => Ingress::Open,
    }
}

/// Whether the state shows that the ingress lets anybody in.
pub(in super::super) fn shows_open(r: &Resource) -> bool {
    matches!(ingress_word(r), Some("INGRESS_TRAFFIC_ALL" | "ALLOW_ALL"))
}

/// Whether the service asks nobody for a right. The provider writes null for what is not set.
pub(super) fn asks_nobody(r: &Resource) -> bool {
    r.attrs.flag("invoker_iam_disabled") == Some(true)
}

// ---- the names ----------------------------------------------------------------------------------------------------

/// The topics that `text`, a full name or a short one beside a `project`, names, each with whether it surely does.
pub(in super::super) fn topics_named<'a>(
    ids: &Ids<'a>,
    text: Option<&str>,
    project: Option<&str>,
) -> Vec<(&'a Resource, Same)> {
    let topics = ids.of_type("google_pubsub_topic").iter();
    let all = topics.map(|t| (*t, is_topic(ids, text, project, t)));
    all.filter(|(_, same)| *same != Same::No).collect()
}

pub(super) fn is_topic(
    ids: &Ids<'_>,
    text: Option<&str>,
    project: Option<&str>,
    t: &Resource,
) -> Same {
    let Some(text) = text else {
        return Same::Maybe;
    };
    // `//pubsub.googleapis.com/projects/P/topics/T`, and the same without the slashes.
    let text = text.find("projects/").map_or(text, |at| &text[at..]);
    let asked = full_name(text, project, "topics");
    let own = [t.attrs.text("name"), t.attrs.text("id")];
    let own: Vec<&str> = own.into_iter().flatten().collect();
    let short = |n: &str| n.rsplit('/').next().unwrap_or(n).to_string();
    if !own.iter().any(|n| short(n) == short(&asked)) {
        return Same::No;
    }
    let of = Some(project_of(&asked)).filter(|p| !p.is_empty());
    let mut homes = vec![t.attrs.text("project"), project_in_id(t)];
    homes.extend(
        own.iter()
            .map(|n| n.starts_with("projects/").then(|| project_of(n))),
    );
    let homes: Vec<&str> = homes
        .into_iter()
        .flatten()
        .filter(|p| !p.is_empty())
        .collect();
    match of {
        Some(of) if homes.contains(&of) => Same::Yes,
        _ => same_project(ids, of, &homes),
    }
}

/// A service or a function with what an address or a name of it looks like.
pub(in super::super) struct Callee<'a> {
    pub calls: &'a Resource,
    /// The service or the function.
    pub of: &'a Resource,
    /// Its addresses, each by its host and its path.
    addresses: Vec<(String, String)>,
    /// The state gives every address that it has on `run.app`, and on `cloudfunctions.net`.
    known: [bool; 2],
}

/// The host and the path of an address, with a scheme or without.
fn host_and_path(text: &str) -> (String, &str) {
    let rest = text.split_once("://").map_or(text, |(_, rest)| rest);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = rest[..end].rsplit('@').next().unwrap_or_default();
    let host = host.split(':').next().unwrap_or_default();
    let host = host.trim_end_matches('.').to_lowercase();
    (host, rest[end..].trim_end_matches('/'))
}

/// The host without the tag of a revision in front of it: `<tag>---<host>`.
fn untagged(host: &str) -> &str {
    host.split_once("---").map_or(host, |(_, host)| host)
}

fn is_run(host: &str) -> bool {
    host.ends_with(".run.app")
}

fn is_functions(host: &str) -> bool {
    host.ends_with(".cloudfunctions.net")
}

/// `<service>-<number>.<region>.run.app`: the service, the number of its project and its region.
fn by_number(host: &str) -> Option<(&str, &str, &str)> {
    let rest = host.strip_suffix(".run.app")?;
    let (first, region) = rest.split_once('.')?;
    let (service, number) = first.rsplit_once('-')?;
    let is_region = region.contains('-') && !region.contains('.');
    (is_region && is_number(number) && !service.is_empty()).then_some((service, number, region))
}

impl<'a> Callee<'a> {
    pub(in super::super) fn all(ids: &'a Ids<'a>) -> Vec<Callee<'a>> {
        let all = CALLS.iter().flat_map(|t| ids.of_type(t));
        all.filter_map(|calls| Some(Callee::new(calls, of(ids, &calls.address)?)))
            .collect()
    }

    fn new(calls: &'a Resource, r: &'a Resource) -> Self {
        let a = &r.attrs;
        let config = first(a, "service_config");
        let of_config = |key: &str| config.and_then(|c| c.text(key));
        let given = [
            a.text("uri"),
            a.text("url"),
            of_config("uri"),
            of_config("gcf_uri"),
        ];
        let urls = a.texts("urls");
        let texts = given.into_iter().flatten().chain(urls.iter().copied());
        let addresses: Vec<(String, String)> = texts
            .map(|t| {
                let (host, path) = host_and_path(t);
                (host, path.to_string())
            })
            .filter(|(host, _)| !host.is_empty())
            .collect();
        let some = |is: fn(&str) -> bool| addresses.iter().any(|(h, _)| is(h));
        let known = match r.tf_type.as_str() {
            // `service_config.uri` is one of the two that it has on `run.app`. That by the number is read as such.
            FUNCTION => [
                addresses
                    .iter()
                    .any(|(h, _)| is_run(h) && by_number(h).is_none()),
                some(is_functions),
            ],
            _ => [
                a.text("uri").is_some() && !urls.is_empty() && !a.is_partial("urls"),
                true,
            ],
        };
        Callee {
            calls,
            of: r,
            addresses,
            known,
        }
    }

    pub(super) fn is_function(&self) -> bool {
        self.of.tf_type == FUNCTION
    }

    /// Whether it is the service of these names.
    pub(super) fn is_service(&self, ids: &Ids<'a>, names: &[Name<'a>]) -> Same {
        match self.is_function() {
            true => is_below(ids, names, self.calls),
            false => gcp_names::same(ids, names, &names_of(self.of)),
        }
    }

    /// Whether it is the function of these names.
    pub(super) fn is_named(&self, ids: &Ids<'a>, names: &[Name<'a>]) -> Same {
        match self.is_function() {
            true => gcp_names::same(ids, names, &names_of(self.of)),
            false => Same::No,
        }
    }

    /// Whether the address, a text with or without a scheme, is of it. `Maybe` too for one that may be a domain of its
    /// own, where the text is known to be an address that something calls.
    pub(super) fn is_at(&self, ids: &'a Ids<'a>, text: &'a str) -> Same {
        let (host, _) = host_and_path(text);
        match self.has(ids, text) {
            Same::No if !host.contains('.') => Same::Maybe,
            Same::No if is_run(&host) || is_functions(&host) => Same::No,
            Same::No if host.ends_with(".googleapis.com") => Same::No,
            // A mapping of the state says of what the domain is.
            Same::No if mapped(ids, &host).next().is_some() => Same::No,
            Same::No => Same::Maybe,
            is => is,
        }
    }

    /// The same of an address in a text that may hold any.
    pub(super) fn has(&self, ids: &'a Ids<'a>, text: &'a str) -> Same {
        let (host, path) = host_and_path(text);
        let bare = untagged(&host);
        let mut found = Same::No;
        for (own, under) in &self.addresses {
            if own != bare && *own != host {
                continue;
            }
            let rest = path.strip_prefix(under.as_str());
            found = found.max(match rest {
                Some(rest) if rest.is_empty() || rest.starts_with(['/', '?', '#']) => Same::Yes,
                // The functions of a project share a host.
                _ if path.is_empty() => Same::Maybe,
                _ => Same::No,
            });
        }
        for mapping in mapped(ids, &host) {
            let spec = first(&mapping.attrs, "spec").and_then(|s| s.text("route_name"));
            found = found.max(match spec {
                Some(route) => {
                    let place = mapping.attrs.text("location");
                    let mut name =
                        Name::given(Thing::Service, route, mapping.attrs.text("project"), None);
                    name.place_if_none(place);
                    self.is_service(ids, &[name])
                }
                None => Same::Maybe,
            });
        }
        if found != Same::No {
            return found;
        }
        if let Some((service, number, region)) = by_number(bare) {
            return self.is_by_number(ids, service, number, region);
        }
        let known = self.known[usize::from(is_functions(bare))];
        Same::No.max(match (is_run(bare) || is_functions(bare)) && !known {
            true => Same::Maybe,
            false => Same::No,
        })
    }

    /// `https://<service>-<number>.<region>.run.app`. The state may not give the number of the project.
    fn is_by_number(&self, ids: &'a Ids<'a>, service: &str, number: &str, region: &str) -> Same {
        let at = self.calls.attrs.text("location");
        if at.is_some_and(|at| at != region) {
            return Same::No;
        }
        let project = self.calls.attrs.text("project");
        let known = project.and_then(|p| match is_number(p) {
            true => Some(p),
            false => number_of(ids, p),
        });
        // Another project has that number.
        let elsewhere = ids.of_type("google_project").iter().any(|p| {
            p.attrs.text("number") == Some(number) && p.attrs.text("project_id") != project
        });
        if known.is_some_and(|n| n != number) || (known.is_none() && elsewhere) {
            return Same::No;
        }
        let own = match self.is_function() {
            true => gcp_names::below(self.calls, &[BELOW]),
            false => names_of(self.of),
        };
        let may_be = gcp_names::below(self.calls, &MAY_BE);
        let is = |n: &Name<'_>| n.last() == Some(service);
        // Its name is not given at all.
        let unnamed = own.is_empty() && may_be.is_empty();
        match own.iter().any(is) {
            true if at.is_some() => Same::Yes,
            false if !unnamed && !may_be.iter().any(is) => Same::No,
            _ => Same::Maybe,
        }
    }
}

/// Those that something surely is of, by their places, or else each that it may be of.
pub(super) fn which<'a>(all: &[Callee<'a>], is: impl Fn(&Callee<'a>) -> Same) -> Vec<usize> {
    let found: Vec<Same> = all.iter().map(is).collect();
    let best = found.iter().max().copied().unwrap_or(Same::No);
    let mine = found.iter().enumerate();
    let mine = mine.filter(|(_, same)| best != Same::No && **same == best);
    mine.map(|(i, _)| i).collect()
}

/// The mappings of the state for a domain.
fn mapped<'a>(ids: &'a Ids<'a>, host: &str) -> impl Iterator<Item = &'a Resource> {
    let host = host.to_string();
    let all = ids.of_type(DOMAIN_MAPPING).iter().copied();
    all.filter(move |m| {
        let name = m.attrs.text("name");
        name.is_some_and(|n| n.eq_ignore_ascii_case(&host))
    })
}
