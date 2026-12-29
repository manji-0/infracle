//! Who may call through Amazon API Gateway (docs/callers.md, Specification of P54c). An API is a channel for each kind
//! of authorization that its routes ask for, which delivers to the functions, queues, topics and VPC links behind them.
//! What is not read of an API, of a route or of an integration leaves the trace of who calls: only the pair of a
//! resource and what it was read to deliver to ends one ([`Apis::read`]).

use super::super::compute_aws::{some_of, way_with, Ways};
use super::super::iam::Match;
use super::super::iam_actions::{Row, Target as On, ROWS};
use super::super::iam_aws::resource::{policy_of, ResourcePolicy};
use super::super::skeleton::{entry_label, Deed, Wrap};
use super::super::state::{Attr, Attrs, State};
use super::calls::{self, Names as Named};
use super::who::{Reader, Subject, Way};
use super::*;
use std::collections::BTreeMap;

mod body;
mod integration;

use integration::{Dest, Found, Integration, Parts};

const REST: &str = "aws_api_gateway_rest_api";
const V2: &str = "aws_apigatewayv2_api";
const LINK_V1: &str = "aws_api_gateway_vpc_link";
pub(in super::super) const LINK_V2: &str = "aws_apigatewayv2_vpc_link";
const PUT: &str = "aws_api_gateway_rest_api_put";
const POLICY: &str = "aws_api_gateway_rest_api_policy";
const STAGE: &str = "aws_apigatewayv2_stage";

/// The types of the integrations, and of the routes that ask for an authorization.
const INTEGRATIONS: [&str; 2] = [
    "aws_api_gateway_integration",
    "aws_apigatewayv2_integration",
];
const ROUTES: [&str; 2] = ["aws_api_gateway_method", "aws_apigatewayv2_route"];
const AUTHORIZERS: [&str; 2] = ["aws_api_gateway_authorizer", "aws_apigatewayv2_authorizer"];

/// The type of the resource that [`complete`] adds for each kind of authorization of an API.
pub(in super::super) const CHANNEL: &str = "aws_api_gateway_channel";
/// Its attributes: the address of the API, or of what is of an API that the state does not hold, and the kind.
const OF: &str = "the API it is of";
const KIND: &str = "the authorization";

/// What a route asks of whoever sends to it, the more open the greater.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Iam,
    Token,
    Open,
}

impl Kind {
    /// In the order in which they are written.
    const ALL: [Kind; 3] = [Kind::Open, Kind::Iam, Kind::Token];

    fn name(self) -> &'static str {
        match self {
            Kind::Open => "Open",
            Kind::Iam => "Iam",
            Kind::Token => "Token",
        }
    }

    fn word(self) -> &'static str {
        match self {
            Kind::Open => "open",
            Kind::Iam => "IAM",
            Kind::Token => "token",
        }
    }

    /// The kind of an authorization. One that the state does not give, or that is none of these, may be none.
    fn of(authorization: Option<&str>) -> Option<Kind> {
        match authorization? {
            "NONE" => Some(Kind::Open),
            "AWS_IAM" => Some(Kind::Iam),
            "JWT" | "CUSTOM" | "COGNITO_USER_POOLS" => Some(Kind::Token),
            _ => None,
        }
    }
}

// ---- the resources of the channels ---------------------------------------------------------------------------

/// The resources of these types that the state holds itself. What another state holds shows less than its own.
fn managed<'a>(ids: &Ids<'a>, types: &[&str]) -> Vec<&'a Resource> {
    let mut all = ids.of_types(types);
    all.retain(|r| !r.is_data());
    all
}

fn is_rest(r: &Resource) -> bool {
    r.tf_type.starts_with("aws_api_gateway_")
}

/// The id of the API that a part of one names.
fn api_id(r: &Resource) -> Option<&str> {
    r.attrs.text(match is_rest(r) {
        true => "rest_api_id",
        false => "api_id",
    })
}

fn is_api(r: &Resource) -> bool {
    [REST, V2].contains(&r.tf_type.as_str())
}

/// The API of the state that a part of one is of.
fn api_of<'r>(apis: &[&'r Resource], r: &Resource) -> Option<&'r Resource> {
    let id = api_id(r)?;
    let region = |r: &Resource| r.attrs.text("region").map(str::to_string);
    let mut all = apis.iter().copied();
    all.find(|a| {
        let near = region(a)
            .zip(region(r))
            .is_none_or(|(theirs, ours)| theirs == ours);
        is_rest(a) == is_rest(r) && a.id() == Some(id) && near
    })
}

/// The state with a resource for each kind of authorization of its APIs, under the ARN by which a policy names its
/// methods, and one for each integration or document whose API it does not hold. `None`: it has none of them.
pub(in super::super) fn complete(state: &State) -> Option<State> {
    let all = || state.resources.iter().filter(|r| !r.is_data());
    let apis: Vec<&Resource> = all().filter(|r| is_api(r)).collect();
    let adrift = |r: &&Resource| {
        let ty = r.tf_type.as_str();
        (INTEGRATIONS.contains(&ty) || ty == PUT) && api_of(&apis, r).is_none()
    };
    let adrift: Vec<&Resource> = all().filter(adrift).collect();
    let mut made = Vec::new();
    for r in apis.iter().chain(&adrift) {
        let kinds = match is_api(r) {
            true => &Kind::ALL[..],
            false => &[Kind::Open],
        };
        for kind in kinds {
            let channel = Resource {
                address: Address::made(format!("{} ({})", r.address, kind.word())),
                tf_type: CHANNEL.to_string(),
                name: format!("{}{}", super::super::build::base_name(r), kind.name()),
                index: None,
                attrs: Attrs::default(),
            };
            let channel = channel.with_text(OF, r.address.to_string());
            made.push(
                channel
                    .with_text(KIND, kind.word().to_string())
                    .with_text("arn", execution_arn(r)),
            );
        }
    }
    if made.is_empty() {
        return None;
    }
    let mut full = state.clone();
    full.resources.extend(made);
    Some(full)
}

/// Whether the state has something that [`read`] or [`write`] reads.
pub(super) fn has_some(ids: &Ids<'_>) -> bool {
    !ids.of_type(CHANNEL).is_empty()
        || !managed(ids, &[LINK_V2]).is_empty()
        || !managed(ids, &READ).is_empty()
}

/// What the state does not say of an ARN, as a template has it.
const ANY: &str = "?*";

/// The partition, the Region and the account that an API or a part of one is in, as far as the state says.
fn place(r: &Resource) -> [Option<&str>; 3] {
    let arns = [r.attrs.text("execution_arn"), r.arn()];
    let part = |n: usize| {
        let mut all = arns.iter().flatten().filter_map(|a| a.split(':').nth(n));
        all.find(|p| !p.is_empty())
    };
    [part(1), part(3).or(r.attrs.text("region")), part(4)]
}

/// `arn:aws:execute-api:<region>:<account>:<api>`, a template where the state does not give a part.
fn execution_arn(r: &Resource) -> String {
    let id = if is_api(r) { r.id() } else { api_id(r) };
    let [partition, region, account] = place(r).map(|p| p.unwrap_or(ANY));
    let id = id.unwrap_or(ANY);
    format!("arn:{partition}:execute-api:{region}:{account}:{id}")
}

/// The ARNs on which each row counts for the channels of the APIs, by the address of the channel: `execute-api:Invoke`
/// on some method of an API that asks for IAM, and what changes the API on the API or a part of it.
pub(in super::super) fn ways<'a>(ids: &'a Ids<'a>) -> HashMap<&'a Address, Ways> {
    let mut out = HashMap::new();
    for c in ids.of_type(CHANNEL) {
        let of = of_channel(ids, c);
        let arn = c.arn().unwrap_or_default();
        let parts: Vec<&str> = arn.splitn(6, ':').collect();
        let front = match of.is_some_and(is_rest) {
            true => "restapis",
            false => "apis",
        };
        let whole = format!(
            "arn:{}:apigateway:{}::/{front}/{}",
            parts[1], parts[3], parts[5]
        );
        let mut ways = Ways::new();
        let mut on = |action, arn: String| way_with(&mut ways, action, On::Api, arn, Vec::new());
        if kind_of(c) == Some(Kind::Iam) {
            on("execute-api:Invoke", format!("{arn}/{ANY}"));
            if front == "restapis" {
                on("apigateway:UpdateRestApiPolicy", whole.clone());
            }
        }
        for action in ["apigateway:POST", "apigateway:PUT", "apigateway:PATCH"] {
            on(action, whole.clone());
            on(action, format!("{whole}/{ANY}"));
        }
        out.insert(&c.address, ways);
    }
    out
}

fn kind_of(channel: &Resource) -> Option<Kind> {
    let word = channel.attrs.text(KIND)?;
    Kind::ALL.into_iter().find(|k| k.word() == word)
}

/// What the channel is of: an API, or a part of one that the state does not hold.
fn of_channel<'a>(ids: &Ids<'a>, channel: &Resource) -> Option<&'a Resource> {
    let of = channel.attrs.text(OF)?;
    ids.resources().iter().find(|r| r.address.as_str() == of)
}

// ---- the APIs ------------------------------------------------------------------------------------------------

/// An API with what its routes deliver to, by what they ask for.
struct Api<'a> {
    at: &'a Resource,
    /// It is a part of an API that the state does not hold.
    is_adrift: bool,
    to: BTreeMap<Kind, Vec<Dest<'a>>>,
    /// The functions of its Lambda authorizers.
    authorizers: BTreeSet<&'a Address>,
    /// How it calls each part, as a permission has it after the id of the API: `<stage>/<method>/<path>` or
    /// `authorizers/<id>`, with [`PART`] and [`REST_OF`] for what any request may have there.
    doors: Vec<(String, &'a Address)>,
    /// Something of it may deliver where no channel says so: a permission that names it stays a trace.
    unread: bool,
}

impl<'a> Api<'a> {
    fn new(at: &'a Resource, is_adrift: bool) -> Self {
        Api {
            at,
            is_adrift,
            to: BTreeMap::new(),
            authorizers: BTreeSet::new(),
            doors: Vec::new(),
            unread: false,
        }
    }

    fn add(&mut self, kind: Kind, dest: Dest<'a>) {
        let to = self.to.entry(kind).or_default();
        if !to.contains(&dest) {
            to.push(dest);
        }
    }

    /// Why nobody can say who gets to it, whatever its routes ask for.
    fn closed(&self) -> Option<&'static str> {
        let of = self.at.attrs.blocks("endpoint_configuration");
        let types: Vec<&str> = of.iter().flat_map(|e| e.texts("types")).collect();
        if self.is_adrift {
            Some("the state does not hold its API")
        } else if types.contains(&"PRIVATE") {
            Some("it is private, and whoever its policy and the endpoints of a VPC let in may call it")
        } else {
            None
        }
    }
}

/// A method, or a route of an HTTP or a WebSocket API.
struct Route<'a> {
    at: &'a Resource,
    /// What says of which integration it is, as [`keys`] has it.
    keys: Vec<Option<String>>,
    kind: Kind,
}

/// A path that the state does not give: only a `*` covers it for sure.
const HIDDEN: &str = "\u{0}";
/// One part of a path, whatever it is: a stage, `{id}`.
const PART: &str = "\u{1}";
/// One part or more: `{proxy+}`.
const REST_OF: &str = "\u{2}";

/// What `ANY` stands for.
const METHODS: [&str; 8] = [
    "ANY", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT",
];

/// How a permission has a route, by its key: `GET /pets/{id}`, `$default` or the word of a WebSocket API.
fn doors_of(key: Option<&str>) -> Vec<String> {
    let Some(key) = key else {
        return vec![format!("{PART}/{HIDDEN}")];
    };
    let Some((method, path)) = key.split_once(' ') else {
        return vec![format!("{PART}/{key}")];
    };
    let path = path.strip_prefix('/').unwrap_or(path);
    if path == "$default" {
        // As a document has the default route of an HTTP API.
        return vec![format!("{PART}/{path}")];
    }
    let parts = path.split('/').map(|p| match p.contains('{') {
        true if p.ends_with("+}") => REST_OF,
        true => PART,
        false => p,
    });
    let path = parts.collect::<Vec<&str>>().join("/");
    let methods = match method {
        "ANY" => METHODS.to_vec(),
        one => vec![one],
    };
    let of = |m: &str| format!("{PART}/{m}/{path}");
    methods.into_iter().map(of).collect()
}

/// Whether the pattern of a permission covers some request that comes by the door.
fn is_by(pattern: &str, door: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let d: Vec<char> = door.chars().collect();
    let is = |c: Option<&char>, of: &str| c.is_some_and(|c| of.starts_with(*c));
    // `fits[i][j]`: what is left of the pattern from `i` covers something that is left of the door from `j`.
    let mut fits = vec![vec![false; d.len() + 1]; p.len() + 1];
    for i in (0..=p.len()).rev() {
        for j in (0..=d.len()).rev() {
            let (own, at) = (p.get(i), d.get(j));
            fits[i][j] = match (own, at) {
                (None, None) => true,
                (Some('*'), _) => fits[i + 1][j] || at.is_some() && fits[i][j + 1],
                (None, _) | (_, None) => false,
                (Some(c), _) if is(at, REST_OF) || is(at, PART) && *c != '/' => {
                    fits[i + 1][j] || fits[i + 1][j + 1]
                }
                (Some(c), Some(k)) => (*c == '?' || c == k) && fits[i + 1][j + 1],
            };
        }
    }
    fits[0][0]
}

/// What a route and its integration have in common. `None`: the state does not give it.
fn keys(r: &Resource) -> Vec<Option<String>> {
    let text = |key: &str| r.attrs.text(key).map(str::to_string);
    match r.tf_type.as_str() {
        "aws_apigatewayv2_route" => vec![text("api_id"), text("target")],
        "aws_apigatewayv2_integration" => {
            let id = r.id().map(|id| format!("integrations/{id}"));
            vec![text("api_id"), id]
        }
        _ => ["rest_api_id", "resource_id", "http_method"]
            .map(text)
            .to_vec(),
    }
}

/// Whether two are of each other: `Maybe` where one does not say.
fn meets(a: &[Option<String>], b: &[Option<String>]) -> Named {
    let mut out = Named::Yes;
    for (a, b) in a.iter().zip(b) {
        match (a, b) {
            (Some(a), Some(b)) if a != b => return Named::No,
            (Some(_), Some(_)) => {}
            _ => out = Named::Maybe,
        }
    }
    out
}

/// What the routes of the state deliver to.
#[derive(Default)]
pub(super) struct Apis<'a> {
    list: Vec<Api<'a>>,
    /// The resources that were read, each with what it delivers to: it is no trace on that.
    pub read: BTreeSet<(&'a Address, &'a Address)>,
    /// The load balancers behind each VPC link that an integration names.
    links: BTreeMap<&'a Address, Vec<&'a Address>>,
    /// The VPC links of the first version that an integration names.
    first_links: BTreeSet<&'a Address>,
}

impl<'a> Apis<'a> {
    fn at(&mut self, at: &'a Resource, is_adrift: bool) -> &mut Api<'a> {
        let known = self.list.iter().position(|a| a.at.address == at.address);
        let i = known.unwrap_or_else(|| {
            self.list.push(Api::new(at, is_adrift));
            self.list.len() - 1
        });
        &mut self.list[i]
    }

    /// Whether `source`, a value of `aws:SourceArn`, names an API of the state by its id and a route or an authorizer
    /// of it that calls `to`. An API of which something is not read may call by another way too.
    pub(super) fn deliver(&self, source: &str, to: &Address) -> bool {
        let parts: Vec<&str> = source.splitn(6, ':').collect();
        let ["arn", _, "execute-api", region, account, rest] = parts[..] else {
            return false;
        };
        let (id, by) = rest.split_once('/').unwrap_or((rest, ""));
        self.list.iter().any(|a| {
            let [_, r, own] = place(a.at);
            let same = |known: Option<&str>, asked: &str| known.is_none_or(|k| k == asked);
            !a.is_adrift
                && !a.unread
                && a.at.id() == Some(id)
                && same(r, region)
                && same(own, account)
                && a.doors
                    .iter()
                    .any(|(door, of)| *of == to && is_by(by, door))
        })
    }
}

/// The pass over the routes, the integrations, the authorizers and the documents.
struct Pages<'p, 's, 'a> {
    parts: Parts<'p, 's, 'a>,
    apis: Vec<&'a Resource>,
    routes: Vec<Route<'a>>,
    out: Apis<'a>,
    traces: &'s mut Traces<'a>,
    notes: &'s mut Notes,
}

/// Reads the APIs of the state.
pub(super) fn read<'a>(
    p: &Pass<'a>,
    functions: &[&'a Resource],
    channels: &[&'a Resource],
    traces: &mut Traces<'a>,
    notes: &mut Notes,
) -> Apis<'a> {
    let ids: &'a Ids<'a> = p.ids;
    let apis = managed(ids, &[REST, V2]);
    let out = Apis {
        list: apis.iter().map(|a| Api::new(a, false)).collect(),
        ..Apis::default()
    };
    let mut pages = Pages {
        parts: Parts {
            p,
            ids,
            functions,
            channels,
        },
        apis,
        routes: Vec::new(),
        out,
        traces,
        notes,
    };
    pages.routes();
    pages.integrations();
    pages.authorizers();
    pages.documents();
    pages.out
}

impl<'a> Pages<'_, '_, 'a> {
    /// Notes that something of the API `r` is of is not read; without one it may be of each.
    fn leave(&mut self, r: &Resource) {
        let of = api_of(&self.apis, r);
        for a in &mut self.out.list {
            let is_it = match of {
                Some(of) => of.address == a.at.address,
                None => api_id(r).is_none() && is_rest(a.at) == is_rest(r),
            };
            a.unread |= is_it;
        }
    }

    /// Takes what an integration in the resource `by`, which a note calls `name`, was read as.
    fn take(
        &mut self,
        by: &'a Resource,
        name: &str,
        api: Option<&'a Resource>,
        kinds: &[Kind],
        doors: &[String],
        found: &Found<'a>,
    ) {
        for note in &found.notes {
            self.notes.other(&by.address, format!("{name}{note}"));
        }
        for (to, why) in &found.maybe {
            let of = self.traces.entry(to).or_default();
            of.insert(format!("{} {why}", by.address));
        }
        for (link, behind) in &found.links {
            if link.tf_type == LINK_V1 {
                self.out.first_links.insert(&link.address);
                continue;
            }
            let all = self.out.links.entry(&link.address).or_default();
            for b in behind {
                if !all.contains(b) {
                    all.push(b);
                }
            }
        }
        let at = match api {
            Some(api) => self.out.at(api, false),
            None => {
                for d in &found.to {
                    match d {
                        Dest::Part(to) => {
                            let of = self.traces.entry(to).or_default();
                            of.insert(format!("{} names it", by.address));
                        }
                        Dest::Entry(_) => self.out.at(by, true).add(Kind::Open, *d),
                    }
                }
                return;
            }
        };
        at.unread |= !found.maybe.is_empty();
        for d in &found.to {
            if let Dest::Part(to) = d {
                at.doors.extend(doors.iter().map(|by| (by.clone(), *to)));
            }
        }
        for kind in kinds {
            found.to.iter().for_each(|d| at.add(*kind, *d));
        }
    }

    fn routes(&mut self) {
        for r in managed(self.parts.ids, &ROUTES) {
            let key = match is_rest(r) {
                true => "authorization",
                false => "authorization_type",
            };
            let kind = Kind::of(r.attrs.text(key));
            if kind.is_none() {
                self.notes.beside(
                    &r.address,
                    "the state does not give an authorization that is known; read as open to anyone",
                );
            }
            // Its function runs on the token of whoever comes, and the state does not say which it is.
            let named = r.attrs.text("authorizer_id");
            let asks = r.attrs.text(key) == Some("CUSTOM") || kind.is_none() && named.is_some();
            let mut all = managed(self.parts.ids, &AUTHORIZERS).into_iter();
            if asks && !all.any(|a| is_rest(a) == is_rest(r) && named.is_some() && a.id() == named)
            {
                self.notes.other(
                    &r.address,
                    "its authorizer is not in the state, and which function that calls is not read",
                );
                self.leave(r);
            }
            self.routes.push(Route {
                at: r,
                keys: keys(r),
                kind: kind.unwrap_or(Kind::Open),
            });
        }
    }

    /// What the routes that lead to the integration ask for. One without a route is open.
    fn kinds(&mut self, r: &'a Resource, api: Option<&'a Resource>) -> Vec<Kind> {
        let own = keys(r);
        let mut sure = false;
        let mut kinds = BTreeSet::new();
        for route in self.routes.iter().filter(|x| is_rest(x.at) == is_rest(r)) {
            match meets(&route.keys, &own) {
                Named::No => continue,
                Named::Yes => sure = true,
                Named::Maybe => {}
            }
            kinds.insert(route.kind);
        }
        if !sure {
            self.notes.beside(
                &r.address,
                "no route of the state is shown to lead to it; read as open to anyone",
            );
            kinds.insert(Kind::Open);
        }
        let protocol = api.and_then(|a| a.attrs.text("protocol_type"));
        if is_rest(r) || protocol == Some("HTTP") {
            return kinds.into_iter().collect();
        }
        if protocol == Some("WEBSOCKET") {
            kinds.clear();
            if !sure {
                kinds.insert(Kind::Open);
            }
        }
        // "Performed only at connection time": every route of a WebSocket API has the authorization of `$connect`.
        let mut connects = false;
        for route in self.routes.iter().filter(|x| !is_rest(x.at)) {
            let key = route.at.attrs.text("route_key");
            if key.is_none_or(|k| k == "$connect") {
                match meets(&route.keys[..1], &own[..1]) {
                    Named::No => continue,
                    Named::Yes => connects |= key.is_some(),
                    Named::Maybe => {}
                }
                kinds.insert(route.kind);
            }
        }
        if !connects {
            kinds.insert(Kind::Open);
        }
        kinds.into_iter().collect()
    }

    /// The ways by which the integration is called, as a permission has them.
    fn doors(&self, r: &Resource) -> Vec<String> {
        let own = keys(r);
        let mut sure = false;
        let mut out = Vec::new();
        for route in self.routes.iter().filter(|x| is_rest(x.at) == is_rest(r)) {
            match meets(&route.keys, &own) {
                Named::No => continue,
                Named::Yes => sure = true,
                Named::Maybe => {}
            }
            let key = match is_rest(r) {
                true => {
                    let method = route.at.attrs.text("http_method").unwrap_or("ANY");
                    Some(format!("{method} {}", self.path(route.at)))
                }
                false => route.at.attrs.text("route_key").map(str::to_string),
            };
            out.extend(doors_of(key.as_deref()));
        }
        if !sure {
            out.extend(doors_of(None));
        }
        out
    }

    /// The path of the resource that a method of a REST API is on.
    fn path(&self, method: &Resource) -> &'a str {
        let id = method.attrs.text("resource_id");
        let root = api_of(&self.apis, method).and_then(|a| a.attrs.text("root_resource_id"));
        if id.is_some() && id == root {
            return "/";
        }
        let mut all = self.parts.ids.of_type("aws_api_gateway_resource").iter();
        let own = all.find(|p| id.is_some() && p.id() == id && api_id(p) == api_id(method));
        own.and_then(|p| p.attrs.text("path")).unwrap_or(HIDDEN)
    }

    fn integrations(&mut self) {
        let ids = self.parts.ids;
        for r in managed(ids, &INTEGRATIONS) {
            let api = api_of(&self.apis, r);
            let found = self.parts.resolve(&Integration::of(r));
            let kinds = self.kinds(r, api);
            if api.is_none() {
                self.leave(r);
            }
            let doors = self.doors(r);
            self.take(r, "", api, &kinds, &doors, &found);
            self.settle(r, api, &found);
        }
        let own: Vec<_> = managed(ids, &INTEGRATIONS);
        let own: Vec<_> = own.iter().map(|r| (is_rest(r), keys(r))).collect();
        for i in 0..self.routes.len() {
            let Route { at, ref keys, .. } = self.routes[i];
            let leads = |(rest, k): &(bool, Vec<Option<String>>)| {
                *rest == is_rest(at) && meets(keys, k) != Named::No
            };
            // A route of an HTTP or a WebSocket API may have no integration at all.
            let has_one = is_rest(at) || at.attrs.text("target").is_some();
            if has_one && !own.iter().any(leads) {
                self.notes.other(
                    &at.address,
                    "its integration is not in the state, and where it delivers is not read",
                );
                self.leave(at);
            }
            let protocol = api_of(&self.apis, at).and_then(|a| a.attrs.text("protocol_type"));
            if protocol == Some("WEBSOCKET")
                && at.attrs.text("route_key") != Some("$connect")
                && self.routes[i].kind != Kind::Open
            {
                self.notes.beside(
                    &at.address,
                    "its authorization is not read: a WebSocket API asks for that of $connect alone",
                );
            }
        }
    }

    /// Ends the traces of `by`, a resource that holds one integration or one authorizer.
    fn settle(&mut self, by: &'a Resource, api: Option<&Resource>, found: &Found<'a>) {
        let parts = found.to.iter().filter_map(|d| match d {
            Dest::Part(to) => Some((&by.address, *to)),
            Dest::Entry(_) => None,
        });
        self.out.read.extend(parts.filter(|_| api.is_some()));
    }

    /// The function of an authorizer runs on the token of whoever comes.
    fn authorizer(&mut self, by: &'a Resource, uri: &str, api: Option<&'a Resource>) -> Found<'a> {
        let found = self.parts.resolve(&Integration::quick(uri));
        let id = by
            .id()
            .filter(|_| AUTHORIZERS.contains(&by.tf_type.as_str()));
        let door = format!("authorizers/{}", id.unwrap_or(PART));
        self.take(by, "", api, &[Kind::Open], &[door], &found);
        if let Some(api) = api {
            let at = self.out.at(api, false);
            at.authorizers
                .extend(found.to.iter().filter_map(|d| match d {
                    Dest::Part(to) => Some(*to),
                    Dest::Entry(_) => None,
                }));
        }
        found
    }

    fn authorizers(&mut self) {
        for r in managed(self.parts.ids, &AUTHORIZERS) {
            let api = api_of(&self.apis, r);
            if api.is_none() {
                self.leave(r);
            }
            if let Some(uri) = r.attrs.text("authorizer_uri") {
                let found = self.authorizer(r, uri, api);
                self.settle(r, api, &found);
                continue;
            }
            let ty = r.attrs.text("type").or(r.attrs.text("authorizer_type"));
            if !ty.is_some_and(|t| ["JWT", "COGNITO_USER_POOLS"].contains(&t)) {
                let mut any = Found::default();
                self.parts.every_function(&mut any);
                self.take(r, "", api, &[], &[], &any);
            }
        }
    }

    /// The quick creates and the documents. A resource beside a document counts as well: either may be what is
    /// deployed.
    fn documents(&mut self) {
        let mut all: Vec<&'a Resource> = self.apis.clone();
        all.extend(managed(self.parts.ids, &[PUT]));
        for r in all {
            let api = match is_api(r) {
                true => Some(r),
                false => api_of(&self.apis, r),
            };
            let mut found = Vec::new();
            if let Some(target) = r.attrs.text("target").filter(|_| is_api(r)) {
                let quick = self.parts.resolve(&Integration::quick(target));
                let key = r.attrs.text("route_key").unwrap_or("$default");
                self.take(r, "", api, &[Kind::Open], &doors_of(Some(key)), &quick);
                found.extend(quick.to);
            }
            let text = r.attrs.text("body");
            let text = text.map(|t| body::resolved(t, place(api.unwrap_or(r))));
            let text = text.as_deref();
            // The state writes a null where there is no document, and a resource of its own always has one.
            let is_hidden = text.is_none() && (!is_api(r) || r.attrs.is_partial("body"));
            let doc = text.map(serde_json::from_str::<serde_json::Value>);
            let read = match &doc {
                Some(Ok(doc)) => body::read(doc),
                _ => None,
            };
            let Some(read) = read else {
                if text.is_some() || is_hidden {
                    self.notes.beside(
                        &r.address,
                        "its body is no OpenAPI document in JSON that the state gives; it is not read, and what it \
                         names may be called",
                    );
                    self.leave_document(r, api);
                }
                let held = text.unwrap_or_default();
                found.retain(|d| !self.names(held, d));
                self.settle(
                    r,
                    api,
                    &Found {
                        to: found,
                        ..Found::default()
                    },
                );
                continue;
            };
            if read.unread {
                self.notes.beside(
                    &r.address,
                    "its body names something that it does not hold, which is not read",
                );
                self.leave_document(r, api);
            }
            // The texts that were read, each with what it was read to name.
            let mut used: Vec<(&str, Dest<'a>)> = Vec::new();
            for o in &read.operations {
                let to = self.parts.resolve(&o.integration);
                let name = format!("{}: ", o.name);
                if let Some(why) = &o.open {
                    let note = format!("{name}{why}; read as open to anyone");
                    self.notes.beside(&r.address, note);
                }
                self.take(r, &name, api, &[o.kind], &doors_of(Some(&o.name)), &to);
                let texts = o.integration.uri.into_iter().chain(o.integration.texts());
                let texts: Vec<&str> = texts.collect();
                used.extend(to.to.iter().flat_map(|d| texts.iter().map(|t| (*t, *d))));
                found.extend(to.to);
            }
            for uri in &read.authorizers {
                let to = self.authorizer(r, uri, api);
                used.extend(to.to.iter().map(|d| (*uri, *d)));
                found.extend(to.to);
            }
            let mut held = Vec::new();
            if let Some(Ok(doc)) = &doc {
                body::texts(doc, &mut held);
            }
            // What it names elsewhere may call it in a way that is not read.
            let is_elsewhere = |d: &Dest<'a>| {
                let is_used = |t: &str| {
                    let mut all = used.iter();
                    all.any(|(u, to)| to == d && std::ptr::eq(u.as_ptr(), t.as_ptr()))
                };
                held.iter().any(|t| self.names(t, d) && !is_used(t))
            };
            found.retain(|d| !is_elsewhere(d));
            let all = self.parts.functions.iter().chain(self.parts.channels);
            let all = all.map(|x| &x.address);
            let loose: Vec<_> = all.filter(|a| is_elsewhere(&Dest::Part(a))).collect();
            for part in loose {
                // Not by the text of the state, which has the variables.
                let of = self.traces.entry(part).or_default();
                of.insert(format!("{} names it", r.address));
            }
            self.settle(
                r,
                api,
                &Found {
                    to: found,
                    ..Found::default()
                },
            );
        }
    }

    /// Notes that a document is not read whole: it may deliver to anything.
    fn leave_document(&mut self, r: &'a Resource, api: Option<&'a Resource>) {
        let mut any = Found::default();
        self.parts.every(&mut any);
        for (to, why) in any.maybe {
            let of = self.traces.entry(to).or_default();
            of.insert(format!("the body of {} {why}", r.address));
        }
        match api {
            Some(api) => self.out.at(api, false).unread = true,
            None => self.leave(r),
        }
    }

    /// Whether the text names what is delivered to, as [`calls::name_it`] asks.
    fn names(&self, text: &str, to: &Dest<'a>) -> bool {
        let Dest::Part(to) = to else {
            return false;
        };
        let mut all = self.parts.functions.iter().chain(self.parts.channels);
        let of = all.find(|r| r.address == **to);
        of.is_some_and(|r| calls::is_named_in(r, text))
    }
}

// ---- who sends -----------------------------------------------------------------------------------------------

/// What a sender of these channels does, as a note says it.
const CALL: &str = "call";

/// One channel of an API with who sends to it.
pub(super) struct Gate<'a> {
    pub channel: &'a Resource,
    pub way: Way<'a>,
    /// The functions, queues and topics it delivers to.
    pub parts: Vec<&'a Address>,
    /// The VPC links and the load balancers.
    entries: Vec<&'a Address>,
}

/// Whether the statement covers some action on an API that has a row.
fn is_on_apis(st: &Statement) -> bool {
    let mut rows = ROWS.iter().filter(|r| r.target == On::Api);
    rows.any(|r| st.action.covers(r.action, false))
}

/// Whether each stage of the API runs what the state holds: "Automatic deployment", which is for HTTP APIs. A REST and a
/// WebSocket API run the deployment of their stage, and no attribute of one says what it holds.
fn is_deployed(ids: &Ids<'_>, api: &Resource) -> bool {
    let stages = managed(ids, &[STAGE]).into_iter();
    // One that does not say of which API it is may be of this one.
    let mut mine = stages.filter(|s| api_id(s).is_none() || api_id(s) == api.id());
    let is_auto = |s: &Resource| s.attrs.flag("auto_deploy") == Some(true);
    api.attrs.text("protocol_type") == Some("HTTP")
        && mine.clone().any(|s| api_id(s).is_some())
        && mine.all(is_auto)
}

/// The channels of the APIs that deliver to something of the state, with who sends to each.
pub(super) fn gates<'a>(
    reader: &Reader<'_, '_, 'a>,
    apis: &Apis<'a>,
    iam: &mut Iam<'a>,
    notes: &mut Notes,
) -> Vec<Gate<'a>> {
    let ids = reader.ids;
    if apis.list.is_empty() {
        return Vec::new();
    }
    let holders = reader.holders(iam, is_on_apis);
    let loose = reader.loose(iam, is_on_apis);
    let mut out = Vec::new();
    for api in &apis.list {
        for kind in Kind::ALL {
            let Some(to) = api.to.get(&kind) else {
                continue;
            };
            let mut channels = ids.of_type(CHANNEL).iter().copied();
            let of = |c: &&Resource| {
                kind_of(c) == Some(kind) && c.attrs.text(OF) == Some(api.at.address.as_str())
            };
            // What is no integration of an API that the state does not hold has none.
            let Some(channel) = channels.find(of) else {
                continue;
            };
            let mut way = Way::default();
            by_right(reader, channel, &holders, &loose, &mut way);
            let mut why = Vec::new();
            match kind {
                Kind::Open => way.senders.all = true,
                Kind::Iam => {
                    by_policy(reader, channel, &mut way, notes);
                    if !is_deployed(ids, api.at) {
                        why.push("a stage may still run a deployment from before its routes asked for IAM");
                    }
                }
                Kind::Token => {
                    way.senders.parts.extend(&api.authorizers);
                    why.push("whoever gets a token that it takes may call it");
                }
            }
            if let Some(closed) = api.closed() {
                way.senders.all = false;
                why.push(closed);
            }
            way.traces.extend(why.into_iter().map(str::to_string));
            if way.is_unread() {
                let all: Vec<&str> = way.traces.iter().map(String::as_str).collect();
                notes.beside(
                    &api.at.address,
                    format!(
                        "the state does not show everyone who calls it ({}), so that channel has sendersUnread: {}",
                        kind.word(),
                        all.join("; ")
                    ),
                );
            }
            let is_rest = api.at.tf_type == REST;
            let has_policy =
                is_rest && policies(ids, api.at).iter().any(|(_, text)| text.is_some());
            if kind != Kind::Iam && has_policy {
                notes.beside(
                    &api.at.address,
                    format!(
                        "its resource policy is not read for its {} channel, whose senders it could only narrow",
                        kind.word()
                    ),
                );
            }
            let pick = |d: &Dest<'a>, entry: bool| match d {
                Dest::Part(a) if !entry => Some(*a),
                Dest::Entry(a) if entry => Some(*a),
                _ => None,
            };
            out.push(Gate {
                channel,
                way,
                parts: to.iter().filter_map(|d| pick(d, false)).collect(),
                entries: to.iter().filter_map(|d| pick(d, true)).collect(),
            });
        }
    }
    out
}

/// The roles, the users and the loose policies that let somebody call, or change who does.
fn by_right<'a>(
    reader: &Reader<'_, '_, 'a>,
    channel: &'a Resource,
    holders: &[(&'a Resource, Vec<Statement>)],
    loose: &[super::who::Loose],
    way: &mut Way<'a>,
) {
    let ways = reader.p.compute.apis.get(&channel.address);
    let rows = ROWS.iter().filter(|r| r.target == On::Api);
    let rows: Vec<(&'static Row, Vec<String>)> = rows
        .map(|r| {
            let on = ways.and_then(|w| w.get(&(r.action, r.target)));
            (r, on.into_iter().flatten().map(|w| w.on.clone()).collect())
        })
        .collect();
    debug_assert!(rows
        .iter()
        .all(|(r, _)| matches!(r.deed, Deed::Write | Deed::Grant)));
    for (r, own) in holders {
        if calls::may_call(own, &rows, |_, _| true) {
            reader.add(r, CALL, way);
        }
    }
    for l in loose {
        if calls::may_call(&l.statements, &rows, |_, _| true) {
            way.traces
                .insert(format!("whoever {} is attached to may call it", l.owner));
        }
    }
}

/// Whom the resource policy lets in: "either the IAM user policies or the resource policy must explicitly allow the
/// caller" of the same account.
fn by_policy<'a>(
    reader: &Reader<'_, '_, 'a>,
    channel: &'a Resource,
    way: &mut Way<'a>,
    notes: &mut Notes,
) {
    let policy = policy_of(reader.ids, channel);
    let is_unread =
        |text: &Option<String>| !matches!(text.as_deref().map(iam::statements), Some(Ok(_)));
    let api = of_channel(reader.ids, channel).filter(|a| is_rest(a));
    let texts = api.map(|a| policies(reader.ids, a)).unwrap_or_default();
    if texts.iter().any(|(_, text)| is_unread(text)) {
        way.traces
            .insert("the state does not give its policy whole".to_string());
    }
    let of = Subject {
        at: channel,
        verb: CALL,
    };
    for (owner, st) in &policy.statements {
        if st.effect == Effect::Allow && st.action.covers("execute-api:Invoke", false) {
            let mut found = reader.principals(st, owner, &of, notes);
            if !found.topics.is_empty() {
                let trace = format!("{owner} lets a topic of the state call it");
                found.way.traces.insert(trace);
            }
            way.take(found.way);
        }
    }
}

/// The policies that the state gives an API, each with the resource that holds it. `None`: it does not say what it is.
fn policies<'a>(ids: &Ids<'a>, api: &'a Resource) -> Vec<(&'a Resource, Option<String>)> {
    let is_for = |r: &&'a Resource| api_id(r).is_none() || api_id(r) == api.id();
    let mut out: Vec<(&'a Resource, Option<String>)> = Vec::new();
    for r in managed(ids, &[POLICY]).into_iter().filter(is_for) {
        let text = r.attrs.text("policy").filter(|_| api_id(r).is_some());
        out.push((r, text.map(str::to_string)));
    }
    // A resource of its own sets the whole policy, so a null of the API beside it says nothing.
    let own = api.attrs.has("policy") || out.is_empty();
    if own && api.attrs.get("policy") != Some(&Attr::Text(String::new())) {
        out.push((api, api.attrs.text("policy").map(str::to_string)));
    }
    let puts = managed(ids, &[PUT]).into_iter().filter(is_for);
    for r in std::iter::once(api).chain(puts) {
        let text = r.attrs.text("body");
        let text = text.map(|t| body::resolved(t, place(api)));
        let doc = text.as_deref().map(serde_json::from_str);
        if let Some(Ok(serde_json::Value::Object(doc))) = doc {
            let policy = doc.get("x-amazon-apigateway-policy");
            out.extend(policy.map(|p| (r, Some(p.to_string()))));
        }
    }
    out
}

/// The policy of the API of the channel. A channel of another kind than IAM takes no sender from it.
pub(in super::super) fn policy_of_api(ids: &Ids<'_>, channel: &Resource) -> ResourcePolicy {
    let mut out = ResourcePolicy {
        known: true,
        ..ResourcePolicy::default()
    };
    // An API of the second version has none.
    let Some(api) = of_channel(ids, channel).filter(|a| a.tf_type == REST) else {
        return out;
    };
    let on = format!("{}/{ANY}", channel.arn().unwrap_or_default());
    // "execute-api:/<stage>/<method>/<path>" is of the API that the policy is on.
    let is_here = |m: &Match| {
        matches!(m, Match::Is(all) if all.iter().any(|p| p.starts_with("execute-api:")))
            || some_of(m, &on)
    };
    for (owner, text) in policies(ids, api) {
        let Some(Ok(all)) = text.as_deref().map(iam::statements) else {
            out.known = false;
            continue;
        };
        let invokes = |st: &Statement| st.action.covers("execute-api:Invoke", false);
        if all
            .iter()
            .any(|st| st.effect == Effect::Deny && invokes(st))
        {
            out.denies.push(owner.address.clone());
            out.known = false;
        }
        let allows = all.into_iter().filter(|st| st.effect == Effect::Allow);
        for mut st in allows.filter(|st| st.resource.as_ref().is_none_or(is_here)) {
            // A stage or a path in it is not read, and it is on the methods, not on the API.
            st.resource = Some(Match::Is(vec![format!(
                "{}/*",
                channel.arn().unwrap_or_default().replace(ANY, "*")
            )]));
            out.statements.push((owner.address.to_string(), st));
        }
    }
    if kind_of(channel) != Some(Kind::Iam) {
        out.statements.clear();
    }
    out
}

// ---- what is written -----------------------------------------------------------------------------------------

/// What [`run`](super::run) leaves to be declared after every other resource, so that no declaration of an earlier
/// import changes its name, and after the entries of the load balancers, which a channel or a link may name.
#[derive(Default)]
pub(in super::super) struct Late<'a> {
    list: Vec<Declared<'a>>,
}

struct Declared<'a> {
    of: &'a Resource,
    ty: &'static str,
    region: Option<String>,
    fields: Vec<Field>,
    /// The label, the end of the name and the identity of the role that comes with it.
    role: Option<(String, &'static str, Identity)>,
}

/// The channels and the VPC links as they are written.
pub(super) fn write<'a>(
    p: &mut Pass<'a>,
    apis: &Apis<'a>,
    gates: &[Gate<'a>],
    notes: &mut Notes,
) -> Late<'a> {
    let ids: &'a Ids<'a> = p.ids;
    let region = |r: &Resource| place(r)[1].map(str::to_string);
    let mut list = Vec::new();
    for g in gates {
        let of = &g.channel.address;
        let mut fields = g.way.fields();
        let readers = (!g.parts.is_empty()).then(|| Identity::Readers(of.clone()));
        let entries = g.entries.iter().map(|a| Identity::Entry((*a).clone()));
        let to = readers.iter().cloned().chain(entries).collect();
        fields.push(Field::DeliversTo(to));
        list.push(Declared {
            of: g.channel,
            ty: "api",
            region: of_channel(ids, g.channel).and_then(region),
            fields,
            role: readers.map(|r| (format!("{of} (readers)"), "Readers", r)),
        });
    }
    for link in managed(ids, &[LINK_V2]) {
        let mut fields = wiring(
            p,
            link,
            &link.attrs,
            ["subnet_ids", "security_group_ids"],
            notes,
        );
        let behind = apis.links.get(&link.address).into_iter().flatten();
        let behind: Vec<Identity> = behind.map(|b| Identity::Entry((*b).clone())).collect();
        if !behind.is_empty() {
            fields.push(Field::ForwardsTo(behind));
        }
        p.compare_relay(link);
        p.compare_guard(&link.address);
        let own = Identity::Entry(link.address.clone());
        let is_entered = gates.iter().any(|g| g.entries.contains(&&link.address));
        if is_entered {
            fields.push(Field::Fulfils(vec![Fulfil {
                role: own.clone(),
                wrap: Wrap::Plain,
            }]));
        }
        list.push(Declared {
            of: link,
            ty: "vpc-link",
            region: region(link),
            fields,
            role: is_entered.then(|| (entry_label(&link.address), "Entry", own)),
        });
    }
    let is_written = |a: &Address| {
        gates
            .iter()
            .any(|g| g.channel.attrs.text(OF) == Some(a.as_str()))
    };
    let known: Vec<&Resource> = managed(ids, &[REST, V2]);
    for r in managed(ids, &READ) {
        let is_read = match r.tf_type.as_str() {
            LINK_V1 => apis.first_links.contains(&r.address),
            _ if is_written(&r.address) => true,
            _ => api_of(&known, r).is_some_and(|a| is_written(&a.address)),
        };
        if !is_read {
            p.not_modeled(r);
        }
    }
    Late { list }
}

/// The types that the channels of an API are read from. One of an API without a channel is not modeled.
const READ: [&str; 12] = [
    REST,
    V2,
    "aws_api_gateway_integration",
    "aws_apigatewayv2_integration",
    "aws_api_gateway_method",
    "aws_apigatewayv2_route",
    "aws_api_gateway_authorizer",
    "aws_apigatewayv2_authorizer",
    POLICY,
    PUT,
    STAGE,
    LINK_V1,
];

impl Late<'_> {
    pub(in super::super) fn declare(self, p: &mut Pass<'_>) {
        let mut roles = Vec::new();
        for d in self.list {
            let mut fields = vec![Field::Type(d.ty)];
            if let Some(region) = &d.region {
                fields.push(Field::In(vec![p.region_named(region)]));
            }
            fields.extend(d.fields);
            let name = p.declare_channel(d.of, Ty::Component, fields);
            roles.extend(d.role.map(|r| (name, r)));
        }
        for (name, (label, end, identity)) in roles {
            let base = format!("{}{end}", name.as_str());
            p.declare_channel_identity(identity, base, Ty::Role, label, vec![Field::Needs(1)]);
        }
    }
}
