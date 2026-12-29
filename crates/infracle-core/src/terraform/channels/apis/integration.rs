//! Where an integration of API Gateway delivers: the function, the queue or the topic that it names, or the load
//! balancer behind its VPC link. What it does not say is a trace on each that it may be.

use super::super::super::state::{Attr, Attrs};
use super::super::calls::{self, holds, Names as Named};
use super::super::*;
use super::{managed, LINK_V1, LINK_V2};

/// An integration, whichever resource or document it is written in.
pub(super) struct Integration<'t> {
    pub ty: Option<&'t str>,
    pub subtype: Option<&'t str>,
    pub uri: Option<&'t str>,
    /// It goes through a VPC link: `link`, where the state says which.
    pub by_link: bool,
    pub link: Option<&'t str>,
    /// `integration_target`: the listener or the load balancer behind the link.
    pub target: Option<&'t str>,
    /// `QueueUrl` among its parameters.
    pub queue: Option<&'t str>,
    /// Its parameters.
    pub params: Vec<&'t str>,
    /// Its templates, of which one is used by what the request says that it holds.
    pub templates: Vec<&'t str>,
}

impl<'t> Integration<'t> {
    pub(super) fn of(r: &'t Resource) -> Self {
        let of_map = |key: &str| {
            let all = r.attrs.block(key).into_iter().flat_map(Attrs::iter);
            all.filter_map(|(_, v)| match v {
                Attr::Text(t) => Some(t.as_str()),
                _ => None,
            })
        };
        let link = r.attrs.text("connection_id");
        Integration {
            ty: r
                .attrs
                .text("type")
                .or_else(|| r.attrs.text("integration_type")),
            subtype: r.attrs.text("integration_subtype"),
            uri: r
                .attrs
                .text("uri")
                .or_else(|| r.attrs.text("integration_uri")),
            by_link: r.attrs.text("connection_type") == Some("VPC_LINK") || link.is_some(),
            link,
            target: r.attrs.text("integration_target"),
            queue: r
                .attrs
                .block("request_parameters")
                .and_then(|p| p.text("QueueUrl")),
            params: of_map("request_parameters").collect(),
            templates: of_map("request_templates").collect(),
        }
    }

    /// The quick create of an HTTP API: a function by its ARN, or a URL.
    pub(super) fn quick(target: &'t str) -> Self {
        Integration {
            ty: Some(match target.contains("://") {
                true => "HTTP_PROXY",
                false => "AWS_PROXY",
            }),
            subtype: None,
            uri: Some(target),
            by_link: false,
            link: None,
            target: None,
            queue: None,
            params: Vec::new(),
            templates: Vec::new(),
        }
    }

    pub(super) fn texts(&self) -> impl Iterator<Item = &'t str> + '_ {
        self.params.iter().chain(&self.templates).copied()
    }

    /// What may name the destination: the parameters, else each template, as one that does not say it leaves it open.
    fn asks(&self, says: impl Fn(&str) -> bool) -> Vec<Vec<&str>> {
        if self.templates.is_empty() || self.params.iter().any(|t| says(t)) {
            return vec![self.params.clone()];
        }
        self.templates.iter().map(|t| vec![*t]).collect()
    }
}

/// What an integration gives its requests to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Dest<'a> {
    /// A function, a queue or a topic.
    Part(&'a Address),
    /// A VPC link, or a load balancer past its firewall: the role of its entry.
    Entry(&'a Address),
}

/// What one integration was read as.
#[derive(Default)]
pub(super) struct Found<'a> {
    pub to: Vec<Dest<'a>>,
    /// What it may give its requests to, and why the state does not say so.
    pub maybe: Vec<(&'a Address, &'static str)>,
    pub notes: Vec<String>,
    /// The VPC links it goes through, each with the load balancers that it reaches by it.
    pub links: Vec<(&'a Resource, Vec<&'a Address>)>,
}

/// A text with its `%XX` read.
fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = bytes.get(at + 1..at + 3).filter(|_| bytes[at] == b'%');
        let hex = hex.and_then(|h| std::str::from_utf8(h).ok());
        match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
            Some(b) => {
                out.push(b);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether a text has a part that is known at the request only: a stage variable, a parameter of the path.
fn is_open(text: &str) -> bool {
    text.contains(['$', '{'])
}

/// The text with a `*` for each such part.
fn pattern(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(['$', '{']) {
        out.push_str(&rest[..at]);
        out.push('*');
        let tail = &rest[at..];
        rest = match tail.find('}') {
            Some(end) => &tail[end + 1..],
            None => "",
        };
    }
    out.push_str(rest);
    out
}

/// What begins with `start` in a text, to the first character that no URL and no ARN has.
fn runs<'t>(text: &'t str, start: &'t str) -> impl Iterator<Item = &'t str> {
    text.match_indices(start).map(move |(at, _)| {
        let from = &text[at..];
        let in_it = |c: char| c.is_ascii_alphanumeric() || "-_.:/".contains(c);
        &from[..from.find(|c| !in_it(c)).unwrap_or(from.len())]
    })
}

/// The Region, the account and the name of a queue that a URL names.
fn queue_in_url(url: &str) -> Option<(Option<&str>, &str, &str)> {
    let (_, rest) = url.split_once("://")?;
    let mut path = rest.split('/');
    let (host, account, name) = (path.next()?, path.next()?, path.next()?);
    if !host.contains("amazonaws") || !calls::is_account(account) || name.is_empty() {
        return None;
    }
    let region = host.split('.').find(|l| {
        let end = l.rsplit('-').next().unwrap_or_default();
        l.matches('-').count() >= 2 && end.bytes().all(|b| b.is_ascii_digit())
    });
    Some((region, account, name))
}

const EVERY: &str = "does not say where it delivers";
const VARIABLE: &str = "may call it by a variable that is known at the request only";

/// What of the state an integration may name.
pub(super) struct Parts<'p, 's, 'a> {
    pub p: &'p Pass<'a>,
    pub ids: &'a Ids<'a>,
    pub functions: &'s [&'a Resource],
    /// The queues and the topics.
    pub channels: &'s [&'a Resource],
}

impl<'a> Parts<'_, '_, 'a> {
    fn of(&self, tf_type: &'static str) -> impl Iterator<Item = &'a Resource> + '_ {
        let all = self.channels.iter().copied();
        all.filter(move |r| r.tf_type == tf_type)
    }

    /// Everything of the state that calls and messages go to.
    pub(super) fn every(&self, out: &mut Found<'a>) {
        let all = self.functions.iter().chain(self.channels);
        out.maybe.extend(all.map(|r| (&r.address, EVERY)));
    }

    pub(super) fn resolve(&self, i: &Integration<'_>) -> Found<'a> {
        let mut out = Found::default();
        let ty = i.ty.map(str::to_uppercase);
        if ty.as_deref() == Some("MOCK") {
            return out;
        }
        // Only a link leads to these, so an integration that names one goes through one, whatever it says.
        let private = [":elasticloadbalancing:", ":servicediscovery:"];
        let named = i.uri.into_iter().chain(i.target);
        if i.by_link
            || named
                .into_iter()
                .any(|t| private.iter().any(|p| t.contains(p)))
        {
            self.through_link(i, &mut out);
            return out;
        }
        if matches!(ty.as_deref(), Some("HTTP" | "HTTP_PROXY")) {
            let to = i.uri.unwrap_or("an address that the state does not give");
            out.notes
                .push(format!("delivers to {to}, outside the model"));
            return out;
        }
        if let Some(subtype) = i.subtype {
            match subtype {
                "SQS-SendMessage" => self.queue_named(i.queue.as_slice(), &mut out),
                _ => out.notes.push(format!("{subtype} is not read")),
            }
            return out;
        }
        let Some(uri) = i.uri else {
            self.every(&mut out);
            return out;
        };
        let parts: Vec<&str> = uri.splitn(6, ':').collect();
        match parts[..] {
            ["arn", _, "lambda", ..] => self.function(uri, None, &mut out),
            // Any service, one of the three too.
            ["arn", _, "apigateway", _, service, _] if is_open(service) => self.every(&mut out),
            ["arn", _, "apigateway", region, service, rest] => {
                let service = service.rsplit('.').next().unwrap_or_default();
                match service {
                    "lambda" => {
                        let named = rest.split_once("/functions/").map(|(_, r)| r);
                        match named.and_then(|n| n.split('/').next()) {
                            Some(named) => self.function(&decoded(named), Some(region), &mut out),
                            None => self.every_function(&mut out),
                        }
                    }
                    "sqs" => self.queue(rest, region, i, &mut out),
                    "sns" => self.topic(rest, i, &mut out),
                    s => out.notes.push(format!("the service {s} is not read")),
                }
            }
            // A URI of a form that is not read, or that a variable gives.
            _ if ty.as_deref() == Some("AWS_PROXY") => self.every_function(&mut out),
            _ => self.every(&mut out),
        }
        out
    }

    pub(super) fn every_function(&self, out: &mut Found<'a>) {
        let all = self.functions.iter();
        out.maybe.extend(all.map(|f| (&f.address, EVERY)));
    }

    /// The function that the text names, with a version or an alias perhaps.
    fn function(&self, text: &str, region: Option<&str>, out: &mut Found<'a>) {
        let qualifier = calls::qualifier_of(text).unwrap_or_default();
        let base = text.strip_suffix(qualifier).unwrap_or(text);
        let region = region.filter(|r| !is_open(r));
        let mut found = false;
        for f in self.functions {
            if !is_open(base) {
                match calls::names(Some(base.trim_end_matches(':')), region, f) {
                    Named::Yes => out.to.push(Dest::Part(&f.address)),
                    Named::Maybe => out.maybe.push((&f.address, EVERY)),
                    Named::No => continue,
                }
                found = true;
                continue;
            }
            let pattern = pattern(text);
            let arn = f.arn().unwrap_or_default();
            let name = f.attrs.text("function_name").unwrap_or_default();
            let may = |t: &str| {
                iam::glob(&pattern, t, true) || iam::glob(&pattern, &format!("{t}:x"), true)
            };
            // A version or an alias that the pattern writes out is one of this function too.
            let alias = pattern
                .rsplit_once(':')
                .is_some_and(|(p, _)| [arn, name].iter().any(|t| iam::glob(p, t, true)));
            if may(arn) || may(name) || alias {
                out.maybe.push((&f.address, VARIABLE));
                found = true;
            }
        }
        if !found {
            out.notes
                .push(format!("calls {text}, which is no function of the state"));
        }
    }

    /// The queues whose URL some of `texts` holds. Where none names a queue, it may be each.
    fn queue_named(&self, texts: &[&str], out: &mut Found<'a>) {
        let (mut found, mut says) = (false, false);
        for text in texts.iter().map(|t| decoded(t)) {
            let urls: Vec<_> = runs(&text, "https://").filter_map(queue_in_url).collect();
            says |= !urls.is_empty() && !is_open(&text);
            for q in self.of("aws_sqs_queue") {
                let arn = q.arn().unwrap_or_default();
                let own: Vec<&str> = arn.split(':').collect();
                let is_it = |&(region, account, name): &(Option<&str>, &str, &str)| {
                    own.get(5) == Some(&name)
                        && own.get(4) == Some(&account)
                        && region.is_none_or(|r| own.get(3) == Some(&r))
                };
                let by_url = q.attrs.text("url").is_some_and(|u| holds(&text, u));
                if by_url || holds(&text, arn) || urls.iter().any(is_it) {
                    out.to.push(Dest::Part(&q.address));
                    found = true;
                }
            }
        }
        if !found && says {
            out.notes
                .push("sends to a queue outside the state".to_string());
        } else if !found {
            let all = self.of("aws_sqs_queue");
            out.maybe.extend(all.map(|q| (&q.address, EVERY)));
        }
    }

    /// The queues whose URL the request names, by the query of the URI, the parameters or the templates.
    fn queues_asked(&self, rest: &str, i: &Integration<'_>, out: &mut Found<'a>) {
        let says = |t: &str| {
            let text = decoded(t);
            let mut urls = runs(&text, "https://");
            urls.any(|u| queue_in_url(u).is_some())
        };
        if says(rest) {
            return self.queue_named(&[rest], out);
        }
        for texts in i.asks(says) {
            self.queue_named(&texts, out);
        }
    }

    /// `path/<account>/<name>`, or an action with the URL of the queue among its parameters.
    fn queue(&self, rest: &str, region: &str, i: &Integration<'_>, out: &mut Found<'a>) {
        if let Some(action) = rest.strip_prefix("action/") {
            const READS: [&str; 6] = ["Receive", "Delete", "Purge", "Get", "List", "Change"];
            if READS.iter().any(|a| action.starts_with(a)) {
                out.notes.push(format!("{action} sends nothing to a queue"));
                return;
            }
        }
        let path = rest.split('?').next().unwrap_or_default();
        let path: Vec<&str> = path.split('/').collect();
        let ["path", account, name, ..] = path[..] else {
            return self.queues_asked(rest, i, out);
        };
        if account.is_empty() || name.is_empty() {
            return self.queues_asked(rest, i, out);
        }
        let mut found = false;
        let like = |p: &str, own: Option<&&str>| {
            own.is_some_and(|own| iam::glob(&pattern(&decoded(p)), own, true))
        };
        for q in self.of("aws_sqs_queue") {
            let own: Vec<&str> = q.arn().unwrap_or_default().split(':').collect();
            if like(region, own.get(3)) && like(account, own.get(4)) && like(name, own.get(5)) {
                found = true;
                match [region, account, name].iter().any(|t| is_open(t)) {
                    true => out.maybe.push((&q.address, VARIABLE)),
                    false => out.to.push(Dest::Part(&q.address)),
                }
            }
        }
        if !found {
            out.notes
                .push(format!("sends to {rest}, outside the state"));
        }
    }

    /// The topic whose ARN is among the parameters.
    fn topic(&self, rest: &str, i: &Integration<'_>, out: &mut Found<'a>) {
        if let Some(action) = rest.strip_prefix("action/") {
            const READS: [&str; 5] = ["Get", "List", "Check", "Unsubscribe", "ConfirmSubscription"];
            if READS.iter().any(|a| action.starts_with(a)) {
                out.notes.push(format!("{action} sends nothing to a topic"));
                return;
            }
        }
        let whole = |arn: &str| arn.contains(":sns:") && arn.split(':').count() == 6;
        let says = |t: &str| runs(&decoded(t), "arn:").any(whole);
        if says(rest) {
            return self.topic_named(&[rest], out);
        }
        for texts in i.asks(says) {
            self.topic_named(&texts, out);
        }
    }

    fn topic_named(&self, texts: &[&str], out: &mut Found<'a>) {
        let whole = |arn: &str| arn.contains(":sns:") && arn.split(':').count() == 6;
        let (mut found, mut says) = (false, false);
        for text in texts.iter().map(|t| decoded(t)) {
            says |= !is_open(&text) && runs(&text, "arn:").any(whole);
            for t in self.of("aws_sns_topic") {
                if holds(&text, t.arn().unwrap_or_default()) {
                    out.to.push(Dest::Part(&t.address));
                    found = true;
                }
            }
        }
        if !found && says {
            out.notes
                .push("sends to a topic outside the state".to_string());
        } else if !found {
            let all = self.of("aws_sns_topic");
            out.maybe.extend(all.map(|t| (&t.address, EVERY)));
        }
    }

    // ---- VPC links ----

    /// The load balancers that `text` names, by a listener or by themselves. `None`: it does not say which.
    fn balancer(&self, text: Option<&str>) -> Option<Result<&'a Resource, String>> {
        let text = text?;
        let balancers = self.ids.of_type("aws_lb");
        let by_arn = |arn: &str| {
            let mut all = balancers.iter().copied();
            all.find(|b| b.arn() == Some(arn))
        };
        let mut listeners = self.ids.of_type("aws_lb_listener").iter();
        let listener = listeners.find(|l| l.arn() == Some(text));
        let named = listener.and_then(|l| l.attrs.text("load_balancer_arn"));
        // `listener/app/<name>/<id>/<listener>` is one of `loadbalancer/app/<name>/<id>`.
        let own = text.rsplit_once('/').map(|(front, _)| front);
        let own = own.map(|o| o.replacen(":listener/", ":loadbalancer/", 1));
        let found = by_arn(text).or_else(|| by_arn(named.or(own.as_deref())?));
        match found {
            Some(b) => Some(Ok(b)),
            None if is_open(text) => None,
            None if text.contains(":servicediscovery:") => Some(Err(format!(
                "goes through a VPC link to {text}, a service of Cloud Map: what is registered there is not read, and \
                 is not reached by it in the model"
            ))),
            None if text.contains(":elasticloadbalancing:") => Some(Err(format!(
                "goes through a VPC link to {text}, which is not in the state"
            ))),
            None => None,
        }
    }

    /// The entries of the load balancers that `named` says, or of each of those it may.
    fn entries(
        &self,
        named: Option<&str>,
        may: impl Fn(&Resource) -> bool,
        out: &mut Found<'a>,
    ) -> Vec<&'a Resource> {
        let all = match self.balancer(named) {
            Some(Ok(one)) => vec![one],
            Some(Err(why)) => {
                out.notes.push(why);
                Vec::new()
            }
            None => {
                out.notes.push(
                    "the state does not say which load balancer it reaches through a VPC link; read as each that it may"
                        .to_string(),
                );
                let all = self.ids.of_type("aws_lb").iter().copied();
                all.filter(|b| may(b) && self.p.has_entry(&b.address))
                    .collect()
            }
        };
        let (with, without): (Vec<_>, Vec<_>) =
            all.into_iter().partition(|b| self.p.has_entry(&b.address));
        for b in without {
            out.notes.push(format!(
                "reaches {}, which forwards nowhere in the state",
                b.address
            ));
        }
        with
    }

    fn through_link(&self, i: &Integration<'_>, out: &mut Found<'a>) {
        let by_id = |ty: &str| {
            // One that another state holds shows no network and no group: it is read as one that is not here.
            let mut all = managed(self.ids, &[ty]).into_iter();
            all.find(|l| i.link.is_some() && l.id() == i.link)
        };
        let is_network = |b: &Resource| {
            let ty = b.attrs.text("load_balancer_type");
            ty.is_none_or(|t| t == "network")
        };
        // The URI of a REST API is that of the request, and `integration_target` says where it goes.
        let named = i.target.or(i.uri.filter(|u| !u.contains("://")));
        if let Some(link) = by_id(LINK_V2) {
            let behind = self.entries(named, |_| true, out);
            let behind = behind.into_iter().map(|b| &b.address).collect();
            out.links.push((link, behind));
            out.to.push(Dest::Entry(&link.address));
            return;
        }
        let past = "past its firewall: API Gateway asks that a Network Load Balancer evaluates no security group for it";
        if let Some(link) = by_id(LINK_V1) {
            out.links.push((link, Vec::new()));
            let arns = link.attrs.texts("target_arns");
            let mut all: Vec<Option<&str>> = arns.into_iter().map(Some).collect();
            if all.is_empty() || link.attrs.is_partial("target_arns") {
                all.push(None);
            }
            for arn in all {
                for b in self.entries(arn, is_network, out) {
                    out.notes.push(format!("reaches {} {past}", b.address));
                    out.to.push(Dest::Entry(&b.address));
                }
            }
            return;
        }
        out.notes.push(format!(
            "goes through the VPC link {}, which is not in the state; read as reaching the load balancer past its \
             firewall",
            i.link.unwrap_or("that the state does not name")
        ));
        // Only a link of the first version leads to a load balancer that the integration does not name.
        let may = |b: &Resource| i.uri.is_none_or(|u| !u.contains("://")) || is_network(b);
        let all = self.entries(named, may, out);
        out.to
            .extend(all.into_iter().map(|b| Dest::Entry(&b.address)));
    }
}
