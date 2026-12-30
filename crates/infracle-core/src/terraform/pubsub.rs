//! The Pub/Sub topics, Cloud Run services and functions of a Google Cloud state, who may
//! publish to the topics and who may call the services and the functions (docs/compromise.md, S3c;
//! docs/callers.md, Specification of P54d). A topic is a channel: a `Component` that
//! delivers to the role of its readers and has the `senders` its grants allow. Its subscriptions
//! are folded into it: their readers are the topic's. A service is a `CloudRun`, a function a
//! `CloudFunctions`, attached to no network, and the calls of either are a channel of their own. It runs after S3b,
//! once the instances are declared: an instance may publish, and may read a topic.

use super::build::{camel, require, BuildError, Ids, Pass};
use super::channels::who::Way;
use super::gcp_names::{Same, FUNCTION as FUNCTIONS};
use super::gcp_roles;
use super::iam_gcp;
use super::iam_gcp::holders::{Held, CONSUME, PUBLISH};
use super::messaging::{self, Notes};
use super::skeleton::{Field, Fulfil, Identity, Preset, Ty, Wrap};
use super::state::{Address, Attrs, Resource};
use super::takers;
use callees::{Callee, Ingress};
use groups::Group;
use named::{EVENTARC, SUBSCRIPTION};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use who::Who;

pub(super) mod callees;
pub(super) mod groups;
mod named;
mod who;

/// The full name of a topic (`kind` "topics") or a subscription ("subscriptions"): a short name is
/// in `project`, the project of the resource that writes it.
pub(super) fn full_name(value: &str, project: Option<&str>, kind: &str) -> String {
    if value.starts_with("projects/") {
        value.to_string()
    } else {
        format!("projects/{}/{kind}/{value}", project.unwrap_or_default())
    }
}

/// The project of a full name.
pub(super) fn project_of(key: &str) -> &str {
    key.split('/').nth(1).unwrap_or_default()
}

/// The first block of the list attribute `name`.
pub(super) fn first<'r>(attrs: &'r Attrs, name: &str) -> Option<&'r Attrs> {
    attrs.blocks(name).into_iter().next()
}

/// Whether `email` is an account Google manages for its services: a service agent
/// (`...@gcp-sa-<service>.iam.gserviceaccount.com`, the writers of log sinks among them) or one of
/// the older Google APIs and system accounts. The platform itself.
pub(super) fn google_managed(email: &str) -> bool {
    let Some((_, domain)) = email.rsplit_once('@') else {
        return false;
    };
    let agent = domain
        .strip_prefix("gcp-sa-")
        .and_then(|rest| rest.strip_suffix(".iam.gserviceaccount.com"))
        .is_some_and(|service| {
            !service.is_empty()
                && service
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    agent || domain == "cloudservices.gserviceaccount.com" || domain == "system.gserviceaccount.com"
}

/// The name of the external part for `member`: the words before the `@` and the first label
/// after it (`user:ops@example.com` is `PrincipalOpsExample`).
fn principal_base(member: &str) -> String {
    if member.starts_with("principal://") || member.starts_with("principalSet://") {
        let base = iam_gcp::member_base(member);
        return format!(
            "Principal{}",
            base.strip_prefix("Identity").unwrap_or(&base)
        );
    }
    let who = member.split_once(':').map_or("", |(_, who)| who);
    let (local, domain) = who.split_once('@').unwrap_or((who, ""));
    format!(
        "Principal{}{}",
        camel(local),
        camel(domain.split('.').next().unwrap_or_default())
    )
}

/// The bindings of a policy's `policy_data`: role, members and the title of the condition.
pub(super) fn policy_bindings(data: Option<&str>) -> Vec<(String, Vec<String>, Option<String>)> {
    let Some(doc) = data.and_then(|d| serde_json::from_str::<Value>(d).ok()) else {
        return Vec::new();
    };
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    doc.get("bindings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|b| {
            let members = b
                .get("members")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(text)
                .collect();
            let condition = b
                .get("condition")
                .filter(|c| c.as_object().is_some_and(|o| !o.is_empty()))
                .map(|c| c.get("title").map(text).unwrap_or_default());
            (
                b.get("role").map(text).unwrap_or_default(),
                members,
                condition,
            )
        })
        .collect()
}

/// One topic as the grants and the subscriptions read it.
struct Topic<'a> {
    resource: &'a Resource,
    way: Way<'a>,
    /// What its subscriptions and the triggers deliver to, in the order found.
    readers: Vec<&'a Address>,
}

impl<'a> Topic<'a> {
    fn deliver_to(&mut self, reader: &'a Address) {
        if !self.readers.contains(&reader) {
            self.readers.push(reader);
        }
    }
}

/// Everything that is read, and the notes on it.
struct Reading<'a> {
    ids: &'a Ids<'a>,
    who: Who<'a>,
    topics: Vec<Topic<'a>>,
    /// The services, then the functions, each with who calls it.
    callees: Vec<Callee<'a>>,
    calls: Vec<Way<'a>>,
    notes: Notes,
}

/// The channels of the calls, which are declared after the entries of the load balancers.
#[derive(Default)]
pub(super) struct Late<'a> {
    /// The resource of the calls, what they are of, and who makes them.
    calls: Vec<(&'a Resource, &'a Resource, Way<'a>)>,
    /// The principals that a topic does not have.
    principals: Vec<(Identity, String)>,
}

/// Declares the topics, the roles of their readers, the services, the functions and the
/// principals outside the state, and writes their notes.
pub(super) fn run<'a>(p: &mut Pass<'a>) -> Result<Late<'a>, BuildError> {
    let ids: &'a Ids<'a> = p.ids;
    let subscriptions = ids.of_type(SUBSCRIPTION);
    let topics = topics_of(ids)?;
    let callees = Callee::all(ids);
    if topics.is_empty() && subscriptions.is_empty() && callees.is_empty() {
        return Ok(Late::default());
    }
    let mut s = Reading {
        ids,
        who: Who::new(p),
        topics,
        calls: callees.iter().map(|_| Way::default()).collect(),
        callees,
        notes: Notes::default(),
    };
    for sub in subscriptions {
        s.read_subscription(sub);
    }
    s.read_triggers();
    s.read_eventarc(p);
    s.read_names();
    for i in 0..s.topics.len() {
        s.read_senders(p, i);
    }
    let groups = groups::of_state(ids, &s.callees);
    s.read_groups(p, &groups);
    p.set_opens(s.read_calls(p));
    for sub in subscriptions {
        s.note_pullers(p, sub);
    }
    let fulfils = messaging::readers_fulfils(
        s.topics
            .iter()
            .map(|t| (&t.resource.address, &t.readers[..])),
    );
    declare_topics(p, &s.topics, &fulfils);
    s.declare_services(p, &fulfils, &groups)?;
    add_readers_to_parts(p, &fulfils);
    let principals = s.declare_principals(p);
    let of_topics = s
        .topics
        .iter()
        .map(|t| (&t.resource.address, &t.way.assumed));
    let of_calls = s
        .callees
        .iter()
        .zip(&s.calls)
        .filter(|(_, w)| !w.senders.all);
    let of_calls = of_calls.map(|(c, w)| (&c.calls.address, &w.assumed));
    let assumed: Vec<_> = of_topics.chain(of_calls).collect();
    takers::settle(p, &assumed, &mut s.notes);
    p.channel_notes(s.notes.sorted(ids));
    let calls = s
        .callees
        .iter()
        .zip(s.calls)
        .filter(|(_, way)| is_used(way));
    Ok(Late {
        calls: calls.map(|(c, way)| (c.calls, c.of, way)).collect(),
        principals,
    })
}

impl Late<'_> {
    /// Declares the calls of the services and the functions, so late that no name of anything else changes by them.
    pub(super) fn declare(self, p: &mut Pass<'_>) -> Result<(), BuildError> {
        let mut named = Vec::new();
        for (calls, of, way) in &self.calls {
            let region = p.region_named(require(of, "location")?);
            let mut fields = vec![Field::Type("call"), Field::In(vec![region])];
            fields.extend(way.fields());
            fields.push(messaging::delivers_to(&calls.address, &[&of.address]));
            named.push(p.declare_channel(calls, Ty::Component, fields));
        }
        for ((calls, ..), name) in self.calls.iter().zip(&named) {
            messaging::declare_readers(p, &calls.address, name);
        }
        let mut notes = Notes::default();
        let principals = self.principals.into_iter().map(|(identity, calls)| {
            let member = principal(&identity).to_string();
            (
                p.claim(principal_base(&member), &member),
                identity,
                member,
                calls,
            )
        });
        let mut principals: Vec<_> = principals.collect();
        principals.sort();
        for (name, identity, member, calls) in principals {
            notes.other(
                name.as_str(),
                format!("{member} may {calls}; read as a part an attacker may take over"),
            );
            messaging::declare_external(p, identity, name, member);
        }
        p.channel_notes(notes.sorted(p.ids));
        Ok(())
    }
}

/// The member that a principal is.
fn principal(identity: &Identity) -> &str {
    let Identity::Principal(member) = identity else {
        unreachable!("the senders outside a Google Cloud state are principals")
    };
    member
}

/// Whether somebody may call by it, as far as the state shows.
fn is_used(way: &Way<'_>) -> bool {
    let s = &way.senders;
    s.all || !way.traces.is_empty() || !s.parts.is_empty() || !s.outside.is_empty()
}

/// The topics of the state, with no sender and no reader yet.
fn topics_of<'a>(ids: &'a Ids<'a>) -> Result<Vec<Topic<'a>>, BuildError> {
    ids.of_type("google_pubsub_topic")
        .iter()
        .map(|r| {
            require(r, "name")?;
            Ok(Topic {
                resource: r,
                way: Way::default(),
                readers: Vec::new(),
            })
        })
        .collect()
}

impl<'a> Reading<'a> {
    /// The topics that a name is of, and whether it surely is: the last of two with the same name, or each that it may
    /// be. None for a name that the state does not give.
    fn topics_named(&self, name: Option<&str>, project: Option<&str>) -> (Vec<usize>, bool) {
        let place = |r: &Resource| {
            let mut all = self.topics.iter();
            all.position(|t| t.resource.address == r.address)
        };
        let found = match name {
            Some(_) => callees::topics_named(self.ids, name, project),
            None => Vec::new(),
        };
        if let Some((r, _)) = found.iter().rfind(|(_, same)| *same == Same::Yes) {
            return (place(r).into_iter().collect(), true);
        }
        (found.iter().filter_map(|(r, _)| place(r)).collect(), false)
    }

    fn trace(&mut self, callees: &[usize], what: impl std::fmt::Display) {
        for i in callees {
            self.calls[*i].traces.insert(what.to_string());
        }
    }

    /// What one subscription delivers its topic to: the service or function it pushes to, the
    /// parts that may pull it, and its dead-letter topic.
    fn read_subscription(&mut self, sub: &'a Resource) {
        let (a, project) = (&sub.attrs, sub.attrs.text("project"));
        let (topics, sure) = self.topics_named(a.text("topic"), project);
        let (pushed, settled) = self.pushed_to(sub);
        if !settled {
            let what = format!("{} may push to it", sub.address);
            self.trace(&pushed, what);
        }
        if !sure {
            let what = format!(
                "{} pushes to it from a topic outside the state",
                sub.address
            );
            self.trace(&pushed, what);
        }
        let token = first(a, "push_config").and_then(|c| first(c, "oidc_token"));
        if let Some(audience) = token.and_then(|t| t.text("audience")) {
            let mut named = named::found_in(self.ids, &self.callees, audience);
            named.retain(|i| !pushed.contains(i));
            let named: Vec<usize> = named.into_iter().collect();
            let what = format!("{} sends a token for it to another address", sub.address);
            self.trace(&named, what);
        }
        let policy = first(a, "dead_letter_policy");
        let mut dead = Vec::new();
        if let Some(policy) = policy {
            let name = policy.text("dead_letter_topic");
            let (found, known) = self.topics_named(name, project);
            let others = match name {
                Some(_) => found.clone(),
                None => (0..self.topics.len()).collect(),
            };
            if !sure || !known {
                for d in others {
                    let of = format!(
                        "{} may give it the dead letters of another topic",
                        sub.address
                    );
                    self.topics[d].way.traces.insert(of);
                }
            }
            if found.is_empty() && !topics.is_empty() {
                self.notes.other(
                    &sub.address,
                    format!(
                        "forwards to the dead-letter topic {}, outside the state",
                        name.unwrap_or("that the state does not name")
                    ),
                );
            }
            dead = found;
        }
        if topics.is_empty() {
            let rest = format!(
                "the topic {} is not in the state",
                a.text("topic").unwrap_or_default()
            );
            self.notes.other(&sub.address, rest);
            return;
        }
        let mut got = self.delivery(sub, &pushed, settled);
        got.extend(dead.iter().map(|d| &self.topics[*d].resource.address));
        for t in topics {
            for reader in &got {
                // Its dead letters stay there where they may.
                if self.topics[t].resource.address != **reader {
                    self.topics[t].deliver_to(reader);
                }
            }
        }
    }

    /// The services and the functions that a subscription pushes to, and whether the state settles that.
    fn pushed_to(&self, sub: &'a Resource) -> (Vec<usize>, bool) {
        let a = &sub.attrs;
        let Some(push) = first(a, "push_config") else {
            // The provider writes an empty list for one that pulls.
            let unsaid = a.is_null("push_config") || a.is_partial("push_config");
            let every = 0..self.callees.len();
            return (every.filter(|_| unsaid).collect(), !unsaid);
        };
        let at = |c: &Callee<'a>| match push.text("push_endpoint") {
            Some(url) => c.is_at(self.ids, url),
            None => Same::Maybe,
        };
        let found = callees::which(&self.callees, at);
        let sure = found.iter().all(|i| at(&self.callees[*i]) == Same::Yes);
        (found, sure)
    }

    /// Where a subscription delivers, but for its dead letters. `pushed`: to what it pushes, or may.
    fn delivery(&mut self, sub: &'a Resource, pushed: &[usize], sure: bool) -> Vec<&'a Address> {
        let a = &sub.attrs;
        let push = first(a, "push_config").and_then(|c| c.text("push_endpoint"));
        if let Some(push) = push {
            if pushed.is_empty() || !sure {
                let rest = format!("pushes to {push}, outside the state");
                self.notes.other(&sub.address, rest);
            }
            let to = pushed.iter().filter(|_| sure);
            return to.map(|i| &self.callees[*i].of.address).collect();
        }
        let outside = [
            ("bigquery_config", "table", "the BigQuery table"),
            ("cloud_storage_config", "bucket", "the bucket"),
        ];
        for (config, attr, what) in outside {
            if let Some(c) = first(a, config) {
                let to = c.text(attr).unwrap_or_default();
                let rest = format!("delivers to {what} {to}, outside the state");
                self.notes.other(&sub.address, rest);
                return Vec::new();
            }
        }
        self.pullers(sub)
    }

    /// The parts that run as a service account that a grant on the subscription itself lets
    /// consume it, in the order of the state. None, and a note, when no part may.
    fn pullers(&mut self, sub: &'a Resource) -> Vec<&'a Address> {
        let holders = self.who.holders.clone();
        let mut found: BTreeSet<&'a Address> = BTreeSet::new();
        for h in holders.consumers(&sub.address).iter().filter(|h| h.direct) {
            note_grant(h, &mut self.notes);
            if let Some(member) = &h.member {
                let sure = holders.runs(member).into_iter().filter(|t| t.sure);
                found.extend(holders.named_runs(member));
                found.extend(sure.map(|t| t.part));
            }
        }
        if found.is_empty() {
            self.notes.other(
                &sub.address,
                "a pull subscription; a reader that pulls it is not in the state",
            );
        }
        let mut found: Vec<&'a Address> = found.into_iter().collect();
        found.sort_by_key(|a| self.ids.position(a.as_str()));
        found
    }

    /// The functions whose event trigger names a topic read it. Any other event is of somebody whom the state does not
    /// say.
    fn read_triggers(&mut self) {
        for i in 0..self.callees.len() {
            let f = self.callees[i].of;
            if !self.callees[i].is_function() {
                continue;
            }
            if f.attrs.is_null("event_trigger") || f.attrs.is_partial("event_trigger") {
                self.trace(&[i], "the state does not say whether an event triggers it");
            }
            for trigger in f.attrs.blocks("event_trigger") {
                let name = trigger.text("pubsub_topic");
                let (found, sure) = self.topics_named(name, f.attrs.text("project"));
                for t in &found {
                    self.topics[*t].deliver_to(&f.address);
                }
                if let (Some(name), true) = (name, found.is_empty()) {
                    self.notes.other(
                        &f.address,
                        format!("triggered by {name}, outside the state"),
                    );
                }
                if !sure {
                    let what = trigger.text("event_type").or(name);
                    let what = what.unwrap_or("an event that the state does not name");
                    self.trace(&[i], format!("its event_trigger calls it for {what}"));
                }
            }
        }
    }

    /// The triggers of Eventarc. One for the messages of a topic of the state delivers that topic.
    fn read_eventarc(&mut self, p: &mut Pass<'a>) {
        for t in self.ids.of_type(EVENTARC) {
            let a = &t.attrs;
            let (to, sure) = named::destinations(self.ids, &self.callees, t);
            let events = a.blocks("matching_criteria");
            let is_type = |c: &&&Attrs| c.text("attribute") == Some("type");
            let event = events.iter().find(is_type).and_then(|c| c.text("value"));
            let is_of_topic = event == Some("google.cloud.pubsub.topic.v1.messagePublished");
            let topic = first(a, "transport").and_then(|x| first(x, "pubsub"));
            let topic = topic.and_then(|x| x.text("topic"));
            let (topics, known) = self.topics_named(topic, a.text("project"));
            if !is_of_topic {
                for i in topics {
                    let what = format!("{} may put its events there", t.address);
                    self.topics[i].way.traces.insert(what);
                }
                self.trace(&to, format!("{} calls it for its events", t.address));
                continue;
            }
            for i in &topics {
                for c in &to {
                    self.topics[*i].deliver_to(&self.callees[*c].of.address);
                }
            }
            if !sure || !known {
                self.trace(
                    &to,
                    format!("{} calls it for a topic, and may be of another", t.address),
                );
            }
            if !topics.is_empty() && !to.is_empty() {
                p.is_read(&t.address);
            }
        }
    }

    /// What names a service, a function or a topic.
    fn read_names(&mut self) {
        for (way, names) in self
            .calls
            .iter_mut()
            .zip(named::callers(self.ids, &self.callees))
        {
            way.traces.extend(names);
        }
        for (c, way) in self.callees.iter().zip(&mut self.calls) {
            if c.of.attrs.flag("iap_enabled") == Some(true) {
                way.traces
                    .insert("Identity-Aware Proxy calls it for whom it admits".to_string());
            }
        }
        for t in &mut self.topics {
            t.way.traces.extend(named::fill(self.ids, t.resource));
        }
    }

    /// Who may publish to the topic `i`: the members of the grants on it and on what is above it.
    fn read_senders(&mut self, p: &Pass<'a>, i: usize) {
        let holders = self.who.holders.clone();
        let of = self.topics[i].resource;
        let mut way = std::mem::take(&mut self.topics[i].way);
        for h in holders.on(&of.address) {
            note_grant(h, &mut self.notes);
            way.senders.all |= self.who.add(p, h, "publish to", &mut way);
        }
        if way.is_unread() {
            note_traces(&of.address, "publishes to it", &way, &mut self.notes);
        }
        self.topics[i].way = way;
        if self.topics[i].readers.is_empty() {
            self.notes.other(
                &of.address,
                "no subscription in the state delivers the topic",
            );
        }
    }

    /// The endpoint groups that do not say which service they are of, and Identity-Aware Proxy in front of one.
    fn read_groups(&mut self, p: &mut Pass<'a>, groups: &[Group<'a>]) {
        for g in groups {
            p.is_read(&g.of.address);
            if g.maybe.is_empty() {
                continue;
            }
            self.trace(&g.maybe, format!("{} may send to it", g.of.address));
            let each: Vec<&str> = g
                .maybe
                .iter()
                .map(|i| self.callees[*i].of.address.as_str())
                .collect();
            self.notes.other(
                &g.of.address,
                format!(
                    "the state does not say which service it sends to; it may be {}",
                    each.join(", ")
                ),
            );
        }
        for b in self.ids.of_types(&BACKEND_SERVICES) {
            if !groups::has_iap(b) {
                continue;
            }
            let (behind, _) = groups::behind(self.ids, b, groups);
            let members: Vec<usize> = behind.iter().flat_map(|g| g.members.clone()).collect();
            let scheme = b.attrs.text("load_balancing_scheme");
            for i in members {
                // It calls by an account of its own, whose grant may lie elsewhere.
                if groups::lets_in(callees::ingress(self.callees[i].of), scheme) {
                    let what = format!(
                        "Identity-Aware Proxy calls it by {} for whom it admits",
                        b.address
                    );
                    self.trace(&[i], what);
                }
            }
        }
    }

    /// Who calls each service and each function. Gives the calls of those that anyone may call but for the ingress.
    fn read_calls(&mut self, p: &Pass<'a>) -> BTreeSet<Address> {
        let holders = self.who.holders.clone();
        let mut shut = BTreeSet::new();
        for i in 0..self.callees.len() {
            let c = &self.callees[i];
            let (calls, of) = (&c.calls.address, c.of);
            let ingress = callees::ingress(of);
            let is_open = opens(&holders, c);
            let mut way = std::mem::take(&mut self.calls[i]);
            way.senders.all = is_open && ingress == Ingress::Open;
            if is_open && ingress != Ingress::Open {
                shut.insert(calls.clone());
                way.traces.insert(match ingress {
                    Ingress::Balancers => {
                        "its IAM lets anyone call it, so whatever is in a network of its project may, and a load \
                         balancer of another state"
                            .to_string()
                    }
                    _ => "its IAM lets anyone call it, so whatever is in a network of its project may".to_string(),
                });
            }
            let held = holders.on(calls);
            let has_row =
                |h: &Held| !h.is_call_of_1st() && (!h.is_opening() || shut.contains(calls));
            for h in held {
                if h.is_call_of_1st() {
                    let mut others = held.iter().filter(|o| o.member == h.member);
                    let hides =
                        h.assumed || others.any(|o| has_row(o) && !self.who.is_passed_over(o));
                    let member = h.member.as_deref().unwrap_or("somebody");
                    if !hides && !member.starts_with("deleted:") {
                        way.traces.insert(format!(
                            "{} gives {member} {}, and no page says that it calls no function of the 2nd generation",
                            h.owner, h.permission
                        ));
                    }
                } else if has_row(h) && self.who.add(p, h, "call", &mut way) {
                    if h.is_opening() {
                        // Whoever opens the ingress does not come by it.
                        way.senders.all = true;
                    } else if h.on_function {
                        way.traces.insert(format!(
                            "{} lets anyone call the function, and no page says whether that counts for its service",
                            h.owner
                        ));
                    }
                }
            }
            if way.is_unread() {
                note_traces(&of.address, "calls it", &way, &mut self.notes);
            }
            self.calls[i] = way;
        }
        shut
    }

    /// The compute of P51 that may pull a subscription. It fulfils no role (docs/compute-roles.md, Decision 1), so
    /// the topic cannot deliver to it, and what a message does to it is not followed.
    fn note_pullers(&mut self, p: &Pass<'a>, sub: &'a Resource) {
        let a = &sub.attrs;
        let kinds = ["push_config", "bigquery_config", "cloud_storage_config"];
        let pushes = |c: &Attrs| c.text("push_endpoint").is_some();
        if first(a, kinds[0]).is_some_and(pushes)
            || kinds[1..].iter().any(|k| first(a, k).is_some())
        {
            return;
        }
        let holders = self.who.holders.clone();
        let mut by: BTreeSet<&'a Address> = BTreeSet::new();
        for member in holders
            .consumers(&sub.address)
            .iter()
            .filter_map(|h| h.member.as_ref())
        {
            let takers = self.who.takers(p, member).into_iter();
            by.extend(
                takers
                    .map(|t| t.part)
                    .filter(|a| p.compute_gcp.get(a).is_some()),
            );
        }
        if !by.is_empty() {
            let by: Vec<&str> = by.iter().map(|a| a.as_str()).collect();
            self.notes.other(
                &sub.address,
                format!(
                    "{} may pull it, and fulfils no role that the topic delivers to: what a message does to \
                     such a reader is not read, so resistsCompromise says nothing of that way",
                    by.join(", ")
                ),
            );
        }
    }

    /// The services, then the functions: in their region, fulfilling the readers roles of the
    /// topics that deliver to them, the backend services in front of them, and the role of who is called.
    fn declare_services(
        &mut self,
        p: &mut Pass<'_>,
        fulfils: &HashMap<&Address, Vec<Fulfil>>,
        groups: &[Group<'a>],
    ) -> Result<(), BuildError> {
        let backends = self.ids.of_types(&BACKEND_SERVICES).into_iter();
        let backends: Vec<(&Address, BTreeSet<usize>)> = backends
            .map(|b| {
                let behind = groups::behind(self.ids, b, groups).0.into_iter();
                (&b.address, behind.flat_map(|g| g.members.clone()).collect())
            })
            .collect();
        for (i, c) in self.callees.iter().enumerate() {
            let r = c.of;
            let preset = match c.is_function() {
                true => Preset::CloudFunctions,
                false => Preset::CloudRun,
            };
            let region = p.region_named(require(r, "location")?);
            let mut roles = fulfils.get(&r.address).cloned().unwrap_or_default();
            for (b, behind) in &backends {
                if behind.contains(&i) && p.is_declared(b) {
                    roles.push(plain(Identity::Resource((*b).clone())));
                }
            }
            if is_used(&self.calls[i]) {
                roles.push(plain(Identity::Readers(c.calls.address.clone())));
            }
            let mut fields = vec![Field::In(vec![region])];
            if !roles.is_empty() {
                fields.push(Field::Fulfils(roles));
            }
            p.declare_channel(r, Ty::Preset(preset), fields);
        }
        Ok(())
    }

    /// The principals outside the state that may publish: their names are taken in the order of
    /// the members, and they are declared in the order of the names. Gives those that only call, with what they do.
    fn declare_principals(&mut self, p: &mut Pass<'_>) -> Vec<(Identity, String)> {
        let mut found: BTreeMap<&Identity, (BTreeSet<&str>, BTreeSet<&str>)> = BTreeMap::new();
        for t in &self.topics {
            for who in t.way.senders.outside() {
                let (topics, _) = found.entry(who).or_default();
                topics.insert(t.resource.address.as_str());
            }
        }
        for (c, way) in self.callees.iter().zip(&self.calls) {
            for who in way.senders.outside() {
                let (_, services) = found.entry(who).or_default();
                services.insert(c.of.address.as_str());
            }
        }
        let list = |all: &BTreeSet<&str>| all.iter().copied().collect::<Vec<_>>().join(", ");
        let (mut named, mut late) = (Vec::new(), Vec::new());
        for (who, (topics, services)) in &found {
            let calls = format!("call {}", list(services));
            if topics.is_empty() {
                late.push(((*who).clone(), calls));
                continue;
            }
            let mut does = format!("publish to {}", list(topics));
            if !services.is_empty() {
                does = format!("{does}, and {calls}");
            }
            let member = principal(who);
            named.push((p.claim(principal_base(member), member), *who, does));
        }
        named.sort();
        for (name, identity, does) in named {
            let member = principal(identity).to_string();
            self.notes.other(
                name.as_str(),
                format!("{member} may {does}; read as a part an attacker may take over"),
            );
            messaging::declare_external(p, identity.clone(), name, member);
        }
        late
    }
}

const BACKEND_SERVICES: [&str; 2] = [
    "google_compute_backend_service",
    "google_compute_region_backend_service",
];

fn plain(role: Identity) -> Fulfil {
    Fulfil {
        role,
        wrap: Wrap::Plain,
    }
}

/// Whether anyone may call it but for its ingress: it asks nobody for a right, or a grant that counts names anyone.
pub(super) fn opens(holders: &iam_gcp::holders::Holders<'_>, c: &Callee<'_>) -> bool {
    let anyone = |h: &Held| {
        let member = h.member.as_deref().unwrap_or_default();
        matches!(iam_gcp::member(member), iam_gcp::Member::Anyone)
            && !h.is_call_of_1st()
            && !h.is_opening()
            && !h.on_function
    };
    callees::asks_nobody(c.of) || holders.on(&c.calls.address).iter().any(anyone)
}

/// What of a grant is not read, though it counts.
fn note_grant(h: &Held, notes: &mut Notes) {
    let Some(member) = &h.member else {
        return;
    };
    // Such a role holds every permission, so that one note says it.
    if h.unknown && !h.role.is_empty() && [PUBLISH, CONSUME].contains(&h.permission) {
        let source = if h.role.starts_with("roles/") {
            format!(
                "{} is not in the data of predefined roles (fetched {})",
                h.role,
                gcp_roles::fetched()
            )
        } else {
            format!("the content of {} is not in the state", h.role)
        };
        let what = h.permission;
        notes.beside(&h.owner, format!("{source}; read as allowing {what}"));
    }
    if let Some(title) = &h.condition {
        notes.beside(
            &h.owner,
            format!(
                "the condition {title} is not read; read as granting {} to {member}",
                h.role
            ),
        );
    }
}

/// Says why a channel has `sendersUnread`.
fn note_traces(of: &Address, does: &str, way: &Way<'_>, notes: &mut Notes) {
    let all: Vec<&str> = way.traces.iter().map(String::as_str).collect();
    notes.beside(
        of,
        format!(
            "the state does not show everyone who {does}, so its channel has sendersUnread: {}",
            all.join("; ")
        ),
    );
}

/// The topics, then the role of the readers of each topic that has some.
fn declare_topics(
    p: &mut Pass<'_>,
    topics: &[Topic<'_>],
    fulfils: &HashMap<&Address, Vec<Fulfil>>,
) {
    let mut named = Vec::new();
    for t in topics {
        let mut fields = vec![Field::Type("topic"), Field::Scope("global")];
        fields.extend(t.way.fields());
        fields.push(messaging::delivers_to(&t.resource.address, &t.readers));
        if let Some(roles) = fulfils.get(&t.resource.address) {
            fields.push(Field::Fulfils(roles.clone()));
        }
        named.push(p.declare_channel(t.resource, Ty::Component, fields));
    }
    for (t, name) in topics.iter().zip(&named) {
        if !t.readers.is_empty() {
            messaging::declare_readers(p, &t.resource.address, name);
        }
    }
}

/// A part declared before S3c that reads a topic (an instance that pulls): its `fulfils` gains
/// the readers roles, after the roles it has.
fn add_readers_to_parts(p: &mut Pass<'_>, fulfils: &HashMap<&Address, Vec<Fulfil>>) {
    for (reader, roles) in fulfils {
        if p.index_of(reader).is_some() {
            for f in roles {
                p.add_fulfil(reader, f.role.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_accounts_google_manages_are_the_service_agents_and_the_older_system_ones() {
        for email in [
            "service-123456789012@gcp-sa-pubsub.iam.gserviceaccount.com",
            "p123456789012-111111@gcp-sa-logging.iam.gserviceaccount.com",
            "123456789012@cloudservices.gserviceaccount.com",
            "x@system.gserviceaccount.com",
        ] {
            assert!(google_managed(email), "{email}");
        }
        for email in [
            "shop-app@shop-synthetic.iam.gserviceaccount.com",
            "x@gcp-sa-.iam.gserviceaccount.com",
            "x@gcp-sa-Pubsub.iam.gserviceaccount.com",
            "x@gcp-sa-pubsub.iam.gserviceaccount.com.example",
            "gcp-sa-pubsub.iam.gserviceaccount.com",
            "123456789012-compute@developer.gserviceaccount.com",
        ] {
            assert!(!google_managed(email), "{email}");
        }
    }

    #[test]
    fn a_principal_is_named_by_its_local_part_and_the_first_label_of_its_domain() {
        assert_eq!(
            principal_base("user:ops@example.com"),
            "PrincipalOpsExample"
        );
        assert_eq!(
            principal_base("serviceAccount:sync@partner-project.iam.gserviceaccount.com"),
            "PrincipalSyncPartnerProject"
        );
        assert_eq!(principal_base("domain:example.com"), "PrincipalExampleCom");
    }

    #[test]
    fn a_short_name_is_in_the_project_of_the_resource_that_writes_it() {
        assert_eq!(
            full_name("orders", Some("p"), "topics"),
            "projects/p/topics/orders"
        );
        assert_eq!(
            full_name("projects/q/topics/orders", Some("p"), "topics"),
            "projects/q/topics/orders"
        );
        assert_eq!(project_of("projects/q/topics/orders"), "q");
    }
}
