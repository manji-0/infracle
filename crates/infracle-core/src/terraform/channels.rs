//! The queues, topics and functions of an AWS state, and who may send to them (docs/compromise.md,
//! S3b). A queue and a topic are channels: a `Component` that delivers to the role of its readers
//! and has the `senders` its IAM policies allow. A function is a `Lambda` that fulfils the readers
//! role of every channel that delivers to it. It runs once the instances and the security groups
//! are declared, because it names them.

use super::build::{require, BuildError, Ids, Pass};
use super::iam::{self, Effect, Principal, Statement, SOURCE_KEYS};
use super::iam_names::{Names, On};
use super::messaging::{self, Notes, Senders};
use super::secrets::Login;
use super::skeleton::{Field, Fulfil, Identity, Preset, Target, Ty};
use super::state::{Address, Attrs, Resource};
use super::takers::{self, Taker};
use std::collections::{BTreeSet, HashMap};

pub(super) mod apis;
pub(super) mod calls;
pub(super) mod who;

use apis::Late;
use who::{Reader, Subject, Traces, Way};

/// The label of the external component that stands for another AWS account.
pub(super) fn account_label(id: &str) -> String {
    format!("arn:aws:iam::{id}:root")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Queue,
    Topic,
}

impl Kind {
    fn of(tf_type: &str) -> Option<Kind> {
        match tf_type {
            "aws_sqs_queue" => Some(Kind::Queue),
            "aws_sns_topic" => Some(Kind::Topic),
            _ => None,
        }
    }

    /// The kind of the rows of the action table on it.
    fn target(self) -> super::iam_actions::Target {
        match self {
            Kind::Queue => super::iam_actions::Target::Queue,
            Kind::Topic => super::iam_actions::Target::Topic,
        }
    }

    /// The `type` of the component.
    fn word(self) -> &'static str {
        match self {
            Kind::Queue => "queue",
            Kind::Topic => "topic",
        }
    }
}

const USER: &str = "aws_iam_user";

/// One queue or topic as the policies read it.
struct Channel<'a> {
    resource: &'a Resource,
    kind: Kind,
    arn: &'a str,
    /// The region its ARN names.
    region: &'a str,
    /// The components that take a role that may send, the other accounts a resource policy
    /// lets send, whether anyone may, and what the state shows of others.
    way: Way<'a>,
    /// The functions, queues and topics it delivers to, in the order found.
    readers: Vec<&'a Address>,
}

/// A resource a mapping or a subscription names by ARN.
#[derive(Clone, Copy)]
enum Node<'a> {
    Channel(usize),
    Function(&'a Resource),
}

/// The policies of the roles of a state.
struct Iam<'a> {
    ids: &'a Ids<'a>,
    names: Names<'a>,
    /// The roles, by name and then in state order: a name is of one role in an account only.
    roles: Vec<&'a Resource>,
    /// The customer managed policies by ARN.
    customer: HashMap<&'a str, &'a Resource>,
    /// The policies of each role already read.
    read: HashMap<&'a Address, Vec<Policy>>,
}

/// The action that takes a message out of a queue.
const RECEIVE: &str = "sqs:ReceiveMessage";

/// One policy of a role: where it comes from, as a note names it, and its statements.
struct Policy {
    owner: String,
    statements: Vec<Statement>,
    /// The text is no policy that is read.
    unread: bool,
}

impl<'a> Iam<'a> {
    fn new(ids: &'a Ids<'a>) -> Self {
        let roles = ids.of_type("aws_iam_role").iter().copied();
        let mut roles: Vec<&'a Resource> =
            roles.filter(|r| r.attrs.text("name").is_some()).collect();
        roles.sort_by_key(|r| r.attrs.text("name"));
        Iam {
            ids,
            names: Names::new(ids),
            roles,
            customer: super::iam_aws::customer_policies(ids),
            read: HashMap::new(),
        }
    }

    /// The statements of a policy text. One that is no JSON reads as none, with a note.
    fn statements(owner: &str, policy: Option<&str>, notes: &mut Notes) -> Vec<Statement> {
        let Some(policy) = policy else {
            return Vec::new();
        };
        iam::statements(policy).unwrap_or_else(|_| {
            notes.less(owner, "the policy is not JSON; it is not read");
            Vec::new()
        })
    }

    /// The policies of the role or the user `r`: the inline ones, by name, then the ones attached, by ARN, with
    /// those of a user's groups. One that only may be on it ([`Names`]) is read without its Denies; the
    /// permission sets write the note.
    fn load(&mut self, r: &'a Resource, notes: &mut Notes) {
        if self.read.contains_key(&r.address) {
            return;
        }
        let mut policies = Vec::new();
        let mut inline = self.names.inline(r);
        let mut attached = self.names.attached(r);
        if r.tf_type == USER {
            for On { what: g, sure } in self.names.groups_of(r) {
                let own = |on: bool| on && sure;
                let more = self.names.inline_of_group(g, r).into_iter();
                inline.extend(more.map(|p| On {
                    sure: own(p.sure),
                    ..p
                }));
                let more = self.names.attached_to_group(g, r).into_iter();
                attached.extend(more.map(|a| On {
                    sure: own(a.sure),
                    ..a
                }));
            }
        }
        for On { what: p, sure } in inline {
            let owner = match p.by {
                Some(by) if !sure => by.address.to_string(),
                _ => format!("{} ({})", r.address, p.name),
            };
            let mut statements = Self::statements(&owner, p.text, notes);
            statements.retain(|st| sure || st.effect == Effect::Allow);
            policies.push(Policy {
                owner,
                statements,
                // The provider writes an empty block for a role that shall have none.
                unread: p.text != Some("") && !matches!(p.text.map(iam::statements), Some(Ok(_))),
            });
        }
        attached.sort_by_key(|a| a.what.arn);
        for On { what, sure } in attached {
            let arn = what.arn;
            let mut policy = if let Some(c) = self.customer.get(arn) {
                let owner = c.address.to_string();
                let text = c.attrs.text("policy");
                Policy {
                    statements: Self::statements(&owner, text, notes),
                    unread: !matches!(text.map(iam::statements), Some(Ok(_))),
                    owner,
                }
            } else if let doc @ (super::iam_aws::ManagedDoc::State(..)
            | super::iam_aws::ManagedDoc::Table(_)) =
                super::iam_aws::managed_doc(self.ids, arn)
            {
                Policy {
                    owner: arn.to_string(),
                    statements: doc.read(arn, &r.address, notes).0,
                    unread: false,
                }
            } else {
                notes.beside(
                    &r.address,
                    format!(
                        "the content of {arn} is not in the state; read as allowing every send"
                    ),
                );
                Policy {
                    owner: arn.to_string(),
                    statements: vec![iam::allow_everything()],
                    unread: false,
                }
            };
            let allows = |st: &Statement| st.effect == Effect::Allow;
            policy.statements.retain(|st| sure || allows(st));
            policies.push(policy);
        }
        self.read.insert(&r.address, policies);
    }

    /// Whether the role `role` may do `action` to `arn`: one of its policies allows it and none
    /// denies it. A statement with a condition is not read for its condition: an `Allow` allows,
    /// a `Deny` does not deny, and a note says so.
    fn may_send(&mut self, role: &'a Resource, action: &str, arn: &str, notes: &mut Notes) -> bool {
        self.load(role, notes);
        let (mut allowed, mut denied) = (false, false);
        for policy in &self.read[&role.address] {
            // One that is not read may allow it.
            allowed |= policy.unread;
            for st in policy
                .statements
                .iter()
                .filter(|st| st.applies(action, arn))
            {
                if st.condition.is_some() {
                    allowed |= st.effect == Effect::Allow;
                    notes.beside(
                        &policy.owner,
                        format!("a condition is not read; read as allowing {action} to {arn}"),
                    );
                    continue;
                }
                match st.effect {
                    Effect::Allow => allowed = true,
                    Effect::Deny => denied = true,
                }
            }
        }
        allowed && !denied
    }
}

/// The region and the account an ARN names.
fn arn_parts(r: &Resource) -> Result<(&str, &str), BuildError> {
    let arn = require(r, "arn")?;
    let mut parts = arn.split(':').skip(3);
    match (parts.next(), parts.next()) {
        (Some(region), Some(account)) if !region.is_empty() && !account.is_empty() => {
            Ok((region, account))
        }
        _ => Err(BuildError::Arn {
            address: r.address.clone(),
            arn: arn.to_string(),
        }),
    }
}

/// The account a principal of a resource policy names: the one in its ARN, or the id itself.
fn account_of(principal: &str) -> &str {
    if principal.starts_with("arn:") {
        principal.split(':').nth(4).unwrap_or(principal)
    } else {
        principal
    }
}

/// Declares the channels, the roles of their readers, the functions and the accounts, and writes
/// their notes. Returns what is to be declared after them: the channels of the APIs, and the VPC links.
pub(super) fn run<'a>(p: &mut Pass<'a>) -> Result<Late<'a>, BuildError> {
    let ids: &'a Ids<'a> = p.ids;
    let mut channels = channels_of(ids)?;
    let functions = ids.of_type("aws_lambda_function");
    for f in functions {
        arn_parts(f)?;
    }
    if channels.is_empty() && functions.is_empty() && !apis::has_some(ids) {
        return Ok(Late::default());
    }
    let mut notes = Notes::default();
    let mut iam = Iam::new(ids);
    let takers = takers(p, &iam);
    let mut traces = Traces::new();
    find_readers(ids, &mut channels, functions, &mut traces, &mut notes);
    dead_letters(ids, &mut channels, &mut traces);
    calls::in_groups(p, functions, &mut traces);
    let resources: Vec<&'a Resource> = channels.iter().map(|c| c.resource).collect();
    let read = apis::read(p, functions, &resources, &mut traces, &mut notes);
    calls::name_it(ids, functions, &resources, &read.read, &mut traces);
    let topics = channels.iter().enumerate();
    let topics = topics.filter(|(_, c)| c.kind == Kind::Topic);
    let reader = Reader {
        p,
        ids,
        takers: &takers,
        topics: topics.map(|(i, c)| (c.arn, i)).collect(),
        apis: &read,
    };
    let mut delivered = find_senders(&reader, &mut channels, &mut traces, &mut iam, &mut notes);
    note_pollers(p, &channels, &takers, &mut iam, &mut notes);
    let (callees, called) = reader.find(&mut traces, &mut iam, &mut notes);
    delivered.extend(called);
    let gates = apis::gates(&reader, &read, &mut iam, &mut notes);
    // A topic that the policy of a function or a queue names delivers to it, with its subscription in the state or without.
    for (topic, reader) in delivered {
        if !channels[topic].readers.contains(&reader) {
            channels[topic].readers.push(reader);
        }
    }
    let assumed = channels
        .iter()
        .map(|c| (&c.resource.address, &c.way.assumed));
    let of_calls = callees
        .iter()
        .map(|c| (&c.resource.address, &c.way.assumed));
    let of_apis = gates.iter().map(|g| (&g.channel.address, &g.way.assumed));
    let assumed: Vec<_> = assumed.chain(of_calls).chain(of_apis).collect();
    takers::settle(p, &assumed, &mut notes);
    let called: Vec<[&Address; 1]> = callees.iter().map(|c| [&c.function.address]).collect();
    let fulfils = messaging::readers_fulfils(
        channels
            .iter()
            .map(|c| (&c.resource.address, &c.readers[..]))
            .chain(
                callees
                    .iter()
                    .zip(&called)
                    .map(|(c, f)| (&c.resource.address, &f[..])),
            )
            .chain(gates.iter().map(|g| (&g.channel.address, &g.parts[..]))),
    );
    declare_channels(p, &channels, &fulfils);
    declare_functions(p, functions, &fulfils, &mut notes)?;
    let senders = channels
        .iter()
        .map(|c| (&c.resource.address, &c.way.senders));
    let of_calls = callees
        .iter()
        .map(|c| (&c.resource.address, &c.way.senders));
    let of_apis = gates.iter().map(|g| (&g.channel.address, &g.way.senders));
    let senders: Vec<_> = senders.chain(of_calls).chain(of_apis).collect();
    declare_accounts(p, &senders, &mut notes);
    calls::declare(p, &callees)?;
    for url in ids.of_type(calls::URL) {
        if calls::function_of(ids, url).is_none() {
            p.not_modeled(url);
        }
    }
    let late = apis::write(p, &read, &gates, &mut notes);
    p.channel_notes(notes.sorted(ids));
    Ok(late)
}

/// The queues and topics of the state, with no sender and no reader yet.
fn channels_of<'a>(ids: &'a Ids<'a>) -> Result<Vec<Channel<'a>>, BuildError> {
    let mut channels = Vec::new();
    for r in ids.of_types(&["aws_sqs_queue", "aws_sns_topic"]) {
        let kind = Kind::of(&r.tf_type).expect("a queue or a topic");
        let (region, _) = arn_parts(r)?;
        channels.push(Channel {
            resource: r,
            kind,
            arn: r.arn().expect("arn_parts found it"),
            region,
            way: Way::default(),
            readers: Vec::new(),
        });
    }
    Ok(channels)
}

/// The roles and the users that some part of the state acts as, each with the parts that do.
type Takers<'a> = Vec<(&'a Resource, Vec<Taker<'a>>)>;

/// Who takes each role: an instance through its profile, a function directly, and the compute of P51; and who
/// has a login of each user. One whose role the state does not show takes each it may.
fn takers<'a>(p: &Pass<'a>, iam: &Iam<'a>) -> Takers<'a> {
    let ids: &'a Ids<'a> = p.ids;
    let compute = iam.roles.iter().map(|r| (*r, takers::of_role(p, r)));
    let mut takers: Takers<'a> = compute.collect();
    for ty in ["aws_instance", "aws_lambda_function"] {
        for part in ids.of_type(ty) {
            for role in iam.names.roles_run_by(part) {
                if let Some((_, parts)) = takers.iter_mut().find(|t| t.0.address == role.address) {
                    parts.push(Taker {
                        part: &part.address,
                        by: Identity::Resource(role.address.clone()),
                        sure: true,
                    });
                }
            }
        }
    }
    let users = ids.of_type(USER).iter().copied();
    let mut logins: Takers<'a> = users.map(|u| (u, Vec::new())).collect();
    for (login, taker) in takers::logins(p) {
        let Login::User(user) = login else {
            continue;
        };
        if let Some((_, parts)) = logins.iter_mut().find(|(u, _)| u.address == user) {
            parts.push(taker);
        }
    }
    takers.extend(logins);
    takers.retain(|(_, parts)| !parts.is_empty());
    takers
}

/// Who reads each channel: the functions of a queue's event source mappings, the queues and
/// functions of a topic's subscriptions.
fn find_readers<'a>(
    ids: &'a Ids<'a>,
    channels: &mut [Channel<'a>],
    functions: &[&'a Resource],
    traces: &mut Traces<'a>,
    notes: &mut Notes,
) {
    let mut by_arn: HashMap<&str, Node<'a>> = HashMap::new();
    for (i, c) in channels.iter().enumerate() {
        by_arn.insert(c.arn, Node::Channel(i));
    }
    for f in functions {
        if let Some(arn) = f.arn() {
            by_arn.insert(arn, Node::Function(f));
        }
    }
    let node = |r: &Resource, attr: &str| by_arn.get(r.attrs.text(attr)?).copied();
    let mut readers: Vec<Vec<&'a Address>> = vec![Vec::new(); channels.len()];
    // A version or an alias is read as the function (docs/callers.md, Decision 5).
    let named = |text: Option<&str>, by: &Resource| -> Vec<(&'a Resource, bool)> {
        let region = by.attrs.text("region").filter(|_| text.is_some());
        let all = functions
            .iter()
            .map(|f| (*f, calls::names(text, region, f)));
        all.filter(|(_, n)| *n != calls::Names::No)
            .map(|(f, n)| (f, n == calls::Names::Yes))
            .collect()
    };
    for m in ids.of_type("aws_lambda_event_source_mapping") {
        let text = m.attrs.text("function_arn");
        let text = text.or_else(|| m.attrs.text("function_name"));
        let queue = match node(m, "event_source_arn") {
            Some(Node::Channel(i)) => Some(i),
            _ => None,
        };
        for (function, sure) in named(text, m) {
            if m.attrs.flag("enabled") == Some(false) {
                // C2 makes no role of a disabled load balancer; a disabled mapping delivers nothing.
                if let (Some(queue), true) = (queue, sure) {
                    notes.other(
                        &m.address,
                        format!(
                            "the mapping is disabled; {} is not read as a reader of {}",
                            function.address, channels[queue].resource.address
                        ),
                    );
                }
                continue;
            }
            match queue {
                Some(queue) if sure => {
                    if !readers[queue].contains(&&function.address) {
                        readers[queue].push(&function.address);
                    }
                }
                _ => {
                    let source = m.attrs.text("event_source_arn");
                    let of = traces.entry(&function.address).or_default();
                    of.insert(format!(
                        "{} gives it what {} holds",
                        m.address,
                        source.unwrap_or("a source that the state does not name")
                    ));
                }
            }
        }
    }
    for s in ids.of_type("aws_sns_topic_subscription") {
        let protocol = s.attrs.text("protocol").unwrap_or_default();
        let endpoint = s.attrs.text("endpoint").unwrap_or_default();
        let topic = match node(s, "topic_arn") {
            Some(Node::Channel(i)) => Some(i),
            _ => None,
        };
        if (protocol == "sqs" || protocol.is_empty()) && s.attrs.text("endpoint").is_none() {
            for c in channels.iter().filter(|c| c.kind == Kind::Queue) {
                let of = traces.entry(&c.resource.address).or_default();
                of.insert(format!(
                    "{} does not say to which queue it sends",
                    s.address
                ));
            }
        }
        let calls_it = protocol == "lambda" || protocol.is_empty();
        if calls_it {
            let mut found = false;
            for (function, sure) in named(s.attrs.text("endpoint"), s) {
                match topic {
                    Some(topic) if sure => {
                        found = true;
                        if !readers[topic].contains(&&function.address) {
                            readers[topic].push(&function.address);
                        }
                    }
                    _ => {
                        let of = traces.entry(&function.address).or_default();
                        of.insert(format!("{} sends to it", s.address));
                    }
                }
            }
            if found {
                continue;
            }
        }
        let Some(topic) = topic else {
            if let Some(Node::Channel(i)) = node(s, "endpoint") {
                let of = traces.entry(&channels[i].resource.address).or_default();
                of.insert(format!("{} sends to it", s.address));
            }
            continue;
        };
        match node(s, "endpoint") {
            Some(target) if matches!(protocol, "sqs" | "lambda" | "") => {
                let target = match target {
                    Node::Channel(i) => &channels[i].resource.address,
                    Node::Function(f) => &f.address,
                };
                if !readers[topic].contains(&target) {
                    readers[topic].push(target);
                }
            }
            _ => notes.other(
                &s.address,
                format!("delivers to {protocol} {endpoint}, outside the state"),
            ),
        }
    }
    for (c, readers) in channels.iter_mut().zip(readers) {
        c.readers = readers;
    }
}

/// The queues to which messages go that nobody could handle: that of a queue by its redrive policy, and that of a topic by
/// the one of a subscription. Whoever puts a message into the first has it in the second.
fn dead_letters<'a>(ids: &'a Ids<'a>, channels: &mut [Channel<'a>], traces: &mut Traces<'a>) {
    let of_queue = |url: Option<&str>| {
        let mut all = channels.iter();
        all.position(|c| url.is_some() && c.resource.attrs.text("url") == url)
    };
    let of_topic = |arn: Option<&str>| {
        let mut all = channels.iter();
        all.position(|c| c.kind == Kind::Topic && Some(c.arn) == arn)
    };
    let mut all: Vec<(&'a Resource, Option<usize>)> = Vec::new();
    for (i, c) in channels.iter().enumerate() {
        all.push((c.resource, Some(i)));
    }
    for r in ids.of_type("aws_sqs_queue_redrive_policy") {
        all.push((r, of_queue(r.attrs.text("queue_url"))));
    }
    for s in ids.of_type("aws_sns_topic_subscription") {
        all.push((s, of_topic(s.attrs.text("topic_arn"))));
    }
    for (r, from) in all {
        let policy = r.attrs.text("redrive_policy");
        // The attribute is null or empty where there is none, and a resource of its own has one.
        if policy.is_none_or(str::is_empty) && r.tf_type != "aws_sqs_queue_redrive_policy" {
            continue;
        }
        let named = policy.and_then(|p| serde_json::from_str::<serde_json::Value>(p).ok());
        let named = named
            .as_ref()
            .and_then(|p| p["deadLetterTargetArn"].as_str());
        let Some(named) = named else {
            for c in channels.iter().filter(|c| c.kind == Kind::Queue) {
                let of = traces.entry(&c.resource.address).or_default();
                of.insert(format!(
                    "{} does not say to which queue its dead letters go",
                    r.address
                ));
            }
            continue;
        };
        let to = |c: &&Channel<'a>| c.kind == Kind::Queue && c.arn == named;
        let Some(to) = channels.iter().find(to).map(|c| &c.resource.address) else {
            continue;
        };
        match from {
            Some(from) if !channels[from].readers.contains(&to) => channels[from].readers.push(to),
            Some(_) => {}
            None => {
                let of = traces.entry(to).or_default();
                of.insert(format!("{} sends its dead letters to it", r.address));
            }
        }
    }
}

/// What a sender of a queue or a topic does, as a note says it.
const SEND: &str = "send to";

/// Who may send to each channel, as who may call a function is read (docs/callers.md, Senders of queues and topics): by a
/// right of its own, by the channel's resource policy, and what the state shows besides. With the queues to which a topic
/// delivers because their policy names it.
fn find_senders<'a>(
    reader: &Reader<'_, '_, 'a>,
    channels: &mut [Channel<'a>],
    traces: &mut Traces<'a>,
    iam: &mut Iam<'a>,
    notes: &mut Notes,
) -> Vec<(usize, &'a Address)> {
    let ids = reader.ids;
    let policy_resources = ids.of_types(&["aws_sqs_queue_policy", "aws_sns_topic_policy"]);
    let holders = ids.of_types(&["aws_iam_role", USER]);
    let puts_in = |st: &Statement| {
        let mut all = write_actions(Kind::Queue).chain(write_actions(Kind::Topic));
        all.any(|a| st.action.covers(a, false))
    };
    let loose = reader.loose(iam, puts_in);
    let mut delivered = Vec::new();
    for c in channels.iter_mut() {
        let arn = c.arn;
        let address = &c.resource.address;
        let statements = resource_policy(c, &policy_resources, notes);
        let here = arn.split(':').nth(4);
        // A policy that does not say of which queue or topic it is may be of this one.
        let mut stray = policy_resources.iter().filter(|p| match c.kind {
            Kind::Queue => {
                p.tf_type == "aws_sqs_queue_policy" && p.attrs.text("queue_url").is_none()
            }
            Kind::Topic => p.tf_type == "aws_sns_topic_policy" && p.attrs.text("arn").is_none(),
        });
        let unknown =
            stray.next().is_some() || policy_unknown(&policy_owners(c.resource, &policy_resources));
        for role in &holders {
            // A role of another account sends only where the channel's policy also allows it
            // (docs/grant-scope.md, Scope: a cross-account name needs both sides).
            let role_arn = role.arn();
            let elsewhere = role_arn
                .and_then(|a| a.split(':').nth(4))
                .is_some_and(|a| !a.is_empty() && here.is_some_and(|h| h != a));
            let admitted = |action: &str| {
                statements.iter().any(|(_, st)| {
                    st.effect == Effect::Allow
                        && st.applies(action, arn)
                        && role_arn.is_some_and(|r| admits(st, r).is_some())
                })
            };
            let mut actions =
                write_actions(c.kind).filter(|a| !elsewhere || unknown || admitted(a));
            let Some(action) = actions.find(|a| iam.may_send(role, a, arn, notes)) else {
                continue;
            };
            if elsewhere && unknown {
                notes.beside(
                    &role.address,
                    format!(
                        "the resource policy of {address} is not in the state; {action} from another \
                         account is read as allowed by it"
                    ),
                );
            }
            reader.add(role, SEND, &mut c.way);
        }
        for l in &loose {
            let allowed = |action: &str| {
                let mine = l.statements.iter().filter(|st| st.applies(action, arn));
                let denies = |st: &Statement| st.effect == Effect::Deny && st.condition.is_none();
                let (denied, allowed): (Vec<&Statement>, Vec<&Statement>) =
                    mine.partition(|st| st.effect == Effect::Deny);
                !allowed.is_empty() && !denied.into_iter().any(denies)
            };
            if write_actions(c.kind).any(allowed) {
                c.way
                    .traces
                    .insert(format!("whoever {} is attached to may {SEND} it", l.owner));
            }
        }
        let of = Subject {
            at: c.resource,
            verb: SEND,
        };
        for (owner, st) in &statements {
            if st.effect == Effect::Allow && writes(st, c.kind, arn) {
                let found = reader.principals(st, owner, &of, notes);
                delivered.extend(found.topics.iter().map(|t| (*t, address)));
                c.way.take(found.way);
            }
        }
        if unknown {
            let trace = "the state does not give its policy".to_string();
            c.way.traces.insert(trace);
        }
        c.way
            .traces
            .extend(traces.remove(address).unwrap_or_default());
        if c.way.is_unread() {
            let all: Vec<&str> = c.way.traces.iter().map(String::as_str).collect();
            notes.beside(
                address,
                format!(
                    "the state does not show everyone who sends to it, so it has sendersUnread: {}",
                    all.join("; ")
                ),
            );
        }
        let has_function = |a: &&Address| a.tf_type() == "aws_lambda_function";
        if c.kind == Kind::Queue && !c.readers.iter().any(has_function) {
            notes.other(
                address,
                "no event source mapping reads the queue; a reader that polls it is not in the state",
            );
        }
    }
    delivered
}

/// The statements of a channel's resource policy: its own `policy` and its policy resources,
/// each statement once (a refresh writes the one into the other), with the resource that holds it.
fn resource_policy(
    c: &Channel<'_>,
    policy_resources: &[&Resource],
    notes: &mut Notes,
) -> Vec<(String, Statement)> {
    let mut rows: Vec<(String, Statement)> = Vec::new();
    for owner in policy_owners(c.resource, policy_resources) {
        let text = owner.attrs.text("policy");
        for st in Iam::statements(owner.address.as_str(), text, notes) {
            if !rows.iter().any(|(_, s)| *s == st) {
                rows.push((owner.address.to_string(), st));
            }
        }
    }
    rows
}

/// The resources that hold the resource policy of the queue or topic `channel`: the channel,
/// then its policy resources among `policy_resources`.
pub(super) fn policy_owners<'r>(
    channel: &'r Resource,
    policy_resources: &[&'r Resource],
) -> Vec<&'r Resource> {
    let url = channel.attrs.text("url");
    let carriers = policy_resources.iter().copied().filter(|p| {
        match (channel.tf_type.as_str(), p.tf_type.as_str()) {
            ("aws_sqs_queue", "aws_sqs_queue_policy") => {
                url.is_some() && p.attrs.text("queue_url") == url
            }
            ("aws_sns_topic", "aws_sns_topic_policy") => p.attrs.text("arn") == channel.arn(),
            _ => false,
        }
    });
    std::iter::once(channel).chain(carriers).collect()
}

/// Whether the state does not say what a channel's resource policy allows, given its
/// [`policy_owners`]: a policy resource sets the whole policy, so with one the policy is its
/// `policy`, and without, the channel's own; a null there (left out when the state is read)
/// gives nothing, and neither does a `policy` that is not JSON. `""` is no policy: the provider
/// writes it for a channel that has none. Cross-account reads take an unknown policy as
/// allowing (toward reachable).
pub(super) fn policy_unknown(owners: &[&Resource]) -> bool {
    let setters = if owners.len() > 1 {
        &owners[1..]
    } else {
        owners
    };
    setters.iter().any(|o| !o.attrs.has("policy"))
        || owners.iter().any(|o| {
            o.attrs
                .text("policy")
                .is_some_and(|t| iam::statements(t).is_err())
        })
}

/// Whether `principal` is a session of the role at `arn`. Whoever assumes a role chooses the session's
/// name, so an `Allow` for one session is one for the role; a `Deny` for one binds nobody.
pub(super) fn is_session_of(principal: &str, arn: &str) -> bool {
    let named = principal.split_once(":assumed-role/");
    let role = arn
        .split_once(":role/")
        .and_then(|(_, path)| path.rsplit('/').next());
    named.is_some_and(|(_, rest)| rest.split('/').next() == role)
        && account_of(principal) == account_of(arn)
}

/// How an `Allow` of a resource policy names the principal `arn` in a request from another
/// account: by its ARN or a session of it, by its account (the account's root or its bare id, which delegates to
/// the account's principals whose own policies allow), or as anyone under the reading of
/// [`open_to_anyone`]. `None` when it names none of them (docs/grant-scope.md, Scope).
pub(super) fn admits(st: &Statement, arn: &str) -> Option<Admits> {
    let account = arn.split(':').nth(4).filter(|a| !a.is_empty())?;
    let principals: Vec<&str> = match &st.principal {
        Principal::Any => vec!["*"],
        // Everyone but those it names.
        Principal::None if st.not_principal => vec!["*"],
        Principal::Object {
            aws: Some(list), ..
        } => list.iter().map(String::as_str).collect(),
        Principal::Object { aws: None, .. } | Principal::None => Vec::new(),
    };
    let root = |p: &str| {
        p.starts_with("arn:") && p.ends_with(":root") && p.split(':').nth(4) == Some(account)
    };
    if principals
        .iter()
        .any(|p| *p == arn || *p == account || root(p) || is_session_of(p, arn))
    {
        return Some(Admits::Named);
    }
    (principals.contains(&"*") && open_to_anyone(st)).then_some(Admits::Anyone)
}

/// How a resource policy names a principal of another account ([`admits`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Admits {
    /// By its ARN or its account: the statement's read conditions apply.
    Named,
    /// As anyone: as for the anonymous caller, its conditions are not read.
    Anyone,
}

/// The actions of the action table that put a message in a channel of the kind: a `write`, or a
/// `grant`, after which the caller writes through the policy it wrote (docs/data-policies.md,
/// Decision 5).
fn write_actions(kind: Kind) -> impl Iterator<Item = &'static str> {
    let target = kind.target();
    super::iam_actions::ROWS
        .iter()
        .filter(move |r| {
            use super::skeleton::Deed::{Grant, Write};
            matches!(r.deed, Write | Grant) && r.target == target
        })
        .map(|r| r.action)
}

/// Whether an `Allow` of a resource policy for `"*"` lets anyone act. A condition on the keys
/// that limit a grant to a service sending for a resource leaves the grant to the
/// subscriptions; any other condition is not read. The permission sets read the anonymous
/// caller's set from this same rule (docs/grant-scope.md, Outsiders).
pub(super) fn open_to_anyone(st: &Statement) -> bool {
    !for_services(st)
}

/// An `Allow` for anyone whose every condition ties the request to the resource an AWS service
/// acts for: it lets that service in, and nobody else. A condition that also holds when the key is
/// missing (a negated operator, `...IfExists`, `ForAllValues`, `Null`) ties it to nothing.
pub(super) fn for_services(st: &Statement) -> bool {
    let conditions: Vec<&iam::Condition> = st.condition.iter().flatten().collect();
    !conditions.is_empty()
        && conditions
            .iter()
            .all(|c| SOURCE_KEYS.contains(&c.key.as_str()) && calls::is_strict(c))
}

/// Whether a resource policy's statement lets its principals put a message in the channel: it
/// covers an action of a `write` or a `grant` row of the action table on the channel's kind (the send, or a
/// rewrite of the policy), which is what the permission sets read (docs/grant-scope.md,
/// Outsiders: one reading).
fn writes(st: &Statement, kind: Kind, arn: &str) -> bool {
    write_actions(kind).any(|a| st.applies(a, arn))
}

/// The compute of P51 that may take messages out of a queue. It is a reader that `deliversTo` cannot name, as it
/// fulfils no role (docs/compute-roles.md, Decision 1), so what a message does to it is not followed.
fn note_pollers<'a>(
    p: &Pass<'a>,
    channels: &[Channel<'a>],
    takers: &Takers<'a>,
    iam: &mut Iam<'a>,
    notes: &mut Notes,
) {
    for c in channels.iter().filter(|c| c.kind == Kind::Queue) {
        let mut by: BTreeSet<&str> = BTreeSet::new();
        for (role, parts) in takers {
            let of_compute = parts.iter().filter(|t| p.compute.get(t.part).is_some());
            let of_compute: Vec<&str> = of_compute.map(|t| t.part.as_str()).collect();
            // A condition is not read here either, and the note below says all there is.
            let quiet = &mut Notes::default();
            if !of_compute.is_empty() && iam.may_send(role, RECEIVE, c.arn, quiet) {
                by.extend(of_compute);
            }
        }
        if !by.is_empty() {
            let by: Vec<&str> = by.into_iter().collect();
            notes.other(
                &c.resource.address,
                format!(
                    "{} may take messages out of it, and fulfils no role that it delivers to: what a \
                     message does to such a reader is not read, so resistsCompromise says nothing of that way",
                    by.join(", ")
                ),
            );
        }
    }
}

/// The channels, then the role of the readers of each channel that has some.
fn declare_channels(
    p: &mut Pass<'_>,
    channels: &[Channel<'_>],
    fulfils: &HashMap<&Address, Vec<Fulfil>>,
) {
    let mut named = Vec::new();
    for c in channels {
        let region = p.region_named(c.region);
        let mut fields = vec![Field::Type(c.kind.word()), Field::In(vec![region])];
        fields.extend(c.way.fields());
        fields.push(messaging::delivers_to(&c.resource.address, &c.readers));
        if let Some(roles) = fulfils.get(&c.resource.address) {
            fields.push(Field::Fulfils(roles.clone()));
        }
        named.push(p.declare_channel(c.resource, Ty::Component, fields));
    }
    for (c, name) in channels.iter().zip(&named) {
        if !c.readers.is_empty() {
            messaging::declare_readers(p, &c.resource.address, name);
        }
    }
}

/// The subnets that `r` attaches to and the security groups that guard it, by the attributes `keys` of `at`, a block of
/// it or all of it.
fn wiring(
    p: &mut Pass<'_>,
    r: &Resource,
    at: &Attrs,
    keys: [&str; 2],
    notes: &mut Notes,
) -> Vec<Field> {
    let ids = p.ids;
    let subnets: HashMap<&str, &Address> = ids
        .of_type("aws_subnet")
        .iter()
        .filter_map(|r| Some((r.id()?, &r.address)))
        .collect();
    let groups: HashMap<&str, &Address> = ids
        .of_type("aws_security_group")
        .iter()
        .filter_map(|r| Some((r.id()?, &r.address)))
        .collect();
    let mut fields = Vec::new();
    let mut attaches = Vec::new();
    // Where the state gives them, in a block of a function.
    let within = if std::ptr::eq(at, &r.attrs) {
        ""
    } else {
        "vpc_config."
    };
    let [subnet_ids, group_ids] = keys;
    for id in at.texts(subnet_ids) {
        match subnets.get(id) {
            Some(subnet) => attaches.push(Target::Resource((*subnet).clone())),
            None => notes.other(
                &r.address,
                format!("{within}{subnet_ids} {id} is not in the state"),
            ),
        }
    }
    let group_ids = at.texts(group_ids);
    let missing: Vec<&str> = group_ids
        .iter()
        .copied()
        .filter(|g| !groups.contains_key(g))
        .collect();
    let mut guards: Vec<&Address> = Vec::new();
    if missing.is_empty() {
        guards = group_ids.iter().map(|g| groups[g]).collect();
        guards.sort_by_key(|a| p.name_of(a).map(|n| n.as_str().to_string()));
    } else {
        notes.other(
            &r.address,
            format!(
                "security group {} is no security group of the state, so its rules are \
                 unknown; no guardedBy is written and anyone the routes carry can connect",
                missing.join(", ")
            ),
        );
    }
    if !attaches.is_empty() {
        fields.push(Field::Attaches(attaches));
    }
    if !guards.is_empty() {
        let groups = guards.iter().map(|a| Identity::Resource((*a).clone()));
        fields.push(Field::GuardedBy(groups.collect()));
    }
    fields
}

/// The functions: in their region, attached to the subnets of their `vpc_config` and guarded by
/// its groups, fulfilling the readers roles of the channels that deliver to them.
fn declare_functions<'a>(
    p: &mut Pass<'a>,
    functions: &[&'a Resource],
    fulfils: &HashMap<&Address, Vec<Fulfil>>,
    notes: &mut Notes,
) -> Result<(), BuildError> {
    let ids: &'a Ids<'a> = p.ids;
    for f in functions {
        p.compare_guard(&f.address);
        let region = p.region_named(arn_parts(f)?.0);
        let mut fields = vec![Field::In(vec![region])];
        let vpc = f.attrs.blocks("vpc_config").into_iter().next();
        if let Some(vpc) = vpc {
            fields.extend(wiring(
                p,
                f,
                vpc,
                ["subnet_ids", "security_group_ids"],
                notes,
            ));
        }
        let mut roles = fulfils.get(&f.address).cloned().unwrap_or_default();
        let calling = super::registry::target_groups_calling(require(f, "arn")?, ids);
        if !calling.is_empty() {
            let groups: Vec<&str> = calling.iter().map(|g| g.as_str()).collect();
            notes.other(
                &f.address,
                format!(
                    "a load balancer calls it through {}; resistsCompromise reads that of the load balancers \
                     that this state holds",
                    groups.join(", ")
                ),
            );
        }
        roles.extend(calling.into_iter().map(Fulfil::of));
        if !roles.is_empty() {
            fields.push(Field::Fulfils(roles));
        }
        p.declare_channel(f, Ty::Preset(Preset::Lambda), fields);
    }
    Ok(())
}

/// The other accounts the channels let send: an external component each, on the Internet, that an
/// attacker may take over.
fn declare_accounts(p: &mut Pass<'_>, channels: &[(&Address, &Senders<'_>)], notes: &mut Notes) {
    let accounts: BTreeSet<&Identity> = channels.iter().flat_map(|(_, s)| s.outside()).collect();
    for account in accounts {
        let Identity::Account(id) = account else {
            unreachable!("the senders outside an AWS state are accounts")
        };
        let name = format!(
            "Account{}",
            id.chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect::<String>()
        );
        let name = p.claim(name, &account_label(id));
        messaging::declare_external(p, account.clone(), name, account_label(id));
        let mut reached: Vec<&str> = channels
            .iter()
            .filter(|(_, s)| s.outside().any(|a| a == account))
            .map(|(a, _)| a.as_str())
            .collect();
        reached.sort_unstable();
        notes.other(
            format!("Account{id}"),
            format!(
                "another account may send to {}; read as a part an attacker may take over",
                reached.join(", ")
            ),
        );
    }
}
