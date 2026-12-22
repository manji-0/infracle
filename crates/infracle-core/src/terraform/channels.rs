//! The queues, topics and functions of an AWS state, and who may send to them (docs/compromise.md,
//! S3b). A queue and a topic are channels: a `Component` that delivers to the role of its readers
//! and has the `senders` its IAM policies allow. A function is a `Lambda` that fulfils the readers
//! role of every channel that delivers to it. It runs once the instances and the security groups
//! are declared, because it names them.

use super::build::{require, BuildError, Ids, Pass};
use super::iam::{self, Effect, Principal, Statement, SOURCE_KEYS};
use super::messaging::{self, Notes, Senders};
use super::skeleton::{Field, Fulfil, Identity, Preset, Target, Ty};
use super::state::{Address, Resource};
use std::collections::{BTreeMap, BTreeSet, HashMap};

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

    /// The action that puts a message in.
    fn send(self) -> &'static str {
        match self {
            Kind::Queue => "sqs:SendMessage",
            Kind::Topic => "sns:Publish",
        }
    }
}

/// One queue or topic as the policies read it.
struct Channel<'a> {
    resource: &'a Resource,
    kind: Kind,
    arn: &'a str,
    /// The region its ARN names.
    region: &'a str,
    /// The components that take a role that may send, the other accounts a resource policy
    /// lets send, and whether anyone may.
    senders: Senders<'a>,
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
    /// The roles by name.
    roles: BTreeMap<&'a str, &'a Resource>,
    /// The customer managed policies by ARN.
    customer: HashMap<&'a str, &'a Resource>,
    /// The policies of each role already read.
    read: HashMap<&'a str, Vec<Policy>>,
}

/// One policy of a role: where it comes from, as a note names it, and its statements.
struct Policy {
    owner: String,
    statements: Vec<Statement>,
}

impl<'a> Iam<'a> {
    fn new(ids: &'a Ids<'a>) -> Self {
        Iam {
            ids,
            roles: ids
                .of_type("aws_iam_role")
                .iter()
                .filter_map(|r| Some((r.attrs.text("name")?, *r)))
                .collect(),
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
            notes.add(owner, "the policy is not JSON; it is not read");
            Vec::new()
        })
    }

    /// The policies of the role `role`: the inline ones (the role's own `inline_policy` and the
    /// `aws_iam_role_policy` that name it, a name once), by name; then the ones attached (its
    /// `managed_policy_arns`, and the `aws_iam_role_policy_attachment` and
    /// `aws_iam_policy_attachment` that name it), by ARN.
    fn load(&mut self, role: &'a str, notes: &mut Notes) {
        if self.read.contains_key(role) {
            return;
        }
        let r = self.roles[role];
        let mut inline: BTreeMap<&str, Option<&str>> = BTreeMap::new();
        for block in r.attrs.blocks("inline_policy") {
            if let Some(name) = block.text("name") {
                inline.insert(name, block.text("policy"));
            }
        }
        for p in self.ids.of_type("aws_iam_role_policy") {
            if let (Some(name), true) = (p.attrs.text("name"), p.attrs.text("role") == Some(role)) {
                inline.entry(name).or_insert(p.attrs.text("policy"));
            }
        }
        let mut attached: BTreeSet<&str> =
            r.attrs.texts("managed_policy_arns").into_iter().collect();
        for a in self.ids.of_type("aws_iam_role_policy_attachment") {
            if a.attrs.text("role") == Some(role) {
                attached.extend(a.attrs.text("policy_arn"));
            }
        }
        // The same union as the permission sets read (P46, O7).
        attached.extend(super::iam_aws::shared_attachments(self.ids, "roles", role));
        let mut policies = Vec::new();
        for (name, policy) in inline {
            let owner = format!("{} ({name})", r.address);
            let statements = Self::statements(&owner, policy, notes);
            policies.push(Policy { owner, statements });
        }
        for arn in attached {
            let policy = if let Some(c) = self.customer.get(arn) {
                let owner = c.address.to_string();
                let statements = Self::statements(&owner, c.attrs.text("policy"), notes);
                Policy { owner, statements }
            } else if let doc @ (super::iam_aws::ManagedDoc::State(..)
            | super::iam_aws::ManagedDoc::Table(_)) =
                super::iam_aws::managed_doc(self.ids, arn)
            {
                Policy {
                    owner: arn.to_string(),
                    statements: doc.read(arn, &r.address, notes).0,
                }
            } else {
                notes.add(
                    &r.address,
                    format!(
                        "the content of {arn} is not in the state; read as allowing every send"
                    ),
                );
                Policy {
                    owner: arn.to_string(),
                    statements: vec![iam::allow_everything()],
                }
            };
            policies.push(policy);
        }
        self.read.insert(role, policies);
    }

    /// Whether the role `role` may do `action` to `arn`: one of its policies allows it and none
    /// denies it. A statement with a condition is not read for its condition: an `Allow` allows,
    /// a `Deny` does not deny, and a note says so.
    fn may_send(&mut self, role: &'a str, action: &str, arn: &str, notes: &mut Notes) -> bool {
        self.load(role, notes);
        let (mut allowed, mut denied) = (false, false);
        for policy in &self.read[role] {
            for st in policy
                .statements
                .iter()
                .filter(|st| st.applies(action, arn))
            {
                if st.condition.is_some() {
                    allowed |= st.effect == Effect::Allow;
                    notes.add(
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
/// their notes.
pub(super) fn run<'a>(p: &mut Pass<'a>) -> Result<(), BuildError> {
    let ids: &'a Ids<'a> = p.ids;
    let mut channels = channels_of(ids)?;
    let functions = ids.of_type("aws_lambda_function");
    for f in functions {
        arn_parts(f)?;
    }
    if channels.is_empty() && functions.is_empty() {
        return Ok(());
    }
    let mut notes = Notes::default();
    let mut iam = Iam::new(ids);
    let takers = takers(ids, &iam, functions);
    find_readers(ids, &mut channels, functions, &mut notes);
    find_senders(ids, &mut channels, &takers, &mut iam, &mut notes);
    note_untaken_roles(&channels, &takers, &mut iam, &mut notes);
    let fulfils = messaging::readers_fulfils(
        channels
            .iter()
            .map(|c| (&c.resource.address, &c.readers[..])),
    );
    declare_channels(p, &channels, &fulfils);
    declare_functions(p, functions, &fulfils, &mut notes)?;
    declare_accounts(p, &channels, &mut notes);
    p.channel_notes(notes.sorted(ids));
    Ok(())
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
            senders: Senders::default(),
            readers: Vec::new(),
        });
    }
    Ok(channels)
}

/// Who takes each role, by role name: an instance through its profile, a function directly.
fn takers<'a>(
    ids: &'a Ids<'a>,
    iam: &Iam<'a>,
    functions: &[&'a Resource],
) -> BTreeMap<&'a str, Vec<&'a Address>> {
    let profiles: HashMap<&str, &str> = ids
        .of_type("aws_iam_instance_profile")
        .iter()
        .filter_map(|r| Some((r.attrs.text("name")?, r.attrs.text("role")?)))
        .collect();
    let mut takers: BTreeMap<&'a str, Vec<&'a Address>> = BTreeMap::new();
    for i in ids.of_type("aws_instance") {
        let role = i
            .attrs
            .text("iam_instance_profile")
            .and_then(|profile| profiles.get(profile))
            .and_then(|role| iam.roles.get_key_value(*role));
        if let Some((role, _)) = role {
            takers.entry(*role).or_default().push(&i.address);
        }
    }
    for f in functions {
        let role = f.attrs.text("role").and_then(|arn| {
            iam.roles
                .iter()
                .find(|(_, r)| r.arn() == Some(arn))
                .map(|(name, _)| *name)
        });
        if let Some(role) = role {
            takers.entry(role).or_default().push(&f.address);
        }
    }
    takers
}

/// Who reads each channel: the functions of a queue's event source mappings, the queues and
/// functions of a topic's subscriptions.
fn find_readers<'a>(
    ids: &'a Ids<'a>,
    channels: &mut [Channel<'a>],
    functions: &[&'a Resource],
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
    for m in ids.of_type("aws_lambda_event_source_mapping") {
        let (Some(Node::Channel(queue)), Some(Node::Function(function))) =
            (node(m, "event_source_arn"), node(m, "function_arn"))
        else {
            continue;
        };
        if m.attrs.flag("enabled") == Some(false) {
            // C2 makes no role of a disabled load balancer; a disabled mapping delivers nothing.
            notes.add(
                &m.address,
                format!(
                    "the mapping is disabled; {} is not read as a reader of {}",
                    function.address, channels[queue].resource.address
                ),
            );
        } else if !readers[queue].contains(&&function.address) {
            readers[queue].push(&function.address);
        }
    }
    for s in ids.of_type("aws_sns_topic_subscription") {
        let Some(Node::Channel(topic)) = node(s, "topic_arn") else {
            continue;
        };
        let protocol = s.attrs.text("protocol").unwrap_or_default();
        let endpoint = s.attrs.text("endpoint").unwrap_or_default();
        match node(s, "endpoint") {
            Some(target) if matches!(protocol, "sqs" | "lambda") => {
                let target = match target {
                    Node::Channel(i) => &channels[i].resource.address,
                    Node::Function(f) => &f.address,
                };
                if !readers[topic].contains(&target) {
                    readers[topic].push(target);
                }
            }
            _ => notes.add(
                &s.address,
                format!("delivers to {protocol} {endpoint}, outside the state"),
            ),
        }
    }
    for (c, readers) in channels.iter_mut().zip(readers) {
        c.readers = readers;
    }
}

/// Who may send to each channel: the parts whose role's policies allow it, and what the
/// channel's resource policy allows.
fn find_senders<'a>(
    ids: &'a Ids<'a>,
    channels: &mut [Channel<'a>],
    takers: &BTreeMap<&'a str, Vec<&'a Address>>,
    iam: &mut Iam<'a>,
    notes: &mut Notes,
) {
    let own: BTreeSet<&str> = channels
        .iter()
        .filter_map(|c| c.arn.split(':').nth(4))
        .collect();
    let policy_resources = ids.of_types(&["aws_sqs_queue_policy", "aws_sns_topic_policy"]);
    for c in channels.iter_mut() {
        let (action, arn) = (c.kind.send(), c.arn);
        let statements = resource_policy(c, &policy_resources, notes);
        let here = c.arn.split(':').nth(4);
        let unknown = policy_unknown(&policy_owners(c.resource, &policy_resources));
        for (role, parts) in takers {
            if !iam.may_send(role, action, arn, notes) {
                continue;
            }
            // A role of another account sends only where the channel's policy also allows it
            // (docs/grant-scope.md, Scope: a cross-account name needs both sides).
            let role_arn = iam.roles[role].arn();
            let elsewhere = role_arn
                .and_then(|a| a.split(':').nth(4))
                .is_some_and(|a| !a.is_empty() && here.is_some_and(|h| h != a));
            if elsewhere && unknown {
                notes.add(
                    &iam.roles[role].address,
                    format!(
                        "the resource policy of {} is not in the state; {action} from another \
                         account is read as allowed by it",
                        c.resource.address
                    ),
                );
            } else if elsewhere {
                let admitted = statements.iter().any(|st| {
                    st.effect == Effect::Allow
                        && st.applies(action, arn)
                        && role_arn.is_some_and(|r| admits(st, r).is_some())
                });
                if !admitted {
                    continue;
                }
            }
            c.senders.parts.extend(parts);
        }
        for st in statements {
            if st.effect == Effect::Allow && writes(&st, c.kind, arn) {
                read_grant(c, &st, &own, takers, iam, notes);
            }
        }
        if c.kind == Kind::Queue && c.readers.is_empty() {
            notes.add(
                &c.resource.address,
                "no event source mapping reads the queue; a reader that polls it is not in the state",
            );
        }
    }
}

/// The statements of a channel's resource policy: its own `policy` and its policy resources,
/// each statement once (a refresh writes the one into the other).
fn resource_policy(
    c: &Channel<'_>,
    policy_resources: &[&Resource],
    notes: &mut Notes,
) -> Vec<Statement> {
    let mut rows: Vec<Statement> = Vec::new();
    for owner in policy_owners(c.resource, policy_resources) {
        let text = owner.attrs.text("policy");
        for st in Iam::statements(owner.address.as_str(), text, notes) {
            if !rows.contains(&st) {
                rows.push(st);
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

/// What one `Allow` of a resource policy adds to the channel: the parts that take a role of this
/// state it names, another account, or anyone.
fn read_grant<'a>(
    c: &mut Channel<'a>,
    st: &Statement,
    own: &BTreeSet<&str>,
    takers: &BTreeMap<&'a str, Vec<&'a Address>>,
    iam: &mut Iam<'a>,
    notes: &mut Notes,
) {
    let principals: Vec<&str> = match &st.principal {
        Principal::Any => vec!["*"],
        // Everyone but those it names.
        Principal::None if st.not_principal => vec!["*"],
        Principal::Object {
            aws: Some(list), ..
        } => list.iter().map(String::as_str).collect(),
        Principal::Object { aws: None, .. } | Principal::None => Vec::new(),
    };
    for principal in principals {
        if principal != "*" {
            let account = account_of(principal);
            if own.contains(account) {
                let here = c.arn.split(':').nth(4);
                for (role, parts) in takers {
                    let arn = iam.roles[role].arn();
                    if !arn.is_some_and(|a| a == principal || is_session_of(principal, a)) {
                        continue;
                    }
                    // A role of another account needs its own allow too, of an action this
                    // statement allows (docs/grant-scope.md, Scope).
                    if here != Some(account) {
                        let mine = write_actions(c.kind)
                            .filter(|a| st.applies(a, c.arn))
                            .any(|a| iam.may_send(role, a, c.arn, notes));
                        if !mine {
                            continue;
                        }
                    }
                    c.senders.parts.extend(parts);
                }
            } else {
                c.senders
                    .outside
                    .insert(Identity::Account(account.to_string()));
            }
            continue;
        }
        let keys: Vec<String> = st.condition_keys().into_iter().flatten().collect();
        if open_to_anyone(st) {
            c.senders.all = true;
        }
        if open_to_anyone(st) && !keys.is_empty() {
            notes.add(
                &c.resource.address,
                format!(
                    "the condition on {} is not read; read as letting anyone send",
                    keys.join(", ")
                ),
            );
        }
    }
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
        && conditions.iter().all(|c| {
            SOURCE_KEYS.contains(&c.key.as_str())
                && !c.operator.contains("Not")
                && !c.operator.ends_with("IfExists")
                && !c.operator.starts_with("ForAllValues")
                && c.operator != "Null"
        })
}

/// Whether a resource policy's statement lets its principals put a message in the channel: it
/// covers an action of a `write` or a `grant` row of the action table on the channel's kind (the send, or a
/// rewrite of the policy), which is what the permission sets read (docs/grant-scope.md,
/// Outsiders: one reading).
fn writes(st: &Statement, kind: Kind, arn: &str) -> bool {
    write_actions(kind).any(|a| st.applies(a, arn))
}

/// The roles no part of the state takes, that may send: someone outside the state takes them.
fn note_untaken_roles<'a>(
    channels: &[Channel<'a>],
    takers: &BTreeMap<&'a str, Vec<&'a Address>>,
    iam: &mut Iam<'a>,
    notes: &mut Notes,
) {
    let untaken: Vec<&str> = iam
        .roles
        .keys()
        .copied()
        .filter(|name| !takers.contains_key(name))
        .collect();
    for name in untaken {
        let reach: Vec<&str> = channels
            .iter()
            .filter(|c| iam.may_send(name, c.kind.send(), c.arn, notes))
            .map(|c| c.resource.address.as_str())
            .collect();
        if !reach.is_empty() {
            notes.add(
                &iam.roles[name].address,
                format!(
                    "may send to {}; no part of the state takes the role",
                    reach.join(", ")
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
        let mut fields = vec![
            Field::Type(c.kind.word()),
            Field::In(vec![region]),
            c.senders.field(),
            messaging::delivers_to(&c.resource.address, &c.readers),
        ];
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

/// The functions: in their region, attached to the subnets of their `vpc_config` and guarded by
/// its groups, fulfilling the readers roles of the channels that deliver to them.
fn declare_functions<'a>(
    p: &mut Pass<'a>,
    functions: &[&'a Resource],
    fulfils: &HashMap<&Address, Vec<Fulfil>>,
    notes: &mut Notes,
) -> Result<(), BuildError> {
    let ids: &'a Ids<'a> = p.ids;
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
    for f in functions {
        p.compare_guard(&f.address);
        let region = p.region_named(arn_parts(f)?.0);
        let mut fields = vec![Field::In(vec![region])];
        let vpc = f.attrs.blocks("vpc_config").into_iter().next();
        let mut attaches = Vec::new();
        for id in vpc.iter().flat_map(|v| v.texts("subnet_ids")) {
            match subnets.get(id) {
                Some(subnet) => attaches.push(Target::Resource((*subnet).clone())),
                None => notes.add(
                    &f.address,
                    format!("vpc_config.subnet_ids {id} is not in the state"),
                ),
            }
        }
        let group_ids: Vec<&str> = vpc
            .iter()
            .flat_map(|v| v.texts("security_group_ids"))
            .collect();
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
            notes.add(
                &f.address,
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
        if let Some(roles) = fulfils.get(&f.address) {
            fields.push(Field::Fulfils(roles.clone()));
        }
        p.declare_channel(f, Ty::Preset(Preset::Lambda), fields);
    }
    Ok(())
}

/// The other accounts the channels let send: an external component each, on the Internet, that an
/// attacker may take over.
fn declare_accounts(p: &mut Pass<'_>, channels: &[Channel<'_>], notes: &mut Notes) {
    let accounts: BTreeSet<&Identity> = channels.iter().flat_map(|c| c.senders.outside()).collect();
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
            .filter(|c| c.senders.outside().any(|a| a == account))
            .map(|c| c.resource.address.as_str())
            .collect();
        reached.sort_unstable();
        notes.add(
            format!("Account{id}"),
            format!(
                "another account may send to {}; read as a part an attacker may take over",
                reached.join(", ")
            ),
        );
    }
}
