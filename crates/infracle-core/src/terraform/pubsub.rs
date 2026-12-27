//! The Pub/Sub topics, Cloud Run services and functions of a Google Cloud state, and who may
//! publish to the topics (docs/compromise.md, S3c). A topic is a channel: a `Component` that
//! delivers to the role of its readers and has the `senders` its grants allow. Its subscriptions
//! are folded into it: their readers are the topic's. A service is a `CloudRun`, a function a
//! `CloudFunctions`, attached to no network. It runs after S3b, once the instances are declared:
//! an instance may publish, and may read a topic.

use super::build::{camel, require, BuildError, Ids, Pass};
use super::compute_gcp::gke::pool_of;
use super::gcp_roles;
use super::iam_gcp::{self, Member};
use super::messaging::{self, Notes, Senders};
use super::secrets::Login;
use super::skeleton::{Field, Fulfil, Identity, Preset, Ty};
use super::state::{Address, Attrs, Resource};
use super::takers::{self, Taker};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};

/// The types whose resources grant a role.
const GRANTS: [&str; 10] = [
    "google_pubsub_topic_iam_member",
    "google_pubsub_topic_iam_binding",
    "google_pubsub_topic_iam_policy",
    "google_pubsub_subscription_iam_member",
    "google_pubsub_subscription_iam_binding",
    "google_project_iam_member",
    "google_project_iam_binding",
    "google_service_account_iam_member",
    "google_service_account_iam_binding",
    "google_service_account_iam_policy",
];

/// What a grant may allow.
#[derive(Clone, Copy)]
enum Permission {
    Publish,
    Consume,
    /// Act as a service account.
    Impersonate,
}

impl Permission {
    fn name(self) -> &'static str {
        match self {
            Permission::Publish => "pubsub.topics.publish",
            Permission::Consume => "pubsub.subscriptions.consume",
            Permission::Impersonate => "iam.serviceAccounts.getAccessToken",
        }
    }
}

/// Where a grant applies: a topic or a subscription by its full name, or the projects a project
/// grant names, read as the permission sets read them (Decision 15).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Scope {
    Topic(String),
    Subscription(String),
    Projects(Vec<String>),
    /// A service account, by its email.
    Account(String),
}

/// One member's grant of one role.
struct Grant<'a> {
    scope: Scope,
    role: String,
    member: String,
    /// The title of the grant's condition, when it has one.
    condition: Option<String>,
    owner: &'a Address,
}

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

/// The grants, the custom roles and who runs as each service account.
struct Iam<'a> {
    ids: &'a Ids<'a>,
    grants: Vec<Grant<'a>>,
    /// The service accounts of the state, by email.
    accounts: HashMap<&'a str, &'a Address>,
    /// The parts that run as each service account, by email.
    runs_as: HashMap<&'a str, Vec<&'a Address>>,
    /// The projects of the state.
    projects: BTreeSet<&'a str>,
}

impl<'a> Iam<'a> {
    fn new(ids: &'a Ids<'a>, runs: &[&'a Resource], functions: &[&'a Resource]) -> Self {
        let projects = ids
            .resources()
            .iter()
            .filter_map(|r| r.attrs.text("project"))
            .collect();
        Iam {
            ids,
            grants: ids
                .of_types(&GRANTS)
                .into_iter()
                .flat_map(|r| grants_of(ids, r))
                .collect(),
            accounts: ids
                .of_type("google_service_account")
                .iter()
                .filter_map(|r| Some((r.attrs.text("email")?, &r.address)))
                .collect(),
            runs_as: runs_as(ids, runs, functions),
            projects,
        }
    }

    /// Whether `role` allows `what`, read as the permission sets read it
    /// ([`iam_gcp::role_content`]; docs/managed-templates.md, Decisions 6 to 8). A role whose
    /// content the import cannot read allows it, and a note says so; an inactive custom role
    /// allows nothing.
    fn allows(&self, role: &str, what: Permission, owner: &Address, notes: &mut Notes) -> bool {
        match iam_gcp::role_content(self.ids, role) {
            iam_gcp::RoleContent::Held(held) => held.contains(&what.name()),
            iam_gcp::RoleContent::Inactive(_) => false,
            iam_gcp::RoleContent::Unknown(_) => {
                let source = if role.starts_with("roles/") {
                    format!(
                        "{role} is not in the data of predefined roles (fetched {})",
                        gcp_roles::fetched()
                    )
                } else {
                    format!("the content of {role} is not in the state")
                };
                notes.beside(owner, format!("{source}; read as allowing {}", what.name()));
                true
            }
        }
    }

    /// The members of the grants that allow `what` where `applies` holds, each with the grant it
    /// comes from. A condition is not read: the grant is, and a note says so.
    fn holders(
        &self,
        what: Permission,
        applies: impl Fn(&Scope) -> bool,
        notes: &mut Notes,
    ) -> Vec<(String, &'a Address)> {
        let mut out = Vec::new();
        for g in &self.grants {
            if !applies(&g.scope) || !self.allows(&g.role, what, g.owner, notes) {
                continue;
            }
            if let Some(title) = &g.condition {
                notes.beside(
                    g.owner,
                    format!(
                        "the condition {title} is not read; read as granting {} to {}",
                        g.role, g.member
                    ),
                );
            }
            out.push((g.member.clone(), g.owner));
        }
        out
    }

    /// Whether the service account `email` is one of the state's projects'. A Compute Engine
    /// default account is: the state does not give a project's number.
    fn own(&self, email: &str) -> bool {
        let domain = email.rsplit('@').next().unwrap_or_default();
        self.projects
            .iter()
            .any(|p| domain == format!("{p}.iam.gserviceaccount.com"))
            || email.ends_with("-compute@developer.gserviceaccount.com")
    }
}

/// The grants of one resource, one per member. A project grant names its projects as the
/// permission sets read it (Decision 15); the sets write its note.
fn grants_of<'a>(ids: &Ids<'_>, r: &'a Resource) -> Vec<Grant<'a>> {
    let a = &r.attrs;
    let project = a.text("project");
    let scope = match r.tf_type.as_str() {
        "google_project_iam_member" | "google_project_iam_binding" => {
            project.map(|p| Scope::Projects(iam_gcp::projects_named(ids, p).0))
        }
        t if t.starts_with("google_service_account_") => a
            .text("service_account_id")
            .map(|v| Scope::Account(v.rsplit('/').next().unwrap_or(v).to_string())),
        t if t.starts_with("google_pubsub_topic_") => a
            .text("topic")
            .map(|v| Scope::Topic(full_name(v, project, "topics"))),
        _ => a
            .text("subscription")
            .map(|v| Scope::Subscription(full_name(v, project, "subscriptions"))),
    };
    let Some(scope) = scope else {
        return Vec::new();
    };
    let grant = |role: &str, member: &str, condition: Option<String>| Grant {
        scope: scope.clone(),
        role: role.to_string(),
        member: member.to_string(),
        condition,
        owner: &r.address,
    };
    if r.tf_type.ends_with("_iam_policy") {
        return policy_bindings(a.text("policy_data"))
            .into_iter()
            .flat_map(|(role, members, condition)| {
                members
                    .into_iter()
                    .map(|m| grant(&role, &m, condition.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
    }
    let condition = first(a, "condition")
        .filter(|c| !c.is_empty())
        .map(|c| c.text("title").unwrap_or_default().to_string());
    let role = a.text("role").unwrap_or_default();
    let members = match a.text("member") {
        Some(m) if r.tf_type.ends_with("_member") => vec![m],
        _ => a.texts("members"),
    };
    members
        .into_iter()
        .map(|m| grant(role, m, condition.clone()))
        .collect()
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

/// The parts that run as each service account: an instance as its `service_account`, a service
/// as its template's, a function as its `service_config`'s.
fn runs_as<'a>(
    ids: &'a Ids<'a>,
    runs: &[&'a Resource],
    functions: &[&'a Resource],
) -> HashMap<&'a str, Vec<&'a Address>> {
    let mut out: HashMap<&'a str, Vec<&'a Address>> = HashMap::new();
    for i in ids.of_type("google_compute_instance") {
        for sa in i.attrs.blocks("service_account") {
            if let Some(email) = sa.text("email") {
                out.entry(email).or_default().push(&i.address);
            }
        }
    }
    let of_runs = runs.iter().map(|s| {
        (
            first(&s.attrs, "template").and_then(|t| t.text("service_account")),
            s,
        )
    });
    let of_functions = functions.iter().map(|f| {
        let config = first(&f.attrs, "service_config");
        (config.and_then(|c| c.text("service_account_email")), f)
    });
    for (email, r) in of_runs.chain(of_functions) {
        if let Some(email) = email {
            out.entry(email).or_default().push(&r.address);
        }
    }
    out
}

/// One topic as the grants and the subscriptions read it.
struct Topic<'a> {
    resource: &'a Resource,
    /// Its full name.
    key: String,
    senders: Senders<'a>,
    /// Those of its senders that the state does not prove.
    assumed: takers::Assumed<'a>,
    /// What its subscriptions and the triggers deliver to, in the order found.
    readers: Vec<&'a Address>,
}

/// A service account of the state's projects that may publish and that no part runs as: the
/// resource the note names, and the topics.
struct Unrun<'a> {
    member: String,
    owner: String,
    /// Some part may run as it.
    may: bool,
    topics: Vec<&'a Address>,
}

/// Everything S3c reads, and the notes it writes.
struct Reading<'a> {
    ids: &'a Ids<'a>,
    iam: Iam<'a>,
    topics: Vec<Topic<'a>>,
    runs: &'a [&'a Resource],
    functions: &'a [&'a Resource],
    unrun: Vec<Unrun<'a>>,
    notes: Notes,
}

/// Declares the topics, the roles of their readers, the services, the functions and the
/// principals outside the state, and writes their notes.
pub(super) fn run<'a>(p: &mut Pass<'a>) -> Result<(), BuildError> {
    let ids: &'a Ids<'a> = p.ids;
    let (runs, functions) = (
        ids.of_type("google_cloud_run_v2_service"),
        ids.of_type("google_cloudfunctions2_function"),
    );
    let subscriptions = ids.of_type("google_pubsub_subscription");
    let topics = topics_of(ids)?;
    if topics.is_empty() && subscriptions.is_empty() && runs.is_empty() && functions.is_empty() {
        return Ok(());
    }
    let mut s = Reading {
        ids,
        iam: Iam::new(ids, runs, functions),
        topics,
        runs,
        functions,
        unrun: Vec::new(),
        notes: Notes::default(),
    };
    for sub in subscriptions {
        s.read_subscription(sub);
    }
    s.read_triggers();
    let logins = takers::logins(p);
    for i in 0..s.topics.len() {
        s.read_senders(p, &logins, i);
    }
    for sub in subscriptions {
        s.note_pullers(p, sub);
    }
    let fulfils = messaging::readers_fulfils(
        s.topics
            .iter()
            .map(|t| (&t.resource.address, &t.readers[..])),
    );
    declare_topics(p, &s.topics, &fulfils);
    s.declare_services(p, &fulfils)?;
    add_readers_to_parts(p, &fulfils);
    s.declare_principals(p);
    s.note_unrun();
    let assumed = s.topics.iter().map(|t| (&t.resource.address, &t.assumed));
    let assumed: Vec<_> = assumed.collect();
    takers::settle(p, &assumed, &mut s.notes);
    p.channel_notes(s.notes.sorted(ids));
    Ok(())
}

/// The topics of the state, with no sender and no reader yet.
fn topics_of<'a>(ids: &'a Ids<'a>) -> Result<Vec<Topic<'a>>, BuildError> {
    ids.of_type("google_pubsub_topic")
        .iter()
        .map(|r| {
            Ok(Topic {
                resource: r,
                key: full_name(require(r, "name")?, r.attrs.text("project"), "topics"),
                senders: Senders::default(),
                assumed: takers::Assumed::default(),
                readers: Vec::new(),
            })
        })
        .collect()
}

impl<'a> Reading<'a> {
    /// The topic of a full name. The last of two with the same name.
    fn topic(&self, key: &str) -> Option<usize> {
        self.topics.iter().rposition(|t| t.key == key)
    }

    /// The service or function at `url`: the URL of one, or a path under it.
    fn service_at(&self, url: &str) -> Option<&'a Address> {
        let at = |u: &str| url == u || url.strip_prefix(u).is_some_and(|r| r.starts_with('/'));
        let run = self.runs.iter().find(|s| {
            let a = &s.attrs;
            a.text("uri").into_iter().chain(a.texts("urls")).any(at)
        });
        let function = || {
            self.functions.iter().find(|f| {
                let config = first(&f.attrs, "service_config").and_then(|c| c.text("uri"));
                f.attrs.text("url").into_iter().chain(config).any(at)
            })
        };
        run.or_else(function).map(|r| &r.address)
    }

    /// What one subscription delivers its topic to: the service or function it pushes to, the
    /// parts that may pull it, and its dead-letter topic.
    fn read_subscription(&mut self, sub: &'a Resource) {
        let (a, project) = (&sub.attrs, sub.attrs.text("project"));
        let topic_name = a.text("topic").unwrap_or_default();
        let Some(topic) = self.topic(&full_name(topic_name, project, "topics")) else {
            let rest = format!("the topic {topic_name} is not in the state");
            self.notes.other(&sub.address, rest);
            return;
        };
        let mut got = self.delivery(sub);
        let dead = first(a, "dead_letter_policy").and_then(|d| d.text("dead_letter_topic"));
        if let Some(dead) = dead {
            match self.topic(&full_name(dead, project, "topics")) {
                Some(d) => got.push(&self.topics[d].resource.address),
                None => self.notes.other(
                    &sub.address,
                    format!("forwards to the dead-letter topic {dead}, outside the state"),
                ),
            }
        }
        let readers = &mut self.topics[topic].readers;
        for reader in got {
            if !readers.contains(&reader) {
                readers.push(reader);
            }
        }
    }

    /// Where a subscription delivers, but for its dead letters.
    fn delivery(&mut self, sub: &'a Resource) -> Vec<&'a Address> {
        let a = &sub.attrs;
        let push = first(a, "push_config").and_then(|c| c.text("push_endpoint"));
        if let Some(push) = push {
            let found = self.service_at(push);
            if found.is_none() {
                let rest = format!("pushes to {push}, outside the state");
                self.notes.other(&sub.address, rest);
            }
            return found.into_iter().collect();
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
        let a = &sub.attrs;
        let key = full_name(
            a.text("name").unwrap_or_default(),
            a.text("project"),
            "subscriptions",
        );
        let scope = Scope::Subscription(key);
        let mut found: BTreeSet<&'a Address> = BTreeSet::new();
        for (member, _) in self
            .iam
            .holders(Permission::Consume, |s| *s == scope, &mut self.notes)
        {
            let parts = member
                .strip_prefix("serviceAccount:")
                .and_then(|email| self.iam.runs_as.get(email));
            found.extend(parts.into_iter().flatten());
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

    /// The functions whose event trigger names a topic read it.
    fn read_triggers(&mut self) {
        for f in self.functions {
            let project = f.attrs.text("project");
            for trigger in f.attrs.blocks("event_trigger") {
                let Some(name) = trigger.text("pubsub_topic") else {
                    continue;
                };
                match self.topic(&full_name(name, project, "topics")) {
                    Some(t) => {
                        if !self.topics[t].readers.contains(&&f.address) {
                            self.topics[t].readers.push(&f.address);
                        }
                    }
                    None => self.notes.other(
                        &f.address,
                        format!("triggered by {name}, outside the state"),
                    ),
                }
            }
        }
    }

    /// Who may publish to the topic `i`: the members of the grants on it and on its project.
    fn read_senders(&mut self, p: &Pass<'a>, logins: &[(Login, Taker<'a>)], i: usize) {
        let key = self.topics[i].key.clone();
        let (topic, project) = (Scope::Topic(key.clone()), project_of(&key).to_string());
        let holders = self.iam.holders(
            Permission::Publish,
            |s| *s == topic || matches!(s, Scope::Projects(ps) if ps.contains(&project)),
            &mut self.notes,
        );
        let mut senders = Senders::default();
        let mut assumed = takers::Assumed::default();
        for (member, owner) in holders {
            let takers = self.takers(p, logins, &member);
            takers::add(&takers, &mut senders.parts, &mut assumed);
            senders.all |= self.read_member(&member, i, owner, &takers, &mut senders);
        }
        let t = &mut self.topics[i];
        t.senders = senders;
        t.assumed = assumed;
        if t.readers.is_empty() {
            self.notes.other(
                &t.resource.address,
                "no subscription in the state delivers the topic",
            );
        }
    }

    /// The compute of P51 that runs, or may run, as a member, and what has a login of it.
    fn takers(
        &mut self,
        p: &Pass<'a>,
        logins: &[(Login, Taker<'a>)],
        member: &str,
    ) -> Vec<Taker<'a>> {
        let mut out = Vec::new();
        let mut pods: Vec<String> = Vec::new();
        let (mut email, mut account) = ("", None);
        if pool_of(member).is_some() {
            pods.push(member.to_string());
        } else if let Member::ServiceAccount(who) = iam_gcp::member(member) {
            (email, account) = (who, self.iam.accounts.get(who).copied());
            // "Workload Identity Federation for GKE" has a pod act as an account by a grant on that.
            let in_pools = p.compute_gcp.list.iter().any(|c| c.has_pool());
            let domain = who.rsplit('@').next().unwrap_or_default();
            let home = domain.strip_suffix(".iam.gserviceaccount.com");
            let on = |s: &Scope| match s {
                Scope::Account(a) => a == who,
                Scope::Projects(ps) => home.is_some_and(|h| ps.iter().any(|p| p == h)),
                _ => false,
            };
            if in_pools {
                let quiet = &mut Notes::default();
                let acting = self.iam.holders(Permission::Impersonate, on, quiet);
                pods.extend(
                    acting
                        .into_iter()
                        .map(|(m, _)| m)
                        .filter(|m| pool_of(m).is_some()),
                );
            }
        } else {
            return out;
        }
        out.extend(takers::of_account(p, email, account, &pods));
        let mine = logins.iter().filter(|(l, _)| match l {
            Login::User(a) => account == Some(a),
            Login::Member(m) => m == member,
            _ => false,
        });
        out.extend(mine.map(|(_, t)| t.clone()));
        out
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
        let name = a.text("name").unwrap_or_default();
        let key = full_name(name, a.text("project"), "subscriptions");
        let (scope, project) = (
            Scope::Subscription(key.clone()),
            project_of(&key).to_string(),
        );
        let holders = self.iam.holders(
            Permission::Consume,
            |s| *s == scope || matches!(s, Scope::Projects(ps) if ps.contains(&project)),
            &mut Notes::default(),
        );
        let mut by: BTreeSet<&'a Address> = BTreeSet::new();
        for (member, _) in holders {
            by.extend(self.takers(p, &[], &member).iter().map(|t| t.part));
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

    /// Adds what `member` means to `senders`: the parts that run as it, or a part outside the
    /// state an attacker may take over. `takers`: what else acts, or may act, as it. Returns whether it
    /// means anyone.
    fn read_member(
        &mut self,
        member: &str,
        topic: usize,
        owner: &Address,
        takers: &[Taker<'a>],
        senders: &mut Senders<'a>,
    ) -> bool {
        // The permission sets' reading of the member (Decision 15).
        match iam_gcp::member(member) {
            Member::Anyone => return true,
            Member::ServiceAccount(who) => {
                if let Some(parts) = self.iam.runs_as.get(who) {
                    senders.parts.extend(parts);
                } else if takers.iter().any(|t| t.sure) && pool_of(member).is_none() {
                    // What runs as it is of the state.
                } else if self.iam.own(who) {
                    self.unrun_publishes(member, who, !takers.is_empty(), topic);
                } else {
                    senders
                        .outside
                        .insert(Identity::Principal(member.to_string()));
                }
            }
            // The platform: what it delivers is read on the readers' side.
            Member::Managed => {}
            Member::Outside => {
                senders
                    .outside
                    .insert(Identity::Principal(member.to_string()));
            }
            Member::Unread => self.notes.other(
                owner,
                format!("the member {member} is not read for who may publish"),
            ),
        }
        false
    }

    /// Records that `member`, an account of the state's projects no part runs as, may publish to
    /// the topic `topic`.
    fn unrun_publishes(&mut self, member: &str, email: &str, may: bool, topic: usize) {
        let address = &self.topics[topic].resource.address;
        if let Some(u) = self.unrun.iter_mut().find(|u| u.member == member) {
            u.topics.push(address);
            return;
        }
        let owner = self
            .iam
            .accounts
            .get(email)
            .map_or_else(|| member.to_string(), |a| a.to_string());
        self.unrun.push(Unrun {
            member: member.to_string(),
            owner,
            may,
            topics: vec![address],
        });
    }

    /// The services, then the functions: in their region, fulfilling the readers roles of the
    /// topics that deliver to them. A note for one the Internet may call.
    fn declare_services(
        &mut self,
        p: &mut Pass<'_>,
        fulfils: &HashMap<&Address, Vec<Fulfil>>,
    ) -> Result<(), BuildError> {
        let runs = self.runs.iter().map(|r| (r, Preset::CloudRun));
        let functions = self.functions.iter().map(|f| (f, Preset::CloudFunctions));
        for (r, preset) in runs.chain(functions) {
            let region = p.region_named(require(r, "location")?);
            let mut fields = vec![Field::In(vec![region])];
            if let Some(roles) = fulfils.get(&r.address) {
                fields.push(Field::Fulfils(roles.clone()));
            }
            p.declare_channel(r, Ty::Preset(preset), fields);
            let ingress = match preset {
                Preset::CloudRun => r.attrs.text("ingress"),
                _ => first(&r.attrs, "service_config").and_then(|c| c.text("ingress_settings")),
            };
            if let Some(ingress @ ("INGRESS_TRAFFIC_ALL" | "ALLOW_ALL")) = ingress {
                self.notes.other(
                    &r.address,
                    format!(
                        "ingress {ingress} lets the Internet call the service; that path is not modeled"
                    ),
                );
            }
        }
        Ok(())
    }

    /// The principals outside the state that may publish: their names are taken in the order of
    /// the members, and they are declared in the order of the names.
    fn declare_principals(&mut self, p: &mut Pass<'_>) {
        let members: BTreeSet<&Identity> = self
            .topics
            .iter()
            .flat_map(|t| t.senders.outside())
            .collect();
        let mut named: Vec<(_, &Identity, &String)> = members
            .into_iter()
            .map(|m| {
                let Identity::Principal(member) = m else {
                    unreachable!("the senders outside a Google Cloud state are principals")
                };
                (p.claim(principal_base(member), member), m, member)
            })
            .collect();
        named.sort();
        for (name, identity, member) in named {
            let mut reached: Vec<&str> = self
                .topics
                .iter()
                .filter(|t| t.senders.outside().any(|m| m == identity))
                .map(|t| t.resource.address.as_str())
                .collect();
            reached.sort_unstable();
            reached.dedup();
            self.notes.other(
                name.as_str(),
                format!(
                    "{member} may publish to {}; read as a part an attacker may take over",
                    reached.join(", ")
                ),
            );
            messaging::declare_external(p, identity.clone(), name, member.clone());
        }
    }

    /// The accounts of the state's projects that may publish and that no part runs as: someone
    /// outside the state uses them.
    fn note_unrun(&mut self) {
        for u in &self.unrun {
            let mut topics: Vec<&str> = u.topics.iter().map(|a| a.as_str()).collect();
            topics.sort_unstable();
            topics.dedup();
            self.notes.other(
                &u.owner,
                format!(
                    "may publish to {}; no part of the state {} as {}",
                    topics.join(", "),
                    match u.may {
                        true => "is proved to run",
                        false => "runs",
                    },
                    u.member
                ),
            );
        }
    }
}

/// The topics, then the role of the readers of each topic that has some.
fn declare_topics(
    p: &mut Pass<'_>,
    topics: &[Topic<'_>],
    fulfils: &HashMap<&Address, Vec<Fulfil>>,
) {
    let mut named = Vec::new();
    for t in topics {
        let mut fields = vec![
            Field::Type("topic"),
            Field::Scope("global"),
            t.senders.field(),
            messaging::delivers_to(&t.resource.address, &t.readers),
        ];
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
    /// Every permission S3c asks a role for is one the role data is projected on: a permission
    /// outside it would read as held by no predefined role (docs/managed-templates.md, Decision 6).
    #[test]
    fn every_permission_s3c_reads_is_in_the_projection() {
        let read = super::super::iam_gcp::read_permissions();
        for p in [
            super::Permission::Publish,
            super::Permission::Consume,
            super::Permission::Impersonate,
        ] {
            assert!(read.contains(&p.name()), "{}", p.name());
        }
    }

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
