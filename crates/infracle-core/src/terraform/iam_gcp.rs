//! The permission sets of Google Cloud (docs/iam-import.md): a service account of the state is a
//! set whose statements are the grants that name it; a member outside the state (a person, a
//! group, another project's account, an account with no resource) is an identity. A grant's role
//! gives the deeds of the permissions it holds ([`gcp_roles`](super::gcp_roles)), on the
//! declarations under the resource it is on.

use super::build::{camel, Ids, Pass};
use super::gcp_roles;
use super::iam_sets::{identity_base, Draft, Item, Outside};
use super::messaging::Notes;
use super::pubsub::{first, full_name, google_managed, policy_bindings};
use super::skeleton::{Deed, Grantee, Identity};
use super::state::{Address, Resource};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The kinds of declaration a GCP row applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Account,
    Topic,
    Run,
    Function,
    Instance,
    Sql,
    /// Every service account of the project the grant is on.
    ProjectAccounts,
    /// Every instance of the project the grant is on.
    ProjectInstances,
}

/// `(permission, deed, kind, indirect)`: the GCP rows of the action table. An indirect row is
/// an action the seven do not name, written as the deed with its effect, with a note (Decision
/// D-indirect). `resourcemanager.projects.setIamPolicy` is an inference: it was not verified on a
/// page that it lets the caller grant itself any role on the project's accounts.
const ROWS: [(&str, Deed, Kind, bool); 26] = [
    (
        "iam.serviceAccounts.actAs",
        Deed::Pass,
        Kind::Account,
        false,
    ),
    (
        "iam.serviceAccounts.getAccessToken",
        Deed::Assume,
        Kind::Account,
        false,
    ),
    (
        "iam.serviceAccounts.getOpenIdToken",
        Deed::Assume,
        Kind::Account,
        false,
    ),
    (
        "iam.serviceAccounts.implicitDelegation",
        Deed::Assume,
        Kind::Account,
        false,
    ),
    (
        "iam.serviceAccounts.signBlob",
        Deed::Assume,
        Kind::Account,
        false,
    ),
    (
        "iam.serviceAccounts.signJwt",
        Deed::Assume,
        Kind::Account,
        false,
    ),
    (
        "iam.serviceAccountKeys.create",
        Deed::Assume,
        Kind::Account,
        false,
    ),
    (
        "iam.serviceAccounts.setIamPolicy",
        Deed::Assume,
        Kind::Account,
        true,
    ),
    (
        "resourcemanager.projects.setIamPolicy",
        Deed::Grant,
        Kind::ProjectAccounts,
        false,
    ),
    ("pubsub.topics.publish", Deed::Write, Kind::Topic, false),
    (
        "pubsub.subscriptions.consume",
        Deed::Read,
        Kind::Topic,
        false,
    ),
    ("pubsub.topics.delete", Deed::Delete, Kind::Topic, false),
    ("run.services.update", Deed::Write, Kind::Run, false),
    ("run.services.delete", Deed::Delete, Kind::Run, false),
    (
        "cloudfunctions.functions.update",
        Deed::Write,
        Kind::Function,
        false,
    ),
    (
        "cloudfunctions.functions.sourceCodeSet",
        Deed::Write,
        Kind::Function,
        false,
    ),
    (
        "cloudfunctions.functions.delete",
        Deed::Delete,
        Kind::Function,
        false,
    ),
    (
        "compute.instances.setMetadata",
        Deed::Write,
        Kind::Instance,
        false,
    ),
    (
        "compute.instances.setServiceAccount",
        Deed::Write,
        Kind::Instance,
        false,
    ),
    (
        "compute.projects.setCommonInstanceMetadata",
        Deed::Write,
        Kind::ProjectInstances,
        false,
    ),
    (
        "compute.instances.delete",
        Deed::Delete,
        Kind::Instance,
        false,
    ),
    ("cloudsql.instances.export", Deed::Read, Kind::Sql, false),
    ("cloudsql.instances.import", Deed::Write, Kind::Sql, false),
    ("cloudsql.users.create", Deed::Read, Kind::Sql, false),
    ("cloudsql.users.update", Deed::Write, Kind::Sql, false),
    ("cloudsql.instances.delete", Deed::Delete, Kind::Sql, false),
];

/// A new database password reads and writes the instance: `cloudsql.users.create` and `.update`
/// each give both.
fn rows() -> impl Iterator<Item = (&'static str, Deed, Kind, bool)> {
    ROWS.iter().copied().chain([
        ("cloudsql.users.create", Deed::Write, Kind::Sql, false),
        ("cloudsql.users.update", Deed::Read, Kind::Sql, false),
    ])
}

/// The grant resource types the sets are read from.
const GRANTS: [&str; 21] = [
    "google_project_iam_member",
    "google_project_iam_binding",
    "google_project_iam_policy",
    "google_service_account_iam_member",
    "google_service_account_iam_binding",
    "google_service_account_iam_policy",
    "google_pubsub_topic_iam_member",
    "google_pubsub_topic_iam_binding",
    "google_pubsub_topic_iam_policy",
    "google_pubsub_subscription_iam_member",
    "google_pubsub_subscription_iam_binding",
    "google_pubsub_subscription_iam_policy",
    "google_cloud_run_v2_service_iam_member",
    "google_cloud_run_v2_service_iam_binding",
    "google_cloud_run_v2_service_iam_policy",
    "google_cloudfunctions2_function_iam_member",
    "google_cloudfunctions2_function_iam_binding",
    "google_cloudfunctions2_function_iam_policy",
    "google_compute_instance_iam_member",
    "google_compute_instance_iam_binding",
    "google_compute_instance_iam_policy",
];

pub(super) fn has_iam(ids: &Ids<'_>) -> bool {
    !ids.of_type("google_service_account").is_empty() || !ids.of_types(&GRANTS).is_empty()
}

/// Where a grant applies.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Scope<'a> {
    /// The projects, by id: one, or for a project named by a number no `google_project` of the
    /// state has, every project whose number is not known (P46).
    Projects(Vec<String>),
    /// A service account, a topic, a service, a function or an instance of the state.
    Resource(&'a Address),
    /// A subscription, which folds into its topic: only consuming applies.
    Subscription(&'a Address),
}

struct Grant<'a> {
    scope: Scope<'a>,
    role: String,
    member: String,
    condition: Option<String>,
    owner: &'a Address,
}

pub(super) struct Reading<'p, 'a> {
    p: &'p Pass<'a>,
    ids: &'a Ids<'a>,
    notes: &'p mut Notes,
    outside: &'p mut Outside,
    accounts: Vec<&'a Resource>,
    by_email: HashMap<&'a str, &'a Resource>,
    custom: HashMap<&'a str, &'a Resource>,
    /// The declarations a row may name, with their kind and project.
    declared: Vec<(&'a Address, Kind, Option<&'a str>)>,
}

impl<'p, 'a> Reading<'p, 'a> {
    pub(super) fn new(p: &'p Pass<'a>, notes: &'p mut Notes, outside: &'p mut Outside) -> Self {
        let ids: &'a Ids<'a> = p.ids;
        let accounts: Vec<&'a Resource> = ids.of_type("google_service_account").to_vec();
        let kinds = [
            ("google_service_account", Kind::Account),
            ("google_pubsub_topic", Kind::Topic),
            ("google_cloud_run_v2_service", Kind::Run),
            ("google_cloudfunctions2_function", Kind::Function),
            ("google_compute_instance", Kind::Instance),
            ("google_sql_database_instance", Kind::Sql),
        ];
        let types: Vec<&str> = kinds.iter().map(|(t, _)| *t).collect();
        let declared = ids
            .of_types(&types)
            .into_iter()
            .filter(|r| r.tf_type == "google_service_account" || p.is_declared(&r.address))
            .map(|r| {
                let kind = kinds.iter().find(|(t, _)| *t == r.tf_type).unwrap().1;
                (&r.address, kind, project_of_resource(r))
            })
            .collect();
        Reading {
            p,
            ids,
            notes,
            outside,
            by_email: accounts
                .iter()
                .filter_map(|r| Some((r.attrs.text("email")?, *r)))
                .collect(),
            accounts,
            custom: ids
                .of_type("google_project_iam_custom_role")
                .iter()
                .filter_map(|r| Some((r.id()?, *r)))
                .collect(),
            declared,
        }
    }

    /// The sets of the service accounts, in state order; the identities go to `outside`.
    pub(super) fn sets(&mut self) -> Vec<Draft> {
        let mut drafts: Vec<Draft> = self
            .accounts
            .iter()
            .map(|r| Draft {
                identity: Identity::Resource(r.address.clone()),
                base: super::build::base_name(r),
                label: r.address.to_string(),
                allow: Vec::new(),
                deny: Vec::new(),
                trusts: None,
            })
            .collect();
        let grants: Vec<Grant<'a>> = self
            .ids
            .of_types(&GRANTS)
            .into_iter()
            .flat_map(|r| self.grants_of(r))
            .collect();
        // The roles that hold no permission of the table, by the set they are granted to: the
        // set's address, or an identity's label (P46, the GCP twin of O3).
        let mut silent: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for g in grants {
            let (items, none) = self.items(&g);
            if let Some(title) = &g.condition {
                self.notes.add(
                    g.owner,
                    format!(
                        "the condition {title} is not read; read as granting {} to {}",
                        g.role, g.member
                    ),
                );
            }
            match self.holder(&g.member, g.owner) {
                Some(Identity::Resource(a)) => {
                    if none {
                        silent
                            .entry(a.to_string())
                            .or_default()
                            .insert(g.role.clone());
                    }
                    if let Some(d) = drafts
                        .iter_mut()
                        .find(|d| d.identity == Identity::Resource(a.clone()))
                    {
                        d.allow.extend(items);
                    }
                }
                Some(Identity::Credential(label)) => {
                    if none {
                        silent
                            .entry(label.clone())
                            .or_default()
                            .insert(g.role.clone());
                    }
                    let base = member_base(&label);
                    self.outside.get(&label, || base).allow.extend(items);
                }
                _ => {}
            }
        }
        for (owner, roles) in silent {
            let roles: Vec<String> = roles.into_iter().collect();
            self.notes.add(
                owner,
                format!(
                    "{} {} no permission of the action table; read as giving nothing",
                    roles.join(", "),
                    if roles.len() == 1 { "holds" } else { "hold" }
                ),
            );
        }
        drafts
    }

    /// The set a member stands for: a service account of the state, or an identity. None for
    /// the platform's own accounts and for a member that is not read.
    fn holder(&mut self, member: &str, owner: &Address) -> Option<Identity> {
        if matches!(member, "allUsers" | "allAuthenticatedUsers") {
            return Some(Identity::Credential(member.to_string()));
        }
        let (kind, who) = member.split_once(':')?;
        match kind {
            "serviceAccount" => {
                if let Some(r) = self.by_email.get(who) {
                    Some(Identity::Resource(r.address.clone()))
                } else if google_managed(who) {
                    None
                } else {
                    Some(Identity::Credential(member.to_string()))
                }
            }
            "user" | "group" | "domain" => Some(Identity::Credential(member.to_string())),
            // Workload and workforce identity federation (P46, O9): one identity per member as
            // written, a subject or a set of them, as an AWS trust's provider is one.
            "principal" | "principalSet" => Some(Identity::Credential(member.to_string())),
            _ => {
                self.notes
                    .add(owner, format!("the member {member} is not read"));
                None
            }
        }
    }

    /// The permissions of the table a role holds. A custom role not in the state holds them all,
    /// with a note.
    fn permissions(&mut self, role: &str, owner: &Address) -> Vec<&'static str> {
        let all = rows().map(|(p, _, _, _)| p);
        if role.starts_with("roles/") {
            return all
                .filter(|p| gcp_roles::holders(p).contains(&role))
                .collect();
        }
        if let Some(custom) = self.custom.get(role) {
            let held = custom.attrs.texts("permissions");
            return all.filter(|p| held.contains(p)).collect();
        }
        self.notes.add(
            owner,
            format!(
                "the content of {role} is not in the state; read as holding every permission of \
                 the action table"
            ),
        );
        all.collect()
    }

    /// What one grant lets its member do, and whether its role holds no permission of the table.
    fn items(&mut self, g: &Grant<'a>) -> (Vec<Item>, bool) {
        let held = self.permissions(&g.role, g.owner);
        let mut items = Vec::new();
        for (permission, deed, kind, indirect) in rows() {
            if !held.contains(&permission) {
                continue;
            }
            for target in self.under(&g.scope, kind, permission) {
                if indirect {
                    self.notes.add(
                        g.owner,
                        format!("{permission} on {target} is read as {}", deed.word()),
                    );
                }
                items.push(Item {
                    deed,
                    target: Grantee::Decl(Identity::Resource(target.clone())),
                    conditions: Vec::new(),
                });
            }
        }
        (items, held.is_empty())
    }

    /// The declarations of `kind` under `scope`.
    fn under(&self, scope: &Scope<'a>, kind: Kind, permission: &str) -> Vec<&'a Address> {
        let of_kind = |k: Kind| self.declared.iter().filter(move |(_, dk, _)| *dk == k);
        match scope {
            Scope::Projects(ps) => {
                let k = match kind {
                    Kind::ProjectAccounts => Kind::Account,
                    Kind::ProjectInstances => Kind::Instance,
                    k => k,
                };
                of_kind(k)
                    .filter(|(_, _, project)| project.is_some_and(|p| ps.iter().any(|x| x == p)))
                    .map(|(a, _, _)| *a)
                    .collect()
            }
            Scope::Resource(a) => of_kind(kind)
                .filter(|(d, _, _)| d == a)
                .map(|(a, _, _)| *a)
                .collect(),
            Scope::Subscription(topic) if permission == "pubsub.subscriptions.consume" => {
                vec![*topic]
            }
            Scope::Subscription(_) => Vec::new(),
        }
    }

    /// The projects a project grant's `project` names (P46). A project id starts with a letter,
    /// so one of digits only is a project number: the `google_project` of the state with that
    /// `number`. With none, the grant may be on any project of the state whose number the state
    /// does not give (toward reachable), with a note.
    fn projects_named(&mut self, project: &str, owner: &Address) -> Vec<String> {
        let number = project.strip_prefix("projects/").unwrap_or(project);
        if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
            return vec![project.to_string()];
        }
        let known: Vec<(&str, Option<&str>)> = self
            .ids
            .of_type("google_project")
            .iter()
            .filter_map(|r| {
                let id = r.attrs.text("project_id")?;
                Some((id, r.attrs.text("number").filter(|n| !n.is_empty())))
            })
            .collect();
        if let Some((id, _)) = known.iter().find(|(_, n)| *n == Some(number)) {
            return vec![id.to_string()];
        }
        let numbered: BTreeSet<&str> = known
            .iter()
            .filter(|(_, n)| n.is_some())
            .map(|(id, _)| *id)
            .collect();
        let candidates: BTreeSet<String> = self
            .declared
            .iter()
            .filter_map(|(_, _, p)| *p)
            .filter(|p| !numbered.contains(p))
            .map(str::to_string)
            .collect();
        let reading = if candidates.is_empty() {
            "the grant reaches nothing".to_string()
        } else {
            format!(
                "read as on every project of the state whose number it does not give: {}",
                candidates.iter().cloned().collect::<Vec<_>>().join(", ")
            )
        };
        self.notes.add(
            owner,
            format!(
                "the project {number} is named by its number, and no google_project of the state \
                 has that number; {reading}"
            ),
        );
        candidates.into_iter().collect()
    }

    /// The grants of one resource, one per member.
    fn grants_of(&mut self, r: &'a Resource) -> Vec<Grant<'a>> {
        let a = &r.attrs;
        let project = a.text("project");
        let t = r.tf_type.as_str();
        let scope = if t.starts_with("google_project_iam_") {
            project.map(|p| Scope::Projects(self.projects_named(p, &r.address)))
        } else if t.starts_with("google_service_account_iam_") {
            let id = a.text("service_account_id").unwrap_or_default();
            let email = id.rsplit('/').next().unwrap_or(id);
            let found = self.by_email.get(email).copied().or_else(|| {
                self.accounts.iter().copied().find(|s| {
                    [s.attrs.text("name"), s.id(), s.attrs.text("unique_id")].contains(&Some(id))
                })
            });
            match found {
                Some(s) => Some(Scope::Resource(&s.address)),
                None => {
                    self.notes.add(
                        &r.address,
                        format!("the service account {id} is not in the state"),
                    );
                    None
                }
            }
        } else if t.starts_with("google_pubsub_topic_iam_") {
            let key = full_name(a.text("topic").unwrap_or_default(), project, "topics");
            self.topic(&key).map(Scope::Resource)
        } else if t.starts_with("google_pubsub_subscription_iam_") {
            let key = full_name(
                a.text("subscription").unwrap_or_default(),
                project,
                "subscriptions",
            );
            self.ids
                .of_type("google_pubsub_subscription")
                .iter()
                .find(|s| {
                    full_name(
                        s.attrs.text("name").unwrap_or_default(),
                        s.attrs.text("project"),
                        "subscriptions",
                    ) == key
                })
                .and_then(|s| {
                    let topic = full_name(
                        s.attrs.text("topic").unwrap_or_default(),
                        s.attrs.text("project"),
                        "topics",
                    );
                    self.topic(&topic)
                })
                .map(Scope::Subscription)
        } else {
            let (ty, attr) = match t {
                _ if t.starts_with("google_cloud_run_v2_service_iam_") => {
                    ("google_cloud_run_v2_service", "name")
                }
                _ if t.starts_with("google_cloudfunctions2_function_iam_") => {
                    ("google_cloudfunctions2_function", "cloud_function")
                }
                _ => ("google_compute_instance", "instance_name"),
            };
            let name = a.text(attr).unwrap_or_default();
            let short = name.rsplit('/').next().unwrap_or(name);
            self.ids
                .of_type(ty)
                .iter()
                .find(|x| x.attrs.text("name") == Some(short))
                .map(|x| Scope::Resource(&x.address))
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
        if t.ends_with("_iam_policy") {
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
            Some(m) if t.ends_with("_member") => vec![m],
            _ => a.texts("members"),
        };
        members
            .into_iter()
            .map(|m| grant(role, m, condition.clone()))
            .collect()
    }

    /// The declared topic of a full name.
    fn topic(&self, key: &str) -> Option<&'a Address> {
        self.ids
            .of_type("google_pubsub_topic")
            .iter()
            .filter(|t| self.p.is_declared(&t.address))
            .rfind(|t| {
                full_name(
                    t.attrs.text("name").unwrap_or_default(),
                    t.attrs.text("project"),
                    "topics",
                ) == key
            })
            .map(|t| &t.address)
    }

    /// The `runsAs` of the instances, the services and the functions: the service account each
    /// runs as, a set of the state or an identity.
    pub(super) fn runs_as(&mut self) -> Vec<(Address, Vec<Identity>)> {
        let mut out = Vec::new();
        let types = [
            "google_compute_instance",
            "google_cloud_run_v2_service",
            "google_cloudfunctions2_function",
        ];
        for r in self.ids.of_types(&types) {
            if !self.p.is_declared(&r.address) {
                continue;
            }
            let emails: Vec<&str> = match r.tf_type.as_str() {
                "google_compute_instance" => r
                    .attrs
                    .blocks("service_account")
                    .into_iter()
                    .filter_map(|b| b.text("email"))
                    .collect(),
                "google_cloud_run_v2_service" => first(&r.attrs, "template")
                    .and_then(|t| t.text("service_account"))
                    .into_iter()
                    .collect(),
                _ => first(&r.attrs, "service_config")
                    .and_then(|c| c.text("service_account_email"))
                    .into_iter()
                    .collect(),
            };
            let mut sets = Vec::new();
            for email in emails {
                let member = format!("serviceAccount:{email}");
                match self.holder(&member, &r.address) {
                    Some(Identity::Credential(label)) => {
                        let base = member_base(&label);
                        sets.push(self.outside.get(&label, || base).identity.clone());
                    }
                    Some(identity) => sets.push(identity),
                    None => {}
                }
            }
            out.push((r.address.clone(), sets));
        }
        out
    }
}

/// The project of a resource: its `project`, or, for a service account, the project its email
/// names.
fn project_of_resource(r: &Resource) -> Option<&str> {
    r.attrs.text("project").or_else(|| {
        r.attrs
            .text("email")?
            .rsplit_once('@')?
            .1
            .strip_suffix(".iam.gserviceaccount.com")
    })
}

/// The name base of a member: `Identity`, the words before the `@` and the first label after
/// it (`user:ops@example.com` is `IdentityOpsExample`); a member with no `@` by its words.
fn member_base(member: &str) -> String {
    if let Some(base) = federated_base(member) {
        return base;
    }
    let who = member.split_once(':').map_or(member, |(_, who)| who);
    let (local, domain) = who.split_once('@').unwrap_or((who, ""));
    identity_base(&format!(
        "{} {}",
        camel(local),
        domain.split('.').next().unwrap_or_default()
    ))
}

/// The name base of a federated member (P46): `IdentityWorkload` or `IdentityWorkforce`, the
/// pool, and the words of what the member names in it, its `subject/`, `group/` and
/// `attribute.` left out (`principalSet://…/workloadIdentityPools/github/attribute.repository/
/// acme/app` is `IdentityWorkloadGithubRepositoryAcmeApp`). A `principal://` or
/// `principalSet://` member of no pool is named by the words after `//`.
fn federated_base(member: &str) -> Option<String> {
    let path = member
        .strip_prefix("principal://")
        .or_else(|| member.strip_prefix("principalSet://"))?;
    let segments: Vec<&str> = path.split('/').collect();
    let pool = segments
        .iter()
        .position(|s| *s == "workloadIdentityPools" || *s == "workforcePools");
    let Some(at) = pool else {
        return Some(identity_base(path));
    };
    let kind = if segments[at] == "workforcePools" {
        "workforce"
    } else {
        "workload"
    };
    let rest: Vec<&str> = segments
        .iter()
        .skip(at + 2)
        .enumerate()
        .filter(|(i, s)| !(*i == 0 && matches!(**s, "subject" | "group")))
        .map(|(_, s)| s.strip_prefix("attribute.").unwrap_or(s))
        .collect();
    Some(identity_base(&format!(
        "{kind} {} {}",
        segments.get(at + 1).copied().unwrap_or_default(),
        rest.join(" ")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_federated_member_is_named_by_its_pool_and_what_it_names() {
        assert_eq!(
            member_base("principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/github/attribute.repository/acme/app"),
            "IdentityWorkloadGithubRepositoryAcmeApp"
        );
        assert_eq!(
            member_base("principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/ops@example.com"),
            "IdentityWorkforceCorpOpsExampleCom"
        );
        assert_eq!(
            member_base("principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/github/*"),
            "IdentityWorkloadGithub"
        );
        assert_eq!(
            member_base("principalSet://goog/public:all"),
            "IdentityGoogPublicAll"
        );
    }

    #[test]
    fn a_member_is_named_by_its_local_part_and_the_first_label_of_its_domain() {
        assert_eq!(member_base("user:ops@example.com"), "IdentityOpsExample");
        assert_eq!(
            member_base("serviceAccount:123456789012-compute@developer.gserviceaccount.com"),
            "Identity123456789012ComputeDeveloper"
        );
        assert_eq!(member_base("allUsers"), "IdentityAllUsers");
    }
}
