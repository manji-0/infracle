//! The permission sets of Google Cloud (docs/iam-import.md): a service account of the state is a
//! set whose statements are the grants that name it; a member outside the state (a person, a
//! group, another project's account, an account with no resource) is an identity. A grant's role
//! gives the deeds of the permissions it holds ([`gcp_roles`](super::gcp_roles)), on the
//! declarations under the resource it is on. Projects, folders and organizations are `Account`
//! declarations, nested by `partOf` (docs/grant-scope.md, Scope).

use super::build::{camel, Ids, Pass};
use super::gcp_roles;
use super::iam_sets::{identity_base, Draft, Item, Outside};
use super::messaging::Notes;
use super::pubsub::{first, full_name, google_managed, policy_bindings};
use super::skeleton::{Deed, Grantee, Identity};
use super::state::{Address, Resource};
use std::collections::{BTreeMap, BTreeSet, HashMap};

mod deny;

/// The kinds of declaration a GCP row applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Account,
    Topic,
    Run,
    Function,
    Instance,
    Sql,
    /// Every instance of the project the grant is on.
    ProjectInstances,
    /// The project, folder or organization the grant is on, as an `Account`: what its allow
    /// policy covers (docs/grant-scope.md, Grant on a set and on an account).
    Policy,
    /// The folders the grant is on or under.
    FolderPolicy,
    /// The organization the grant is on.
    OrganizationPolicy,
}

impl Kind {
    /// A `write` of this kind takes the compute over, which needs `actAs` on every account it
    /// runs as (Decision 9).
    fn needs_act_as(self) -> bool {
        matches!(
            self,
            Kind::Run | Kind::Function | Kind::Instance | Kind::ProjectInstances
        )
    }
}

/// `(permission, deed, kind, indirect)`: the GCP rows of the action table. An indirect row is
/// an action the seven do not name, written as the deed with its effect, with a note (Decision
/// D-indirect). A `setIamPolicy` on a project, folder or organization is `grant` of that
/// `Account` (docs/grant-scope.md, O1, O2). `iam.serviceAccounts.getOpenIdToken` gives nothing
/// (Decision 10): an ID token is "not directly accepted by most Google APIs".
const ROWS: [(&str, Deed, Kind, bool); 27] = [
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
        Kind::Policy,
        false,
    ),
    (
        "resourcemanager.folders.setIamPolicy",
        Deed::Grant,
        Kind::FolderPolicy,
        false,
    ),
    (
        "resourcemanager.organizations.setIamPolicy",
        Deed::Grant,
        Kind::OrganizationPolicy,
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

/// The permission that lets a member create a service account in a project (docs/grant-scope.md,
/// Created principals).
const CREATE: &str = "iam.serviceAccounts.create";

/// A new database password reads and writes the instance: `cloudsql.users.create` and `.update`
/// each give both.
fn rows() -> impl Iterator<Item = (&'static str, Deed, Kind, bool)> {
    ROWS.iter().copied().chain([
        ("cloudsql.users.create", Deed::Write, Kind::Sql, false),
        ("cloudsql.users.update", Deed::Read, Kind::Sql, false),
    ])
}

/// The grant resource types the sets are read from.
const GRANTS: [&str; 27] = [
    "google_project_iam_member",
    "google_project_iam_binding",
    "google_project_iam_policy",
    "google_folder_iam_member",
    "google_folder_iam_binding",
    "google_folder_iam_policy",
    "google_organization_iam_member",
    "google_organization_iam_binding",
    "google_organization_iam_policy",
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

/// What a member names, read one way by the permission sets and by S3c (Decision 15).
pub(super) enum Member<'m> {
    /// `allUsers` or `allAuthenticatedUsers`: every attacker.
    Anyone,
    /// A service account, by email, that Google does not manage.
    ServiceAccount(&'m str),
    /// An account Google manages for its services: the platform itself.
    Managed,
    /// A person, a group, a domain, or a workload or workforce federation member (P46, O9).
    Outside,
    /// A member form that is not read.
    Unread,
}

/// What `member` names.
pub(super) fn member(member: &str) -> Member<'_> {
    if matches!(member, "allUsers" | "allAuthenticatedUsers") {
        return Member::Anyone;
    }
    if member.starts_with("principal://") || member.starts_with("principalSet://") {
        return Member::Outside;
    }
    let Some((kind, who)) = member.split_once(':') else {
        return Member::Unread;
    };
    match kind {
        "serviceAccount" if google_managed(who) => Member::Managed,
        "serviceAccount" => Member::ServiceAccount(who),
        "user" | "group" | "domain" => Member::Outside,
        _ => Member::Unread,
    }
}

/// The projects of the state, in the order found: the `project` of every resource, and the
/// project a service account's email names.
pub(super) fn state_projects<'a>(ids: &Ids<'a>) -> Vec<&'a str> {
    let mut out: Vec<&'a str> = Vec::new();
    for r in ids.resources() {
        let p = if r.tf_type == "google_project" {
            r.attrs.text("project_id")
        } else {
            project_of_resource(r)
        };
        if let Some(p) = p.filter(|p| !p.is_empty()) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// The projects a project grant's `project` names (P46), read one way by the permission sets and
/// by S3c (Decision 15). A project id starts with a letter, so one of digits only is a project
/// number: the `google_project` of the state with that `number`. With none, the grant may be on
/// any project of the state whose number the state does not give (toward reachable), and the
/// second value is the note that says so.
pub(super) fn projects_named(ids: &Ids<'_>, project: &str) -> (Vec<String>, Option<String>) {
    let number = project.strip_prefix("projects/").unwrap_or(project);
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return (vec![number.to_string()], None);
    }
    let known: Vec<(&str, Option<&str>)> = ids
        .of_type("google_project")
        .iter()
        .filter_map(|r| {
            let id = r.attrs.text("project_id")?;
            Some((id, r.attrs.text("number").filter(|n| !n.is_empty())))
        })
        .collect();
    if let Some((id, _)) = known.iter().find(|(_, n)| *n == Some(number)) {
        return (vec![id.to_string()], None);
    }
    let numbered: BTreeSet<&str> = known
        .iter()
        .filter(|(_, n)| n.is_some())
        .map(|(id, _)| *id)
        .collect();
    let candidates: BTreeSet<String> = state_projects(ids)
        .into_iter()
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
    let note = format!(
        "the project {number} is named by its number, and no google_project of the state has \
         that number; {reading}"
    );
    (candidates.into_iter().collect(), Some(note))
}

/// The id of a folder (`folders/123` or `123`) or an organization (`organizations/999`).
fn bare_id(value: &str) -> &str {
    value.rsplit('/').next().unwrap_or(value)
}

/// Where a grant applies.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Scope<'a> {
    /// The projects, by id: one, or for a project named by a number no `google_project` of the
    /// state has, every project whose number is not known (P46).
    Projects(Vec<String>),
    /// A folder, by id.
    Folder(String),
    /// An organization, by id.
    Organization(String),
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

/// What one grant lets its member do: the item, and for a takeover of compute, the component
/// whose runtime accounts the member must also act as (Decision 9) and the permission.
type Gave<'a> = (Item, Option<(&'a Address, &'static str)>);

/// For one (member, component) takeover dropped for want of `actAs`: the permissions that would
/// have taken it over, and the accounts the component runs as that the member cannot act as.
type Lacking = (BTreeSet<&'static str>, Vec<Identity>);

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
    /// The projects in which each member may create a service account (Decision 8).
    creates: BTreeMap<Identity, BTreeSet<String>>,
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
            creates: BTreeMap::new(),
        }
    }

    /// The `Account` of a project (Decision 4), labelled with its id.
    fn project(&mut self, id: &str) -> Identity {
        self.outside.accounts.get(
            &format!("gcp-project:{id}"),
            || format!("GcpProject{}", camel(id)),
            id,
        )
    }

    fn folder(&mut self, id: &str) -> Identity {
        self.outside.accounts.get(
            &format!("gcp-folder:{id}"),
            || format!("GcpFolder{}", camel(id)),
            &format!("folders/{id}"),
        )
    }

    fn organization(&mut self, id: &str) -> Identity {
        self.outside.accounts.get(
            &format!("gcp-organization:{id}"),
            || format!("GcpOrganization{}", camel(id)),
            &format!("organizations/{id}"),
        )
    }

    /// The account of a folder or an organization a `parent`, `folder_id` or `org_id` names.
    fn parent_named(&mut self, value: &str, folder: bool) -> Identity {
        let id = bare_id(value);
        if folder || value.starts_with("folders/") {
            self.folder(id)
        } else {
            self.organization(id)
        }
    }

    /// The projects of the state as accounts, and the ancestry `google_project` and
    /// `google_folder` give (O2).
    fn read_ancestry(&mut self) {
        for p in state_projects(self.ids) {
            self.project(p);
        }
        for f in self.ids.of_type("google_folder") {
            let Some(id) = f
                .attrs
                .text("folder_id")
                .or_else(|| f.attrs.text("name"))
                .map(bare_id)
            else {
                continue;
            };
            let child = self.folder(id);
            if let Some(parent) = f.attrs.text("parent") {
                let parent = self.parent_named(parent, false);
                self.outside.accounts.set_parent(&child, parent);
            }
        }
        for r in self.ids.of_type("google_project") {
            let Some(id) = r.attrs.text("project_id") else {
                continue;
            };
            let child = self.project(id);
            let parent = match (
                r.attrs.text("folder_id").filter(|v| !v.is_empty()),
                r.attrs.text("org_id").filter(|v| !v.is_empty()),
            ) {
                (Some(f), _) => Some(self.parent_named(f, true)),
                (None, Some(o)) => Some(self.organization(bare_id(o))),
                _ => None,
            };
            if let Some(parent) = parent {
                self.outside.accounts.set_parent(&child, parent);
            }
        }
    }

    /// A grant on a folder or an organization, when the state holds no `google_project` for a
    /// project: the import cannot see where that project lies, so the folder or organization is
    /// read as its ancestor (toward reachable), with a note (O2, the fallback).
    fn fallback_parents(&mut self, grants: &[Grant<'a>]) {
        let placed: BTreeSet<&str> = self
            .ids
            .of_type("google_project")
            .iter()
            .filter_map(|r| r.attrs.text("project_id"))
            .collect();
        let unplaced: Vec<&str> = state_projects(self.ids)
            .into_iter()
            .filter(|p| !placed.contains(p))
            .collect();
        for g in grants {
            let above = match &g.scope {
                Scope::Folder(id) => self.folder(id),
                Scope::Organization(id) => self.organization(id),
                _ => continue,
            };
            for p in &unplaced {
                let project = self.project(p);
                if self.outside.accounts.within(&project, &above) {
                    continue;
                }
                // The topmost account above the project: the folder or organization goes above it.
                let mut top = project.clone();
                while let Some(up) = self.outside.accounts.parent(&top) {
                    top = up.clone();
                }
                if self.outside.accounts.set_parent(&top, above.clone()) {
                    let what = |i: &Identity| match i {
                        Identity::Scope(k) => {
                            k.split_once(':').map_or(k.clone(), |(_, v)| v.into())
                        }
                        _ => String::new(),
                    };
                    self.notes.add(
                        g.owner,
                        format!(
                            "no google_project of the state gives where the project {p} lies; {} \
                             is read as above it",
                            match &g.scope {
                                Scope::Folder(id) => format!("folders/{id}"),
                                Scope::Organization(id) => format!("organizations/{id}"),
                                _ => what(&above),
                            }
                        ),
                    );
                }
            }
        }
    }

    /// The sets of the service accounts, in state order, then the sets the members may create;
    /// the identities go to `outside`.
    pub(super) fn sets(&mut self) -> Vec<Draft> {
        self.read_ancestry();
        let mut drafts: Vec<Draft> = Vec::new();
        for r in self.accounts.clone() {
            let mut d = Draft::new(
                Identity::Resource(r.address.clone()),
                super::build::base_name(r),
                r.address.to_string(),
                None,
            );
            d.account = project_of_resource(r).map(|p| self.project(p));
            drafts.push(d);
        }
        let grants: Vec<Grant<'a>> = self
            .ids
            .of_types(&GRANTS)
            .into_iter()
            .flat_map(|r| self.grants_of(r))
            .collect();
        self.fallback_parents(&grants);
        // Who may create a service account where (Decision 8): a grant of a role that holds the
        // create on a project, or a folder or organization above it.
        for g in &grants {
            if !self.permissions(&g.role, g.owner).contains(&CREATE) {
                continue;
            }
            let Some(holder) = self.holder(&g.member, g.owner) else {
                continue;
            };
            let projects = self.projects_under(&g.scope);
            self.creates.entry(holder).or_default().extend(projects);
        }
        // The roles that hold no permission of the table, by the set they are granted to: the
        // set's address, or an identity's label (P46, the GCP twin of O3).
        let mut silent: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut gave: Vec<(Identity, String, Vec<Gave<'a>>)> = Vec::new();
        for g in &grants {
            let Some(holder) = self.holder(&g.member, g.owner) else {
                continue;
            };
            let (items, none) = self.items(g, &holder);
            if let Some(title) = &g.condition {
                self.notes.add(
                    g.owner,
                    format!(
                        "the condition {title} is not read; read as granting {} to {}",
                        g.role, g.member
                    ),
                );
            }
            let key = match &holder {
                Identity::Resource(a) => a.to_string(),
                Identity::Credential(label) => label.clone(),
                _ => continue,
            };
            if none {
                silent.entry(key).or_default().insert(g.role.clone());
            }
            gave.push((holder, g.member.clone(), items));
        }
        // A takeover of compute needs `actAs` on every account it runs as, held by the same
        // member across all its grants (Decision 9).
        let runs: HashMap<Address, Vec<Identity>> = self.runs_as().into_iter().collect();
        let mut passes: BTreeMap<Identity, BTreeSet<Identity>> = BTreeMap::new();
        for (holder, _, items) in &gave {
            for (item, _) in items {
                if let (Deed::Pass, Grantee::Decl(t)) = (item.deed, &item.target) {
                    passes.entry(holder.clone()).or_default().insert(t.clone());
                }
            }
        }
        // actAs on a project, folder or organization covers every service account of the
        // projects under it, those of no resource of the state included: a component may run as
        // one (a Compute Engine default account).
        let runtime_outside: BTreeSet<String> = runs
            .values()
            .flatten()
            .filter_map(|i| match i {
                Identity::Credential(label) => Some(label.clone()),
                _ => None,
            })
            .collect();
        for g in &grants {
            if matches!(g.scope, Scope::Resource(_) | Scope::Subscription(_))
                || !self
                    .permissions(&g.role, g.owner)
                    .contains(&"iam.serviceAccounts.actAs")
            {
                continue;
            }
            let Some(holder) = self.holder(&g.member, g.owner) else {
                continue;
            };
            let projects = self.projects_under(&g.scope);
            for label in &runtime_outside {
                if self
                    .projects_of_member(label)
                    .iter()
                    .any(|p| projects.contains(p))
                {
                    passes
                        .entry(holder.clone())
                        .or_default()
                        .insert(Identity::Credential(label.clone()));
                }
            }
        }
        let mut lacking: BTreeMap<(String, Address), Lacking> = BTreeMap::new();
        for (holder, member, items) in gave {
            let held = passes.get(&holder);
            let kept: Vec<Item> = items
                .into_iter()
                .filter_map(|(item, needs)| {
                    let Some((component, permission)) = needs else {
                        return Some(item);
                    };
                    let runtime = runs.get(component).cloned().unwrap_or_default();
                    let missing: Vec<Identity> = runtime
                        .iter()
                        .filter(|a| !held.is_some_and(|h| h.contains(a)))
                        .cloned()
                        .collect();
                    if missing.is_empty() {
                        return Some(item);
                    }
                    let e = lacking
                        .entry((member.clone(), component.clone()))
                        .or_insert_with(|| (BTreeSet::new(), missing));
                    e.0.insert(permission);
                    None
                })
                .collect();
            match &holder {
                Identity::Resource(a) => {
                    if let Some(d) = drafts
                        .iter_mut()
                        .find(|d| d.identity == Identity::Resource(a.clone()))
                    {
                        d.allow.extend(kept);
                    }
                }
                Identity::Credential(label) => {
                    let base = member_base(label);
                    self.outside.get(label, || base).allow.extend(kept);
                }
                _ => {}
            }
        }
        for ((member, component), (permissions, missing)) in lacking {
            let names: Vec<String> = missing.iter().map(|i| self.name_of(i)).collect();
            self.notes.add(
                &component,
                format!(
                    "{member} holds {} but not iam.serviceAccounts.actAs on {}; read as not \
                     taking it over",
                    permissions.into_iter().collect::<Vec<_>>().join(", "),
                    names.join(", ")
                ),
            );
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
        // The sets the members may create, one per project (Decision 8). Created in the project,
        // so no pattern matches it, and held by its creators by the rows they hold on the
        // project's accounts.
        let mut made: BTreeMap<String, Vec<Identity>> = BTreeMap::new();
        for (holder, projects) in &self.creates {
            for p in projects {
                made.entry(p.clone()).or_default().push(holder.clone());
            }
        }
        for (project, creators) in made {
            let mut d = Draft::new(
                Identity::Created(format!("serviceAccount:{project}")),
                format!("ServiceAccountCreated{}", camel(&project)),
                format!("a service account created in {project}"),
                None,
            );
            d.account = Some(self.project(&project));
            d.created_by = creators;
            drafts.push(d);
        }
        self.read_deny_policies(&grants, &mut drafts);
        self.place();
        drafts
    }

    /// The text a note names a set by: its address or its label.
    fn name_of(&self, identity: &Identity) -> String {
        match identity {
            Identity::Resource(a) => a.to_string(),
            Identity::Credential(label) => label.clone(),
            other => format!("{other:?}"),
        }
    }

    /// The projects a scope covers: its own, or those under a folder or organization.
    fn projects_under(&mut self, scope: &Scope<'a>) -> Vec<String> {
        match scope {
            Scope::Projects(ps) => ps.clone(),
            Scope::Folder(_) | Scope::Organization(_) => {
                let above = match scope {
                    Scope::Folder(id) => self.folder(id),
                    Scope::Organization(id) => self.organization(id),
                    _ => unreachable!(),
                };
                state_projects(self.ids)
                    .into_iter()
                    .filter(|p| {
                        let project = Identity::Scope(format!("gcp-project:{p}"));
                        self.outside.accounts.within(&project, &above)
                    })
                    .map(str::to_string)
                    .collect()
            }
            _ => Vec::new(),
        }
    }

    /// The accounts of the components and of the identities (Decision 4, Decision 7): a
    /// component lives in its project; a person or a group in the account of its domain; another
    /// project's service account in that project; a federation member in its pool.
    fn place(&mut self) {
        self.place_components();
        self.place_members();
    }

    /// The accounts of a state with no service account and no grant: the projects of the state
    /// with the ancestry `google_project` and `google_folder` give, and each declared component
    /// in its project, as in a state with IAM.
    pub(super) fn place_only(&mut self) {
        self.read_ancestry();
        self.place_components();
    }

    /// Each declared component in its project, and every other component in the project its own
    /// resource names: a forwarding rule, a Cloud NAT, and a part of a role (the primary of a
    /// Cloud SQL instance) by the role's resource. A declared target that is a role is placed
    /// too, for the scope of its name; its parts carry the `account`.
    fn place_components(&mut self) {
        let resources = self.ids.resources();
        let find = |a: &Address| resources.iter().find(|r| &r.address == a);
        let mut placed: Vec<(Identity, String)> = self
            .declared
            .iter()
            .filter(|(_, k, _)| *k != Kind::Account)
            .filter_map(|(a, _, _)| {
                Some((
                    Identity::Resource((*a).clone()),
                    own_project(find(a)?)?.to_string(),
                ))
            })
            .collect();
        for (key, address) in self.p.component_sources() {
            let Some(r) = find(&address).filter(|r| r.tf_type.starts_with("google_")) else {
                continue;
            };
            if let Some(project) = own_project(r) {
                if !placed.iter().any(|(k, _)| k == &key) {
                    placed.push((key, project.to_string()));
                }
            }
        }
        for (component, project) in placed {
            let account = self.project(&project);
            if !self.outside.placed.iter().any(|(c, _)| c == &component) {
                self.outside.placed.push((component, account));
            }
        }
    }

    /// The account of each identity of a member that has none yet.
    fn place_members(&mut self) {
        let labels: Vec<String> = self
            .outside
            .drafts
            .iter()
            .filter(|d| d.account.is_none())
            .map(|d| d.label.clone())
            .collect();
        for label in labels {
            let Some(account) = self.member_account(&label) else {
                continue;
            };
            if let Some(d) = self.outside.drafts.iter_mut().find(|d| d.label == label) {
                d.account = Some(account);
            }
        }
    }

    /// The account a member outside the state lives in. None for the anonymous members, and for
    /// a Compute Engine default account whose project number the state does not give.
    fn member_account(&mut self, label: &str) -> Option<Identity> {
        if let Some(path) = label
            .strip_prefix("principal://")
            .or_else(|| label.strip_prefix("principalSet://"))
        {
            let segments: Vec<&str> = path.split('/').collect();
            let at = segments
                .iter()
                .position(|s| *s == "workloadIdentityPools" || *s == "workforcePools")?;
            let pool = segments.get(at + 1)?;
            let key = segments[1..at + 2].join("/");
            let kind = if segments[at] == "workforcePools" {
                "Workforce"
            } else {
                "Workload"
            };
            return Some(self.outside.accounts.get(
                &format!("gcp-pool:{key}"),
                || format!("Gcp{kind}Pool{}", camel(pool)),
                &key,
            ));
        }
        let (kind, who) = label.split_once(':')?;
        match kind {
            "user" | "group" => {
                let domain = who.rsplit_once('@')?.1;
                Some(self.domain(domain))
            }
            "domain" => Some(self.domain(who)),
            "serviceAccount" => {
                let (local, domain) = who.rsplit_once('@')?;
                if let Some(p) = domain.strip_suffix(".iam.gserviceaccount.com") {
                    return Some(self.project(p));
                }
                let number = local.strip_suffix("-compute")?;
                let (ps, note) = projects_named(self.ids, number);
                match (ps.as_slice(), note) {
                    ([p], None) => Some(self.project(&p.clone())),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The projects a service account member outside the state may belong to: the one its email
    /// names, or for a Compute Engine default account, the project of its number as P46 reads it.
    fn projects_of_member(&self, label: &str) -> Vec<String> {
        let Some(who) = label.strip_prefix("serviceAccount:") else {
            return Vec::new();
        };
        let Some((local, domain)) = who.rsplit_once('@') else {
            return Vec::new();
        };
        if let Some(p) = domain.strip_suffix(".iam.gserviceaccount.com") {
            return vec![p.to_string()];
        }
        match local.strip_suffix("-compute") {
            Some(number) if domain == "developer.gserviceaccount.com" => {
                projects_named(self.ids, number).0
            }
            _ => Vec::new(),
        }
    }

    fn domain(&mut self, domain: &str) -> Identity {
        self.outside.accounts.get(
            &format!("gcp-domain:{domain}"),
            || format!("GcpDomain{}", camel(domain)),
            domain,
        )
    }

    /// The external components of S3c that stand for a member outside the state run as that
    /// member's set and live in its account (docs/grant-scope.md, Outsiders: joined with S3c).
    pub(super) fn join_principals(&mut self) {
        let members: Vec<String> = self
            .ids
            .of_types(&GRANTS)
            .into_iter()
            .flat_map(|r| {
                let a = &r.attrs;
                let mut m: Vec<String> = a.texts("members").into_iter().map(String::from).collect();
                m.extend(a.text("member").map(String::from));
                for (_, members, _) in policy_bindings(a.text("policy_data")) {
                    m.extend(members);
                }
                m
            })
            .collect();
        let mut seen = BTreeSet::new();
        for m in members {
            if !seen.insert(m.clone()) {
                continue;
            }
            let external = Identity::Principal(m.clone());
            if !self.p.has_identity(&external) {
                continue;
            }
            let base = member_base(&m);
            let set = self.outside.get(&m, || base).identity.clone();
            self.outside.joins.push((external.clone(), set));
            if let Some(account) = self.member_account(&m) {
                self.outside.placed.push((external, account));
            }
        }
    }

    /// The set a member stands for: a service account of the state, or an identity. None for
    /// the platform's own accounts and for a member that is not read.
    fn holder(&mut self, m: &str, owner: &Address) -> Option<Identity> {
        match member(m) {
            Member::Anyone | Member::Outside => Some(Identity::Credential(m.to_string())),
            Member::ServiceAccount(who) => Some(match self.by_email.get(who) {
                Some(r) => Identity::Resource(r.address.clone()),
                None => Identity::Credential(m.to_string()),
            }),
            Member::Managed => None,
            Member::Unread => {
                self.notes.add(owner, format!("the member {m} is not read"));
                None
            }
        }
    }

    /// The permissions of the table a role holds. A custom role not in the state holds them all,
    /// with a note.
    fn permissions(&mut self, role: &str, owner: &Address) -> Vec<&'static str> {
        let all = rows().map(|(p, _, _, _)| p).chain([CREATE]);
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
    fn items(&mut self, g: &Grant<'a>, holder: &Identity) -> (Vec<Gave<'a>>, bool) {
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
                        format!(
                            "{permission} on {} is read as {}",
                            self.name_of(&target),
                            deed.word()
                        ),
                    );
                }
                let needs = match (&target, deed == Deed::Write && kind.needs_act_as()) {
                    (Identity::Resource(a), true) => self
                        .declared
                        .iter()
                        .find(|(d, _, _)| *d == a)
                        .map(|(d, _, _)| (*d, permission)),
                    _ => None,
                };
                items.push((
                    Item {
                        deed,
                        target: Grantee::Decl(target),
                        conditions: Vec::new(),
                    },
                    needs,
                ));
            }
            // The member's own created service accounts in the projects this grant covers: the
            // rows on a project's accounts reach them by name (Decision 8).
            if kind == Kind::Account
                && !matches!(g.scope, Scope::Resource(_) | Scope::Subscription(_))
            {
                let mine = self.creates.get(holder).cloned().unwrap_or_default();
                for p in self.projects_under(&g.scope) {
                    if mine.contains(&p) {
                        items.push((
                            Item {
                                deed,
                                target: Grantee::Decl(Identity::Created(format!(
                                    "serviceAccount:{p}"
                                ))),
                                conditions: Vec::new(),
                            },
                            None,
                        ));
                    }
                }
            }
        }
        (items, held.is_empty())
    }

    /// The declarations or accounts of `kind` under `scope`.
    fn under(&mut self, scope: &Scope<'a>, kind: Kind, permission: &str) -> Vec<Identity> {
        let resource = |a: &Address| Identity::Resource(a.clone());
        match kind {
            Kind::Policy => {
                return match scope {
                    Scope::Projects(ps) => ps.clone().iter().map(|p| self.project(p)).collect(),
                    Scope::Folder(id) => vec![self.folder(id)],
                    Scope::Organization(id) => vec![self.organization(id)],
                    _ => Vec::new(),
                };
            }
            Kind::FolderPolicy => {
                return match scope {
                    Scope::Folder(id) => vec![self.folder(id)],
                    Scope::Organization(id) => {
                        let org = self.organization(id);
                        let accounts = &self.outside.accounts;
                        accounts
                            .list
                            .iter()
                            .map(|a| a.identity.clone())
                            .filter(|i| {
                                matches!(i, Identity::Scope(k) if k.starts_with("gcp-folder:"))
                                    && accounts.within(i, &org)
                            })
                            .collect()
                    }
                    _ => Vec::new(),
                };
            }
            Kind::OrganizationPolicy => {
                return match scope {
                    Scope::Organization(id) => vec![self.organization(id)],
                    _ => Vec::new(),
                };
            }
            _ => {}
        }
        let k = match kind {
            Kind::ProjectInstances => Kind::Instance,
            k => k,
        };
        let of_kind: Vec<(&'a Address, Option<&'a str>)> = self
            .declared
            .iter()
            .filter(|(_, dk, _)| *dk == k)
            .map(|(a, _, p)| (*a, *p))
            .collect();
        match scope {
            Scope::Projects(_) | Scope::Folder(_) | Scope::Organization(_) => {
                let projects = self.projects_under(scope);
                of_kind
                    .into_iter()
                    .filter(|(_, p)| p.is_some_and(|p| projects.iter().any(|x| x == p)))
                    .map(|(a, _)| resource(a))
                    .collect()
            }
            Scope::Resource(a) if kind != Kind::ProjectInstances => of_kind
                .into_iter()
                .filter(|(d, _)| d == a)
                .map(|(a, _)| resource(a))
                .collect(),
            Scope::Resource(_) => Vec::new(),
            Scope::Subscription(topic) if permission == "pubsub.subscriptions.consume" => {
                vec![resource(topic)]
            }
            Scope::Subscription(_) => Vec::new(),
        }
    }

    /// The projects a project grant's `project` names, with the note of P46.
    fn projects_of_grant(&mut self, project: &str, owner: &Address) -> Vec<String> {
        let (projects, note) = projects_named(self.ids, project);
        if let Some(note) = note {
            self.notes.add(owner, note);
        }
        projects
    }

    /// The grants of one resource, one per member.
    fn grants_of(&mut self, r: &'a Resource) -> Vec<Grant<'a>> {
        let a = &r.attrs;
        let project = a.text("project");
        let t = r.tf_type.as_str();
        let scope = if t.starts_with("google_project_iam_") {
            project.map(|p| Scope::Projects(self.projects_of_grant(p, &r.address)))
        } else if t.starts_with("google_folder_iam_") {
            a.text("folder").map(|f| {
                let id = bare_id(f).to_string();
                self.folder(&id);
                Scope::Folder(id)
            })
        } else if t.starts_with("google_organization_iam_") {
            a.text("org_id").map(|o| {
                let id = bare_id(o).to_string();
                self.organization(&id);
                Scope::Organization(id)
            })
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
        self.place_members();
        out
    }
}

/// The project of a resource: its `project`, or, for a service account, the project its email
/// names, or the project its `self_link` names.
fn project_of_resource(r: &Resource) -> Option<&str> {
    r.attrs
        .text("project")
        .or_else(|| {
            r.attrs
                .text("email")?
                .rsplit_once('@')?
                .1
                .strip_suffix(".iam.gserviceaccount.com")
        })
        .or_else(|| self_link_project(r))
}

/// The project a resource's `self_link` names (`…/projects/<id>/…`).
fn self_link_project(r: &Resource) -> Option<&str> {
    let (_, rest) = r.attrs.text("self_link")?.split_once("/projects/")?;
    rest.split('/').next().filter(|p| !p.is_empty())
}

/// The project a component lives in (Decision 4): [`project_of_resource`], or none when its
/// `project` and its `self_link` disagree, as the import cannot tell which holds.
fn own_project(r: &Resource) -> Option<&str> {
    match (r.attrs.text("project"), self_link_project(r)) {
        (Some(p), Some(s)) if p != s => None,
        _ => project_of_resource(r),
    }
}

/// The name base of a member: `Identity`, the words before the `@` and the first label after
/// it (`user:ops@example.com` is `IdentityOpsExample`); a member with no `@` by its words.
pub(super) fn member_base(member: &str) -> String {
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
