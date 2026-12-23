//! A note on each resource the import does not model whose values name a role, an instance profile or a
//! service account of the state (docs/compute-roles.md, Decision 2 and Implemented (P51a)): whoever may
//! change it may act as that role. Nothing here writes a declaration.

use super::build::{path, Ids};
use super::messaging::Notes;
use super::registry;
use super::state::{Address, Attr, Attrs, Resource};
use std::collections::{BTreeMap, BTreeSet};

/// How deep the values of a resource, and the JSON in them, are read.
const DEPTH: usize = 32;

/// The attributes under which a value names somebody and not what the resource runs as, in the form
/// [`key_form`] gives: who is let in or matched, who made the resource, and the free text of a tag or of
/// an environment, where the role's own trust decides whether the code may take it.
const NOT_RUN_AS: &[&str] = &[
    // Who is let in: an EKS access entry, a Lake Formation grant, a VPC endpoint service, a QuickSight
    // user, a BigQuery dataset, a group's member.
    "principal",
    "principals",
    "principalarn",
    "principalid",
    "principalsubject",
    "iamprincipal",
    "allowedprincipals",
    "datalakeprincipalidentifier",
    "granteeprincipal",
    "admins",
    "readonlyadmins",
    "iamarn",
    "username",
    "user",
    "userbyemail",
    "iammember",
    "member",
    "members",
    "memberkey",
    "preferredmemberkey",
    // What a firewall rule or an authorization policy matches.
    "targetserviceaccounts",
    "sourceserviceaccounts",
    "iamserviceaccount",
    "resourcearn",
    // Who made it, owns it or is told of it.
    "ownerarn",
    "owners",
    "owneremails",
    "approveremails",
    "contactemail",
    "notificationemails",
    "emails",
    "requestedby",
    "updatedby",
    "noteupdatedby",
    "useremail",
    "creator",
    "creatoremail",
    "lastmodifier",
    "lastmodifieremail",
    "serving.knative.dev/creator",
    "serving.knative.dev/lastmodifier",
    // Free text.
    "tags",
    "tagsall",
    "labels",
    "terraformlabels",
    "effectivelabels",
    "description",
    "environment",
    "environmentvariable",
    "environmentvariables",
    "env",
    "variables",
];

/// The attributes that hold the name of a role, by type, from the documentation of the AWS provider and
/// of the service. An instance profile's name is read under `iam_instance_profile` in any type.
const ROLE_NAMES: &[(&str, &str)] = &[
    ("aws_cloudformation_stack_set", "execution_role_name"),
    ("aws_ebs_snapshot_import", "role_name"),
    ("aws_ecs_service", "iam_role"),
    ("aws_emr_cluster", "autoscaling_role"),
    ("aws_emr_cluster", "service_role"),
    ("aws_glue_crawler", "role"),
    ("aws_imagebuilder_distribution_configuration", "role_name"),
    ("aws_resiliencehubv2_service", "invoker_role_name"),
    ("aws_ssm_activation", "iam_role"),
    (
        "aws_ssmquicksetup_configuration_manager",
        "local_deployment_execution_role_name",
    ),
    ("aws_workspaces_directory", "iam_role_id"),
];
const PROFILE_NAMES: &[(&str, &str)] = &[
    ("aws_emr_cluster", "instance_profile"),
    (
        "aws_imagebuilder_infrastructure_configuration",
        "instance_profile_name",
    ),
];

/// The options of Elastic Beanstalk that hold a name or an ARN, by the `name` of the `setting`.
const BEANSTALK: [&str; 2] = [
    "aws_elastic_beanstalk_environment",
    "aws_elastic_beanstalk_configuration_template",
];

const TEMPLATES: [&str; 5] = [
    "aws_launch_template",
    "aws_launch_configuration",
    "aws_ecs_task_definition",
    "google_compute_instance_template",
    "google_compute_region_instance_template",
];

/// A type whose values are about who may do what, and never about what runs: IAM's own resources, the
/// grants on a resource, and the levels and groups that list accounts.
fn is_about_access(tf_type: &str) -> bool {
    tf_type.starts_with("aws_iam_")
        || tf_type.starts_with("google_service_account")
        || tf_type.starts_with("google_access_context_manager_")
        || tf_type.starts_with("google_cloud_identity_")
        || tf_type == "google_project_default_service_accounts"
        || (tf_type.starts_with("google_") && tf_type.contains("_iam_"))
}

/// A key as the lists above write it: `jobRoleArn` and `job_role_arn` are one.
fn key_form(key: &str) -> String {
    key.chars()
        .filter(|c| !matches!(c, '_' | '-'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// A role or a service account a resource names, and where.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Named<'a> {
    role: &'a Address,
    /// The instance profile, or the template or task definition, between them.
    by: Vec<&'a Address>,
    /// The attribute of the resource that names it, never its value.
    attribute: String,
    /// It is the execution role of a container, which the container does not get.
    execution: bool,
}

/// The identities of the state by what a value may call them.
struct Identities<'a> {
    ids: &'a Ids<'a>,
    roles: &'a [&'a Resource],
    profiles: &'a [&'a Resource],
    accounts: &'a [&'a Resource],
}

/// The account in an ARN.
pub(super) fn account_in(arn: Option<&str>) -> Option<&str> {
    arn?.split(':')
        .nth(4)
        .filter(|a| !a.is_empty() && !a.contains(['*', '?']))
}

/// The account a resource of AWS says it lives in.
pub(super) fn account_of(r: &Resource) -> Option<&str> {
    account_in(r.arn())
        .or_else(|| account_in(r.id()))
        .or_else(|| r.attrs.text("owner_id"))
}

/// Two resources may be of one account: a name means one thing in an account only.
pub(super) fn may_share_account(a: Option<&str>, b: Option<&str>) -> bool {
    a.is_none() || b.is_none() || a == b
}

impl<'a> Identities<'a> {
    fn new(ids: &'a Ids<'a>) -> Self {
        Identities {
            ids,
            roles: ids.of_type("aws_iam_role"),
            profiles: ids.of_type("aws_iam_instance_profile"),
            accounts: ids.of_type("google_service_account"),
        }
    }

    /// The roles of this name in the account, if it is known. A name may carry the role's path.
    fn roles_named(&self, name: &str, account: Option<&str>) -> Vec<&'a Address> {
        self.roles
            .iter()
            .filter(|r| {
                let with_path = r.arn().and_then(|a| a.split_once(":role/")).map(|x| x.1);
                r.attrs.text("name") == Some(name) || with_path == Some(name)
            })
            .filter(|r| may_share_account(account, account_in(r.arn())))
            .map(|r| &r.address)
            .collect()
    }

    /// The roles of an instance profile, by way of it.
    fn of_profile(&self, p: &'a Resource) -> Vec<(&'a Address, Option<&'a Address>)> {
        p.attrs
            .text("role")
            .map(|name| self.roles_named(name, account_in(p.arn())))
            .unwrap_or_default()
            .into_iter()
            .map(|r| (r, Some(&p.address)))
            .collect()
    }

    fn profiles_named(
        &self,
        name: &str,
        account: Option<&str>,
    ) -> Vec<(&'a Address, Option<&'a Address>)> {
        self.profiles
            .iter()
            .filter(|p| p.attrs.text("name") == Some(name))
            .filter(|p| may_share_account(account, account_in(p.arn())))
            .flat_map(|p| self.of_profile(p))
            .collect()
    }

    /// What a value names by itself, whatever attribute holds it: an ARN, an email, or the full name of
    /// a service account.
    fn exact(&self, value: &str) -> Vec<(&'a Address, Option<&'a Address>)> {
        if value.starts_with("arn:") {
            if let Some(p) = self.profiles.iter().find(|p| p.arn() == Some(value)) {
                return self.of_profile(p);
            }
            if let Some(r) = self.roles.iter().find(|r| r.arn() == Some(value)) {
                return vec![(&r.address, None)];
            }
            // One whose ARN the state does not give may be the one of that name, whatever its account.
            let nameless = |r: &&&'a Resource, kind: &str| {
                let full = value.split_once(kind).map(|(_, full)| full);
                let name = full.and_then(|f| f.rsplit('/').next());
                r.arn().is_none() && name.is_some() && r.attrs.text("name") == name
            };
            let profiles = self.profiles.iter();
            let roles = self.roles.iter();
            return profiles
                .filter(|p| nameless(p, ":instance-profile/"))
                .flat_map(|p| self.of_profile(p))
                .chain(
                    roles
                        .filter(|r| nameless(r, ":role/"))
                        .map(|r| (&r.address, None)),
                )
                .collect();
        }
        let bare = value
            .strip_prefix("projects/")
            .and_then(|v| v.split_once("/serviceAccounts/"))
            .map_or(value, |(_, who)| who);
        self.accounts
            .iter()
            .filter(|s| {
                s.attrs.text("email") == Some(bare) || s.attrs.text("unique_id") == Some(bare)
            })
            .map(|s| (&s.address, None))
            .collect()
    }

    /// The template or the task definition a value names: a launch template by its id, or by its name
    /// where the attribute holds one; a launch configuration by its name; a task definition by its ARN or
    /// its family; a Google template by its link.
    fn template(&self, r: &Resource, at: &[String], value: &str) -> Option<&'a Resource> {
        let key = at.last().map(String::as_str).unwrap_or_default();
        let above = at.len().checked_sub(2).map(|i| at[i].as_str());
        let account = account_of(r);
        let near = |t: &&&'a Resource| may_share_account(account, account_of(t));
        let of = |ty: &str| self.ids.of_type(ty);
        if value.starts_with("lt-") {
            return of("aws_launch_template")
                .iter()
                .find(|t| t.id() == Some(value))
                .copied();
        }
        let named = |t: &&&'a Resource| t.attrs.text("name") == Some(value);
        match key {
            "launchtemplatename" => of("aws_launch_template").iter().filter(near).find(named),
            "name" if above == Some("launchtemplate") => {
                of("aws_launch_template").iter().filter(near).find(named)
            }
            "launchconfiguration" | "launchconfigurationname" => {
                let all = of("aws_launch_configuration").iter();
                all.filter(near).find(named)
            }
            "instancetemplate" | "sourceinstancetemplate" => {
                let link = path(value.split_once('?').map_or(value, |(l, _)| l));
                let t = self.ids.by_id(link);
                return t.filter(|t| TEMPLATES.contains(&t.tf_type.as_str()));
            }
            _ => of("aws_ecs_task_definition").iter().find(|t| {
                let by_arn = [t.arn(), t.attrs.text("arn_without_revision")];
                let family = t.attrs.text("family");
                let revision = t.attrs.int("revision").map(|n| n.to_string());
                by_arn.contains(&Some(value))
                    || (key == "taskdefinition"
                        && near(t)
                        && match value.split_once(':') {
                            None => family == Some(value),
                            Some((f, n)) => family == Some(f) && revision.as_deref() == Some(n),
                        })
            }),
        }
        .copied()
    }

    /// The roles and accounts the values of `r` name. `through`: the templates it names are followed,
    /// once.
    fn named_by(&self, r: &'a Resource, through: bool) -> Vec<Named<'a>> {
        let mut out: BTreeSet<Named<'a>> = BTreeSet::new();
        let mut at = Vec::new();
        for (key, value) in r.attrs.iter() {
            // A resource's own id may be made of the principal it is about.
            if key != "id" {
                at.push(key_form(key));
                self.walk(r, key, &mut at, value, through, &mut out);
                at.pop();
            }
        }
        out.into_iter().collect()
    }

    fn walk(
        &self,
        r: &'a Resource,
        attribute: &str,
        at: &mut Vec<String>,
        value: &Attr,
        through: bool,
        out: &mut BTreeSet<Named<'a>>,
    ) {
        let key = at.last().map(String::as_str).unwrap_or_default();
        if NOT_RUN_AS.contains(&key) || at.len() > DEPTH {
            return;
        }
        match value {
            Attr::Text(text) => {
                // A list of what something is about. A template of CloudFormation has its resources
                // under the same key, as objects.
                if key == "resources" {
                    return;
                }
                // The JSON of a container definition, a job or a template. Nothing else that merely
                // contains an ARN is read.
                if text.trim_start().starts_with(['{', '[']) {
                    if let Ok(json) = serde_json::from_str(text) {
                        at.push("(json)".to_string());
                        self.walk(r, attribute, at, &of_json(json), through, out);
                        at.pop();
                    }
                    return;
                }
                self.leaf(r, attribute, at, text, through, out);
            }
            Attr::List(items) => {
                for item in items {
                    match item {
                        Attr::Text(_) | Attr::List(_) | Attr::Block(_) => {
                            self.walk(r, attribute, at, item, through, out)
                        }
                        _ => {}
                    }
                }
            }
            Attr::Block(block) => {
                // A policy document names a role as whom it lets in or what it is about.
                if block.has("Statement") {
                    return;
                }
                if BEANSTALK.contains(&r.tf_type.as_str()) {
                    self.beanstalk(r, attribute, block, out);
                }
                for (key, value) in block.iter() {
                    at.push(key_form(key));
                    self.walk(r, attribute, at, value, through, out);
                    at.pop();
                }
            }
            Attr::Flag(_) | Attr::Int(_) => {}
        }
    }

    fn leaf(
        &self,
        r: &'a Resource,
        attribute: &str,
        at: &[String],
        text: &str,
        through: bool,
        out: &mut BTreeSet<Named<'a>>,
    ) {
        let key = at.last().map(String::as_str).unwrap_or_default();
        let above = at.len().checked_sub(2).map(|i| at[i].as_str());
        let holds = |table: &[(&str, &str)]| {
            table
                .iter()
                .any(|(t, a)| *t == r.tf_type && key_form(a) == key)
        };
        let mut found = self.exact(text);
        if key == "iaminstanceprofile"
            || (key == "name" && above == Some("iaminstanceprofile"))
            || holds(PROFILE_NAMES)
        {
            found.extend(self.profiles_named(text, account_of(r)));
        }
        if holds(ROLE_NAMES) {
            let roles = self.roles_named(text, account_of(r));
            found.extend(roles.into_iter().map(|a| (a, None)));
        }
        let execution = key == "executionrolearn"
            && matches!(
                r.tf_type.as_str(),
                "aws_ecs_task_definition" | "aws_batch_job_definition"
            );
        for (role, by) in found {
            out.insert(Named {
                role,
                by: by.into_iter().collect(),
                attribute: attribute.to_string(),
                execution,
            });
        }
        if let (true, Some(t)) = (through, self.template(r, at, text)) {
            if t.address != r.address {
                for n in self.named_by(t, false) {
                    let mut by = vec![&t.address];
                    by.extend(n.by);
                    out.insert(Named {
                        by,
                        attribute: attribute.to_string(),
                        ..n
                    });
                }
            }
        }
    }

    /// `setting { name = "IamInstanceProfile", value = … }`: "Specify the instance profile's name or its
    /// ARN", and for `ServiceRole` "a role name (optionally prefixed with a custom path) or its ARN"
    /// (Elastic Beanstalk, General options). An ARN is found without this.
    fn beanstalk(
        &self,
        r: &'a Resource,
        attribute: &str,
        block: &Attrs,
        out: &mut BTreeSet<Named<'a>>,
    ) {
        let (Some(option), Some(value)) = (block.text("name"), block.text("value")) else {
            return;
        };
        let found = match option {
            "IamInstanceProfile" => self.profiles_named(value, account_of(r)),
            "ServiceRole" => self
                .roles_named(value, account_of(r))
                .into_iter()
                .map(|a| (a, None))
                .collect(),
            _ => Vec::new(),
        };
        out.extend(found.into_iter().map(|(role, by)| Named {
            role,
            by: by.into_iter().collect(),
            attribute: attribute.to_string(),
            execution: false,
        }));
    }
}

/// A JSON value as the attribute it would be.
fn of_json(value: serde_json::Value) -> Attr {
    use serde_json::Value;
    match value {
        Value::String(s) => Attr::Text(s),
        Value::Bool(b) => Attr::Flag(b),
        Value::Number(n) => Attr::Int(n.as_i64().unwrap_or_default()),
        Value::Array(items) => Attr::List(items.into_iter().map(of_json).collect()),
        Value::Object(o) => Attr::Block(Attrs::new(
            o.into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k, of_json(v))),
        )),
        Value::Null => Attr::Flag(false),
    }
}

/// `a`, `a and b`, `a, b and c`.
pub(super) fn listed(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [front @ .., last] => format!("{} and {last}", front.join(", ")),
    }
}

/// What each role is named by: `aws_iam_role.a (role_arn)`, each role once.
fn roles_text(named: &[&Named<'_>]) -> String {
    let mut by_role: BTreeMap<(&Address, &Vec<&Address>), BTreeSet<&str>> = BTreeMap::new();
    for n in named {
        by_role
            .entry((n.role, &n.by))
            .or_default()
            .insert(&n.attribute);
    }
    let texts: Vec<String> = by_role
        .into_iter()
        .map(|((role, by), attributes)| {
            let attributes = attributes.into_iter().collect::<Vec<_>>().join(", ");
            let by: Vec<String> = by.iter().map(|a| a.to_string()).collect();
            match by.as_slice() {
                [] => format!("{role} ({attributes})"),
                _ => format!("{role} by way of {} ({attributes})", listed(&by)),
            }
        })
        .collect();
    listed(&texts)
}

/// A note on each resource the import does not model whose values name a role, an instance profile or a
/// service account of the state (Decision 2).
pub(super) fn note_roles(ids: &Ids<'_>, notes: &mut Notes) {
    let identities = Identities::new(ids);
    for r in ids.resources() {
        if registry::mapping_of(&r.tf_type).is_some() || is_about_access(&r.tf_type) || r.is_data()
        {
            continue;
        }
        let named = identities.named_by(r, true);
        let (execution, own): (Vec<&Named>, Vec<&Named>) = named.iter().partition(|n| n.execution);
        if !own.is_empty() {
            let whom: BTreeSet<&Address> = own.iter().map(|n| n.role).collect();
            let noun = if r.tf_type.starts_with("google_") {
                "account"
            } else {
                "role"
            };
            let may = match whom.len() {
                1 => format!("that {noun}"),
                _ => format!("those {noun}s"),
            };
            notes.add(
                &r.address,
                format!(
                    "it names {}; whoever may change it may act as {may}, and who may is not read",
                    roles_text(&own)
                ),
            );
        }
        if !execution.is_empty() {
            notes.add(
                &r.address,
                format!(
                    "its containers are started with {}, which they do not get themselves; the \
                     secrets it may give them are not read",
                    roles_text(&execution)
                ),
            );
        }
    }
}

/// The roles and accounts that some resource of the state names, modeled or not.
pub(super) fn placed_roles<'a>(ids: &'a Ids<'a>) -> BTreeSet<&'a Address> {
    let identities = Identities::new(ids);
    ids.resources()
        .iter()
        .filter(|r| !is_about_access(&r.tf_type) && !r.is_data())
        .flat_map(|r| identities.named_by(r, false))
        .map(|n| n.role)
        .collect()
}
