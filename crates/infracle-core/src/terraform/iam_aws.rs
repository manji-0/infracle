//! The permission sets of AWS IAM (docs/iam-import.md): a role is the union of its policies and
//! of the resource policies that name it, and the trust policy gives its `trusts`; a user is the
//! union of its policies and of its groups'. Each statement is read against each declaration the
//! import writes, by the [action table](super::iam_actions).

use super::build::{camel, Ids, Pass};
use super::channels::{
    account_label, admits, apis, calls, open_to_anyone, policy_owners, policy_unknown, Admits,
};
use super::compute_actions;
use super::compute_aws::{self, own_arn, some_of, Caller, Way, Ways};
use super::iam::{self, Effect, Match, Principal, Statement, Template};
use super::iam_actions::{self, Reading as RowReading, Target, ROWS};
use super::iam_names::{account_in, may_share_account, Group, Names, On};
use super::iam_sets::{identity_base, Doc, Draft, GuardDraft, Item, Outside, Unread};
use super::images;
use super::logins;
use super::messaging::{Dropped, Notes};
use super::secrets::Unlocks;
use super::skeleton::{Condition, Deed, Grantee, Hold, Identity, KeyNeed, Proof};
use super::state::{Address, Resource};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub(super) mod databases;
mod keys;
mod marks;
mod org;
pub(super) mod resource;

/// The actions of the action table that a Lambda function's resource-based policy may allow
/// ("Supported API actions", Lambda, Working with resource-based policies): another account may
/// take them where the function's policy names it. The other rows on a function
/// (`lambda:UpdateFunctionConfiguration`) and every row on an instance, a database or a cache
/// belong to services with no resource-based policy for them (IAM, AWS services that work with
/// IAM: EC2, EC2 Instance Connect, RDS, RDS IAM authentication and ElastiCache "No"; Systems
/// Manager's resource policies cover OpsItem groups, parameters and documents, not instances),
/// so another account never takes them.
///
/// "You can grant cross-account access for most API actions that operate on an existing function" (Lambda,
/// Granting Event Function access to other accounts), so the reads of its settings are among them. A build
/// project may be shared the same way (CodeBuild, Working with shared projects).
pub(super) const RESOURCE_POLICY: [&str; 11] = [
    "codebuild:BatchGetProjects",
    "codebuild:BatchGetBuilds",
    "codebuild:BatchGetBuildBatches",
    "codebuild:BatchGetSandboxes",
    "lambda:GetFunction",
    "lambda:GetFunctionConfiguration",
    "lambda:ListVersionsByFunction",
    "lambda:UpdateFunctionCode",
    "lambda:DeleteFunction",
    "lambda:InvokeFunction",
    "lambda:InvokeFunctionUrl",
];

/// The services whose compute the import declares: what runs as a role they take is a component.
const MODELED_SERVICES: [&str; 2] = ["ec2.amazonaws.com", "lambda.amazonaws.com"];

/// The resource types the sets are read from, of which one makes a state one with IAM.
pub(super) fn has_iam(ids: &Ids<'_>) -> bool {
    !ids.of_type("aws_iam_role").is_empty() || !ids.of_type("aws_iam_user").is_empty()
}

/// A declaration a statement may name, with the kind the rows apply to and its ARN.
struct Declared<'a> {
    address: &'a Address,
    target: Target,
    arn: &'a str,
    /// An RDS instance's or an Aurora cluster's database users, the resource of
    /// `rds-db:connect`: a template whose unknown parts are the user and, when the state lacks
    /// it, the resource id (the second field: the id is known).
    dbuser: Option<(String, bool)>,
    /// An `aws_db_instance`: the cluster-only rows do not act on it.
    db_instance: bool,
    /// An RDS instance that may hold tenant databases ([`databases::may_have_tenants`]).
    tenants: bool,
    /// A bucket whose access control lists may be on (docs/data-policies.md, Decision 4c).
    lists: bool,
    /// A multi-Region key: a replica of it has a key policy of its own.
    multi_region: bool,
    /// The copies of its data a row of [`RowReading::Copies`] may name, by the service and the
    /// resource type of the service reference: a template of their ARNs, and whether the state
    /// gives the names (docs/managed-templates.md, Decision 11).
    copies: Vec<(&'static str, &'static str, String, bool)>,
    /// The ARNs of the replicas of a secret in other Regions: "the same as the primary secret except
    /// for the Region" (Secrets Manager, Replicate secrets). Each holds its value, behind a policy of
    /// its own. Of the calls of a function, those of its versions and aliases.
    replicas: Vec<String>,
    /// The ways of the rows of [`RowReading::Way`]: into compute that runs as a role, onto an instance
    /// that may be a host of ECS tasks, and a role onto the instances of a group.
    ways: Option<&'a Ways>,
}

impl<'a> Declared<'a> {
    /// The ARNs that give `deed` on it: its own, and the replicas' for what reads its value. One the
    /// state does not give is a [`Template`].
    fn names(&self, deed: Deed) -> Vec<&str> {
        let more = matches!(deed, Deed::Read | Deed::Grant) || self.target.is_call();
        std::iter::once(self.arn)
            .chain(self.replicas.iter().filter(|_| more).map(String::as_str))
            .collect()
    }

    /// Whether the resources `m` of an `Allow` name it for `deed`.
    fn allowed(&self, m: Option<&Match>, deed: Deed) -> bool {
        self.names(deed).iter().any(|a| {
            m.is_none_or(|m| match a.contains(['*', '?']) {
                // The name of a version or an alias has no colon.
                true if self.target.is_call() => compute_aws::some_of(m, a),
                true => m.covers_some(&Template(a), true),
                false => m.covers(a, true),
            })
        })
    }

    /// Whether `by` covers `action` on it for `deed`: some ARN for an allow, every one for a deny.
    fn met(&self, by: &Statements<'_>, action: &str, deed: Deed, some: bool) -> bool {
        let one = |a: &&str| match (a.contains(['*', '?']), some) {
            (false, _) => by.covers(action, a),
            (true, true) => by.covers_some(action, &Template(a)),
            (true, false) => by.covers_every(action, &Template(a)),
        };
        let names = self.names(deed);
        if some {
            names.iter().any(one)
        } else {
            names.iter().all(one)
        }
    }

    /// The ways of a row of [`RowReading::Way`]; none when the row does not act on this declaration.
    fn ways_of(&self, row: &iam_actions::Row) -> &'a [Way] {
        let ways = self.ways.and_then(|w| w.get(&(row.action, row.target)));
        ways.map_or(&[], Vec::as_slice)
    }

    /// The templates of the copies of its data that a row of `action` with these resource types
    /// names; none when the row does not act on this kind of declaration.
    fn copies_of(&self, action: &str, types: &[&str]) -> Vec<(&str, bool)> {
        let service = action.split(':').next().unwrap_or_default();
        self.copies
            .iter()
            .filter(|(s, t, _, _)| *s == service && types.contains(t))
            .map(|(_, _, template, known)| (template.as_str(), *known))
            .collect()
    }
}

/// The copies of a declaration's data, by service and resource type (Decision 11): an RDS
/// instance's snapshots and automated backups, and its own ARN as the source of a point-in-time
/// restore; an Aurora cluster's the same; an EC2 instance's volumes, by the ids the state gives
/// (`root_block_device`, `ebs_block_device`, `aws_volume_attachment`), else some volume, and the
/// snapshots of the region; the maintenance windows, their tasks and the sessions of its account and
/// Region, any of which may be on it; a bucket's objects; a table's indexes, stream and backups.
fn copy_templates(
    ids: &Ids<'_>,
    r: &Resource,
    arn: &str,
) -> Vec<(&'static str, &'static str, String, bool)> {
    let parts: Vec<&str> = arn.split(':').collect();
    let (Some(p), Some(region), Some(account)) = (parts.get(1), parts.get(3), parts.get(4)) else {
        return Vec::new();
    };
    let rds = |kind: &str| format!("arn:{p}:rds:{region}:{account}:{kind}:?*");
    let part = |suffix: &str| format!("{arn}/{suffix}");
    match r.tf_type.as_str() {
        "aws_db_instance" => vec![
            ("rds", "snapshot", rds("snapshot"), false),
            ("rds", "auto-backup", rds("auto-backup"), false),
            ("rds", "db", arn.to_string(), true),
        ],
        "aws_rds_cluster" => vec![
            ("rds", "cluster-snapshot", rds("cluster-snapshot"), false),
            (
                "rds",
                "cluster-auto-backup",
                rds("cluster-auto-backup"),
                false,
            ),
            ("rds", "cluster", arn.to_string(), true),
        ],
        "aws_s3_bucket" => {
            let mut out = vec![("s3", "object", part("?*"), false)];
            if resource::delegates(ids, r) {
                let point = format!("arn:{p}:s3:?*:?*:accesspoint/?*");
                out.push(("s3", "accesspoint", point, false));
            }
            out
        }
        "aws_dynamodb_table" => {
            let mut out = vec![
                ("dynamodb", "table", arn.to_string(), true),
                ("dynamodb", "backup", part("backup/?*"), false),
            ];
            // A state that lists no index, or a stream turned off, has none; one that says
            // nothing may have some.
            let indexes = ["global_secondary_index", "local_secondary_index"];
            if indexes.iter().any(|i| r.attrs.is_set(i)) || !indexes.iter().all(|i| r.attrs.has(i))
            {
                out.push(("dynamodb", "index", part("index/?*"), false));
            }
            if r.attrs.flag("stream_enabled") != Some(false) || r.attrs.is_set("stream_arn") {
                out.push(("dynamodb", "stream", part("stream/?*"), false));
            }
            out
        }
        "aws_instance" => {
            let mut volumes: Vec<String> = ["root_block_device", "ebs_block_device"]
                .iter()
                .flat_map(|b| r.attrs.blocks(b))
                .filter_map(|b| b.text("volume_id").map(String::from))
                .collect();
            for a in ids.of_type("aws_volume_attachment") {
                if r.id().is_some() && a.attrs.text("instance_id") == r.id() {
                    volumes.extend(a.attrs.text("volume_id").map(String::from));
                }
            }
            volumes.sort();
            volumes.dedup();
            let volume = |id: &str| format!("arn:{p}:ec2:{region}:{account}:volume/{id}");
            let mut out: Vec<(&'static str, &'static str, String, bool)> = if volumes.is_empty() {
                vec![("ec2", "volume", volume("?*"), false)]
            } else {
                volumes
                    .iter()
                    .map(|v| ("ec2", "volume", volume(v), true))
                    .collect()
            };
            out.push((
                "ec2",
                "snapshot",
                format!("arn:{p}:ec2:{region}::snapshot/?*"),
                false,
            ));
            out.extend(iam_actions::WINDOWS.map(|kind| {
                let any = format!("arn:{p}:ssm:{region}:{account}:{kind}/?*");
                ("ssm", kind, any, false)
            }));
            out
        }
        _ => Vec::new(),
    }
}

/// The ARNs of the replicas the state gives a secret.
fn replicas_of(r: &Resource, arn: &str) -> Vec<String> {
    let mut parts: Vec<&str> = arn.split(':').collect();
    if r.tf_type != "aws_secretsmanager_secret" || parts.len() < 5 {
        return Vec::new();
    }
    let blocks = r.attrs.blocks("replica");
    let regions = blocks.iter().map(|b| b.text("region").unwrap_or("?*"));
    regions
        .map(|region| {
            parts[3] = region;
            parts.join(":")
        })
        .collect()
}

/// `arn:<partition>:rds-db:<region>:<account>:dbuser:<resource id>/<user>` (AWS, "Creating
/// and using an IAM policy for IAM database access"): the instance's `resource_id`
/// (`DbiResourceId`), or the cluster's `cluster_resource_id` (`DbClusterResourceId`, which the
/// page says to use for Aurora). The user is unknown, and so is the id when the state lacks it.
pub(super) fn dbuser_template(r: &Resource, arn: &str) -> Option<(String, bool)> {
    let key = match r.tf_type.as_str() {
        "aws_db_instance" => "resource_id",
        "aws_rds_cluster" => "cluster_resource_id",
        _ => return None,
    };
    let parts: Vec<&str> = arn.split(':').collect();
    let (partition, region, account) = (parts.get(1)?, parts.get(3)?, parts.get(4)?);
    let id = r
        .attrs
        .text(key)
        .filter(|id| !id.is_empty() && !id.contains(['*', '?']));
    Some((
        format!(
            "arn:{partition}:rds-db:{region}:{account}:dbuser:{}/?*",
            id.unwrap_or("?*")
        ),
        id.is_some(),
    ))
}

/// Whose requests a statement is read for: a permission set, or every principal of an account
/// (an SCP's, an RCP's guardrail, docs/guardrail-import.md).
#[derive(Clone, Copy, Debug)]
enum Who<'a> {
    Set(&'a Address),
    Account(&'a str),
}

/// Statements read together: the `Deny` statements of one document under one set of conditions
/// (docs/guardrail-import.md, Decision 16), or one `Allow`.
struct Statements<'s>(Vec<&'s Statement>);

impl Statements<'_> {
    /// Some statement covers `action` on `arn`.
    fn covers(&self, action: &str, arn: &str) -> bool {
        self.0.iter().any(|st| {
            st.action.covers(action, false)
                && st.resource.as_ref().is_none_or(|r| r.covers(arn, true))
        })
    }

    /// Some statement covers `action` on every value of the template.
    fn covers_every(&self, action: &str, t: &Template<'_>) -> bool {
        self.0.iter().any(|st| {
            st.action.covers(action, false)
                && st.resource.as_ref().is_none_or(|r| r.covers_every(t, true))
        })
    }

    /// Some statement covers `action` on some value of the template.
    fn covers_some(&self, action: &str, t: &Template<'_>) -> bool {
        self.0.iter().any(|st| {
            st.action.covers(action, false)
                && st.resource.as_ref().is_none_or(|r| r.covers_some(t, true))
        })
    }

    /// Some statement covers `action` on every name of the template that `made` allows.
    fn covers_created(&self, action: &str, made: &[Match], t: &Template<'_>) -> bool {
        self.0.iter().any(|st| {
            st.action.covers(action, false)
                && Match::covers_every_of(st.resource.as_ref(), made, t, true)
        })
    }

    /// A deny of `what` holds: every row that gives it is covered (`rows`: each row's action and
    /// whether it is). When some are and some are not, a note names the rest.
    fn complete(
        &self,
        rows: &[(&str, bool)],
        owner: &str,
        notes: &mut Notes,
        what: impl FnOnce() -> String,
    ) -> bool {
        if !rows.iter().any(|(_, c)| *c) {
            return false;
        }
        let left: BTreeSet<&str> = rows.iter().filter(|(_, c)| !*c).map(|(a, _)| *a).collect();
        if left.is_empty() {
            return true;
        }
        let dropped = notes.denies(
            owner,
            format!(
                "a Deny denies no {}: {} also give it, and no Deny of the document covers them there",
                what(),
                left.into_iter().collect::<Vec<_>>().join(", ")
            ),
        );
        dropped.is_read_in("Reading::may_deny");
        false
    }
}

/// A statement as the rows read it: one whose `iam:PassedToService` condition limits it to
/// `iam:PassRole` names only that action; `None` when it names no `iam:PassRole` at all.
fn narrowed(st: &Statement) -> Option<Statement> {
    if !pass_role_only(st) {
        return Some(st.clone());
    }
    st.action.covers("iam:PassRole", false).then(|| Statement {
        action: Match::Is(vec!["iam:PassRole".to_string()]),
        ..st.clone()
    })
}

/// The action that takes up a session of Session Manager again.
const RESUME: &str = "ssm:ResumeSession";

/// Whether a statement is limited to the sessions its caller started: "The value of this tag is the user
/// ID of the caller, which matches the ${aws:userid} policy variable" (Session Manager, additional sample
/// IAM policies). The prefix of a session's ARN is no such limit: `bob-*` matches the sessions of `bob-2`.
fn own_sessions(st: &Statement) -> bool {
    st.condition.iter().flatten().any(|c| {
        c.key == "ssm:resourcetag/aws:ssmmessages:session-id"
            && matches!(c.operator.as_str(), "StringEquals" | "StringLike")
            && !c.values.is_empty()
            && c.values.iter().all(|v| v == "${aws:userid}")
    })
}

/// Whether the conditions the rows read leave a statement something to say of `action`: a condition on
/// `iam:PassedToService` limits it to `iam:PassRole`, and one to the caller's own sessions makes
/// [`RESUME`] give nothing.
pub(super) fn gives(st: &Statement, action: &str) -> bool {
    !(pass_role_only(st) || (action == RESUME && own_sessions(st)))
}

/// Whether a statement names an action that writes an instance through the resource type `kind`.
fn writes_through(st: &Statement, kind: &str) -> bool {
    ROWS.iter().any(|r| {
        matches!(r.reading, RowReading::Copies(types) if types.contains(&kind))
            && st.action.covers(r.action, false)
    })
}

/// What a role's trust policy says.
#[derive(Default)]
struct Trust {
    /// `None`: left out (anyone).
    trusts: Option<Vec<(Identity, Proof)>>,
    /// Some service may run as it: `iam:PassRole` on it is a `pass`.
    service: bool,
    /// The services it names, for `iam:PassedToService`.
    services: Vec<String>,
}

/// How a document is attached to a set, which says the actions that remove it
/// (docs/grant-scope.md, Adds and removes).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Attached {
    /// An inline policy of the role or the user itself.
    Inline,
    /// A managed policy attached to the role or the user itself, by ARN.
    Managed(String),
    /// An inline policy of a group the user is in, by the group's ARN.
    GroupInline(Option<String>),
    /// A managed policy attached to a group the user is in: the group's ARN and the policy's.
    GroupManaged(Option<String>, String),
}

/// One policy of a set: who the note names, how it is attached, and its statements.
struct Policy {
    owner: String,
    /// The name base of its `Policy` declaration, when it holds a deny.
    base: String,
    attached: Attached,
    /// The resource that is this attachment: an inline policy resource, or the attachment of a
    /// managed policy to this set. `None` for an `inline_policy` block, `managed_policy_arns`
    /// and a group's documents copied to its users.
    terraform: Option<Address>,
    statements: Vec<Statement>,
    /// Whether the state proves that the set has it.
    attachment: Proof,
    /// The Denies of one that the set may not have.
    doubted: Vec<Statement>,
    /// Its document is not read, so it may hold a Deny.
    lost: Option<Dropped>,
    /// An AWS managed policy whose document the import read, from the state or the table.
    known_managed: bool,
}

impl Policy {
    /// The policy as it is read when the state shows that the set has it, or does not.
    fn on(mut self, sure: bool) -> Policy {
        self.attachment = self.attachment.and(Proof::when(sure));
        if !sure {
            let all = std::mem::take(&mut self.statements).into_iter();
            (self.doubted, self.statements) = all.partition(|st| st.effect == Effect::Deny);
        }
        self
    }
}

/// The statements of a document, and what it is where it is not read.
type Parsed = (Vec<Statement>, Option<Dropped>);

/// A `Policy` declaration: a document of a set that holds a `Deny`, one per attachment
/// (Decision 2).
struct DocInfo<'a> {
    identity: Identity,
    /// The holder is a role (else a user).
    role: bool,
    holder_arn: Option<&'a str>,
    account: Option<String>,
    attached: Attached,
    /// What a note calls it: its resource, else the document on its holder.
    label: String,
}

/// The set a principal of the state may create in an account: its kind, the account, and each
/// creator with the resources its `Create…` statements allow (docs/grant-scope.md, Created
/// principals).
struct Created<'a> {
    identity: Identity,
    role: bool,
    account: String,
    creators: Vec<(&'a Address, Vec<Match>)>,
    /// The boundary its creators' `iam:PermissionsBoundary` condition forces on it, by the
    /// document's ARN, and the guardrail made from it (docs/guardrail-import.md, Decision 10).
    boundary: Option<(String, Identity)>,
}

/// The permissions boundary of a role or a user of the state whose document the import reads
/// (docs/guardrail-import.md, Decision 8).
struct Bound<'a> {
    set: &'a Address,
    role: bool,
    set_arn: Option<&'a str>,
    /// The document's ARN, its owner as notes name it, its statements.
    doc: String,
    owner: String,
    statements: Vec<Statement>,
    /// The document is not read whole.
    lost: Option<Dropped>,
    guard: Identity,
}

impl<'a> Who<'a> {
    fn set(self) -> Option<&'a Address> {
        match self {
            Who::Set(s) => Some(s),
            Who::Account(_) => None,
        }
    }
}

impl Created<'_> {
    /// The names `who` may create it with: a set's own `Create…` resources, or for an account
    /// every creator's when the set is created in it. `None`: `who` does not create it.
    fn made_by(&self, who: Who<'_>) -> Option<Vec<Match>> {
        match who {
            Who::Set(set) => self
                .creators
                .iter()
                .find(|(a, _)| *a == set)
                .map(|(_, m)| m.clone()),
            Who::Account(a) => (self.account == a && !self.creators.is_empty())
                .then(|| self.creators.iter().flat_map(|(_, m)| m.clone()).collect()),
        }
    }

    /// The ARNs a created principal of its kind may have in its account.
    fn template(&self) -> String {
        format!(
            "arn:aws:iam::{}:{}/?*",
            self.account,
            if self.role { "role" } else { "user" }
        )
    }
}

pub(super) struct Reading<'p, 'a> {
    p: &'p Pass<'a>,
    ids: &'a Ids<'a>,
    notes: &'p mut Notes,
    outside: &'p mut Outside,
    /// The accounts of the roles and users of the state.
    own: BTreeSet<&'a str>,
    /// The roles and the users in state order.
    principals: Vec<&'a Resource>,
    /// The roles and users by ARN.
    by_arn: HashMap<&'a str, &'a Resource>,
    customer: HashMap<&'a str, &'a Resource>,
    names: Names<'a>,
    /// The groups each user is or may be in, and the customer policies attached to each role and user, its
    /// groups' included.
    groups_of: HashMap<&'a Address, Vec<On<Group<'a>>>>,
    attached: HashMap<&'a Address, Vec<&'a str>>,
    declared: Vec<Declared<'a>>,
    trust: HashMap<&'a Address, Trust>,
    /// The notes that name what a set reaches, gathered per set and written once each.
    unknown: BTreeMap<&'a Address, BTreeSet<String>>,
    unmodeled: BTreeMap<(&'a Address, String), Unmodeled>,
    /// The services with no row whose actions a set's statements name, by set and whether the
    /// statement is a Deny (P46, O3).
    silent: BTreeMap<(&'a Address, bool), BTreeSet<String>>,
    /// The actions a set is allowed on a part of a store only, and the patterns that name it, by
    /// set and store (docs/data-policies.md, Decision 2).
    partly: BTreeMap<(&'a Address, &'a Address), Unmodeled>,
    /// The actions on a maintenance window or a session by which a set writes an instance that no
    /// statement of it names so, and the instances (docs/compute-roles.md, Implemented (P51a)).
    windows: BTreeMap<&'a Address, (BTreeSet<&'static str>, BTreeSet<&'a Address>)>,
    /// The `Policy` declarations of every set (Decision 2).
    docs: Vec<DocInfo<'a>>,
    /// The accounts of the queues and topics: a principal of another account is outside the
    /// state, as S3b reads it.
    channel_accounts: BTreeSet<&'a str>,
    /// The sets the principals may create (Decision 8).
    created: Vec<Created<'a>>,
    /// For a principal and a queue or topic of another account, and an action of a row on it:
    /// the conditions under which the channel's policy allows that principal the action, one
    /// list per statement that does (docs/grant-scope.md, Scope: a cross-account name needs
    /// both sides). No entry: the channel's side never allows it.
    cross: HashMap<(&'a Address, &'a Address, &'static str), Vec<Admission>>,
    /// The queues and topics whose resource policy the state does not give
    /// ([`policy_unknown`]): another account's own allow is read as admitted there.
    unknown_policy: HashSet<&'a Address>,
    /// The permissions boundaries the import reads (Decision 8).
    bounds: Vec<Bound<'a>>,
    /// What a same-account resource policy gives a user by its ARN, by user: it passes the
    /// user's boundary (Decision 9).
    past_boundary: HashMap<&'a Address, Vec<Item>>,
    /// The AWS organization the state shows, and the guardrails of its SCPs and RCPs
    /// (docs/guardrail-import.md, Decisions 1 to 7).
    org: Option<org::Organization<'a>>,
    org_guards: Vec<org::OrgGuard<'a>>,
    /// The resource policy of each component that may have one, and what is made from them before
    /// any set is read (docs/data-policies.md, Decisions 3 and 4).
    resource_policies: HashMap<&'a Address, resource::ResourcePolicy>,
    guards: Vec<resource::Guard<'a>>,
    derived: Vec<resource::Derived<'a>>,
    /// What the public policy of a bucket whose public access block is on still gives the sets of
    /// its own account.
    kept_in_account: BTreeMap<&'a Address, Vec<Item>>,
    /// The guardrails of a bucket policy's Denies that also keep its public access block.
    block_kept: Vec<usize>,
    /// Whom each key whose policy the import reads lets in (Decision 6).
    admissions: BTreeMap<&'a Address, Vec<keys::Entry>>,
    /// The stores whose reader needs a key itself, with their keys (Decision 7).
    sealed: BTreeMap<&'a Address, Vec<&'a Address>>,
    /// What the policies of the keys and of the sealed stores give everyone.
    for_everyone: Vec<Item>,
    /// What each secret unlocks (Decision 9).
    unlocks: Unlocks,
    /// The restored copies of the databases (Decision 10).
    copies: Vec<databases::DbCopy<'a>>,
    /// The sets that read a secret which may hold a login of a cluster, with the cluster.
    data_api: HashSet<(&'a Address, &'a Address)>,
    /// A ceiling is being read: what it allows is no request of a set.
    in_ceiling: bool,
    /// What the statements of each set allow of the actions that are the second half of a row
    /// ([`Way::also`]).
    seconds: HashMap<&'a Address, Vec<Statement>>,
    /// The `Deny`s without a condition of each set on what calls a function through a URL.
    denied_urls: HashMap<&'a Address, Vec<Statement>>,
}

/// One `Allow` of a channel's resource policy that lets a principal of another account take an
/// action ([`Reading::cross`]).
struct Admission {
    /// Its conditions the import reads: none when it admits the principal as anyone.
    conditions: Vec<Condition>,
    /// The keys of its conditions the import does not read.
    unread: Vec<String>,
    /// Whether it surely lets the principal do that.
    proof: Proof,
    /// The resource it comes from.
    owner: String,
}

/// The actions and the ARN patterns of a set's statements, of one service, that name nothing the
/// import declares.
type Unmodeled = (BTreeSet<String>, BTreeSet<String>);

/// `vpc-1` of `aws:SourceVpc`, and the like: how each key the import reads maps to a network.
enum Key {
    Vpc,
    Endpoint,
}

impl<'p, 'a> Reading<'p, 'a> {
    pub(super) fn new(p: &'p Pass<'a>, notes: &'p mut Notes, outside: &'p mut Outside) -> Self {
        let ids: &'a Ids<'a> = p.ids;
        let principals: Vec<&'a Resource> = ids.of_types(&["aws_iam_role", "aws_iam_user"]);
        let by_arn: HashMap<&str, &Resource> = principals
            .iter()
            .filter_map(|r| Some((r.arn()?, *r)))
            .collect();
        let own = principals
            .iter()
            .filter_map(|r| r.arn()?.split(':').nth(4))
            .filter(|a| !a.is_empty())
            .collect();
        let names = Names::new(ids);
        let users = ids.of_type("aws_iam_user").iter();
        let groups_of = users.map(|u| (&u.address, names.groups_of(u))).collect();
        let mut reading = Reading {
            p,
            ids,
            notes,
            outside,
            own,
            by_arn,
            customer: customer_policies(ids),
            groups_of,
            attached: HashMap::new(),
            names,
            declared: Vec::new(),
            principals,
            trust: HashMap::new(),
            unknown: BTreeMap::new(),
            unmodeled: BTreeMap::new(),
            silent: BTreeMap::new(),
            partly: BTreeMap::new(),
            windows: BTreeMap::new(),
            docs: Vec::new(),
            created: Vec::new(),
            cross: HashMap::new(),
            unknown_policy: HashSet::new(),
            bounds: Vec::new(),
            past_boundary: HashMap::new(),
            org: None,
            org_guards: Vec::new(),
            resource_policies: HashMap::new(),
            guards: Vec::new(),
            derived: Vec::new(),
            kept_in_account: BTreeMap::new(),
            block_kept: Vec::new(),
            admissions: BTreeMap::new(),
            sealed: BTreeMap::new(),
            for_everyone: Vec::new(),
            unlocks: Unlocks::default(),
            copies: Vec::new(),
            data_api: HashSet::new(),
            in_ceiling: false,
            seconds: HashMap::new(),
            denied_urls: HashMap::new(),
            channel_accounts: ids
                .of_types(&["aws_sqs_queue", "aws_sns_topic"])
                .iter()
                .filter_map(|r| r.arn()?.split(':').nth(4))
                .collect(),
        };
        for r in &reading.principals {
            let mut arns: Vec<&str> = reading
                .names
                .attached(r)
                .iter()
                .map(|a| a.what.arn)
                .collect();
            for g in reading.groups_of.get(&r.address).into_iter().flatten() {
                let of = reading.names.attached_to_group(g.what, r);
                arns.extend(of.iter().map(|a| a.what.arn));
            }
            arns.retain(|a| reading.customer.contains_key(a));
            reading.attached.insert(&r.address, arns);
        }
        reading.declared = reading.declared_targets();
        for account in reading.own.clone() {
            reading.account(account);
        }
        reading
    }

    /// The `Account` of the AWS account `id` (Decision 4).
    fn account(&mut self, id: &str) -> Identity {
        self.outside.accounts.get(
            &format!("aws:{id}"),
            || {
                format!(
                    "AwsAccount{}",
                    id.chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                        .collect::<String>()
                )
            },
            id,
        )
    }

    /// The account of an ARN, when it names one.
    fn arn_account(arn: &str) -> Option<&str> {
        account_in(Some(arn))
    }

    /// The account of the principal at `address`.
    fn account_of(&self, who: Who<'a>) -> Option<&'a str> {
        match who {
            Who::Set(s) => self.account_of_set(s),
            Who::Account(a) => Some(a),
        }
    }

    fn account_of_set(&self, address: &Address) -> Option<&'a str> {
        self.principals
            .iter()
            .find(|r| &r.address == address)
            .and_then(|r| r.arn())
            .and_then(Self::arn_account)
    }

    /// The declarations of the file a statement may name, in state order.
    fn declared_targets(&self) -> Vec<Declared<'a>> {
        let kinds = [
            ("aws_sqs_queue", Target::Queue),
            ("aws_sns_topic", Target::Topic),
            ("aws_lambda_function", Target::Function),
            (calls::CALLS, Target::Calls),
            (calls::URL, Target::Url),
            (apis::CHANNEL, Target::Api),
            ("aws_instance", Target::Instance),
            ("aws_db_instance", Target::Database),
            ("aws_rds_cluster", Target::Database),
            ("aws_elasticache_replication_group", Target::Cache),
            ("aws_elasticache_cluster", Target::Cache),
            ("aws_s3_bucket", Target::Bucket),
            ("aws_dynamodb_table", Target::Table),
            ("aws_secretsmanager_secret", Target::Secret),
            ("aws_kms_key", Target::Key),
            (images::ECR, Target::Repository),
            (images::ECR_PUBLIC, Target::Repository),
            ("aws_iam_role", Target::Role),
            ("aws_iam_user", Target::User),
        ];
        let types: Vec<&str> = kinds.iter().map(|(t, _)| *t).collect();
        let compute = self.p.compute;
        let repositories = self.p.repository_ways();
        let buckets = self.p.bucket_ways();
        let more = compute.list.iter().map(|c| Declared {
            address: &c.of.address,
            target: c.target,
            arn: &c.arn,
            dbuser: None,
            db_instance: false,
            tenants: false,
            lists: false,
            multi_region: false,
            copies: Vec::new(),
            replicas: Vec::new(),
            ways: Some(&c.ways),
        });
        self.ids
            .of_types(&types)
            .into_iter()
            .filter(|r| r.tf_type.starts_with("aws_iam_") || self.p.is_declared(&r.address))
            .filter_map(|r| {
                let target = kinds.iter().find(|(t, _)| *t == r.tf_type)?.1;
                let arn = r.arn()?;
                Some(Declared {
                    address: &r.address,
                    target,
                    arn,
                    dbuser: dbuser_template(r, arn),
                    db_instance: r.tf_type == "aws_db_instance",
                    tenants: databases::may_have_tenants(r),
                    lists: r.tf_type == "aws_s3_bucket",
                    multi_region: r.attrs.flag("multi_region") == Some(true),
                    copies: copy_templates(self.ids, r, arn),
                    replicas: match target {
                        // Its ARN and what follows it are among the ways.
                        Target::Api => Vec::new(),
                        Target::Calls | Target::Url => {
                            let f = calls::function_of(self.ids, r)?;
                            calls::forms(r, f).split_off(1)
                        }
                        _ => replicas_of(r, arn),
                    },
                    ways: match target {
                        Target::Instance => compute.instances.get(&r.address).map(|(_, w)| w),
                        Target::Role => compute.passed.get(&r.address),
                        Target::Function => Some(&compute.functions),
                        Target::Calls => Some(&compute.calls),
                        Target::Api => compute.apis.get(&r.address),
                        Target::Repository => repositories.get(&r.address),
                        Target::Bucket => buckets.get(&r.address),
                        _ => None,
                    },
                })
            })
            .chain(more)
            .collect()
    }

    /// The sets of the roles and the users, in state order, then the sets they may create.
    pub(super) fn sets(&mut self) -> Vec<Draft> {
        self.read_organization();
        let principals = self.principals.clone();
        for r in principals.iter().filter(|r| r.tf_type == "aws_iam_role") {
            let trust = self.read_trust(r);
            self.trust.insert(&r.address, trust);
        }
        let mut drafts: Vec<Draft> = principals
            .iter()
            .map(|r| {
                let trusts = if r.tf_type == "aws_iam_role" {
                    self.trust[&r.address].trusts.clone()
                } else {
                    Some(Vec::new())
                };
                let mut d = Draft::new(
                    Identity::Resource(r.address.clone()),
                    super::build::base_name(r),
                    r.address.to_string(),
                    trusts,
                );
                d.account = r.arn().and_then(Self::arn_account).map(|a| self.account(a));
                d
            })
            .collect();
        // A same-account trust that names a set is enough on its own (Decision 6): the import no
        // longer writes the assume P45's D-trust needed.
        let mut policies: Vec<Vec<Policy>> = Vec::new();
        for (i, r) in principals.iter().enumerate() {
            self.doubt_attachments(&r.address);
            if let Some(boundary) = r
                .attrs
                .text("permissions_boundary")
                .filter(|b| !b.is_empty())
            {
                match self.boundary_document(boundary, &r.address) {
                    Some((owner, (statements, lost))) => {
                        self.bounds.push(Bound {
                            set: &r.address,
                            role: r.tf_type == "aws_iam_role",
                            set_arn: r.arn(),
                            doc: boundary.to_string(),
                            owner,
                            statements,
                            lost,
                            guard: Identity::Guardrail {
                                key: format!("boundary:{}", r.address),
                                label: format!("the permissions boundary of {}", r.address),
                                terraform: Some(r.address.clone()),
                            },
                        });
                    }
                    None => {
                        let dropped = self.notes.denies(
                            &r.address,
                            format!(
                                "the permissions boundary {boundary} is not in the state or in the \
                                 table of managed policies; no ceiling is written for it"
                            ),
                        );
                        let any = self.may_deny_all(dropped, Who::Set(&r.address));
                        drafts[i].deny.extend(any);
                    }
                }
            }
            policies.push(self.policies(r));
        }
        // The documents that hold a Deny the import reads are `Policy` declarations (Decision 2).
        for (i, r) in principals.iter().enumerate() {
            for policy in &policies[i] {
                if policy.statements.iter().any(|st| self.kept_deny(st)) {
                    self.docs.push(DocInfo {
                        identity: Identity::Document {
                            doc: policy.owner.clone(),
                            holder: Box::new(Identity::Resource(r.address.clone())),
                            terraform: policy.terraform.clone(),
                        },
                        role: r.tf_type == "aws_iam_role",
                        holder_arn: r.arn(),
                        account: r.arn().and_then(Self::arn_account).map(str::to_string),
                        attached: policy.attached.clone(),
                        label: match &policy.terraform {
                            Some(t) => t.to_string(),
                            None => format!("{} on {}", policy.owner, r.address),
                        },
                    });
                }
            }
        }
        self.note_compute_actions(&principals, &policies);
        self.find_created(&principals, &policies);
        self.find_encryption();
        self.unlocks = self.p.unlocks().clone();
        self.find_copies(&principals, &policies);
        self.read_policies(&policies);
        self.find_data_api(&principals, &policies);
        self.find_seconds(&principals, &policies);
        self.read_cross_admissions();
        for (i, r) in principals.iter().enumerate() {
            for policy in std::mem::take(&mut policies[i]) {
                let doc = Identity::Document {
                    doc: policy.owner.clone(),
                    holder: Box::new(Identity::Resource(r.address.clone())),
                    terraform: policy.terraform.clone(),
                };
                let is_doc = self.docs.iter().any(|d| d.identity == doc);
                let (mut allow, mut deny) = (Vec::new(), Vec::new());
                let mut written = 0;
                for st in &policy.statements {
                    written += self.read_statement(
                        st,
                        &policy.owner,
                        Who::Set(&r.address),
                        None,
                        &mut allow,
                        &mut deny,
                    );
                }
                for item in &mut allow {
                    item.proof = item.proof.and(policy.attachment);
                }
                deny.extend(self.doc_denies(
                    &policy.statements,
                    &policy.owner,
                    Who::Set(&r.address),
                    None,
                ));
                for st in &policy.doubted {
                    let dropped = Dropped::without_note("the state does not show whose it is");
                    deny.extend(self.may_deny(dropped, st, Who::Set(&r.address), None));
                }
                if let Some(lost) = policy.lost {
                    deny.extend(self.may_deny_all(lost, Who::Set(&r.address)));
                }
                if is_doc {
                    drafts[i].docs.push(Doc {
                        identity: doc,
                        base: policy.base.clone(),
                        // With no resource of its own, `drift` keys it by this label, which it
                        // rebuilds from the identity (the document, then the set).
                        label: match &policy.terraform {
                            Some(t) => t.to_string(),
                            None => format!("{} on {}", policy.owner, r.address),
                        },
                        allow,
                        deny,
                    });
                } else {
                    drafts[i].allow.extend(allow);
                    drafts[i].deny.extend(deny);
                }
                // A managed policy of the table that gives nothing says so (P46): its owner is
                // its ARN. One whose every action the table knows gives nothing (the logs of
                // AWSLambdaBasicExecutionRole) is quiet, as those actions are.
                let known_nothing =
                    |a: &String| iam_actions::NOTHING.iter().any(|n| iam::glob(n, a, false));
                let names_more = policy.statements.iter().any(|st| {
                    st.effect == Effect::Allow
                        && match &st.action {
                            Match::Is(actions) => !actions.iter().all(known_nothing),
                            Match::Not(_) => true,
                        }
                });
                if written == 0 && names_more && policy.known_managed {
                    self.notes.less(
                        &r.address,
                        format!(
                            "{} gives no deed of the action table; read as giving nothing",
                            policy.owner
                        ),
                    );
                }
            }
        }
        self.doubt_unshown_policies();
        let grantable = self.read_resource_policies(&mut drafts);
        self.admit(&mut drafts);
        self.write_boundaries();
        self.write_gathered_notes();
        // The external component of S3b for another account runs as that account's set and lives
        // in it (docs/grant-scope.md, Outsiders: joined with S3b).
        let joins: Vec<(String, Identity)> = self
            .outside
            .drafts
            .iter()
            .filter_map(|d| {
                let id = d
                    .label
                    .strip_prefix("arn:aws:iam::")?
                    .strip_suffix(":root")?;
                let external = Identity::Account(id.to_string());
                self.p
                    .has_identity(&external)
                    .then(|| (id.to_string(), d.identity.clone()))
            })
            .collect();
        for (id, set) in joins {
            let account = self.account(&id);
            let external = Identity::Account(id);
            self.outside.joins.push((external.clone(), set));
            self.outside.placed.push((external, account));
        }
        let created = std::mem::take(&mut self.created);
        for c in &created {
            let account = self.account(&c.account);
            let creators: Vec<Identity> = c
                .creators
                .iter()
                .map(|(a, _)| Identity::Resource((*a).clone()))
                .collect();
            let (kind, base) = if c.role {
                ("role", "IamRoleCreated")
            } else {
                ("user", "IamUserCreated")
            };
            // The creator writes a new role's trust policy, so it may name itself; a user is held
            // through its keys.
            // Nothing at work goes through it ([`Proves::NoStep`](super::proves::Proves::NoStep)).
            let trusts = match c.role {
                true => creators
                    .iter()
                    .map(|i| (i.clone(), Proof::Proven))
                    .collect(),
                false => Vec::new(),
            };
            let (suffix, with) = match &c.boundary {
                Some((doc, _)) => {
                    let short = doc.rsplit('/').next().unwrap_or(doc);
                    (camel(short), format!(" with the boundary {short}"))
                }
                None => (String::new(), String::new()),
            };
            let mut d = Draft::new(
                c.identity.clone(),
                format!("{base}{}{suffix}", c.account),
                format!("a {kind} created in {}{with}", c.account),
                Some(trusts),
            );
            d.account = Some(account);
            d.created_by = creators;
            drafts.push(d);
        }
        self.created = created;
        self.give_granted(&mut drafts, &grantable);
        self.write_guards(&mut drafts);
        self.write_admissions(&drafts);
        self.write_org_guards(&mut drafts);
        let homes: Vec<Option<Identity>> = {
            let sets = drafts.iter().chain(&self.outside.drafts);
            sets.map(|d| d.account.clone()).collect()
        };
        self.doubt_guardrails(&homes);
        self.write_derived(&mut drafts);
        self.write_copies(&mut drafts);
        let unlocks = std::mem::take(&mut self.unlocks);
        logins::write(self.p, unlocks, self.notes, self.outside, &mut drafts);
        self.unread_parts(false);
        self.names.note_unplaced(self.notes);
        self.place_components();
        // No row says who rewrites the policy of a project.
        let shared = |d: &&Declared<'_>| d.target.has_policy() && d.target != Target::Project;
        for d in self.declared.iter().filter(shared) {
            self.outside
                .shareable
                .push(Identity::Resource(d.address.clone()));
        }
        drafts
    }

    /// What the import does not read of the actions on compute that each set holds
    /// (docs/compute-roles.md, Implemented (P51a)).
    fn note_compute_actions(&mut self, principals: &[&'a Resource], policies: &[Vec<Policy>]) {
        let trusts = principals
            .iter()
            .filter(|r| r.tf_type == "aws_iam_role")
            .map(|r| {
                let mut services = Vec::new();
                for st in trust_statements(r) {
                    if let Principal::Object {
                        service, federated, ..
                    } = st.principal
                    {
                        services.extend(service);
                        services.extend(federated);
                    }
                }
                (*r, services)
            });
        let compute = compute_actions::Aws::new(self.ids, self.p.compute, trusts);
        for (r, policies) in principals.iter().zip(policies) {
            let mut allows = Vec::new();
            let mut denies = Vec::new();
            for policy in policies {
                let managed = policy.known_managed.then(|| {
                    let owner = policy.owner.as_str();
                    owner.rsplit('/').next().unwrap_or(owner)
                });
                for st in &policy.statements {
                    match st.effect {
                        Effect::Allow => allows.push((st, managed)),
                        Effect::Deny if st.condition.iter().flatten().next().is_none() => {
                            denies.push(st)
                        }
                        Effect::Deny => {}
                    }
                }
            }
            let bound = self.bounds.iter().find(|b| b.set == &r.address);
            if let Some(b) = bound {
                denies.extend(b.statements.iter().filter(|st| {
                    st.effect == Effect::Deny && st.condition.iter().flatten().next().is_none()
                }));
            }
            let boundary = bound.map(|b| b.statements.as_slice());
            compute
                .held(
                    r.arn().and_then(Self::arn_account),
                    &allows,
                    &denies,
                    boundary,
                )
                .write(r.address.as_str(), self.ids, self.notes);
        }
    }

    /// The owner and the statements of a boundary document: a customer policy of the state, or
    /// one of the table of managed policies (Decision 8). `None`: the import cannot read it.
    fn boundary_document(&mut self, arn: &str, on: &Address) -> Option<(String, Parsed)> {
        if let Some(c) = self.customer.get(arn).copied() {
            let owner = c.address.to_string();
            let read = self.parse(&owner, c.attrs.text("policy"));
            return Some((owner, read));
        }
        match managed_doc(self.ids, arn) {
            ManagedDoc::Unknown(_) => None,
            doc => {
                let (statements, read) = doc.read(arn, on, self.notes);
                Some((arn.to_string(), (statements, read.err())))
            }
        }
    }

    /// The ceiling and the deny of a boundary document, read for the set `set` (Decision 8): the
    /// allows as an identity policy's, with no ceiling when they allow everything, and the denies
    /// as an identity policy's (Decision 16). An `Allow` with an unread condition is read without
    /// it, a `Deny` with one is dropped, each with its note.
    fn read_boundary(
        &mut self,
        owner: &str,
        statements: &[Statement],
        lost: Option<Dropped>,
        set: &'a Address,
    ) -> (Option<Vec<Item>>, Vec<Item>) {
        let (mut allow, mut deny) = (Vec::new(), Vec::new());
        self.in_ceiling = true;
        for st in statements {
            self.read_statement(st, owner, Who::Set(set), None, &mut allow, &mut deny);
        }
        self.in_ceiling = false;
        let allow = self.prove_ceiling(allow, statements);
        deny.extend(self.doc_denies(statements, owner, Who::Set(set), None));
        if let Some(lost) = lost {
            deny.extend(self.may_deny_all(lost, Who::Set(set)));
        }
        let star = Grantee::Pattern("*".to_string());
        let mut proof = Proof::Proven;
        let everything = Deed::SEVEN.iter().all(|d| {
            let mut stars = allow
                .iter()
                .filter(|i| i.deed == *d && i.target == star && i.conditions.is_empty())
                .peekable();
            let some = stars.peek().is_some();
            let steps = [Deed::Read, Deed::Write, Deed::Delete, Deed::Assume].contains(d);
            if steps && !stars.any(|i| i.proof.is_proven()) {
                proof = Proof::Assumed;
            }
            some
        });
        if everything && !proof.is_proven() {
            let dropped = Dropped::without_note("a ceiling that may allow less than everything");
            deny.extend(self.may_deny_all(dropped, Who::Set(set)));
        }
        ((!everything).then_some(allow), deny)
    }

    /// The guardrail of each permissions boundary the import reads (Decision 8), and of each
    /// boundary a creator forces on the sets it creates (Decision 10). The ceiling also holds what
    /// passes the boundary ([`Self::pass_boundary`]).
    fn write_boundaries(&mut self) {
        for i in 0..self.bounds.len() {
            let (set, owner, statements, lost) = {
                let b = &self.bounds[i];
                (b.set, b.owner.clone(), b.statements.clone(), b.lost)
            };
            let (mut allow, deny) = self.read_boundary(&owner, &statements, lost, set);
            if let Some(allow) = allow.as_mut() {
                allow.extend(self.past_boundary.get(set).into_iter().flatten().cloned());
            }
            let base = super::build::base_name(
                self.principals
                    .iter()
                    .find(|r| &r.address == set)
                    .expect("a bound is of a principal"),
            );
            let suffix = base
                .strip_prefix("IamRole")
                .or_else(|| base.strip_prefix("IamUser"))
                .unwrap_or(&base);
            let account = self
                .account_of_set(set)
                .map(str::to_string)
                .map(|a| self.account(&a));
            let guard = GuardDraft {
                identity: self.bounds[i].guard.clone(),
                base: format!("Boundary{suffix}"),
                label: format!("the permissions boundary of {set}"),
                deny,
                allow,
                bounds: vec![Grantee::Decl(Identity::Resource(set.clone()))],
                over: Vec::new(),
                account,
                managed_from: Vec::new(),
            };
            self.outside.guards.push(guard);
        }
        // A boundary forced at creation, read for one of the creators (they share the account);
        // what it gives on the creator's own created sets is not the created set's.
        for i in 0..self.created.len() {
            let Some((doc, guard)) = self.created[i].boundary.clone() else {
                continue;
            };
            let Some(&(creator, _)) = self.created[i].creators.first() else {
                continue;
            };
            let Some((owner, (statements, lost))) = self.boundary_document(&doc, &creator.clone())
            else {
                continue;
            };
            let (allow, deny) = self.read_boundary(&owner, &statements, lost, creator);
            let created = |i: &Item| matches!(&i.target, Grantee::Decl(Identity::Created(_)));
            let allow = allow.map(|a| a.into_iter().filter(|i| !created(i)).collect());
            let deny = deny.into_iter().filter(|i| !created(i)).collect();
            let c = &self.created[i];
            let short = camel(doc.rsplit('/').next().unwrap_or(&doc));
            let account = c.account.clone();
            let identity = c.identity.clone();
            let label = match self.customer.get(doc.as_str()) {
                Some(r) => format!("the permissions boundary of {}", r.address),
                None => format!("the permissions boundary of {doc}"),
            };
            let base = format!("BoundaryCreated{account}{short}");
            let account = self.account(&account);
            self.outside.guards.push(GuardDraft {
                identity: guard,
                base,
                label,
                deny,
                allow,
                bounds: vec![Grantee::Decl(identity)],
                over: Vec::new(),
                account: Some(account),
                managed_from: Vec::new(),
            });
        }
    }

    /// Whether the import reads a `Deny` statement: one whose conditions it reads and that has
    /// no `NotResource`. Its document is then a `Policy`.
    fn kept_deny(&self, st: &Statement) -> bool {
        st.effect == Effect::Deny
            && self.conditions(st).1.is_empty()
            && !matches!(st.resource, Some(Match::Not(_)))
    }

    /// The account of each declared component, by its ARN (Decision 4).
    ///
    /// Every other component lives where its own resource says, the same way: a load balancer,
    /// an internet gateway, an Aurora instance, and a part of a role (the primary of a Multi-AZ
    /// database, a node of a cache) by the role's resource. A declared target that is a role
    /// (a Multi-AZ database) is placed too, for the scope of its name; the role itself carries
    /// no `account`, its parts do.
    fn place_components(&mut self) {
        let resources = self.ids.resources();
        let find = |a: &Address| resources.iter().find(|r| &r.address == a);
        let mut placed: Vec<(Identity, String)> = self
            .declared
            .iter()
            .filter(|d| !matches!(d.target, Target::Role | Target::User))
            .filter_map(|d| {
                let account = own_account(find(d.address)?)?;
                Some((Identity::Resource(d.address.clone()), account.to_string()))
            })
            .collect();
        for (key, address) in self.p.component_sources() {
            let Some(r) = find(&address).filter(|r| r.tf_type.starts_with("aws_")) else {
                continue;
            };
            if let Some(account) = own_account(r) {
                if !placed.iter().any(|(k, _)| k == &key) {
                    placed.push((key, account.to_string()));
                }
            }
        }
        for (key, account) in placed {
            let a = self.account(&account);
            self.outside.placed.push((key, a));
        }
        super::stores::note_unread(self.ids, "aws_", self.notes);
        // A state with no permission set has not read them yet.
        if self.outside.encrypted.is_empty() {
            self.find_encryption();
        }
    }

    /// The accounts of a state with no role or user: each declared component by its ARN, as
    /// [`place_components`](Self::place_components) reads it in a state with IAM, and each
    /// external component of S3b in the account it stands for. No set is read, so nothing runs
    /// as the external component.
    pub(super) fn place_only(&mut self) {
        self.place_components();
        self.unread_parts(true);
        for id in self.p.external_accounts() {
            let account = self.account(&id);
            self.outside.placed.push((Identity::Account(id), account));
        }
    }

    /// The sets the principals may create: an `Allow` of `iam:CreateRole` or `iam:CreateUser`
    /// on some ARN of the kind in the principal's own account (Decision 8): the actions act on
    /// the caller's account, whatever account the `Resource` names (grant-scope.md, Created
    /// principals). A principal whose ARN names no account may create in every account of the
    /// state, which errs toward reachable.
    fn find_created(&mut self, principals: &[&'a Resource], policies: &[Vec<Policy>]) {
        let every: Vec<&str> = self.own.iter().copied().collect();
        for (i, r) in principals.iter().enumerate() {
            let accounts: Vec<&str> = match r.arn().and_then(Self::arn_account) {
                Some(own) => every.iter().copied().filter(|a| *a == own).collect(),
                None => every.clone(),
            };
            for policy in &policies[i] {
                for st in policy
                    .statements
                    .iter()
                    .filter(|s| s.effect == Effect::Allow && !pass_role_only(s))
                {
                    for (role, action) in [(true, "iam:CreateRole"), (false, "iam:CreateUser")] {
                        if !st.action.covers(action, false) {
                            continue;
                        }
                        for account in &accounts {
                            let kind = if role { "role" } else { "user" };
                            let template = format!("arn:aws:iam::{account}:{kind}/?*");
                            let some = st
                                .resource
                                .as_ref()
                                .is_none_or(|m| m.covers_some(&Template(&template), true));
                            if !some {
                                continue;
                            }
                            let forced = self.forced_boundaries(st);
                            if forced.is_none() {
                                self.notes.beside(
                                    &policy.owner,
                                    format!(
                                        "the condition on iam:PermissionsBoundary of {action} is \
                                         not read; the created {kind} is read with no boundary"
                                    ),
                                );
                            }
                            for boundary in forced.unwrap_or_else(|| vec![None]) {
                                let identity = Identity::Created(match &boundary {
                                    None => format!("{kind}:{account}"),
                                    Some(doc) => format!("{kind}:{account}:{doc}"),
                                });
                                let at = match self
                                    .created
                                    .iter()
                                    .position(|c| c.identity == identity)
                                {
                                    Some(at) => at,
                                    None => {
                                        let boundary = boundary.map(|doc| {
                                            let terraform = self
                                                .customer
                                                .get(doc.as_str())
                                                .map(|r| r.address.clone());
                                            let guard = Identity::Guardrail {
                                                key: format!("boundary:{identity:?}"),
                                                label: format!(
                                                    "the permissions boundary of {}",
                                                    terraform
                                                        .as_ref()
                                                        .map_or(doc.clone(), |t| t.to_string())
                                                ),
                                                terraform,
                                            };
                                            (doc, guard)
                                        });
                                        self.created.push(Created {
                                            identity,
                                            role,
                                            account: account.to_string(),
                                            creators: Vec::new(),
                                            boundary,
                                        });
                                        self.created.len() - 1
                                    }
                                };
                                let resource = st
                                    .resource
                                    .clone()
                                    .unwrap_or_else(|| Match::Is(vec!["*".to_string()]));
                                let c = &mut self.created[at];
                                match c.creators.iter_mut().find(|(a, _)| *a == &r.address) {
                                    Some((_, list)) => list.push(resource),
                                    None => c.creators.push((&r.address, vec![resource])),
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// The boundaries an `Allow` of `Create…` forces through `iam:PermissionsBoundary`
    /// (docs/guardrail-import.md, Decision 10): `[None]` with no such condition; one ARN each
    /// for `StringEquals` or `ArnEquals` naming documents the import reads (several entries of
    /// the key must all hold); `None` when the import cannot read it (another operator, an
    /// `IfExists`, which a request with no boundary meets, or a document it cannot read).
    fn forced_boundaries(&mut self, st: &Statement) -> Option<Vec<Option<String>>> {
        let entries: Vec<&iam::Condition> = st
            .condition
            .iter()
            .flatten()
            .filter(|c| c.key == "iam:permissionsboundary")
            .collect();
        if entries.is_empty() {
            return Some(vec![None]);
        }
        if !entries
            .iter()
            .all(|c| matches!(c.operator.as_str(), "StringEquals" | "ArnEquals"))
        {
            return None;
        }
        let mut values: Vec<String> = entries[0].values.clone();
        values.retain(|v| entries.iter().all(|c| c.values.contains(v)));
        values.sort();
        values.dedup();
        if values.is_empty() {
            return None;
        }
        let readable = |v: &String| {
            self.customer.contains_key(v.as_str())
                || !matches!(managed_doc(self.ids, v), ManagedDoc::Unknown(_))
        };
        if !values.iter().all(readable) {
            return None;
        }
        Some(values.into_iter().map(Some).collect())
    }

    /// The trust policy of a role (docs/iam-import.md, Trust policies).
    fn read_trust(&mut self, role: &'a Resource) -> Trust {
        let mut trust = Trust::default();
        let mut named: Vec<(Identity, Proof)> = Vec::new();
        // Whether it lets anyone in, and whether the state proves it.
        let mut open: Option<Proof> = None;
        let text = role.attrs.text("assume_role_policy");
        let all = text.map(iam::statements);
        if let Some(Err(_)) = all {
            self.notes.less(
                &role.address,
                "the trust policy is not JSON; it is not read",
            );
        }
        let all = all.and_then(Result::ok).unwrap_or_default();
        if all.iter().any(|st| st.effect == Effect::Deny) {
            let dropped = self
                .notes
                .denies(&role.address, "a Deny of the trust policy is not read");
            self.doubt_trust(dropped, &role.address);
        }
        let target = Identity::Resource(role.address.clone());
        for st in trust_statements(role) {
            let keys = st.condition_keys().map(|mut keys| {
                keys.retain(|k| !self.p.compute.any_pod(k));
                keys
            });
            // An identity of a provider holds a token of it only as the condition of the trust asks, and a role is
            // assumed with keys by one action alone.
            let mut proof = Proof::when(
                st.condition.iter().flatten().next().is_none()
                    && st.action.covers("sts:AssumeRole", false),
            );
            if let Some(keys) = keys.filter(|k| !k.is_empty()) {
                proof = self.notes.gives(
                    &role.address,
                    format!(
                        "the condition on {} of the trust policy is not read",
                        keys.into_iter().collect::<Vec<_>>().join(", ")
                    ),
                );
            }
            let (aws, service, federated) = match &st.principal {
                Principal::Any => (vec!["*".to_string()], Vec::new(), Vec::new()),
                Principal::Object {
                    aws,
                    service,
                    federated,
                    ..
                } => (
                    aws.clone().unwrap_or_default(),
                    service.clone(),
                    federated.clone(),
                ),
                Principal::None => continue,
            };
            trust.service |= !service.is_empty();
            trust.services.extend(service.iter().cloned());
            for s in &service {
                if !MODELED_SERVICES.contains(&s.as_str()) && !self.p.compute.runs(&role.address, s)
                {
                    self.notes.less(
                        &role.address,
                        format!("{s} may run code as the role; that is not modeled"),
                    );
                }
            }
            for provider in federated {
                let base = federated_base(&provider);
                let account = self.provider_account(&provider);
                let d = self.outside.get(&provider, || base);
                // It takes a token of the provider.
                let assume = Item::on(Deed::Assume, target.clone(), Proof::Assumed);
                d.allow.push(assume);
                d.account = Some(account);
                named.push((d.identity.clone(), Proof::Assumed));
            }
            for principal in aws {
                if principal == "*" {
                    open = Some(open.map_or(proof, |p| p.or(proof)));
                    let d = self.outside.get("*", || "IdentityAnyone".to_string());
                    // It takes the credentials of some account, and those of a set may be denied it.
                    let assume = Item::on(Deed::Assume, target.clone(), Proof::Assumed);
                    d.allow.push(assume);
                    continue;
                }
                let account = account_of(&principal);
                let root = principal == account || principal == account_label(account);
                if self.own.contains(account) {
                    if root {
                        // The account itself: any set of it whose own allow permits the assume
                        // (Decision 4: an account in `trusts`).
                        named.push((self.account(account), proof));
                    } else if let resource::Named::Principal { of, session } =
                        self.named(&principal)
                    {
                        // One session of a role is not every one.
                        let proof = proof.and(Proof::when(!session));
                        named.push((Identity::Resource(of.address.clone()), proof));
                        if of.arn().and_then(Self::arn_account)
                            == role.arn().and_then(Self::arn_account)
                        {
                            let assume = Item::on(Deed::Assume, target.clone(), proof);
                            self.pass_boundary(of, session, &[assume]);
                        }
                    } else {
                        self.notes.less(
                            &role.address,
                            format!("the trust names {principal}, which is not in the state"),
                        );
                    }
                    continue;
                }
                let identity = self.outside_account(account);
                let d = self
                    .outside
                    .drafts
                    .iter_mut()
                    .find(|d| d.identity == identity)
                    .expect("made by outside_account");
                // Its own policies are in no state, and the trust may name one principal of the account.
                let assume = Item::on(Deed::Assume, target.clone(), Proof::Assumed);
                d.allow.push(assume);
                named.push((identity, proof.and(Proof::when(root))));
            }
        }
        if open == Some(Proof::Assumed) {
            // A role with no `trusts` lets anyone in, which has no name to mark.
            let dropped = Dropped::without_note("the trust that lets anyone in has a condition");
            self.doubt_trust(dropped, &role.address);
        }
        trust.trusts = open.is_none().then_some(named);
        trust
    }

    /// The set of another AWS account, which lives in that account (Decision 7).
    fn outside_account(&mut self, account: &str) -> Identity {
        let a = self.account(account);
        let label = account_label(account);
        let d = self.outside.get(&label, || {
            format!(
                "IdentityAccount{}",
                account
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                    .collect::<String>()
            )
        });
        d.account = Some(a);
        d.identity.clone()
    }

    /// The account of an identity provider: labelled with the OIDC provider's host, or the SAML
    /// provider's name (docs/grant-scope.md, Outsiders).
    fn provider_account(&mut self, provider: &str) -> Identity {
        let label = if let Some((_, name)) = provider.split_once(":saml-provider/") {
            name.to_string()
        } else {
            let host = provider
                .split_once(":oidc-provider/")
                .map_or(provider, |(_, h)| h);
            host.split('/').next().unwrap_or(host).to_string()
        };
        self.outside.accounts.get(
            &format!("provider:{label}"),
            || format!("Provider{}", camel(&label)),
            &label,
        )
    }

    /// The policies of a role or a user, a user's groups' included: the inline ones by name,
    /// then the attached ones by ARN. Each is one attachment: a document shared by two sets, or
    /// by the users of a group, is read once for each (Decision 2). One that only may be on it
    /// ([`Names`]) is read without its Denies, so it is never a declaration of its own.
    fn policies(&mut self, r: &'a Resource) -> Vec<Policy> {
        let set_base = super::build::base_name(r);
        let is_role = r.tf_type == "aws_iam_role";
        let groups = self.groups_of.get(&r.address).cloned().unwrap_or_default();
        // By a key that keeps the order: a user's own, then each group's.
        let mut inline: Vec<(String, Policy)> = Vec::new();
        for On { what: p, sure } in self.names.inline(r) {
            let owner = match p.by {
                Some(by) if !sure => by.address.to_string(),
                _ => format!("{} ({})", r.address, p.name),
            };
            let (statements, lost) = self.parse(&owner, p.text);
            let policy = Policy {
                statements,
                lost,
                attachment: Proof::Proven,
                doubted: Vec::new(),
                owner,
                base: match p.by {
                    Some(by) => super::build::base_name(by),
                    None => format!("{set_base}Policy{}", camel(p.name)),
                },
                attached: Attached::Inline,
                terraform: p.by.map(|by| by.address.clone()),
                known_managed: false,
            };
            let key = if is_role {
                p.name.to_string()
            } else {
                format!("user {}", p.name)
            };
            inline.push((key, policy.on(sure)));
        }
        let mut attached: Vec<(On<&'a str>, Attached, Option<Address>)> = Vec::new();
        for a in self.names.attached(r) {
            let (arn, sure) = (a.what.arn, a.sure);
            let by = a.what.by.map(|by| by.address.clone());
            attached.push((
                On { what: arn, sure },
                Attached::Managed(arn.to_string()),
                by,
            ));
        }
        for On {
            what: g,
            sure: is_in,
        } in groups
        {
            let group_arn = g.of.and_then(|g| g.arn()).map(str::to_string);
            let group = match g.of {
                Some(g) => g.address.to_string(),
                None => format!("group {}", g.name),
            };
            for On { what: p, sure } in self.names.inline_of_group(g, r) {
                let Some(by) = p.by else {
                    continue;
                };
                let owner = match sure {
                    true => format!("{group} ({})", p.name),
                    false => by.address.to_string(),
                };
                let (statements, lost) = self.parse(&owner, p.text);
                let policy = Policy {
                    statements,
                    lost,
                    attachment: Proof::Proven,
                    doubted: Vec::new(),
                    owner,
                    base: format!("{}On{set_base}", super::build::base_name(by)),
                    attached: Attached::GroupInline(group_arn.clone()),
                    terraform: None,
                    known_managed: false,
                };
                let key = format!("group {} {}", g.name, p.name);
                inline.push((key, policy.on(sure && is_in)));
            }
            for a in self.names.attached_to_group(g, r) {
                let arn = a.what.arn;
                let how = Attached::GroupManaged(group_arn.clone(), arn.to_string());
                let on = On {
                    what: arn,
                    sure: a.sure && is_in,
                };
                attached.push((on, how, None));
            }
        }
        inline.sort_by(|a, b| a.0.cmp(&b.0));
        let mut out: Vec<Policy> = inline.into_iter().map(|(_, p)| p).collect();
        // A managed policy read once per set: the first attachment the state shows, its own before its
        // groups'.
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        attached.sort_by_key(|(a, _, _)| (a.what, !a.sure));
        for (On { what: arn, sure }, how, terraform) in attached {
            if !seen.insert(arn) {
                continue;
            }
            let mut known_managed = false;
            let (owner, (statements, lost), doc_base) =
                if let Some(c) = self.customer.get(arn).copied() {
                    let owner = c.address.to_string();
                    let read = self.parse(&owner, c.attrs.text("policy"));
                    (owner, read, super::build::base_name(c))
                } else {
                    let (statements, read) =
                        managed_doc(self.ids, arn).read(arn, &r.address, self.notes);
                    known_managed = read.is_ok();
                    let short = arn.rsplit('/').next().unwrap_or(arn);
                    (arn.to_string(), (statements, read.err()), camel(short))
                };
            let policy = Policy {
                base: format!("{doc_base}On{set_base}"),
                owner,
                attached: how,
                terraform,
                statements,
                attachment: Proof::when(lost.is_none()),
                doubted: Vec::new(),
                lost,
                known_managed,
            };
            out.push(policy.on(sure));
        }
        out
    }

    fn parse(&mut self, owner: &str, text: Option<&str>) -> Parsed {
        let Some(text) = text else {
            let lost = Dropped::without_note("the state holds no document of the policy");
            return (Vec::new(), Some(lost));
        };
        match iam::statements(text) {
            Ok(all) => (all, None),
            Err(_) => {
                let lost = self
                    .notes
                    .denies(owner, "the policy is not JSON; it is not read");
                (Vec::new(), Some(lost))
            }
        }
    }

    /// The conditions of a statement the import reads, and the keys it does not, in lower case
    /// and name order (docs/iam-import.md, Conditions).
    fn conditions(&self, st: &Statement) -> (Vec<Condition>, Vec<String>) {
        let mut read = Vec::new();
        let mut unread = BTreeSet::new();
        for c in st.condition.iter().flatten() {
            if c.key == "iam:passedtoservice" {
                continue;
            }
            let key = match c.key.as_str() {
                "aws:sourcevpc" => Key::Vpc,
                "aws:sourcevpce" => Key::Endpoint,
                _ => {
                    unread.insert(c.key.clone());
                    continue;
                }
            };
            let negated = match (&key, c.operator.as_str()) {
                (Key::Vpc | Key::Endpoint, "StringEquals" | "StringLike") => Some(false),
                (Key::Vpc | Key::Endpoint, "StringNotEquals" | "StringNotLike") => Some(true),
                _ => None,
            };
            let networks: Option<Vec<Identity>> =
                c.values.iter().map(|v| self.network(&key, v)).collect();
            match (negated, networks) {
                (Some(negated), Some(mut networks)) if !networks.is_empty() => {
                    networks.sort();
                    networks.dedup();
                    read.push(Condition { negated, networks });
                }
                _ => {
                    unread.insert(c.key.clone());
                }
            }
        }
        read.sort();
        (read, unread.into_iter().collect())
    }

    /// The network a condition value names: the VPC of that id, or the VPC of an endpoint. The addresses of
    /// `aws:SourceIp` name none: they are public, and the state does not say whose requests show them.
    fn network(&self, key: &Key, value: &str) -> Option<Identity> {
        let vpc = |id: &str| -> Option<Identity> {
            let r = self.ids.by_id(id).filter(|r| r.tf_type == "aws_vpc")?;
            self.p
                .is_declared(&r.address)
                .then(|| Identity::Resource(r.address.clone()))
        };
        match key {
            Key::Vpc => vpc(value),
            Key::Endpoint => {
                let e = self
                    .ids
                    .by_id(value)
                    .filter(|r| r.tf_type == "aws_vpc_endpoint")?;
                vpc(e.attrs.text("vpc_id")?)
            }
        }
    }

    /// Reads one statement of a policy of the set `set` into `allow` or `deny`. `only`: the one
    /// declaration a resource policy's statement is about.
    fn read_statement(
        &mut self,
        st: &Statement,
        owner: &str,
        who: Who<'a>,
        only: Option<&'a Address>,
        allow_to: &mut Vec<Item>,
        deny_to: &mut Vec<Item>,
    ) -> usize {
        // `iam:PassedToService` "applies to only the PassRole action", and "a context key that is
        // not present in the request is considered a mismatch" (IAM condition keys; IAM JSON
        // policy elements: Condition). So unless its operator ends in `IfExists`, the statement
        // gives nothing for any other action.
        let narrowed;
        let st = if pass_role_only(st) {
            if !st.action.covers("iam:PassRole", false) {
                return 0;
            }
            narrowed = Statement {
                action: Match::Is(vec!["iam:PassRole".to_string()]),
                ..st.clone()
            };
            &narrowed
        } else {
            st
        };
        let (conditions, unread) = self.conditions(st);
        // A `Deny` is read with the other statements of its document (`doc_denies`).
        if st.effect == Effect::Deny {
            let dropped = if !unread.is_empty() {
                self.notes.denies(
                    owner,
                    format!(
                        "a Deny whose condition on {} is not read is dropped",
                        unread.join(", ")
                    ),
                )
            } else if matches!(st.resource, Some(Match::Not(_))) {
                self.notes
                    .denies(owner, "a Deny with NotResource is dropped")
            } else {
                if let (None, Who::Set(set)) = (only, who) {
                    self.gather_notes(st, set);
                }
                Dropped::without_note("one that does not cover every row of a deed denies no deed")
            };
            deny_to.extend(self.may_deny(dropped, st, who, only));
            return 0;
        }
        let everything = only.is_none()
            && matches!(&st.resource, Some(Match::Is(r)) if r.iter().any(|p| p == "*"));
        // `iam:PassedToService` limits a pass to the roles whose trust names a matching service
        // (Decision 11), so a pass with it is never `pass("*")`.
        let passed_to = st
            .condition
            .iter()
            .flatten()
            .find(|c| c.key == "iam:passedtoservice")
            .cloned();
        let mut patterns: BTreeSet<Deed> = BTreeSet::new();
        if everything {
            for d in Deed::SEVEN {
                if d == Deed::Pass && passed_to.is_some() {
                    continue;
                }
                if ROWS
                    .iter()
                    .filter(|r| r.deed == d && self.counts(r))
                    .all(|r| st.action.covers(r.action, false))
                {
                    patterns.insert(d);
                }
            }
        }
        let covers = |arn: &str| st.resource.as_ref().is_none_or(|r| r.covers(arn, true));
        // The rows the statement's actions cover, whatever the declaration.
        let rows: Vec<&'static iam_actions::Row> = ROWS
            .iter()
            .filter(|r| st.action.covers(r.action, false))
            .collect();
        let mut items: Vec<Item> = patterns
            .iter()
            .map(|d| Item {
                deed: *d,
                target: Grantee::Pattern("*".to_string()),
                conditions: conditions.clone(),
                proof: self.pattern_proof(st, *d),
            })
            .collect();
        for x in self.declared.iter() {
            if only.is_some_and(|o| o != x.address) {
                continue;
            }
            // The set's own allow of a component of another account is one side of a cross-account
            // request, and a pattern stops at the set's account: what both sides allow is written by
            // name beside it.
            let elsewhere = only.is_none()
                && matches!(who, Who::Set(_))
                && !matches!(x.target, Target::Role | Target::User)
                && match (self.account_of(who), Self::arn_account(x.arn)) {
                    (Some(mine), Some(theirs)) => mine != theirs,
                    _ => false,
                };
            if x.target == Target::Calls {
                // The function may be called so, whichever URL it is: one that the state gains takes nothing away.
                // For `"*"` such a URL is a trace, and one that is there gives anyone what it opens.
                let is_anyone =
                    only.is_some() && resource::principals_of(st).iter().any(|p| p == "*");
                let denies = match who {
                    Who::Set(set) if only.is_none() => self.denied_urls.get(set),
                    _ => None,
                };
                let denies = denies.map_or(&[][..], Vec::as_slice);
                let calls = self.resource(x.address);
                let given = calls::given_by_url(self.ids, calls, st, denies);
                for deed in given.into_iter().filter(|_| !is_anyone) {
                    let target = Identity::Resource(x.address.clone());
                    items.push(Item {
                        conditions: conditions.clone(),
                        ..Item::on(deed, target, Proof::Assumed)
                    });
                }
            }
            for r in rows.iter().copied() {
                if x.target.is_call()
                    && !calls::counts(st, r.action, calls::auth_of(self.resource(x.address)))
                {
                    continue;
                }
                let mut proof = self.proof(st, r, x);
                if only.is_some()
                    && x.target.hides_policy()
                    && r.proves != super::proves::Proves::NoStep
                    && !RESOURCE_POLICY.contains(&r.action)
                {
                    // Whether the service evaluates the policy for it no page says.
                    proof = Proof::Assumed;
                }
                if x.target == Target::Api {
                    // Which stage and which path it is on is not read, nor what is deployed there.
                    proof = Proof::Assumed;
                }
                if elsewhere && r.deed == Deed::Delete {
                    // "Cross-account use: No" (AWS KMS, ScheduleKeyDeletion), and Amazon SQS says the same of
                    // DeleteQueue. No page has been read for the others.
                    proof = Proof::Assumed;
                }
                if patterns.contains(&r.deed) && !elsewhere {
                    // Beside the pattern, what the action surely does.
                    if proof.is_proven() && r.proves.ever() {
                        let target = Identity::Resource(x.address.clone());
                        items.push(Item {
                            conditions: conditions.clone(),
                            ..Item::on(r.deed, target, proof)
                        });
                    }
                    continue;
                }
                // What the statement that allows the second action of the row asks, for each that does.
                let mut second: Vec<Vec<Condition>> = Vec::new();
                let hit = match (r.target, x.target) {
                    _ if matches!(r.reading, RowReading::Way(_)) => {
                        let notes;
                        (second, notes) = self.way_in(st, x, r, who);
                        // No row that needs a second action does its deed alone.
                        for note in notes {
                            self.notes.gave(owner, note);
                        }
                        !second.is_empty()
                    }
                    (Target::GroupMembers, Target::User) => self
                        .groups_of_user(x.address)
                        .iter()
                        .any(|g| g.arn().is_some_and(covers)),
                    (Target::EveryUser, Target::User) => self
                        .groups_beside(x.arn)
                        .any(|g| g.arn().is_some_and(covers)),
                    (Target::PolicyHolders, Target::Role | Target::User) => {
                        self.attached_customer(x.address).iter().any(|a| covers(a))
                    }
                    (a, b) if a != b => false,
                    // A row whose resource types do not include the declaration's kind gives
                    // nothing on it (docs/managed-templates.md, Decision 10).
                    _ if !x.acts(r.action) => false,
                    _ => match (&x.dbuser, r.reading) {
                        (Some((template, known)), RowReading::DbUser) => {
                            let t = Template(template);
                            let some = st.resource.as_ref().is_none_or(|m| m.covers_some(&t, true));
                            if some && !known {
                                proof = self.notes.gives(
                                    owner,
                                    format!(
                                        "the resource id of {} is not in the state; rds-db:connect is matched against any id",
                                        x.address
                                    ),
                                );
                            } else if !some && covers(x.arn) {
                                self.notes.less(
                                    owner,
                                    format!(
                                        "rds-db:connect on {} names its ARN, not one of its database users \
                                         (dbuser:<resource id>/<user>); read as giving nothing",
                                        x.address
                                    ),
                                );
                            }
                            some
                        }
                        (_, RowReading::Copies(types)) => {
                            let copies = x.copies_of(r.action, types);
                            let some = copies.iter().any(|(t, _)| {
                                st.resource
                                    .as_ref()
                                    .is_none_or(|m| m.covers_some(&Template(t), true))
                            });
                            if some
                                && r.action == "ec2:CreateSnapshot"
                                && copies.iter().any(|(_, known)| !known)
                            {
                                proof = self.notes.gives(
                                    owner,
                                    format!(
                                        "the volumes of {} are not in the state; {} is matched \
                                         against any volume",
                                        x.address, r.action
                                    ),
                                );
                            }
                            let whole = || {
                                covers(x.arn)
                                    || copies.iter().any(|(t, _)| {
                                        st.resource
                                            .as_ref()
                                            .is_none_or(|m| m.covers_every(&Template(t), true))
                                    })
                            };
                            if let (true, Who::Set(set), Some(Match::Is(patterns))) = (
                                some && x.target.is_store() && only.is_none(),
                                who,
                                &st.resource,
                            ) {
                                if !whole() {
                                    let named = patterns.iter().filter(|p| {
                                        let one = Match::Is(vec![(*p).clone()]);
                                        copies
                                            .iter()
                                            .any(|(t, _)| one.covers_some(&Template(t), true))
                                    });
                                    let e = self.partly.entry((set, x.address)).or_default();
                                    e.0.insert(r.action.to_string());
                                    e.1.extend(named.cloned());
                                }
                            }
                            some
                        }
                        _ => x.allowed(st.resource.as_ref(), r.deed),
                    },
                };
                if !hit {
                    continue;
                }
                if r.action == RESUME && own_sessions(st) {
                    self.notes.less(
                        owner,
                        format!(
                            "{RESUME} only on the sessions the caller started reaches no more than \
                             ssm:StartSession; read as giving nothing"
                        ),
                    );
                    continue;
                }
                if let (databases::DATA_API, Who::Set(set), false) =
                    (r.action, who, self.in_ceiling)
                {
                    if !self.data_api.contains(&(set, x.address)) {
                        self.notes.less(
                            owner,
                            format!(
                                "{} on {} needs {} on a secret that may hold one of its logins, which \
                                 no policy of the set allows; read as giving nothing",
                                r.action, x.address, "secretsmanager:GetSecretValue"
                            ),
                        );
                        continue;
                    }
                }
                // Nothing admits a grant, a revoke or a pass across accounts: IAM acts in its own
                // account (docs/grant-scope.md, Scope).
                if matches!(r.deed, Deed::Grant | Deed::Revoke | Deed::Pass)
                    && matches!(x.target, Target::Role | Target::User)
                    && self.account_of_set(x.address) != self.account_of(who)
                {
                    continue;
                }
                if r.reading == RowReading::PassRole {
                    if let Some(c) = &passed_to {
                        if !self::passed_to(&self.trust, self.notes, c, x.address, owner) {
                            continue;
                        }
                    }
                }
                if r.reading == RowReading::PassRole
                    && !self.trust.get(x.address).is_some_and(|t| t.service)
                {
                    self.notes.less(
                        owner,
                        format!(
                            "iam:PassRole on {}, whose trust names no service; read as passing nothing",
                            x.address
                        ),
                    );
                    continue;
                }
                if r.reading == RowReading::Indirect {
                    self.notes.beside(
                        owner,
                        format!("{} on {} is read as {}", r.action, x.address, r.deed.word()),
                    );
                }
                let target = Grantee::Decl(Identity::Resource(x.address.clone()));
                // The component's resource policy is the other side (docs/grant-scope.md, Scope). A
                // role's trust is checked by the solver, and grant, revoke and pass never cross,
                // above.
                if elsewhere {
                    match x.target {
                        // The other side is the key's `admits`, which the solver asks, and which a
                        // rewritten key policy widens.
                        Target::Key if self.admissions.contains_key(x.address) => {}
                        // The reader of a sealed store needs the key as well, so the principal
                        // outside does not stand for this set once its policy is rewritten.
                        Target::Secret
                            if r.deed == Deed::Read
                                && self.sealed.contains_key(x.address)
                                && !self.unknown_policy.contains(x.address) =>
                        {
                            proof = self.notes.gives(
                                owner,
                                format!(
                                    "{} on {} of another account is read as allowed by its \
                                     resource policy, which someone may rewrite; its reader needs \
                                     the key as well",
                                    r.action, x.address
                                ),
                            );
                        }
                        t if t.has_policy()
                            && !t.hides_policy()
                            && self.unknown_policy.contains(x.address) =>
                        {
                            proof = self.notes.gives(
                                owner,
                                format!(
                                    "the resource policy of {} is not in the state; {} from \
                                     another account is read as allowed by it",
                                    x.address, r.action
                                ),
                            );
                        }
                        t if t.has_policy() && !t.hides_policy() => {
                            if !self.is_open_abroad(x) {
                                proof = Proof::Assumed;
                            }
                            for extra in self
                                .cross
                                .get(&(
                                    who.set().expect("elsewhere is a set's"),
                                    x.address,
                                    r.action,
                                ))
                                .into_iter()
                                .flatten()
                            {
                                let mut proof = proof.and(extra.proof);
                                if !extra.unread.is_empty() {
                                    proof = self.notes.gives(
                                        &extra.owner,
                                        format!(
                                            "the condition on {} is not read; the Allow is read \
                                             without it",
                                            extra.unread.join(", ")
                                        ),
                                    );
                                }
                                let mut both = conditions.clone();
                                both.extend(extra.conditions.iter().cloned());
                                both.sort();
                                both.dedup();
                                items.push(Item {
                                    deed: r.deed,
                                    target: target.clone(),
                                    conditions: both,
                                    proof,
                                });
                            }
                            continue;
                        }
                        Target::Function | Target::Project
                            if RESOURCE_POLICY.contains(&r.action) =>
                        {
                            proof = self.notes.gives(
                                owner,
                                match x.target == Target::Function && self.policy_is_known(x.address) {
                                    true => format!(
                                        "the resource policy of a version or an alias of {} may lie outside \
                                         the state; {} from another account is read as allowed by it",
                                        x.address, r.action
                                    ),
                                    false => format!(
                                        "the resource policy of {} is not in the state; {} from \
                                         another account is read as allowed by it",
                                        x.address, r.action
                                    ),
                                },
                            );
                        }
                        // An alias has a policy of its own as well, which may lie anywhere.
                        Target::Calls | Target::Url | Target::Api => {
                            proof = self.notes.gives(
                                owner,
                                format!(
                                    "the resource policy of {} may not be whole in the state; {} from \
                                     another account is read as allowed by it",
                                    x.address, r.action
                                ),
                            );
                        }
                        // A statement on everything names no component of another account.
                        _ if patterns.contains(&r.deed) => continue,
                        _ => {
                            self.notes.less(
                                owner,
                                format!(
                                    "{} on {} of another account gives nothing: no resource-based \
                                     policy can allow it there",
                                    r.action, x.address
                                ),
                            );
                            continue;
                        }
                    }
                }
                if let (true, Who::Set(set), false) =
                    (iam_actions::through_window(r), who, self.in_ceiling)
                {
                    let named = |i: &Item| i.deed == r.deed && i.target == target;
                    let known = self
                        .windows
                        .get(&set)
                        .is_some_and(|w| w.1.contains(x.address));
                    if known || !items.iter().any(named) {
                        let e = self.windows.entry(set).or_default();
                        e.0.insert(r.action);
                        e.1.insert(x.address);
                    }
                }
                if second.is_empty() {
                    second.push(Vec::new());
                }
                for more in second {
                    let mut both = conditions.clone();
                    both.extend(more);
                    both.sort();
                    both.dedup();
                    items.push(Item {
                        deed: r.deed,
                        target: target.clone(),
                        conditions: both,
                        proof,
                    });
                }
            }
        }
        if only.is_none() {
            if !patterns.contains(&Deed::Revoke) {
                let mut revoked = self.revoked(&Statements(vec![st]), owner, who, true);
                revoked.extend(self.org_revoked(&Statements(vec![st]), owner, who, true));
                items.extend(revoked.into_iter().map(|(deed, target)| Item {
                    deed,
                    target,
                    conditions: Vec::new(),
                    proof: Proof::when(self.is_read(st)),
                }));
            }
            items.extend(self.on_created(st, who, &conditions));
        }
        items.extend(self.derives(st, who, only, &conditions));
        if only.is_none() {
            items.extend(self.opens_copies(st, who, &conditions));
        }
        if only.is_none() {
            if let Who::Set(set) = who {
                self.gather_notes(st, set);
            }
        }
        // How a call comes is read ([`calls::counts`]).
        let on_calls = |i: &Item| match &i.target {
            Grantee::Decl(Identity::Resource(a)) => {
                let mut all = self.declared.iter();
                all.any(|d| d.address == a && d.target.is_call())
            }
            _ => false,
        };
        let unread: Vec<String> = match items.iter().all(on_calls) {
            true => unread
                .into_iter()
                .filter(|k| !calls::HOW.contains(&k.as_str()))
                .collect(),
            false => unread,
        };
        if !unread.is_empty() && !items.is_empty() {
            // Each of the items is marked: see `is_read`.
            self.notes.gave(
                owner,
                format!(
                    "the condition on {} is not read; the Allow is read without it",
                    unread.join(", ")
                ),
            );
        }
        if matches!(st.resource, Some(Match::Not(_))) && only.is_none() {
            self.notes.less(
                owner,
                "NotResource is read over the generated declarations; a hand-written one is not covered",
            );
        }
        let written = items.len();
        allow_to.extend(items);
        written
    }

    /// What the `Deny` statements of one document of the set `set` deny (docs/guardrail-import.md,
    /// Decision 16, which the user extended to identity policies on 2026-12-21): `d(X)` only when
    /// every row that gives `d` on `X` is covered, by action and by resource, by some statement.
    /// The statements of one document are revoked together, so they are read together; a
    /// statement with conditions joins the unconditioned ones under its own conditions. A row
    /// that cannot give `d` on `X` (a pass of a role no service trusts, a grant across accounts,
    /// a cluster-only RDS action on an instance) need not be covered. Writes names, never a
    /// pattern.
    /// `only`: the one component a resource policy is about, on which it denies the seven deeds.
    fn doc_denies(
        &mut self,
        statements: &[Statement],
        owner: &str,
        who: Who<'a>,
        only: Option<&'a Address>,
    ) -> Vec<Item> {
        let kept: Vec<(Statement, Vec<super::skeleton::Condition>)> = statements
            .iter()
            .filter(|st| self.kept_deny(st))
            .filter_map(narrowed)
            .map(|st| {
                let conditions = self.conditions(&st).0;
                (st, conditions)
            })
            .collect();
        let groups: BTreeSet<&Vec<super::skeleton::Condition>> =
            kept.iter().map(|(_, c)| c).collect();
        let mut out: Vec<Item> = Vec::new();
        for conditions in groups {
            let by = Statements(
                kept.iter()
                    .filter(|(_, c)| c.is_empty() || c == conditions)
                    .map(|(st, _)| st)
                    .collect(),
            );
            let mut targets = self.denied(&by, owner, who, only);
            targets.extend(self.derived_denied(&by, only));
            if only.is_none() {
                targets.extend(self.revoked(&by, owner, who, false));
                targets.extend(self.org_revoked(&by, owner, who, false));
                targets.extend(self.denied_created(&by, who));
                targets.extend(self.copies_denied(&by));
            }
            for (deed, target) in targets {
                // Under no condition already: the conditioned copy adds nothing.
                if out
                    .iter()
                    .any(|i| i.deed == deed && i.target == target && i.conditions.is_empty())
                {
                    continue;
                }
                out.push(Item {
                    deed,
                    target,
                    conditions: conditions.clone(),
                    proof: Proof::Proven,
                });
            }
        }
        out
    }

    /// The deeds `by` denies on the declarations.
    fn denied(
        &mut self,
        by: &Statements<'_>,
        owner: &str,
        who: Who<'a>,
        only: Option<&'a Address>,
    ) -> Vec<(Deed, Grantee)> {
        let mut out = Vec::new();
        for x in self
            .declared
            .iter()
            .filter(|x| only.is_none_or(|o| o == x.address))
        {
            for d in Deed::SEVEN {
                // Each row that can give `d` on `x`, and whether `by` covers it.
                let mut rows: Vec<(&str, bool)> = Vec::new();
                // Some row on some objects, indexes or streams of a store, not on every one.
                let mut partly = false;
                for r in ROWS.iter().filter(|r| r.deed == d) {
                    let all = |arns: Vec<&str>| {
                        (!arns.is_empty()).then(|| arns.iter().all(|a| by.covers(r.action, a)))
                    };
                    let covered = match (r.target, x.target) {
                        _ if matches!(r.reading, RowReading::Way(_)) => {
                            let ways = x.ways_of(r);
                            let acts = !ways.is_empty()
                                && (r.deed != Deed::Pass
                                    || self.account_of_set(x.address) == self.account_of(who));
                            acts.then(|| {
                                ways.iter().all(|w| {
                                    by.covers_every(r.action, &Template(&w.on))
                                        || w.also.iter().any(|(action, on)| {
                                            by.covers_every(action, &Template(on))
                                        })
                                })
                            })
                        }
                        (Target::GroupMembers, Target::User) => all(self
                            .groups_of_user(x.address)
                            .iter()
                            .map(|g| g.arn().unwrap_or_default())
                            .collect()),
                        (Target::EveryUser, Target::User) => all(self
                            .groups_beside(x.arn)
                            .map(|g| g.arn().unwrap_or_default())
                            .collect()),
                        (Target::PolicyHolders, Target::Role | Target::User) => {
                            all(self.attached_customer(x.address).to_vec())
                        }
                        (a, b) if a != b => None,
                        _ if !x.acts(r.action) => None,
                        _ if matches!(r.deed, Deed::Grant | Deed::Revoke | Deed::Pass)
                            && matches!(x.target, Target::Role | Target::User)
                            && self.account_of_set(x.address) != self.account_of(who) =>
                        {
                            None
                        }
                        _ if r.reading == RowReading::PassRole
                            && !self.trust.get(x.address).is_some_and(|t| t.service) =>
                        {
                            None
                        }
                        (_, _) if matches!(r.reading, RowReading::Copies(types) if x.copies_of(r.action, types).is_empty()) => {
                            None
                        }
                        _ => Some(match (&x.dbuser, r.reading) {
                            (Some((template, _)), RowReading::DbUser) => {
                                let t = Template(template);
                                let every = by.covers_every(r.action, &t);
                                if !every && by.covers_some(r.action, &t) {
                                    let dropped = self.notes.denies(
                                        owner,
                                        format!(
                                            "a Deny of rds-db:connect that covers some database users of {} is \
                                             dropped; it could only remove damage",
                                            x.address
                                        ),
                                    );
                                    dropped.is_read_in("Reading::may_deny");
                                }
                                every
                            }
                            (_, RowReading::Copies(types)) => {
                                let copies = x.copies_of(r.action, types);
                                let every = copies
                                    .iter()
                                    .all(|(t, _)| by.covers_every(r.action, &Template(t)));
                                partly |= x.target.is_store()
                                    && !every
                                    && copies
                                        .iter()
                                        .any(|(t, _)| by.covers_some(r.action, &Template(t)));
                                every
                            }
                            _ => x.met(by, r.action, r.deed, false),
                        }),
                    };
                    if let Some(covered) = covered {
                        rows.push((r.action, covered));
                    }
                }
                if d == Deed::Write && self.is_admitted(who, x.address) {
                    rows.push(("an access entry or the map aws-auth of the cluster", false));
                }
                if by.complete(&rows, owner, self.notes, || {
                    format!("{} on {}", d.word(), x.address)
                }) {
                    out.push((d, Grantee::Decl(Identity::Resource(x.address.clone()))));
                } else if partly && !rows.iter().any(|(_, c)| *c) {
                    let dropped = self.notes.denies(
                        owner,
                        format!(
                            "a Deny of {} on part of {} is dropped; the rest of it stays reachable",
                            d.word(),
                            x.address
                        ),
                    );
                    dropped.is_read_in("Reading::may_deny");
                }
            }
        }
        out
    }

    /// The `Policy` declarations of the account of the set `set` whose removal `by` covers
    /// (docs/grant-scope.md, Adds and removes): for an allow through any removal row, for a deny
    /// through every one (Decision 16).
    fn revoked(
        &mut self,
        by: &Statements<'_>,
        owner: &str,
        who: Who<'a>,
        allow: bool,
    ) -> Vec<(Deed, Grantee)> {
        let mine = self.account_of(who);
        let mut out = Vec::new();
        for doc in self.docs.iter().filter(|d| d.account.as_deref() == mine) {
            let holder = doc.holder_arn.unwrap_or_default();
            // Each removal row that acts on the document, and whether `by` covers it.
            let rows: Vec<(&str, bool)> = ROWS
                .iter()
                .filter(|r| r.deed == Deed::Revoke)
                .filter_map(|r| {
                    let arn = match (r.target, &doc.attached) {
                        (Target::RoleInline, Attached::Inline)
                        | (Target::RoleAttached, Attached::Managed(_))
                            if doc.role =>
                        {
                            holder
                        }
                        (Target::UserInline, Attached::Inline)
                        | (Target::UserAttached, Attached::Managed(_))
                            if !doc.role =>
                        {
                            holder
                        }
                        (Target::GroupInline, Attached::GroupInline(Some(g)))
                        | (Target::GroupAttached, Attached::GroupManaged(Some(g), _))
                        | (Target::GroupCopies, Attached::GroupInline(Some(g)))
                        | (Target::GroupCopies, Attached::GroupManaged(Some(g), _)) => g,
                        (Target::PolicyCopies, Attached::Managed(arn))
                        | (Target::PolicyCopies, Attached::GroupManaged(_, arn))
                            if self.customer.contains_key(arn.as_str()) =>
                        {
                            arn
                        }
                        _ => return None,
                    };
                    Some((r.action, !arn.is_empty() && by.covers(r.action, arn)))
                })
                .collect();
            let hit = if allow {
                rows.iter().any(|(_, c)| *c)
            } else {
                by.complete(&rows, owner, self.notes, || {
                    format!("revoke of {}", doc.label)
                })
            };
            if hit {
                out.push((Deed::Revoke, Grantee::Decl(doc.identity.clone())));
            }
        }
        // A permissions boundary: removed or replaced on its set, or rewritten in its document
        // (docs/guardrail-import.md, Decision 5's table).
        for b in &self.bounds {
            if self.account_of_set(b.set) != mine {
                continue;
            }
            let kind = if b.role {
                Target::RoleBoundary
            } else {
                Target::UserBoundary
            };
            let customer = self.customer.contains_key(b.doc.as_str());
            let rows: Vec<(&str, bool)> = ROWS
                .iter()
                .filter(|r| r.deed == Deed::Revoke)
                .filter_map(|r| {
                    let arn = match r.target {
                        t if t == kind => b.set_arn.unwrap_or_default(),
                        Target::PolicyCopies if customer => b.doc.as_str(),
                        _ => return None,
                    };
                    Some((r.action, !arn.is_empty() && by.covers(r.action, arn)))
                })
                .collect();
            let hit = if allow {
                rows.iter().any(|(_, c)| *c)
            } else {
                by.complete(&rows, owner, self.notes, || {
                    format!("revoke of the permissions boundary of {}", b.set)
                })
            };
            if hit {
                out.push((Deed::Revoke, Grantee::Decl(b.guard.clone())));
            }
        }
        out.extend(self.guards_revoked(by, owner, who, allow));
        out
    }

    /// What a statement of the set `set` gives on the sets it may create: a row on roles (or
    /// users) whose resource meets an ARN its `Create…` statements allow (Decision 8). Written by
    /// name: no pattern matches a created set.
    fn on_created(
        &self,
        st: &Statement,
        who: Who<'a>,
        conditions: &[super::skeleton::Condition],
    ) -> Vec<Item> {
        let proof = Proof::when(self.is_read(st));
        let mut out = Vec::new();
        for c in &self.created {
            let Some(made) = c.made_by(who) else {
                continue;
            };
            let made = &made;
            let template = c.template();
            let meets = made
                .iter()
                .any(|m| m.meets(st.resource.as_ref(), &Template(&template), true));
            if !meets {
                continue;
            }
            let kind = if c.role { Target::Role } else { Target::User };
            let mut deeds: BTreeSet<Deed> = BTreeSet::new();
            for r in ROWS {
                if r.target == kind
                    && !matches!(r.reading, RowReading::Way(_))
                    && matches!(r.deed, Deed::Assume | Deed::Pass | Deed::Grant)
                    && st.action.covers(r.action, false)
                {
                    deeds.insert(r.deed);
                }
            }
            // Removing or replacing the boundary it was created with (Decision 10).
            if let Some((_, guard)) = &c.boundary {
                let rows = if c.role {
                    Target::RoleBoundary
                } else {
                    Target::UserBoundary
                };
                if ROWS
                    .iter()
                    .any(|r| r.target == rows && st.action.covers(r.action, false))
                {
                    out.push(Item {
                        deed: Deed::Revoke,
                        target: Grantee::Decl(guard.clone()),
                        conditions: conditions.to_vec(),
                        proof,
                    });
                }
            }
            for deed in deeds {
                out.push(Item {
                    deed,
                    target: Grantee::Decl(c.identity.clone()),
                    conditions: conditions.to_vec(),
                    proof,
                });
            }
        }
        out
    }

    /// What `by` denies on the sets `set` may create: a deed whose every row on the kind some
    /// statement covers over every name the set may have (Decision 16).
    fn denied_created(&self, by: &Statements<'_>, who: Who<'a>) -> Vec<(Deed, Grantee)> {
        let mut out = Vec::new();
        for c in &self.created {
            let Some(made) = c.made_by(who) else {
                continue;
            };
            let made = &made;
            let template = c.template();
            let kind = if c.role { Target::Role } else { Target::User };
            for deed in [Deed::Assume, Deed::Pass, Deed::Grant] {
                // A template puts no role on an instance that has no instance profile yet.
                let mut rows = ROWS.iter().filter(|r| {
                    r.target == kind && r.deed == deed && !matches!(r.reading, RowReading::Way(_))
                });
                let first = rows.next();
                if first.is_some_and(|f| {
                    std::iter::once(f)
                        .chain(rows)
                        .all(|r| by.covers_created(r.action, made, &Template(&template)))
                }) {
                    out.push((deed, Grantee::Decl(c.identity.clone())));
                }
            }
            if let Some((_, guard)) = &c.boundary {
                let kind = if c.role {
                    Target::RoleBoundary
                } else {
                    Target::UserBoundary
                };
                if ROWS
                    .iter()
                    .filter(|r| r.target == kind)
                    .all(|r| by.covers_created(r.action, made, &Template(&template)))
                {
                    out.push((Deed::Revoke, Grantee::Decl(guard.clone())));
                }
            }
        }
        out
    }

    /// The groups of the state the user at `address` is or may be in.
    fn groups_of_user(&self, address: &Address) -> Vec<&'a Resource> {
        let of = self.groups_of.get(address).into_iter().flatten();
        of.filter_map(|g| g.what.of).collect()
    }

    /// The groups of the account of the user `arn`, to which it may be added.
    fn groups_beside<'s>(&'s self, arn: &'s str) -> impl Iterator<Item = &'a Resource> + 's {
        let every = self.names.every_group().iter().copied();
        every.filter(|g| may_share_account(account_in(Some(arn)), account_in(g.arn())))
    }

    /// The ARNs of the customer policies that are or may be attached to a role or a user, its groups'
    /// included.
    fn attached_customer(&self, address: &Address) -> &[&'a str] {
        self.attached.get(address).map_or(&[], Vec::as_slice)
    }

    /// Gathers what a statement of the set `set` names that the import does not declare, and the
    /// actions of a declared component's service that map to no deed.
    fn gather_notes(&mut self, st: &Statement, set: &'a Address) {
        let actions: Vec<String> = match &st.action {
            Match::Is(a) => a.clone(),
            Match::Not(a) => a.iter().map(|x| format!("NotAction {x}")).collect(),
        };
        let mut arns: Vec<&str> = self.declared.iter().map(|d| d.arn).collect();
        arns.extend(self.names.every_group().iter().filter_map(|g| g.arn()));
        arns.extend(self.customer.keys().copied());
        if let Some(Match::Is(patterns)) = &st.resource {
            for pattern in patterns {
                let one = Match::Is(vec![pattern.clone()]);
                if arns.iter().any(|a| iam::glob(pattern, a, true))
                    || self.declared.iter().any(|d| {
                        (d.target == Target::Secret && d.allowed(Some(&one), Deed::Read))
                            || (d.target.is_call() && d.allowed(Some(&one), Deed::Write))
                            || d.dbuser
                            .as_ref()
                            .is_some_and(|(t, _)| one.covers_some(&Template(t), true))
                            || d.copies.iter().any(|(_, kind, t, _)| {
                                one.covers_some(&Template(t), true)
                                    && (!iam_actions::WINDOWS.contains(kind)
                                        || writes_through(st, kind))
                            })
                            || d.ways.is_some_and(|ways| {
                                ways.iter().any(|((action, _), ways)| {
                                    let names = |a: &str, on: &str| {
                                        st.action.covers(a, false)
                                            && some_of(&one, on)
                                    };
                                    ways.iter().any(|w| {
                                        names(action, &w.on)
                                            || w.also.iter().any(|(a, on)| names(a, on))
                                    })
                                })
                            })
                    })
                    // The S3 Access Grants of an account, whose credentials are a set.
                    || self.names_derived(&st.action, &one)
                {
                    continue;
                }
                let service = pattern.split(':').nth(2).unwrap_or(pattern).to_string();
                let entry = self.unmodeled.entry((set, service)).or_default();
                entry.0.extend(actions.iter().cloned());
                entry.1.insert(pattern.clone());
            }
        }
        let Match::Is(listed) = &st.action else {
            return;
        };
        // The actions of a service with no row give nothing, whatever their resource (P46, O3).
        // An action with no service (`*`) and a `NotAction` are read against every row, so they
        // name no service; an action the table knows gives nothing is not named.
        for a in listed {
            let Some((service, _)) = a.split_once(':') else {
                continue;
            };
            if service.is_empty()
                || service.contains(['*', '?'])
                || self.has_rows(service)
                || iam_actions::NOTHING.iter().any(|n| iam::glob(n, a, false))
                // Read as the ways to lift the organization's guardrails (Decision 5).
                || (service.eq_ignore_ascii_case("organizations") && !self.org_guards.is_empty())
            {
                continue;
            }
            self.silent
                .entry((set, st.effect == Effect::Deny))
                .or_default()
                .insert(service.to_ascii_lowercase());
        }
        // A statement reaches a service's declarations when it covers one: a store counts for the
        // actions of its own service only, or every `"*"` would name the actions of the others.
        let covered: Vec<&Declared<'_>> = self
            .declared
            .iter()
            .filter(|d| !matches!(d.target, Target::Role | Target::User))
            .filter(|d| {
                st.resource.as_ref().is_none_or(|r| {
                    let some = |t: &str| r.covers_some(&Template(t), true);
                    d.allowed(Some(r), Deed::Read)
                        || (d.target.is_store() && d.copies.iter().any(|(_, _, t, _)| some(t)))
                        || d.dbuser.as_ref().is_some_and(|(t, _)| some(t))
                })
            })
            .collect();
        for a in listed {
            if a.contains(['*', '?']) {
                continue;
            }
            let service = a.split(':').next().unwrap_or_default();
            let named = covered.iter().any(|d| {
                !d.target.is_store()
                    || d.arn
                        .split(':')
                        .nth(2)
                        .is_some_and(|s| s.eq_ignore_ascii_case(service))
            });
            let known = ROWS
                .iter()
                .any(|r| r.action.eq_ignore_ascii_case(a) && self.live(r))
                || self.is_second(a)
                || iam_actions::NOTHING.iter().any(|n| iam::glob(n, a, false));
            if named && !known && self.has_rows(service) {
                self.unknown.entry(set).or_default().insert(a.clone());
            }
        }
    }

    fn write_gathered_notes(&mut self) {
        for (set, actions) in std::mem::take(&mut self.unknown) {
            let list: Vec<String> = actions.into_iter().collect();
            self.notes.less(
                set,
                format!(
                    "{} map to no deed of the action table; read as giving nothing",
                    list.join(", ")
                ),
            );
        }
        for ((set, _), (actions, patterns)) in std::mem::take(&mut self.unmodeled) {
            let actions: Vec<String> = actions.into_iter().collect();
            let patterns: Vec<String> = patterns.into_iter().collect();
            self.notes.less(
                set,
                format!(
                    "{} on {} names nothing the import declares",
                    actions.join(", "),
                    patterns.join(", ")
                ),
            );
        }
        for ((set, store), (actions, patterns)) in std::mem::take(&mut self.partly) {
            let actions: Vec<String> = actions.into_iter().collect();
            let patterns: Vec<String> = patterns.into_iter().collect();
            self.notes.gave(
                set,
                format!(
                    "{} on {} is read as on the whole of {store}",
                    actions.join(", "),
                    patterns.join(", ")
                ),
            );
        }
        for (set, (actions, instances)) in std::mem::take(&mut self.windows) {
            let many = actions.len() > 1;
            let actions: Vec<&str> = actions.into_iter().collect();
            let instances: Vec<&str> = instances.iter().map(|a| a.as_str()).collect();
            self.notes.gave(
                set,
                format!(
                    "{} {} on a maintenance window or a session, which names no instance; read as \
                     reaching {}",
                    actions.join(", "),
                    if many { "act" } else { "acts" },
                    instances.join(", ")
                ),
            );
        }
        for ((set, deny), services) in std::mem::take(&mut self.silent) {
            let list = services.into_iter().collect::<Vec<_>>().join(", ");
            let text = if deny {
                format!(
                    "a Deny of the actions of {list} is read as denying nothing: they have no row \
                     in the action table; it could only remove damage"
                )
            } else {
                format!(
                    "the actions of {list} have no row in the action table; read as giving nothing"
                )
            };
            self.notes.less(set, text);
        }
    }

    /// The roles and users of the state some set may `grant`: a statement of any set read so far
    /// (a document's included, denied or not) names it, or holds `grant("*")` or `any("*")` with
    /// it in the pattern's scope (docs/grant-scope.md, Scope). Its conditions are not read.
    fn grantable(&self, drafts: &[Draft]) -> BTreeSet<Address> {
        let star = Grantee::Pattern("*".to_string());
        let sets: Vec<&Draft> = drafts.iter().chain(&self.outside.drafts).collect();
        self.principals
            .iter()
            .filter(|r| {
                let target = Grantee::Decl(Identity::Resource(r.address.clone()));
                let home = r
                    .arn()
                    .and_then(Self::arn_account)
                    .map(|a| Identity::Scope(format!("aws:{a}")));
                sets.iter().any(|d| {
                    let in_scope = match (&home, &d.account) {
                        (Some(x), Some(a)) => self.outside.accounts.within(x, a),
                        _ => true,
                    };
                    d.allow
                        .iter()
                        .chain(d.docs.iter().flat_map(|x| &x.allow))
                        .any(|i| {
                            (i.deed == Deed::Grant && i.target == target)
                                || (matches!(i.deed, Deed::Grant | Deed::Any)
                                    && i.target == star
                                    && in_scope)
                        })
                })
            })
            .map(|r| r.address.clone())
            .collect()
    }

    /// The statements of the resource policy of the queue or topic `c`, with the address of the
    /// resource each comes from: its own `policy` and its policy resources, each statement once.
    fn channel_statements(&self, c: &'a Resource) -> Vec<(String, Statement)> {
        let mut rows: Vec<(String, Statement)> = Vec::new();
        for owner in self.channel_owners(c) {
            let Some(Ok(statements)) = owner.attrs.text("policy").map(iam::statements) else {
                continue;
            };
            for st in statements {
                if !rows.iter().any(|(_, s)| *s == st) {
                    rows.push((owner.address.to_string(), st));
                }
            }
        }
        rows
    }

    /// The resources that hold the resource policy of the queue or topic `c`.
    fn channel_owners(&self, c: &'a Resource) -> Vec<&'a Resource> {
        let carriers = self
            .ids
            .of_types(&["aws_sqs_queue_policy", "aws_sns_topic_policy"]);
        policy_owners(c, &carriers)
    }

    /// What the queues' and topics' policies allow each role and user of another account
    /// ([`Reading::cross`]): for each action of a row on the channel, the read conditions of
    /// each `Allow` that names the principal, its account, or anyone. AWS evaluates a
    /// cross-account request in both accounts, and "the request is allowed only if both
    /// evaluations return a decision of `Allow`" (IAM, Cross-account policy evaluation logic).
    /// The two sides are matched action by action: a send allowed on one side and a rewrite of
    /// the attributes on the other allow neither. A `Deny` of the resource policy is not read,
    /// as for the resource policy's own deeds (toward reachable).
    fn read_cross_admissions(&mut self) {
        let channels: Vec<(&'a Address, &'a str, Target)> = self
            .declared
            .iter()
            .filter(|d| d.target.has_policy() && !d.target.hides_policy())
            // The solver asks a key's policy, by its `admits`.
            .filter(|d| !self.admissions.contains_key(d.address))
            .map(|d| (d.address, d.arn, d.target))
            .collect();
        for r in self.principals.clone() {
            let (Some(arn), Some(mine)) = (r.arn(), r.arn().and_then(Self::arn_account)) else {
                continue;
            };
            for &(address, channel_arn, target) in &channels {
                if Self::arn_account(channel_arn).is_none_or(|a| a == mine) {
                    continue;
                }
                for (owner, st) in self.policy_statements(address) {
                    if st.effect != Effect::Allow {
                        continue;
                    }
                    let Some(how) = admits(&st, arn) else {
                        continue;
                    };
                    let (conditions, unread) = match how {
                        Admits::Named => self.conditions(&st),
                        // A store's policy that lets anyone in often names the network they come
                        // from; a channel's is read as S3b reads its senders.
                        Admits::Anyone if target.is_store() => self.conditions(&st),
                        Admits::Anyone => (Vec::new(), Vec::new()),
                    };
                    for row in ROWS.iter().filter(|row| row.target == target) {
                        if st.applies(row.action, channel_arn) {
                            let bare = matches!(how, Admits::Named)
                                || st.condition.iter().flatten().next().is_none();
                            let whole = Proof::when(bare && !st.not_principal);
                            let proof = whole.and(self.proof(&st, row, self.declared_at(address)));
                            self.cross
                                .entry((&r.address, address, row.action))
                                .or_default()
                                .push(Admission {
                                    conditions: conditions.clone(),
                                    unread: unread.clone(),
                                    proof,
                                    owner: owner.clone(),
                                });
                        }
                    }
                }
            }
        }
    }

    /// The `Allow`s of the resource policies of the queues and topics that name a role or a user
    /// of the state, each read against its channel alone.
    fn read_resource_policies(&mut self, drafts: &mut [Draft]) -> BTreeSet<Address> {
        let channels: Vec<&'a Resource> = self
            .ids
            .of_types(&["aws_sqs_queue", "aws_sns_topic"])
            .into_iter()
            .filter(|r| self.p.is_declared(&r.address))
            .collect();
        let grantable = self.grantable(drafts);
        for c in channels {
            let rows = self.channel_statements(c);
            for (owner, st) in rows {
                let principals: Vec<String> = match &st.principal {
                    Principal::Any => vec!["*".to_string()],
                    _ => aws_principals(&st),
                };
                for principal in principals {
                    // Its guardrails are made already (`find_denies`).
                    if st.effect == Effect::Deny {
                        continue;
                    }
                    let lifts = self.lifts_own(&st, &c.address);
                    let mut allow = lifts.clone();
                    // The anonymous caller, by the rule S3b reads `sendersAll` with
                    // (docs/grant-scope.md, Outsiders: one reading). Its conditions are not read.
                    if principal == "*" {
                        if !open_to_anyone(&st) {
                            continue;
                        }
                        let open = Statement {
                            condition: None,
                            ..st.clone()
                        };
                        self.read_statement(
                            &open,
                            &owner,
                            Who::Set(&c.address),
                            Some(&c.address),
                            &mut allow,
                            &mut Vec::new(),
                        );
                        let bare = st.condition.iter().flatten().next().is_none();
                        let allow = allow.into_iter().map(|i| i.but(Proof::when(bare)));
                        self.outside
                            .get("*", || "IdentityAnyone".to_string())
                            .allow
                            .extend(allow);
                        continue;
                    }
                    let account = account_of(&principal);
                    // Another account than the channels' (as S3b reads it): its own policies are
                    // outside the state, read as allowing (Decision 7).
                    if !self.channel_accounts.contains(account) {
                        self.read_statement(
                            &st,
                            &owner,
                            Who::Set(&c.address),
                            Some(&c.address),
                            &mut allow,
                            &mut Vec::new(),
                        );
                        let identity = self.outside_account(account);
                        self.outside
                            .drafts
                            .iter_mut()
                            .find(|d| d.identity == identity)
                            .expect("made by outside_account")
                            .allow
                            // The policies of the other account are in no state.
                            .extend(allow.iter().cloned().map(|i| i.but(Proof::Assumed)));
                    }
                    let resource::Named::Principal { of: r, session } = self.named(&principal)
                    else {
                        continue;
                    };
                    let Some(i) = self.principals.iter().position(|p| p.address == r.address)
                    else {
                        continue;
                    };
                    let mut items = lifts;
                    self.read_statement(
                        &st,
                        &owner,
                        Who::Set(&r.address),
                        Some(&c.address),
                        &mut items,
                        &mut Vec::new(),
                    );
                    self.give_named(&mut drafts[i], (r, session), &c.address, items, &grantable);
                }
            }
        }
        self.read_store_policies(drafts, &grantable);
        // "Anyone" pulls from a public registry (Amazon ECR Public).
        for r in self
            .ids
            .of_type(images::ECR_PUBLIC)
            .iter()
            .filter(|r| self.p.is_declared(&r.address))
        {
            let anyone = self.outside.get("*", || "IdentityAnyone".to_string());
            // No page has been read for what a pull asks beside it.
            let on = Identity::Resource(r.address.clone());
            anyone.allow.push(Item::on(Deed::Read, on, Proof::Assumed));
        }
        self.give_other_accounts();
        grantable
    }

    /// Keeps what a resource policy or a trust policy of the same account gives `r` for the ceiling of its boundary: one
    /// that names a user's ARN or a session of a role passes the boundary, one that names a role's
    /// ARN does not (docs/guardrail-import.md, Decision 9).
    fn pass_boundary(&mut self, r: &'a Resource, session: bool, items: &[Item]) {
        if session || r.tf_type == "aws_iam_user" {
            self.past_boundary
                .entry(&r.address)
                .or_default()
                // The pages do not settle it for each kind of principal.
                .extend(items.iter().cloned().map(|i| i.but(Proof::Assumed)));
        }
    }

    /// Gives each set that a cluster lets in `write` of it (docs/compute-roles.md, Decision 5). The cluster
    /// asks no policy of IAM, so no permissions boundary keeps it from the set, and no Deny either
    /// ([`Self::denied`]).
    fn admit(&mut self, drafts: &mut [Draft]) {
        for a in &self.p.compute.admitted {
            // It acts at the API of the cluster, as far as the policy or the group of the entry goes.
            let write = Item::on(
                Deed::Write,
                Identity::Resource(a.to.clone()),
                Proof::Assumed,
            );
            match &a.who {
                Caller::Set(set) => {
                    let identity = Identity::Resource((*set).clone());
                    if let Some(d) = drafts.iter_mut().find(|d| d.identity == identity) {
                        d.allow.push(write.clone());
                    }
                    self.past_boundary.entry(*set).or_default().push(write);
                }
                Caller::Other(arn) => match self.named(arn) {
                    resource::Named::Outside { account, .. } => {
                        let identity = self.outside_account(&account);
                        self.give_outside(&identity, &[write]);
                    }
                    _ => self.notes.less(
                        a.by,
                        format!("it lets {arn} into {}, which is not in the state", a.to),
                    ),
                },
            }
        }
    }

    /// Whether a cluster lets `who`, or some set of that account, write the component `on` past IAM.
    fn is_admitted(&self, who: Who<'a>, on: &Address) -> bool {
        let mut all = self.p.compute.admitted.iter().filter(|a| a.to == on);
        all.any(|a| match (who, &a.who) {
            (Who::Set(s), Caller::Set(set)) => s == *set,
            (Who::Account(id), Caller::Set(set)) => {
                self.account_of_set(set).is_none_or(|own| own == id)
            }
            (Who::Account(id), Caller::Other(arn)) => Self::arn_account(arn) == Some(id),
            _ => false,
        })
    }

    /// Gives the set `d` of the principal `r` what the policy of the component `address`, which names
    /// it, gives.
    fn give_named(
        &mut self,
        d: &mut Draft,
        (r, session): (&'a Resource, bool),
        address: &'a Address,
        items: Vec<Item>,
        grantable: &BTreeSet<Address>,
    ) {
        self.record_callers(&Identity::Resource(r.address.clone()), &items);
        let home = self
            .declared
            .iter()
            .find(|x| x.address == address)
            .and_then(|x| Self::arn_account(x.arn));
        if home.is_none() || r.arn().and_then(Self::arn_account) == home {
            // In the same account (or one the state does not name: a bucket's) the resource policy is
            // enough on its own.
            self.pass_boundary(r, session, &items);
            let one = Proof::when(!session);
            d.allow.extend(items.into_iter().map(|i| i.but(one)));
            return;
        }
        // In another account the principal's own policies must allow it too, so the item goes into
        // each document of the principal whose allow does: the set's merged deny-free documents, or a
        // `Policy`. A `Policy` that denies the request then binds it, and removing that `Policy`
        // removes the identity allow with it, as the same document's own allows (Decision 2). The
        // allow's conditions are not compared: the item keeps the resource policy's.
        //
        // A principal some set may grant can be given a new document that allows the request without
        // the deny. The granted `any("*")` stays in the principal's own account and never reaches the
        // component, so the item stays in its own `allow`, its own denies still binding it, whatever
        // its documents allow now.
        // Whether its documents allow it now is not asked here: what they surely do is read from them
        // (`cross`).
        let items = items.into_iter().map(|i| i.but(Proof::Assumed));
        if grantable.contains(&r.address) {
            d.allow.extend(items);
            return;
        }
        let supports = |own: &[Item], item: &Item| {
            own.iter().any(|o| {
                o.deed == item.deed
                    && (o.target == item.target || o.target == Grantee::Pattern("*".to_string()))
                    || o.deed == Deed::Any
            })
        };
        for item in items {
            if supports(&d.allow, &item) {
                d.allow.push(item.clone());
            }
            for doc in d.docs.iter_mut() {
                if supports(&doc.allow, &item) {
                    doc.allow.push(item.clone());
                }
            }
        }
    }

    /// The `runsAs` of the instances and the functions: the role of an instance's profile, the
    /// role whose ARN a function names.
    /// Each with what the state proves of it.
    pub(super) fn runs_as(&mut self) -> Vec<(Address, Vec<(Identity, Hold)>)> {
        let mut out = Vec::new();
        for i in self.ids.of_types(&["aws_instance", "aws_lambda_function"]) {
            if !self.p.is_declared(&i.address) {
                continue;
            }
            let roles = self.names.roles_run_by(i);
            self.names.note_roles_run_by(i, &roles, self.notes);
            // A host of ECS tasks holds their roles too (docs/compute-roles.md, Decision 3).
            let hosted = self.p.compute.instances.get(&i.address);
            let hosted = hosted.into_iter().flat_map(|(tasks, _)| tasks);
            let mut sets: Vec<(Identity, Hold)> = Vec::new();
            let is_cut_off = !compute_aws::gets_credentials(i);
            let hold = |r: &Resource| {
                let barred = is_cut_off || !compute_aws::is_taken_by(r, &i.tf_type);
                Hold::Proven.barred_if(barred)
            };
            let own = roles.iter().map(|r| (r, hold(r)));
            for (r, hold) in own.chain(hosted.map(|r| (r, Hold::Assumed))) {
                let set = Identity::Resource(r.address.clone());
                if !sets.iter().any(|(s, _)| *s == set) {
                    sets.push((set, hold));
                }
            }
            out.push((i.address.clone(), sets));
        }
        for c in &self.p.compute.list {
            let is_cut_off = self.p.compute.cut_off.contains(&c.of.address);
            let roles = c.roles.iter();
            let roles = roles.map(|r| {
                let barred = is_cut_off || !compute_aws::is_taken_by(r, &c.of.tf_type);
                let hold = Hold::when(c.proved.contains(&r.address)).barred_if(barred);
                (Identity::Resource(r.address.clone()), hold)
            });
            // The identity of an issuer already assumes each role that trusts it.
            let of_pods = c.issuers.iter().filter_map(|p| {
                let mut all = self.outside.drafts.iter();
                let set = all.find(|d| &d.label == p)?.identity.clone();
                Some((set, Hold::when(c.issuers_proved)))
            });
            out.push((c.of.address.clone(), roles.chain(of_pods).collect()));
        }
        out
    }

    // ---- the ways into compute (docs/compute-roles.md, Decision 4) -------------------------------------

    /// Whether the row acts on something of the state. The rows of [`RowReading::Way`] are not there for
    /// a state without the compute they are on.
    fn live(&self, row: &iam_actions::Row) -> bool {
        match row.reading {
            RowReading::Way(_) => self.declared.iter().any(|d| !d.ways_of(row).is_empty()),
            _ if row.target == Target::RepositoryPolicy => {
                let mut all = self.declared.iter();
                all.any(|d| d.target == Target::Repository && d.acts(row.action))
            }
            _ => true,
        }
    }

    /// Whether some row that acts on something of the state is of the service, for the note on an unknown
    /// action.
    fn has_rows(&self, service: &str) -> bool {
        ROWS.iter().any(|r| {
            r.action
                .split_once(':')
                .is_some_and(|(s, _)| s.eq_ignore_ascii_case(service))
                && self.live(r)
        })
    }

    /// The second actions of the ways, each with what it is on.
    fn second_actions(&self) -> BTreeSet<(&'static str, &'a str)> {
        let ways = self.declared.iter().filter_map(|d| d.ways);
        ways.flat_map(|w| w.values().flatten())
            .flat_map(|w| &w.also)
            .map(|(action, on)| (*action, on.as_str()))
            .collect()
    }

    fn is_second(&self, action: &str) -> bool {
        let mut all = self.second_actions().into_iter();
        all.any(|(a, _)| a.eq_ignore_ascii_case(action))
    }

    /// The statements of each set that may allow the second action of some way.
    fn find_seconds(&mut self, principals: &[&'a Resource], policies: &[Vec<Policy>]) {
        for (r, policies) in principals.iter().zip(policies) {
            let statements = policies.iter().flat_map(|p| &p.statements);
            let denies: Vec<Statement> = statements
                .filter(|st| calls::denies_by_url(st))
                .cloned()
                .collect();
            if !denies.is_empty() {
                self.denied_urls.insert(&r.address, denies);
            }
        }
        let actions: BTreeSet<&str> = self.second_actions().iter().map(|(a, _)| *a).collect();
        if actions.is_empty() {
            return;
        }
        for (r, policies) in principals.iter().zip(policies) {
            let statements = policies.iter().flat_map(|p| &p.statements);
            let kept = statements.filter(|st| {
                st.effect == Effect::Allow
                    && actions
                        .iter()
                        .any(|a| gives(st, a) && st.action.covers(a, false))
            });
            self.seconds.insert(&r.address, kept.cloned().collect());
        }
    }

    /// Whether `st` names what an action is on: for the instances of a group, by more than the id of an
    /// instance of the state, which is in no group.
    fn names_way(&self, st: &Statement, on: &str) -> bool {
        match &st.resource {
            None => true,
            Some(Match::Is(patterns)) if on.ends_with(":instance/?*") => {
                let known = |p: &str| self.p.compute.names_instance(p);
                let rest = patterns.iter().filter(|p| !known(p));
                some_of(&Match::Is(rest.cloned().collect()), on)
            }
            Some(m) => some_of(m, on),
        }
    }

    /// The statements that may allow the second action of a way on `x`, `action` on `on`, to the set: its own, and those of the resource
    /// policy of `x` that let it in. `st` is the statement that allows the first. Where that is one of the policy
    /// itself, whose set is `x`, it is for whom it names.
    fn seconds_of<'s>(
        &'s self,
        set: &'a Address,
        st: &Statement,
        x: &Declared<'_>,
        (action, on): (&str, &str),
    ) -> Vec<&'s Statement> {
        let policy = || {
            self.resource_policies
                .get(x.address)
                .into_iter()
                .flat_map(|p| &p.statements)
        };
        let allows = policy()
            .map(|(_, s)| s)
            .filter(|s| s.effect == Effect::Allow);
        if set == x.address {
            // Where the statement names roles and users of the state alone, what one of them is allowed.
            let named: Vec<(&Address, &str)> = self
                .principals
                .iter()
                .filter_map(|r| Some((&r.address, r.arn()?)))
                .filter(|(_, arn)| admits(st, arn).is_some())
                .collect();
            let whole = match &st.principal {
                Principal::Object {
                    aws: Some(list),
                    service,
                    federated,
                    canonical,
                } => {
                    let others = service.len() + federated.len() + canonical.len();
                    others == 0 && list.iter().all(|p| named.iter().any(|(_, arn)| arn == p))
                }
                _ => false,
            };
            if !whole {
                return allows.chain(self.seconds.values().flatten()).collect();
            }
            let lets_in = |s: &&Statement| named.iter().any(|(_, a)| admits(s, a).is_some());
            let own = named.iter().filter_map(|(a, _)| self.seconds.get(*a));
            return allows.filter(lets_in).chain(own.flatten()).collect();
        }
        let own = self.seconds.get(set).into_iter().flatten();
        let arn = self
            .principals
            .iter()
            .find(|r| &r.address == set)
            .and_then(|r| r.arn());
        let mut theirs = allows.filter(|s| arn.is_some_and(|a| admits(s, a).is_some()));
        // "The request is allowed only if both" sides allow it, where the caller is of another account (IAM,
        // Cross-account policy evaluation logic). A policy that the state does not hold may.
        let crosses = match (self.account_of_set(set), Self::arn_account(x.arn)) {
            (Some(mine), Some(home)) => mine != home && !home.contains(['*', '?']),
            _ => false,
        };
        if crosses && !self.unknown_policy.contains(x.address) {
            let gives = |s: &&Statement| s.action.covers(action, false) && self.names_way(s, on);
            return match theirs.any(|s| gives(&s)) {
                true => own.collect(),
                false => Vec::new(),
            };
        }
        own.chain(theirs).collect()
    }

    /// The ways of the row on `x` that the Allow `st` opens for `who`: for each, the conditions of the
    /// statement of the set that allows its second action, none where it needs none. "Both allowed to the
    /// caller": what two sets hold together opens nothing.
    fn way_in(
        &self,
        st: &Statement,
        x: &Declared<'_>,
        row: &iam_actions::Row,
        who: Who<'a>,
    ) -> (Vec<Vec<Condition>>, Vec<String>) {
        let mut out: Vec<Vec<Condition>> = Vec::new();
        let mut notes = Vec::new();
        // What each way that the set lacks something for needs.
        let mut missing: Vec<&str> = Vec::new();
        for w in x.ways_of(row).iter().filter(|w| self.names_way(st, &w.on)) {
            let (Who::Set(set), false, false) = (who, self.in_ceiling, w.also.is_empty()) else {
                return (vec![Vec::new()], notes);
            };
            // The conditions of the statements that allow all of them, one choice of statements each.
            let mut all: Vec<Vec<Condition>> = vec![Vec::new()];
            for (action, on) in &w.also {
                let own = self.seconds_of(set, st, x, (action, on));
                let own: Vec<&Statement> = own
                    .into_iter()
                    .filter(|s| gives(s, action) && s.action.covers(action, false))
                    .filter(|s| self.names_way(s, on))
                    .collect();
                if own.is_empty() && !missing.contains(action) {
                    missing.push(action);
                }
                let mut next: Vec<Vec<Condition>> = Vec::new();
                for s in own {
                    let (conditions, unread) = self.conditions(s);
                    if !unread.is_empty() {
                        notes.push(format!(
                            "the condition on {} is not read; the Allow is read without it",
                            unread.join(", ")
                        ));
                    }
                    for have in &all {
                        let mut both = have.clone();
                        both.extend(conditions.iter().filter(|c| !have.contains(c)).cloned());
                        both.sort();
                        if !next.contains(&both) {
                            next.push(both);
                        }
                    }
                }
                all = next;
            }
            if all.contains(&Vec::new()) {
                return (vec![Vec::new()], notes);
            }
            for conditions in all {
                if !out.contains(&conditions) {
                    out.push(conditions);
                }
            }
        }
        if out.is_empty() && !missing.is_empty() {
            notes.push(format!(
                "{} on {} needs {} too, which no policy of the set allows; read as giving nothing",
                row.action,
                x.address,
                missing.join(" or ")
            ));
        }
        (out, notes)
    }
}

/// The customer policies of the state by ARN: its `aws_iam_policy` resources, not the data
/// sources of the same type, which hold AWS managed policies (docs/managed-templates.md, Decision 4).
pub(super) fn customer_policies<'a>(ids: &'a Ids<'a>) -> HashMap<&'a str, &'a Resource> {
    ids.of_type("aws_iam_policy")
        .iter()
        .filter(|r| !r.is_data())
        .filter_map(|r| Some((r.arn()?, *r)))
        .collect()
}

/// Where the import reads the document of a policy ARN that is no customer policy of the state
/// (docs/managed-templates.md, Decisions 2 to 5).
pub(super) enum ManagedDoc<'a> {
    /// A `data "aws_iam_policy"` of the state with that ARN, in any partition: what AWS returned
    /// at plan time, so it wins over the table (Decision 4). With the table's entry, if any.
    State(&'a Resource, Option<&'static iam::ManagedEntry>),
    /// The table's entry: the ARN exactly, so only the `aws` partition (Decision 3).
    Table(&'static iam::ManagedEntry),
    /// Neither (Decision 5): the reason, for the note.
    Unknown(String),
}

/// The document of the policy `arn` as [`ManagedDoc`] says where it comes from.
pub(super) fn managed_doc<'a>(ids: &'a Ids<'a>, arn: &str) -> ManagedDoc<'a> {
    let table = iam::managed_entry(arn);
    if let Some(data) = ids
        .of_type("aws_iam_policy")
        .iter()
        .find(|r| r.is_data() && r.arn() == Some(arn))
    {
        return ManagedDoc::State(data, table);
    }
    if let Some(entry) = table {
        return ManagedDoc::Table(entry);
    }
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    let aws_managed = parts.len() == 6 && parts[2] == "iam" && parts[4] == "aws";
    let fetched = iam::managed_fetched();
    if aws_managed {
        // Its absence from the table depends on the table's date.
        iam::read_table(iam::Table::AwsManagedPolicies);
    }
    let reason = if !aws_managed {
        String::new()
    } else if parts[1] != "aws" {
        format!(
            " (the table, fetched {fetched}, gives the aws partition only, and no page gives the \
             document in {}; a data \"aws_iam_policy\" in the state would)",
            parts[1]
        )
    } else {
        let same = iam::managed_same_name(arn);
        if same.is_empty() {
            format!(
                " (fetched {fetched}: a deprecated policy, one newer than the table, or a wrong \
                 name)"
            )
        } else {
            format!(
                " (fetched {fetched}); the table has the name at another path: {}",
                same.join(", ")
            )
        }
    };
    ManagedDoc::Unknown(reason)
}

impl ManagedDoc<'_> {
    /// The statements alone, as [`read`](Self::read) gives them.
    pub(super) fn statements(&self) -> Vec<Statement> {
        let read = match self {
            ManagedDoc::State(data, _) => data
                .attrs
                .text("policy")
                .and_then(|t| iam::statements(t).ok()),
            ManagedDoc::Table(entry) => Some(entry.statements()),
            ManagedDoc::Unknown(_) => None,
        };
        read.unwrap_or_else(|| vec![iam::allow_everything()])
    }

    /// The statements the import reads for `arn`, the notes on `on` that say where they come
    /// from, and whether the document was read. One that was not is taken as `any("*")`, and may hold a
    /// Deny.
    pub(super) fn read(
        &self,
        arn: &str,
        on: &Address,
        notes: &mut Notes,
    ) -> (Vec<Statement>, Result<(), Dropped>) {
        match self {
            ManagedDoc::State(data, table) => {
                if table.is_some() {
                    // The note that compares it with the table's version depends on the table.
                    iam::read_table(iam::Table::AwsManagedPolicies);
                }
                let text = data.attrs.text("policy");
                match text.map(iam::statements) {
                    Some(Ok(statements)) => {
                        if let Some(entry) = table {
                            let same = text
                                .and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok())
                                == serde_json::from_str::<serde_json::Value>(entry.document).ok();
                            if !same {
                                notes.other(
                                    on,
                                    format!(
                                        "{} gives a document of {arn} other than {} of the table \
                                         of managed policies (fetched {}); the state's is read, \
                                         and the table's version is not the attached one",
                                        data.address,
                                        entry.version,
                                        iam::managed_fetched()
                                    ),
                                );
                            }
                        }
                        (statements, Ok(()))
                    }
                    _ => {
                        let lost = notes.denies(
                            on,
                            format!(
                                "the document of {arn} in {} is not JSON; read as any(\"*\")",
                                data.address
                            ),
                        );
                        (vec![iam::allow_everything()], Err(lost))
                    }
                }
            }
            ManagedDoc::Table(entry) => {
                iam::read_table(iam::Table::AwsManagedPolicies);
                notes.other(
                    on,
                    format!(
                        "{arn} is read as {} (edited {}) of the table of managed policies fetched {}",
                        entry.version,
                        entry.edited,
                        iam::managed_fetched()
                    ),
                );
                (entry.statements(), Ok(()))
            }
            ManagedDoc::Unknown(reason) => {
                let lost = notes.denies(
                    on,
                    format!(
                        "the content of {arn} is not in the state or in the table of managed \
                         policies{reason}; read as any(\"*\")"
                    ),
                );
                (vec![iam::allow_everything()], Err(lost))
            }
        }
    }
}

/// The `Allow`s of a role's trust policy whose action covers an assume.
fn trust_statements(role: &Resource) -> Vec<Statement> {
    let Some(Ok(all)) = role.attrs.text("assume_role_policy").map(iam::statements) else {
        return Vec::new();
    };
    all.into_iter()
        .filter(|st| st.effect == Effect::Allow)
        .filter(|st| {
            [
                "sts:AssumeRole",
                "sts:AssumeRoleWithWebIdentity",
                "sts:AssumeRoleWithSAML",
            ]
            .iter()
            .any(|a| st.action.covers(a, false))
        })
        .collect()
}

/// The `AWS` principals of a statement.
fn aws_principals(st: &Statement) -> Vec<String> {
    match &st.principal {
        Principal::Object {
            aws: Some(list), ..
        } => list.clone(),
        _ => Vec::new(),
    }
}

/// The AWS account a resource's own attributes say it lives in: the account field of its ARN,
/// or its `owner_id` (the AWS provider: "The ID of the AWS account that owns the internet
/// gateway"; a VPC's, a subnet's, a security group's and a transit gateway's name their owner
/// account too). None when it has neither, or when the two disagree:
/// the import cannot tell, and no account leaves it in every pattern's scope.
fn own_account(r: &Resource) -> Option<&str> {
    let arn = own_arn(r).and_then(Reading::arn_account);
    let owner = r.attrs.text("owner_id").filter(|o| !o.is_empty());
    match (arn, owner) {
        (Some(a), Some(o)) if a != o => None,
        (a, o) => a.or(o),
    }
}

/// The account a principal names: the one in its ARN, or the id itself.
fn account_of(principal: &str) -> &str {
    if principal.starts_with("arn:") {
        principal.split(':').nth(4).unwrap_or(principal)
    } else {
        principal
    }
}

/// The name base of an identity provider: `IdentityOidc` and the host without its last label,
/// or `IdentitySaml` and the provider's name.
fn federated_base(provider: &str) -> String {
    if let Some((_, name)) = provider.split_once(":saml-provider/") {
        return format!("IdentitySaml{}", camel(name));
    }
    let host = provider
        .split_once(":oidc-provider/")
        .map_or(provider, |(_, h)| h);
    let host = host.split('/').next().unwrap_or(host);
    let trimmed = host.rsplit_once('.').map_or(host, |(front, _)| front);
    identity_base(&format!("oidc {trimmed}"))
}

/// Whether a statement can match only `iam:PassRole`: it has a condition on
/// `iam:PassedToService`, a key only PassRole requests carry, under an operator that is false
/// when the key is missing (every operator but the `…IfExists` ones and those qualified by
/// `ForAllValues`, which the Condition page says are true then).
fn pass_role_only(st: &Statement) -> bool {
    st.condition.iter().flatten().any(|c| {
        c.key == "iam:passedtoservice"
            && !c.operator.ends_with("IfExists")
            && !c.operator.starts_with("ForAllValues")
    })
}

/// Whether `iam:PassedToService` lets the pass of the role at `role` through: under
/// `StringEquals` or `StringLike`, a value matches a service its trust names (Decision 11).
/// Otherwise the pass gives nothing for that role, with a note that names what it excludes.
fn passed_to(
    trust: &HashMap<&Address, Trust>,
    notes: &mut Notes,
    c: &iam::Condition,
    role: &Address,
    owner: &str,
) -> bool {
    let services = trust
        .get(role)
        .map(|t| t.services.clone())
        .unwrap_or_default();
    let matches = |v: &str, s: &str| match c.operator.as_str() {
        "StringEquals" => v == s,
        _ => iam::glob(v, s, true),
    };
    if !matches!(c.operator.as_str(), "StringEquals" | "StringLike") {
        notes.less(
            owner,
            format!(
                "iam:PassRole on {role}: iam:PassedToService under {} is not read; read as \
                 passing nothing",
                c.operator
            ),
        );
        return false;
    }
    if c.values
        .iter()
        .any(|v| services.iter().any(|s| matches(v, s)))
    {
        return true;
    }
    if !services.is_empty() {
        notes.less(
            owner,
            format!(
                "iam:PassRole on {role}: iam:PassedToService allows only {}, and the trust \
                 names {}; read as passing nothing",
                c.values.join(", "),
                services.join(", ")
            ),
        );
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_provider_is_named_by_its_host_or_its_name() {
        assert_eq!(
            federated_base("arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"),
            "IdentityOidcTokenActionsGithubusercontent"
        );
        assert_eq!(
            federated_base("arn:aws:iam::1:saml-provider/Okta"),
            "IdentitySamlOkta"
        );
        assert_eq!(
            federated_base("cognito-identity.amazonaws.com"),
            "IdentityOidcCognitoIdentityAmazonaws"
        );
    }
}
