//! The permission sets of AWS IAM (docs/iam-import.md): a role is the union of its policies and
//! of the resource policies that name it, and the trust policy gives its `trusts`; a user is the
//! union of its policies and of its groups'. Each statement is read against each declaration the
//! import writes, by the [action table](super::iam_actions).

use super::build::{camel, Ids, Pass};
use super::channels::account_label;
use super::iam::{self, Effect, Match, Principal, Statement, Template};
use super::iam_actions::{self, Reading as RowReading, Target, ROWS};
use super::iam_sets::{identity_base, Draft, Item, Outside};
use super::messaging::Notes;
use super::skeleton::{Condition, Deed, Grantee, Identity};
use super::state::{Address, Resource};
use std::collections::{BTreeMap, BTreeSet, HashMap};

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
}

/// `arn:<partition>:rds-db:<region>:<account>:dbuser:<resource id>/<user>` (AWS, "Creating
/// and using an IAM policy for IAM database access"): the instance's `resource_id`
/// (`DbiResourceId`), or the cluster's `cluster_resource_id` (`DbClusterResourceId`, which the
/// page says to use for Aurora). The user is unknown, and so is the id when the state lacks it.
fn dbuser_template(r: &Resource, arn: &str) -> Option<(String, bool)> {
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

/// What a role's trust policy says.
#[derive(Default)]
struct Trust {
    /// `None`: left out (the account itself, or anyone).
    trusts: Option<Vec<Identity>>,
    /// Some service may run as it: `iam:PassRole` on it is a `pass`.
    service: bool,
}

/// One policy of a set: who the note names, and its statements.
struct Policy {
    owner: String,
    statements: Vec<Statement>,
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
    /// The groups by name, and the groups of each user, by user name.
    groups: HashMap<&'a str, &'a Resource>,
    groups_of: BTreeMap<&'a str, BTreeSet<&'a str>>,
    declared: Vec<Declared<'a>>,
    trust: HashMap<&'a Address, Trust>,
    /// The notes that name what a set reaches, gathered per set and written once each.
    unknown: BTreeMap<&'a Address, BTreeSet<String>>,
    unmodeled: BTreeMap<(&'a Address, String), Unmodeled>,
    /// The services with no row whose actions a set's statements name, by set and whether the
    /// statement is a Deny (P46, O3).
    silent: BTreeMap<(&'a Address, bool), BTreeSet<String>>,
}

/// The actions and the ARN patterns of a set's statements, of one service, that name nothing the
/// import declares.
type Unmodeled = (BTreeSet<String>, BTreeSet<String>);

/// `vpc-1` of `aws:SourceVpc`, and the like: how each key the import reads maps to a network.
enum Key {
    Vpc,
    Endpoint,
    SourceIp,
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
        let mut groups_of: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for m in ids.of_type("aws_iam_user_group_membership") {
            if let Some(user) = m.attrs.text("user") {
                groups_of
                    .entry(user)
                    .or_default()
                    .extend(m.attrs.texts("groups"));
            }
        }
        for m in ids.of_type("aws_iam_group_membership") {
            if let Some(group) = m.attrs.text("group") {
                for user in m.attrs.texts("users") {
                    groups_of.entry(user).or_default().insert(group);
                }
            }
        }
        let mut reading = Reading {
            p,
            ids,
            notes,
            outside,
            own,
            by_arn,
            customer: ids
                .of_type("aws_iam_policy")
                .iter()
                .filter_map(|r| Some((r.arn()?, *r)))
                .collect(),
            groups: ids
                .of_type("aws_iam_group")
                .iter()
                .filter_map(|r| Some((r.attrs.text("name")?, *r)))
                .collect(),
            groups_of,
            declared: Vec::new(),
            principals,
            trust: HashMap::new(),
            unknown: BTreeMap::new(),
            unmodeled: BTreeMap::new(),
            silent: BTreeMap::new(),
        };
        reading.declared = reading.declared_targets();
        reading
    }

    /// The declarations of the file a statement may name, in state order.
    fn declared_targets(&self) -> Vec<Declared<'a>> {
        let kinds = [
            ("aws_sqs_queue", Target::Queue),
            ("aws_sns_topic", Target::Topic),
            ("aws_lambda_function", Target::Function),
            ("aws_instance", Target::Instance),
            ("aws_db_instance", Target::Database),
            ("aws_rds_cluster", Target::Database),
            ("aws_elasticache_replication_group", Target::Cache),
            ("aws_elasticache_cluster", Target::Cache),
            ("aws_iam_role", Target::Role),
            ("aws_iam_user", Target::User),
        ];
        let types: Vec<&str> = kinds.iter().map(|(t, _)| *t).collect();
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
                })
            })
            .collect()
    }

    /// The sets of the roles and the users, in state order.
    pub(super) fn sets(&mut self) -> Vec<Draft> {
        let principals = self.principals.clone();
        for r in principals.iter().filter(|r| r.tf_type == "aws_iam_role") {
            let trust = self.read_trust(r);
            self.trust.insert(&r.address, trust);
        }
        let mut drafts: Vec<Draft> = principals
            .iter()
            .map(|r| Draft {
                identity: Identity::Resource(r.address.clone()),
                base: super::build::base_name(r),
                label: r.address.to_string(),
                allow: Vec::new(),
                deny: Vec::new(),
                trusts: if r.tf_type == "aws_iam_role" {
                    self.trust[&r.address].trusts.clone()
                } else {
                    Some(Vec::new())
                },
            })
            .collect();
        // The trusts that name a set of the state let it assume the role (Decision D-trust).
        for r in principals.iter().filter(|r| r.tf_type == "aws_iam_role") {
            for t in self.trusted_sets(r) {
                if let Some(d) = drafts.iter_mut().find(|d| d.identity == t) {
                    d.allow.push(Item::on(
                        Deed::Assume,
                        Identity::Resource(r.address.clone()),
                    ));
                }
            }
        }
        for (i, r) in principals.iter().enumerate() {
            if let Some(boundary) = r.attrs.text("permissions_boundary") {
                self.notes.add(
                    &r.address,
                    format!(
                        "the permissions boundary {boundary} is not read; it could only remove damage"
                    ),
                );
            }
            for policy in self.policies(r) {
                let mut written = 0;
                for st in &policy.statements {
                    written +=
                        self.read_statement(st, &policy.owner, &r.address, None, &mut drafts[i]);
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
                if written == 0 && names_more && iam::managed(&policy.owner).is_some() {
                    self.notes.add(
                        &r.address,
                        format!(
                            "{} gives no deed of the action table; read as giving nothing",
                            policy.owner
                        ),
                    );
                }
            }
        }
        self.read_resource_policies(&mut drafts);
        self.write_gathered_notes();
        drafts
    }

    /// The trusted principals of a role that are sets of the state.
    fn trusted_sets(&self, role: &Resource) -> Vec<Identity> {
        let mut out = Vec::new();
        for st in trust_statements(role) {
            for arn in aws_principals(&st) {
                if let Some(r) = self.by_arn.get(arn.as_str()) {
                    out.push(Identity::Resource(r.address.clone()));
                }
            }
        }
        out
    }

    /// The trust policy of a role (docs/iam-import.md, Trust policies).
    fn read_trust(&mut self, role: &'a Resource) -> Trust {
        let mut trust = Trust::default();
        let mut named: Vec<Identity> = Vec::new();
        let mut open = false;
        let text = role.attrs.text("assume_role_policy");
        let all = text.map(iam::statements);
        if let Some(Err(_)) = all {
            self.notes.add(
                &role.address,
                "the trust policy is not JSON; it is not read",
            );
        }
        let all = all.and_then(Result::ok).unwrap_or_default();
        if all.iter().any(|st| st.effect == Effect::Deny) {
            self.notes
                .add(&role.address, "a Deny of the trust policy is not read");
        }
        let target = Identity::Resource(role.address.clone());
        for st in trust_statements(role) {
            if let Some(keys) = st.condition_keys().filter(|k| !k.is_empty()) {
                self.notes.add(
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
                } => (
                    aws.clone().unwrap_or_default(),
                    service.clone(),
                    federated.clone(),
                ),
                Principal::None => continue,
            };
            trust.service |= !service.is_empty();
            for s in &service {
                if !MODELED_SERVICES.contains(&s.as_str()) {
                    self.notes.add(
                        &role.address,
                        format!("{s} may run code as the role; that is not modeled"),
                    );
                }
            }
            for provider in federated {
                let base = federated_base(&provider);
                let d = self.outside.get(&provider, || base);
                d.allow.push(Item::on(Deed::Assume, target.clone()));
                named.push(d.identity.clone());
            }
            for principal in aws {
                if principal == "*" {
                    open = true;
                    let d = self.outside.get("*", || "IdentityAnyone".to_string());
                    d.allow.push(Item::on(Deed::Assume, target.clone()));
                    continue;
                }
                let account = account_of(&principal);
                let root = principal == account || principal == account_label(account);
                if self.own.contains(account) {
                    if root {
                        open = true;
                    } else if let Some(r) = self.by_arn.get(principal.as_str()) {
                        named.push(Identity::Resource(r.address.clone()));
                    } else {
                        self.notes.add(
                            &role.address,
                            format!("the trust names {principal}, which is not in the state"),
                        );
                    }
                    continue;
                }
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
                d.allow.push(Item::on(Deed::Assume, target.clone()));
                named.push(d.identity.clone());
            }
        }
        trust.trusts = (!open).then_some(named);
        trust
    }

    /// The policies of a role or a user, a user's groups' included: the inline ones by name,
    /// then the attached ones by ARN.
    fn policies(&mut self, r: &'a Resource) -> Vec<Policy> {
        let name = r.attrs.text("name").unwrap_or_default();
        let mut inline: BTreeMap<String, (String, Option<&'a str>)> = BTreeMap::new();
        let mut attached: BTreeSet<&'a str> = BTreeSet::new();
        if r.tf_type == "aws_iam_role" {
            for block in r.attrs.blocks("inline_policy") {
                if let Some(n) = block.text("name") {
                    inline.insert(
                        n.to_string(),
                        (format!("{} ({n})", r.address), block.text("policy")),
                    );
                }
            }
            for p in self.ids.of_type("aws_iam_role_policy") {
                if let (Some(n), true) = (p.attrs.text("name"), p.attrs.text("role") == Some(name))
                {
                    inline
                        .entry(n.to_string())
                        .or_insert((format!("{} ({n})", r.address), p.attrs.text("policy")));
                }
            }
            attached.extend(r.attrs.texts("managed_policy_arns"));
            for a in self.ids.of_type("aws_iam_role_policy_attachment") {
                if a.attrs.text("role") == Some(name) {
                    attached.extend(a.attrs.text("policy_arn"));
                }
            }
            attached.extend(shared_attachments(self.ids, "roles", name));
        } else {
            for p in self.ids.of_type("aws_iam_user_policy") {
                if let (Some(n), true) = (p.attrs.text("name"), p.attrs.text("user") == Some(name))
                {
                    inline.insert(
                        format!("user {n}"),
                        (format!("{} ({n})", r.address), p.attrs.text("policy")),
                    );
                }
            }
            for a in self.ids.of_type("aws_iam_user_policy_attachment") {
                if a.attrs.text("user") == Some(name) {
                    attached.extend(a.attrs.text("policy_arn"));
                }
            }
            attached.extend(shared_attachments(self.ids, "users", name));
            for group in self.groups_of.get(name).cloned().unwrap_or_default() {
                let owner = self
                    .groups
                    .get(group)
                    .map_or_else(|| format!("group {group}"), |g| g.address.to_string());
                for p in self.ids.of_type("aws_iam_group_policy") {
                    if let (Some(n), true) =
                        (p.attrs.text("name"), p.attrs.text("group") == Some(group))
                    {
                        inline.insert(
                            format!("group {group} {n}"),
                            (format!("{owner} ({n})"), p.attrs.text("policy")),
                        );
                    }
                }
                for a in self.ids.of_type("aws_iam_group_policy_attachment") {
                    if a.attrs.text("group") == Some(group) {
                        attached.extend(a.attrs.text("policy_arn"));
                    }
                }
                attached.extend(shared_attachments(self.ids, "groups", group));
            }
        }
        let mut out = Vec::new();
        for (_, (owner, text)) in inline {
            let statements = self.parse(&owner, text);
            out.push(Policy { owner, statements });
        }
        for arn in attached {
            let policy = if let Some(c) = self.customer.get(arn) {
                let owner = c.address.to_string();
                let statements = self.parse(&owner, c.attrs.text("policy"));
                Policy { owner, statements }
            } else if let Some(statements) = iam::managed(arn) {
                Policy {
                    owner: arn.to_string(),
                    statements,
                }
            } else {
                self.notes.add(
                    &r.address,
                    format!(
                        "the content of {arn} is not in the state or in the table of managed \
                         policies; read as any(\"*\")"
                    ),
                );
                Policy {
                    owner: arn.to_string(),
                    statements: vec![iam::allow_everything()],
                }
            };
            out.push(policy);
        }
        out
    }

    fn parse(&mut self, owner: &str, text: Option<&str>) -> Vec<Statement> {
        let Some(text) = text else {
            return Vec::new();
        };
        iam::statements(text).unwrap_or_else(|_| {
            self.notes
                .add(owner, "the policy is not JSON; it is not read");
            Vec::new()
        })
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
                "aws:sourceip" => Key::SourceIp,
                _ => {
                    unread.insert(c.key.clone());
                    continue;
                }
            };
            let negated = match (&key, c.operator.as_str()) {
                (Key::Vpc | Key::Endpoint, "StringEquals" | "StringLike") => Some(false),
                (Key::Vpc | Key::Endpoint, "StringNotEquals" | "StringNotLike") => Some(true),
                (Key::SourceIp, "IpAddress") => Some(false),
                (Key::SourceIp, "NotIpAddress") => Some(true),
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

    /// The network a condition value names: the VPC of that id, the VPC of an endpoint, or a
    /// network the file declares with exactly that CIDR.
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
            Key::SourceIp => {
                let external = Identity::External(value.to_string());
                self.p.has_identity(&external).then_some(external)
            }
        }
    }

    /// Reads one statement of a policy of the set `set` into `draft`. `only`: the one
    /// declaration a resource policy's statement is about.
    fn read_statement(
        &mut self,
        st: &Statement,
        owner: &str,
        set: &'a Address,
        only: Option<&'a Address>,
        draft: &mut Draft,
    ) -> usize {
        let allow = st.effect == Effect::Allow;
        let (conditions, unread) = self.conditions(st);
        if !allow && !unread.is_empty() {
            self.notes.add(
                owner,
                format!(
                    "a Deny whose condition on {} is not read is dropped",
                    unread.join(", ")
                ),
            );
            return 0;
        }
        if !allow && matches!(st.resource, Some(Match::Not(_))) {
            self.notes.add(owner, "a Deny with NotResource is dropped");
            return 0;
        }
        let everything = only.is_none()
            && matches!(&st.resource, Some(Match::Is(r)) if r.iter().any(|p| p == "*"));
        let mut patterns: BTreeSet<Deed> = BTreeSet::new();
        if allow && everything {
            for d in Deed::SIX {
                if ROWS
                    .iter()
                    .filter(|r| r.deed == d)
                    .all(|r| st.action.covers(r.action, false))
                {
                    patterns.insert(d);
                }
            }
        }
        let covers = |arn: &str| st.resource.as_ref().is_none_or(|r| r.covers(arn, true));
        let mut items: Vec<Item> = patterns
            .iter()
            .map(|d| Item {
                deed: *d,
                target: Grantee::Pattern("*".to_string()),
                conditions: conditions.clone(),
            })
            .collect();
        for x in self.declared.iter() {
            if only.is_some_and(|o| o != x.address) {
                continue;
            }
            for r in ROWS {
                if patterns.contains(&r.deed) || !st.action.covers(r.action, false) {
                    continue;
                }
                let hit = match (r.target, x.target) {
                    (Target::GroupMembers, Target::User) => self
                        .groups_of_user(x.address)
                        .iter()
                        .any(|g| g.arn().is_some_and(covers)),
                    (Target::EveryUser, Target::User) => {
                        self.groups.values().any(|g| g.arn().is_some_and(covers))
                    }
                    (Target::PolicyHolders, Target::Role | Target::User) => {
                        self.attached_customer(x.address).iter().any(|a| covers(a))
                    }
                    (a, b) if a != b => false,
                    _ => match (&x.dbuser, r.reading) {
                        (Some((template, known)), RowReading::DbUser) => {
                            let t = Template(template);
                            let (some, every) = st.resource.as_ref().map_or((true, true), |m| {
                                (m.covers_some(&t, true), m.covers_every(&t, true))
                            });
                            if allow && some && !known {
                                self.notes.add(
                                    owner,
                                    format!(
                                        "the resource id of {} is not in the state; rds-db:connect is matched against any id",
                                        x.address
                                    ),
                                );
                            } else if allow && !some && covers(x.arn) {
                                self.notes.add(
                                    owner,
                                    format!(
                                        "rds-db:connect on {} names its ARN, not one of its database users \
                                         (dbuser:<resource id>/<user>); read as giving nothing",
                                        x.address
                                    ),
                                );
                            } else if !allow && some && !every {
                                self.notes.add(
                                    owner,
                                    format!(
                                        "a Deny of rds-db:connect that covers some database users of {} is \
                                         dropped; it could only remove damage",
                                        x.address
                                    ),
                                );
                            }
                            if allow {
                                some
                            } else {
                                every
                            }
                        }
                        _ => covers(x.arn),
                    },
                };
                if !hit {
                    continue;
                }
                if r.reading == RowReading::PassRole
                    && !self.trust.get(x.address).is_some_and(|t| t.service)
                {
                    if allow {
                        self.notes.add(
                            owner,
                            format!(
                                "iam:PassRole on {}, whose trust names no service; read as passing nothing",
                                x.address
                            ),
                        );
                    }
                    continue;
                }
                if r.reading == RowReading::Indirect && allow {
                    self.notes.add(
                        owner,
                        format!("{} on {} is read as {}", r.action, x.address, r.deed.word()),
                    );
                }
                items.push(Item {
                    deed: r.deed,
                    target: Grantee::Decl(Identity::Resource(x.address.clone())),
                    conditions: conditions.clone(),
                });
            }
        }
        if only.is_none() {
            self.gather_notes(st, set);
        }
        if allow && !unread.is_empty() && !items.is_empty() {
            self.notes.add(
                owner,
                format!(
                    "the condition on {} is not read; the Allow is read without it",
                    unread.join(", ")
                ),
            );
        }
        if allow && matches!(st.resource, Some(Match::Not(_))) && only.is_none() {
            self.notes.add(
                owner,
                "NotResource is read over the generated declarations; a hand-written one is not covered",
            );
        }
        let to = if allow {
            &mut draft.allow
        } else {
            &mut draft.deny
        };
        let written = if allow { items.len() } else { 0 };
        to.extend(items);
        written
    }

    /// The ARNs of the groups the user at `address` is in.
    fn groups_of_user(&self, address: &Address) -> Vec<&'a Resource> {
        let Some(user) = self
            .principals
            .iter()
            .find(|r| &r.address == address)
            .and_then(|r| r.attrs.text("name"))
        else {
            return Vec::new();
        };
        self.groups_of
            .get(user)
            .into_iter()
            .flatten()
            .filter_map(|g| self.groups.get(g).copied())
            .collect()
    }

    /// The ARNs of the customer policies attached to a role or a user, its groups' included.
    fn attached_customer(&self, address: &Address) -> Vec<&'a str> {
        let Some(r) = self.principals.iter().find(|r| &r.address == address) else {
            return Vec::new();
        };
        let name = r.attrs.text("name").unwrap_or_default();
        let mut arns: Vec<&str> = Vec::new();
        let (ty, key, list) = if r.tf_type == "aws_iam_role" {
            arns.extend(r.attrs.texts("managed_policy_arns"));
            ("aws_iam_role_policy_attachment", "role", "roles")
        } else {
            ("aws_iam_user_policy_attachment", "user", "users")
        };
        for a in self.ids.of_type(ty) {
            if a.attrs.text(key) == Some(name) {
                arns.extend(a.attrs.text("policy_arn"));
            }
        }
        arns.extend(shared_attachments(self.ids, list, name));
        for g in self.groups_of.get(name).into_iter().flatten() {
            for a in self.ids.of_type("aws_iam_group_policy_attachment") {
                if a.attrs.text("group") == Some(*g) {
                    arns.extend(a.attrs.text("policy_arn"));
                }
            }
            arns.extend(shared_attachments(self.ids, "groups", g));
        }
        arns.retain(|a| self.customer.contains_key(a));
        arns
    }

    /// Gathers what a statement of the set `set` names that the import does not declare, and the
    /// actions of a declared component's service that map to no deed.
    fn gather_notes(&mut self, st: &Statement, set: &'a Address) {
        let actions: Vec<String> = match &st.action {
            Match::Is(a) => a.clone(),
            Match::Not(a) => a.iter().map(|x| format!("NotAction {x}")).collect(),
        };
        let mut arns: Vec<&str> = self.declared.iter().map(|d| d.arn).collect();
        arns.extend(self.groups.values().filter_map(|g| g.arn()));
        arns.extend(self.customer.keys().copied());
        if let Some(Match::Is(patterns)) = &st.resource {
            for pattern in patterns {
                let one = Match::Is(vec![pattern.clone()]);
                if arns.iter().any(|a| iam::glob(pattern, a, true))
                    || self.declared.iter().any(|d| {
                        d.dbuser
                            .as_ref()
                            .is_some_and(|(t, _)| one.covers_some(&Template(t), true))
                    })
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
                || iam_actions::has_rows(service)
                || iam_actions::NOTHING.iter().any(|n| iam::glob(n, a, false))
            {
                continue;
            }
            self.silent
                .entry((set, st.effect == Effect::Deny))
                .or_default()
                .insert(service.to_ascii_lowercase());
        }
        let covers_component = self.declared.iter().any(|d| {
            !matches!(d.target, Target::Role | Target::User)
                && st.resource.as_ref().is_none_or(|r| {
                    r.covers(d.arn, true)
                        || d.dbuser
                            .as_ref()
                            .is_some_and(|(t, _)| r.covers_some(&Template(t), true))
                })
        });
        if !covers_component {
            return;
        }
        for a in listed {
            if a.contains(['*', '?']) {
                continue;
            }
            let service = a.split(':').next().unwrap_or_default();
            let known = ROWS.iter().any(|r| r.action.eq_ignore_ascii_case(a))
                || iam_actions::NOTHING.iter().any(|n| iam::glob(n, a, false));
            if !known && iam_actions::has_rows(service) {
                self.unknown.entry(set).or_default().insert(a.clone());
            }
        }
    }

    fn write_gathered_notes(&mut self) {
        for (set, actions) in std::mem::take(&mut self.unknown) {
            let list: Vec<String> = actions.into_iter().collect();
            self.notes.add(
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
            self.notes.add(
                set,
                format!(
                    "{} on {} names nothing the import declares",
                    actions.join(", "),
                    patterns.join(", ")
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
            self.notes.add(set, text);
        }
    }

    /// The `Allow`s of the resource policies of the queues and topics that name a role or a user
    /// of the state, each read against its channel alone.
    fn read_resource_policies(&mut self, drafts: &mut [Draft]) {
        let carriers = self
            .ids
            .of_types(&["aws_sqs_queue_policy", "aws_sns_topic_policy"]);
        let channels: Vec<&'a Resource> = self
            .ids
            .of_types(&["aws_sqs_queue", "aws_sns_topic"])
            .into_iter()
            .filter(|r| self.p.is_declared(&r.address))
            .collect();
        for c in channels {
            let url = c.attrs.text("url");
            let mut rows: Vec<(String, Statement)> = Vec::new();
            let owners = std::iter::once(c).chain(carriers.iter().copied().filter(|p| {
                match (c.tf_type.as_str(), p.tf_type.as_str()) {
                    ("aws_sqs_queue", "aws_sqs_queue_policy") => {
                        url.is_some() && p.attrs.text("queue_url") == url
                    }
                    ("aws_sns_topic", "aws_sns_topic_policy") => p.attrs.text("arn") == c.arn(),
                    _ => false,
                }
            }));
            for owner in owners {
                let Some(Ok(statements)) = owner.attrs.text("policy").map(iam::statements) else {
                    continue;
                };
                for st in statements {
                    if !rows.iter().any(|(_, s)| *s == st) {
                        rows.push((owner.address.to_string(), st));
                    }
                }
            }
            for (owner, st) in rows {
                for arn in aws_principals(&st) {
                    let Some(r) = self.by_arn.get(arn.as_str()).copied() else {
                        continue;
                    };
                    if st.effect == Effect::Deny {
                        self.notes.add(
                            &owner,
                            "a Deny of the resource policy is not read for permission sets",
                        );
                        continue;
                    }
                    let Some(i) = self.principals.iter().position(|p| p.address == r.address)
                    else {
                        continue;
                    };
                    self.read_statement(&st, &owner, &r.address, Some(&c.address), &mut drafts[i]);
                }
            }
        }
    }

    /// The `runsAs` of the instances and the functions: the role of an instance's profile, the
    /// role whose ARN a function names.
    pub(super) fn runs_as(&mut self) -> Vec<(Address, Vec<Identity>)> {
        let roles: HashMap<&str, &Resource> = self
            .ids
            .of_type("aws_iam_role")
            .iter()
            .filter_map(|r| Some((r.attrs.text("name")?, *r)))
            .collect();
        let profiles: HashMap<&str, &str> = self
            .ids
            .of_type("aws_iam_instance_profile")
            .iter()
            .filter_map(|r| Some((r.attrs.text("name")?, r.attrs.text("role")?)))
            .collect();
        let mut out = Vec::new();
        for i in self.ids.of_types(&["aws_instance", "aws_lambda_function"]) {
            if !self.p.is_declared(&i.address) {
                continue;
            }
            let role = if i.tf_type == "aws_instance" {
                i.attrs
                    .text("iam_instance_profile")
                    .and_then(|p| profiles.get(p))
                    .and_then(|r| roles.get(r))
            } else {
                i.attrs
                    .text("role")
                    .and_then(|arn| self.by_arn.get(arn))
                    .filter(|r| r.tf_type == "aws_iam_role")
            };
            let sets = role
                .map(|r| vec![Identity::Resource(r.address.clone())])
                .unwrap_or_default();
            out.push((i.address.clone(), sets));
        }
        out
    }
}

/// The policies `aws_iam_policy_attachment` attaches to the role, user or group `name`:
/// `list` is `roles`, `users` or `groups` (P46, O7). The resource attaches one policy to
/// several principals; each is read as if it had its own attachment.
pub(super) fn shared_attachments<'a>(ids: &'a Ids<'a>, list: &str, name: &str) -> Vec<&'a str> {
    ids.of_type("aws_iam_policy_attachment")
        .iter()
        .filter(|a| a.attrs.texts(list).contains(&name))
        .filter_map(|a| a.attrs.text("policy_arn"))
        .collect()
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
