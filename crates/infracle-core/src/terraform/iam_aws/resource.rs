//! The resource policies of AWS (docs/data-policies.md, Decisions 4, 5 and 8): what the policy of
//! a bucket, a table, a secret, a key, a queue, a topic, a function or a project gives to whom; its `Deny`s
//! and the public access block of a bucket, each a `Guardrail`; the access control lists of a
//! bucket; and the sets a grant on a key or S3 Access Grants give. What the state does not show is
//! read as open, with a note that names it.

use super::super::build::base_name;
use super::super::channels::{apis, calls, for_services, is_session_of};
use super::super::iam_actions::{Row, Target};
use super::super::iam_sets::Unseen;
use super::super::images;
use super::super::messaging::Dropped;
use super::super::stores::is_for_bucket;
use super::*;

/// The resources that hold a part of a store's policy, with the type each is for: listed as not
/// modeled when the import does not declare what they are for.
const PARTS: &[(&str, Target)] = &[
    ("aws_s3_bucket_policy", Target::Bucket),
    ("aws_s3_bucket_public_access_block", Target::Bucket),
    ("aws_s3_bucket_ownership_controls", Target::Bucket),
    ("aws_s3_bucket_acl", Target::Bucket),
    ("aws_s3_account_public_access_block", Target::Bucket),
    ("aws_s3control_access_grant", Target::Bucket),
    ("aws_dynamodb_resource_policy", Target::Table),
    ("aws_secretsmanager_secret_policy", Target::Secret),
    ("aws_kms_key_policy", Target::Key),
    ("aws_kms_grant", Target::Key),
    ("aws_kms_replica_key", Target::Key),
    ("aws_lambda_permission", Target::Function),
    ("aws_lambda_resource_policy", Target::Function),
    ("aws_codebuild_resource_policy", Target::Project),
    ("aws_ecr_repository_policy", Target::Repository),
    ("aws_ecr_registry_policy", Target::Repository),
    ("aws_ecrpublic_repository_policy", Target::Repository),
];

/// Whether the state holds a component with a policy of its own, which says who reaches it with or
/// without a role in the state.
pub(in super::super) fn has_policied(ids: &Ids<'_>) -> bool {
    [
        "aws_s3_bucket",
        "aws_dynamodb_table",
        "aws_secretsmanager_secret",
        "aws_kms_key",
        "aws_sqs_queue",
        "aws_sns_topic",
        "aws_lambda_function",
        images::ECR,
        images::ECR_PUBLIC,
    ]
    .iter()
    .any(|t| !ids.of_type(t).is_empty())
        || !ids.of_type("aws_codebuild_resource_policy").is_empty()
}

/// The statements of a component's resource policy, each with the resource it comes from.
#[derive(Default)]
pub(in super::super) struct ResourcePolicy {
    pub statements: Vec<(String, Statement)>,
    /// The state gives it: `""` is no policy, a null or an absent one is unknown (Decision 4d).
    pub known: bool,
    /// The resources whose `Deny`s are not among the statements.
    pub denies: Vec<Address>,
}

/// Whether `r` holds a part of the policy of `of`.
pub(in super::super) fn is_part_of(r: &Resource, of: &Resource) -> bool {
    let named = |key: &str, values: &[Option<&str>]| {
        r.attrs.text(key).is_some_and(|v| values.contains(&Some(v)))
    };
    match r.tf_type.as_str() {
        // An ARN, that of a function perhaps with a version or an alias.
        "aws_lambda_resource_policy" | "aws_codebuild_resource_policy" => {
            let on = r.attrs.text("resource_arn");
            // Where the state does not give one of the two, it may be the policy of this one.
            on.zip(of.arn()).is_none_or(|(on, a)| {
                on == a || on.strip_prefix(a).is_some_and(|x| x.starts_with(':'))
            })
        }
        "aws_dynamodb_resource_policy" => {
            let on = r.attrs.text("resource_arn").unwrap_or_default();
            of.arn()
                .is_some_and(|a| on == a || on.starts_with(&format!("{a}/")))
        }
        "aws_secretsmanager_secret_policy" => {
            named("secret_arn", &[of.arn(), of.id(), of.attrs.text("name")])
        }
        "aws_kms_key_policy" | "aws_kms_grant" => {
            named("key_id", &[of.arn(), of.id(), of.attrs.text("key_id")])
        }
        "aws_kms_replica_key" => named("primary_key_arn", &[of.arn()]),
        t if t.starts_with("aws_ecr") => images::is_policy_of(r, of),
        "aws_lambda_permission" => {
            let (on, region) = (r.attrs.text("function_name"), r.attrs.text("region"));
            calls::names(on, region, of) != calls::Names::No
        }
        _ => is_for_bucket(r, of),
    }
}

/// An `aws_lambda_permission` as the statement it adds to the function's policy (Decision 8).
fn permission(p: &Resource, function: &str) -> Option<Statement> {
    let who = p.attrs.text("principal")?;
    let account = who.len() == 12 && who.chars().all(|c| c.is_ascii_digit());
    let principal = if who == "*" {
        Principal::Any
    } else {
        let mut object = (None, Vec::new());
        // A service has a dot in its name, and the unique id of a role or a user has none.
        if account || who.starts_with("arn:") || !who.contains('.') {
            object.0 = Some(vec![who.to_string()]);
        } else {
            object.1.push(who.to_string());
        }
        Principal::Object {
            aws: object.0,
            service: object.1,
            federated: Vec::new(),
            canonical: Vec::new(),
        }
    };
    let condition: Vec<iam::Condition> = [
        ("source_arn", "ArnLike", "aws:sourcearn"),
        ("source_account", "StringEquals", "aws:sourceaccount"),
        ("principal_org_id", "StringEquals", "aws:principalorgid"),
        (
            "function_url_auth_type",
            "StringEquals",
            "lambda:functionurlauthtype",
        ),
        (
            "invoked_via_function_url",
            "Bool",
            "lambda:invokedviafunctionurl",
        ),
        (
            "event_source_token",
            "StringEquals",
            "lambda:eventsourcetoken",
        ),
    ]
    .iter()
    .filter_map(|(attr, operator, key)| {
        // `false` of the flag is no condition: nobody has to come by a URL.
        let via = p.attrs.flag(attr).filter(|on| *on).map(|_| "true");
        let value = p.attrs.text(attr).or(via)?;
        Some(iam::Condition {
            operator: operator.to_string(),
            key: key.to_string(),
            values: vec![value.to_string()],
        })
    })
    .collect();
    Some(Statement {
        effect: Effect::Allow,
        action: Match::Is(vec![p.attrs.text("action")?.to_string()]),
        resource: Some(Match::Is(vec![function.to_string()])),
        principal,
        not_principal: false,
        condition: (!condition.is_empty()).then_some(condition),
    })
}

/// The operations of a grant that a row of the action table reads, for one whose operations the
/// state does not give.
const GRANTED: [&str; 3] = ["Decrypt", "ReEncryptFrom", "CreateGrant"];

/// An `aws_kms_grant` as an `Allow` of its operations to its grantee. What the state does not say
/// is read wide: any operation, and as grantee the account of the key, whose sets' own policies
/// then count ([`Reading::note_grant`]).
fn grant(g: &Resource, key: &str) -> Option<Statement> {
    let mut operations = g.attrs.texts("operations");
    if operations.is_empty() {
        operations = GRANTED.to_vec();
    }
    let grantee = g
        .attrs
        .text("grantee_principal")
        .filter(|p| !p.is_empty())
        .or_else(|| key.split(':').nth(4))?;
    Some(Statement {
        effect: Effect::Allow,
        action: Match::Is(operations.iter().map(|o| format!("kms:{o}")).collect()),
        resource: Some(Match::Is(vec![key.to_string()])),
        principal: Principal::Object {
            aws: Some(vec![grantee.to_string()]),
            service: Vec::new(),
            federated: Vec::new(),
            canonical: Vec::new(),
        },
        not_principal: false,
        condition: None,
    })
}

/// The resource policy of a store or a function. A resource of its own holds it before the
/// attribute, which may be from before that was attached (Decision 4d). That of the calls and of a URL is the
/// policy of their function.
pub(in super::super) fn policy_of(ids: &Ids<'_>, r: &Resource) -> ResourcePolicy {
    if r.tf_type == apis::CHANNEL {
        return apis::policy_of_api(ids, r);
    }
    let of = calls::function_of(ids, r).unwrap_or(r);
    let parts = |ty: &str| -> Vec<&Resource> {
        ids.of_type(ty)
            .iter()
            .filter(|p| is_part_of(p, of))
            .copied()
            .collect()
    };
    let arn = r.arn().unwrap_or_default();
    let mut out = ResourcePolicy::default();
    if of.tf_type == "aws_lambda_function" {
        for p in parts("aws_lambda_permission") {
            let st = permission(p, arn);
            out.statements
                .extend(st.map(|st| (p.address.to_string(), st)));
        }
    }
    if let Some((holder, target)) = holder_of(r) {
        out.read_whole(&parts(holder), arn, target);
        return out;
    }
    let mut from = match r.tf_type.as_str() {
        "aws_s3_bucket" => parts("aws_s3_bucket_policy"),
        "aws_dynamodb_table" => parts("aws_dynamodb_resource_policy"),
        "aws_secretsmanager_secret" => parts("aws_secretsmanager_secret_policy"),
        "aws_kms_key" => parts("aws_kms_key_policy"),
        images::ECR => parts("aws_ecr_repository_policy"),
        images::ECR_PUBLIC => parts("aws_ecrpublic_repository_policy"),
        _ => Vec::new(),
    };
    // The policy of a table's stream says nothing of the table's own.
    let whole = |p: &&Resource| {
        p.tf_type != "aws_dynamodb_resource_policy" || p.attrs.text("resource_arn") == r.arn()
    };
    if !from.iter().any(whole) {
        from.push(r);
    }
    out.known = true;
    for p in from {
        if r.tf_type == "aws_kms_key" {
            // "A key policy document must have at least one statement", so an empty one is no
            // answer.
            match p.attrs.text("policy").and_then(super::keys::key_statements) {
                Some(list) => out
                    .statements
                    .extend(list.into_iter().map(|st| (p.address.to_string(), st))),
                None => out.known = false,
            }
            continue;
        }
        match p.attrs.text("policy") {
            Some(text) => match iam::statements(text) {
                Ok(list) => out
                    .statements
                    .extend(list.into_iter().map(|st| (p.address.to_string(), st))),
                Err(_) => out.known = false,
            },
            // `""`: the provider's read found no policy.
            None if p.attrs.has("policy") => {}
            None => out.known = false,
        }
    }
    // "Amazon ECR allows all ECR actions in the policy and enforces the registry policy in all ECR requests." It names
    // the repositories that it is for.
    if r.tf_type == images::ECR {
        for p in parts("aws_ecr_registry_policy") {
            match p.attrs.text("policy").map(iam::statements) {
                Some(Ok(list)) => out
                    .statements
                    .extend(list.into_iter().map(|st| (p.address.to_string(), st))),
                _ => out.known = false,
            }
        }
    }
    if r.tf_type == "aws_kms_key" {
        // A replica is the same key material behind a policy of its own; whom it lets in reads what
        // the primary encrypts.
        for replica in parts("aws_kms_replica_key") {
            let list = replica
                .attrs
                .text("policy")
                .and_then(super::keys::key_statements);
            for mut st in list.into_iter().flatten() {
                if st.effect == Effect::Allow {
                    st.resource = None;
                    out.statements.push((replica.address.to_string(), st));
                }
            }
        }
        for g in parts("aws_kms_grant") {
            let st = grant(g, arn);
            out.statements
                .extend(st.map(|st| (g.address.to_string(), st)));
        }
    }
    out
}

/// The resource that holds the whole policy of a component of [`Target::hides_policy`].
fn holder_of(r: &Resource) -> Option<(&'static str, Target)> {
    match r.tf_type.as_str() {
        "aws_lambda_function" => Some(("aws_lambda_resource_policy", Target::Function)),
        calls::CALLS => Some(("aws_lambda_resource_policy", Target::Calls)),
        calls::URL => Some(("aws_lambda_resource_policy", Target::Url)),
        "aws_codebuild_project" => Some(("aws_codebuild_resource_policy", Target::Project)),
        _ => None,
    }
}

impl ResourcePolicy {
    /// The policy of a function or a project from the resources that hold all of it. "Resource-based policies apply to
    /// a single Lambda resource (for example, a function, function version, or function alias)", so it is known
    /// where one is for the component itself and each is read.
    ///
    /// A `Deny` is left out: `lambda:RemovePermission` takes one away, which no row says, and the service evaluates
    /// the policy for a part of the actions that do a deed. As a guardrail it would protect more than it does.
    fn read_whole(&mut self, holders: &[&Resource], arn: &str, target: Target) {
        self.known = holders
            .iter()
            .any(|p| p.attrs.text("resource_arn") == Some(arn));
        for p in holders {
            let Some(Ok(list)) = p.attrs.text("policy").map(iam::statements) else {
                self.known = false;
                continue;
            };
            let (denies, allows): (Vec<_>, Vec<_>) =
                list.into_iter().partition(|st| st.effect == Effect::Deny);
            let owner = p.address.to_string();
            self.statements
                .extend(allows.into_iter().map(|st| (owner.clone(), st)));
            let mut rows = ROWS.iter().filter(|row| row.target == target);
            if rows.any(|row| denies.iter().any(|st| st.action.covers(row.action, false))) {
                self.denies.push(p.address.clone());
                self.known = false;
            }
        }
    }
}

/// Whether the resource holds a policy for `arn` itself, and not for a version or an alias of it.
fn is_for_whole(p: &Resource, arn: &str) -> bool {
    match p.tf_type.as_str() {
        "aws_lambda_permission" => {
            let on = p.attrs.text("function_name").unwrap_or_default();
            let qualifier = p.attrs.text("qualifier").unwrap_or_default();
            !on.is_empty() && !calls::has_qualifier(on) && qualifier.is_empty()
        }
        _ => p.attrs.text("resource_arn") == Some(arn),
    }
}

/// Whether the policy of `r` lies outside the state: no attribute of its type shows one, and no resource holds one.
pub(super) fn shows_no_policy(ids: &Ids<'_>, r: &Resource) -> bool {
    let holders: &[&str] = match r.tf_type.as_str() {
        "aws_dynamodb_table" => &["aws_dynamodb_resource_policy"],
        // `aws_lambda_permission` holds an `Allow` alone.
        "aws_lambda_function" | calls::CALLS | calls::URL => &["aws_lambda_resource_policy"],
        "aws_codebuild_project" => &["aws_codebuild_resource_policy"],
        images::ECR => &["aws_ecr_repository_policy", "aws_ecr_registry_policy"],
        images::ECR_PUBLIC => &["aws_ecrpublic_repository_policy"],
        _ => return false,
    };
    let of = calls::function_of(ids, r).unwrap_or(r);
    let mut all = holders.iter().flat_map(|ty| ids.of_type(ty));
    !all.any(|p| is_part_of(p, of))
}

fn has_registry_policy(ids: &Ids<'_>, repository: &Resource) -> bool {
    let mut all = ids.of_type("aws_ecr_registry_policy").iter();
    all.any(|p| is_part_of(p, repository))
}

/// Whether the bucket's policy lets its access points decide: an `Allow` whose condition is on the
/// access point a request came through (Decision 3).
pub(super) fn delegates(ids: &Ids<'_>, bucket: &Resource) -> bool {
    policy_of(ids, bucket).statements.iter().any(|(_, st)| {
        st.effect == Effect::Allow
            && st.condition.iter().flatten().any(|c| {
                c.key.starts_with("s3:dataaccesspoint") || c.key == "s3:accesspointnetworkorigin"
            })
    })
}

/// Whom a principal of a resource policy names.
#[derive(Clone, Debug)]
pub(super) enum Named<'a> {
    Anyone,
    /// A whole account of the state.
    Account(String),
    /// A role or a user of the state; `session`: one session of the role only.
    Principal {
        of: &'a Resource,
        session: bool,
    },
    /// Another account, or (`whole` false) one principal of it.
    Outside {
        account: String,
        whole: bool,
    },
    /// An identity of an AWS service (the origin access identity of CloudFront).
    Service(String),
    /// A principal of an account of the state that is not in the state, or a unique id.
    Unknown(String),
}

/// Whom a `Deny` binds, wider first.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Bind {
    Everyone,
    Account(String),
    Outside(Identity),
    Set(Address),
}

/// What makes a guardrail of a component, which says the actions that lift it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Made {
    /// The `Deny`s of its policy.
    Policy,
    /// The public access block of the bucket, or of its account.
    Block,
    AccountBlock,
}

/// A guardrail that protects one component (Decisions 4a and 4b).
pub(super) struct Guard<'a> {
    of: &'a Address,
    made: Made,
    draft: GuardDraft,
    /// The account of the component; none when the state does not name it.
    account: Option<&'a str>,
}

/// A set that is no declaration of the state and that a caller assumes: who holds a grant on a
/// key, or what S3 Access Grants give (Decision 3).
pub(super) struct Derived<'a> {
    identity: Identity,
    base: String,
    label: String,
    action: &'static str,
    /// The ARN the action names, or a template of it.
    resource: String,
    /// The key, or none for Access Grants, which are an account's.
    key: Option<&'a Address>,
    account: Option<&'a str>,
    /// The one principal it is for, by ARN; none when the state does not say.
    grantee: Option<String>,
    allow: Vec<Item>,
    callers: BTreeMap<Identity, Proof>,
}

impl<'a> Derived<'a> {
    pub(super) fn key(&self) -> Option<&'a Address> {
        self.key
    }

    pub(super) fn action(&self) -> &'static str {
        self.action
    }

    pub(super) fn identity(&self) -> &Identity {
        &self.identity
    }

    pub(super) fn trusted(&mut self, callers: Vec<Identity>) {
        // Nobody has given them the right yet.
        for c in callers {
            self.trusts(c, Proof::Assumed);
        }
    }

    fn trusts(&mut self, caller: Identity, proof: Proof) {
        let at = self.callers.entry(caller).or_insert(proof);
        *at = at.or(proof);
    }
}

/// What the state says of who may open a bucket without naming anyone.
#[derive(Default)]
struct Public {
    /// What the policy gives anyone, and what it gives another account.
    policy: Vec<Item>,
    others: BTreeSet<Deed>,
    /// Some `Allow` gives anyone a deed with no condition: AWS calls the policy public.
    surely: bool,
    /// What the lists give anyone.
    lists: BTreeSet<Deed>,
    outside: BTreeSet<String>,
}

/// The principals a statement names in `AWS`, `"*"` for a `NotPrincipal`.
pub(super) fn principals_of(st: &Statement) -> Vec<String> {
    match &st.principal {
        Principal::Any => vec!["*".to_string()],
        Principal::None if st.not_principal => vec!["*".to_string()],
        _ => aws_principals(st),
    }
}

impl Declared<'_> {
    /// Whether the row's action does something to this declaration (docs/managed-templates.md,
    /// Decision 10; docs/data-policies.md, Decision 3).
    pub(super) fn acts(&self, action: &str) -> bool {
        !(self.db_instance && iam_actions::cluster_only(action))
            && (self.tenants || !iam_actions::needs_tenants(action))
            && (self.lists || !iam_actions::needs_lists(action))
            && (self.multi_region || !iam_actions::replicates(action))
            && (self.target != Target::Repository || iam_actions::is_of_service(action, self.arn))
    }

    /// Whether `by` covers the row on this declaration: for an allow (`some`) on a part of it, for
    /// a deny on every one. `None`: the row does nothing to it.
    fn covered(&self, by: &Statements<'_>, row: &Row, some: bool) -> Option<bool> {
        if !self.acts(row.action) {
            return None;
        }
        if let RowReading::Copies(types) = row.reading {
            let copies = self.copies_of(row.action, types);
            return (!copies.is_empty()).then(|| {
                if some {
                    copies
                        .iter()
                        .any(|(t, _)| by.covers_some(row.action, &Template(t)))
                } else {
                    copies
                        .iter()
                        .all(|(t, _)| by.covers_every(row.action, &Template(t)))
                }
            });
        }
        Some(match row.target {
            Target::AccountBlock => by.covers(row.action, "*"),
            _ => self.met(by, row.action, row.deed, some),
        })
    }
}

impl<'p, 'a> Reading<'p, 'a> {
    /// Reads the policies of the components, and what follows from them before any statement of a
    /// set is read: the lists of each bucket, the guardrails and the derived sets, which the
    /// statements name.
    pub(super) fn read_policies(&mut self, sets: &[Vec<Policy>]) {
        let found: Vec<(&'a Address, Target)> = self
            .declared
            .iter()
            .filter(|d| d.target.has_policy())
            .map(|d| (d.address, d.target))
            .collect();
        for &(address, target) in &found {
            let r = self.resource(address);
            let policy = if matches!(target, Target::Queue | Target::Topic) {
                ResourcePolicy {
                    statements: self.channel_statements(r),
                    known: !policy_unknown(&self.channel_owners(r)),
                    denies: Vec::new(),
                }
            } else {
                policy_of(self.ids, r)
            };
            if target.hides_policy() {
                // What it may deny is written by [`Self::doubt_unshown_policies`].
                for p in &policy.denies {
                    let dropped = self
                        .notes
                        .denies(p, "its Deny is not read; it could only remove damage");
                    dropped.is_read_in("doubt_unshown_policies");
                }
                if !policy.known && policy.denies.is_empty() && !shows_no_policy(self.ids, r) {
                    let dropped = self.notes.denies(
                        address,
                        "its resource policy is not in the state; who else it lets in is not read",
                    );
                    dropped.is_read_in("doubt_unshown_policies");
                }
            } else if !policy.known {
                self.unknown_policy.insert(address);
                // A key says so with whom it lets in ([`Reading::find_admissions`]).
                let dropped = if target.is_store() && target != Target::Key {
                    self.notes.denies(
                        address,
                        "its resource policy is not in the state; who else it lets in is not read",
                    )
                } else {
                    Dropped::without_note("a policy that is not in the state may hold a Deny")
                };
                let outside = shows_no_policy(self.ids, r);
                self.doubt_policy(dropped, address, outside);
            } else if r.tf_type == images::ECR && !has_registry_policy(self.ids, r) {
                let dropped = Dropped::without_note(
                    "the registry policy counts for each repository, and no attribute of one shows it",
                );
                self.doubt_policy(dropped, address, true);
            }
            self.resource_policies.insert(address, policy);
        }
        let may = |b: &Self, action: &str, arn: &str| {
            let own = sets.iter().flatten().flat_map(|p| &p.statements);
            let given = b.resource_policies.values().flat_map(|p| &p.statements);
            own.chain(given.map(|(_, st)| st))
                .any(|st| st.effect == Effect::Allow && st.applies(action, arn))
        };
        let lists: Vec<bool> = self
            .declared
            .iter()
            .map(|d| {
                d.target == Target::Bucket
                    && !(self.lists_are_off(d.address)
                        && !may(self, "s3:PutBucketOwnershipControls", d.arn))
            })
            .collect();
        for (d, on) in self.declared.iter_mut().zip(lists) {
            d.lists = on;
        }
        self.find_derived(sets);
        self.note_grants();
        self.find_admissions();
        for &(address, target) in &found {
            self.find_denies(address, target);
            if target == Target::Bucket {
                self.find_blocks(address);
            }
        }
    }

    pub(super) fn resource(&self, address: &Address) -> &'a Resource {
        self.ids
            .resources()
            .iter()
            .find(|r| &r.address == address)
            .expect("a declaration of the state")
    }

    pub(super) fn declared_at(&self, address: &Address) -> &Declared<'a> {
        self.declared
            .iter()
            .find(|d| d.address == address)
            .expect("a declaration a statement may name")
    }

    /// The statements of the component's policy; none for one that is not read.
    pub(super) fn policy_statements(&self, address: &Address) -> Vec<(String, Statement)> {
        self.resource_policies
            .get(address)
            .map(|p| p.statements.clone())
            .unwrap_or_default()
    }

    /// Whether the state gives the whole policy of the component.
    pub(super) fn policy_is_known(&self, address: &Address) -> bool {
        self.resource_policies.get(address).is_some_and(|p| p.known)
    }

    /// `st` of the policy of a function, as one of the function itself, and whether it is: the policy of a version or
    /// an alias, and a statement on one, let the caller at a part of it.
    fn on_whole(&self, st: &Statement, owner: &str, address: &Address) -> (Statement, bool) {
        let x = self.declared_at(address);
        if x.target == Target::Api {
            // [`apis::policy_of_api`] put it on the methods of the API.
            return (st.clone(), false);
        }
        if x.target.is_call() {
            // Of the function, a version or an alias: of the function (docs/callers.md, Decision 5).
            let named = x.allowed(st.resource.as_ref(), Deed::Write);
            let whole = is_for_whole(self.resource(&Address::new(owner.to_string())), x.arn);
            let exact = st.resource.as_ref().is_none_or(|m| m.covers(x.arn, true));
            let mut st = st.clone();
            if named {
                st.resource = Some(Match::Is(vec![x.arn.to_string()]));
            }
            return (st, whole && exact && x.target == Target::Calls);
        }
        if x.target != Target::Function {
            return (st.clone(), true);
        }
        let names = |arn: &str| st.resource.as_ref().is_none_or(|m| m.covers(arn, true));
        let part = format!("{}:?*", x.arn);
        let some = |m: &Match| m.covers_some(&Template(&part), true);
        let holder = self.resource(&Address::new(owner.to_string()));
        let whole = is_for_whole(holder, x.arn) && names(x.arn);
        let mut st = st.clone();
        if !whole && st.resource.as_ref().is_none_or(some) {
            st.resource = Some(Match::Is(vec![x.arn.to_string()]));
        }
        (st, whole)
    }

    /// Whether the account is one the state describes: of a role or a user, or of a component.
    fn is_mine(&self, account: &str) -> bool {
        self.own.contains(account)
            || self.channel_accounts.contains(account)
            || self
                .declared
                .iter()
                .any(|d| Self::arn_account(d.arn) == Some(account))
    }

    pub(super) fn named(&self, principal: &str) -> Named<'a> {
        if principal == "*" {
            return Named::Anyone;
        }
        if let Some(r) = self.by_arn.get(principal) {
            return Named::Principal {
                of: r,
                session: false,
            };
        }
        let account = account_of(principal).to_string();
        if account == "cloudfront" {
            return Named::Service(principal.to_string());
        }
        if account.len() != 12 || !account.chars().all(|c| c.is_ascii_digit()) {
            return Named::Unknown(principal.to_string());
        }
        let whole = principal == account || principal.ends_with(":root");
        if !self.is_mine(&account) {
            return Named::Outside { account, whole };
        }
        if whole {
            return Named::Account(account);
        }
        let role = self
            .principals
            .iter()
            .find(|r| r.arn().is_some_and(|arn| is_session_of(principal, arn)));
        match role {
            Some(of) => Named::Principal { of, session: true },
            None => Named::Unknown(principal.to_string()),
        }
    }

    /// The items one `Allow` of the policy of `address` gives its principals.
    pub(super) fn given(&mut self, st: &Statement, owner: &str, address: &'a Address) -> Vec<Item> {
        let mut items = Vec::new();
        // One that lets only AWS services in gives no set anything: its condition is no news.
        let named = principals_of(st);
        let bare = Statement {
            condition: None,
            ..st.clone()
        };
        let services = named.iter().all(|p| p == "*" && for_services(st))
            && !matches!(&st.principal, Principal::Object { canonical, .. } if !canonical.is_empty());
        let st = if services { &bare } else { st };
        let (st, whole) = self.on_whole(st, owner, address);
        self.read_statement(
            &st,
            owner,
            Who::Set(address),
            Some(address),
            &mut items,
            &mut Vec::new(),
        );
        if !whole {
            items = items.into_iter().map(|i| i.but(Proof::Assumed)).collect();
        }
        items
    }

    /// What the grants of the state leave out.
    fn note_grants(&mut self) {
        for g in self.ids.of_type("aws_kms_grant") {
            let text = |k: &str| g.attrs.text(k).is_some_and(|v| !v.is_empty());
            let missing: Vec<&str> = [
                (!text("grantee_principal"), "grantee"),
                (g.attrs.texts("operations").is_empty(), "operations"),
            ]
            .iter()
            .filter(|(no, _)| *no)
            .map(|(_, what)| *what)
            .collect();
            if !missing.is_empty() {
                // Nothing that a grant gives is proven ([`Self::is_grant`]).
                self.notes.gave(
                    &g.address,
                    format!(
                        "the state does not give its {}; it is read as any",
                        missing.join(" and its ")
                    ),
                );
            }
            if !g.attrs.blocks("constraints").is_empty() {
                self.notes.gave(
                    &g.address,
                    "its constraints on the encryption context are not read; the grant is read \
                     without them",
                );
            }
        }
    }

    // ---- access control lists (Decision 4c) ------------------------------------------------------

    /// The state proves that the bucket's lists are off.
    fn lists_are_off(&self, bucket: &Address) -> bool {
        let b = self.resource(bucket);
        self.ids
            .of_type("aws_s3_bucket_ownership_controls")
            .iter()
            .filter(|c| is_part_of(c, b))
            .flat_map(|c| c.attrs.blocks("rule"))
            .any(|r| r.text("object_ownership") == Some("BucketOwnerEnforced"))
    }

    /// What the lists of the bucket and of its objects give anyone: with lists on, the objects'
    /// own, which the state does not hold, may give `read`; the bucket's `WRITE` and `WRITE_ACP`
    /// give `write` and `grant`. Its `READ` lists the names of the objects and reads none.
    fn list_deeds(&mut self, bucket: &'a Address) -> BTreeSet<Deed> {
        if self.lists_are_off(bucket) {
            return BTreeSet::new();
        }
        let b = self.resource(bucket);
        let mut out = BTreeSet::from([Deed::Read]);
        let mut entries: Vec<(Vec<&str>, Option<&str>)> = Vec::new();
        let mut named: Vec<(&Address, &str)> = Vec::new();
        for a in self.ids.of_type("aws_s3_bucket_acl") {
            if !is_part_of(a, b) {
                continue;
            }
            for g in a
                .attrs
                .blocks("access_control_policy")
                .into_iter()
                .flat_map(|p| p.blocks("grant"))
            {
                for who in g.blocks("grantee") {
                    entries.push((g.text("permission").into_iter().collect(), who.text("uri")));
                    let owner = a
                        .attrs
                        .blocks("access_control_policy")
                        .into_iter()
                        .flat_map(|p| p.blocks("owner"))
                        .find_map(|o| o.text("id"));
                    let id = who
                        .text("id")
                        .filter(|i| !i.is_empty() && Some(*i) != owner);
                    named.extend(id.map(|i| (&a.address, i)));
                }
            }
            if a.attrs.text("acl") == Some("public-read-write") {
                out.insert(Deed::Write);
            }
        }
        if b.attrs.text("acl") == Some("public-read-write") {
            out.insert(Deed::Write);
        }
        for g in b.attrs.blocks("grant") {
            entries.push((g.texts("permissions"), g.text("uri")));
        }
        // The bucket's own `grant` blocks do not say which id is its owner's: one alone is.
        let ids: BTreeSet<&str> = b
            .attrs
            .blocks("grant")
            .iter()
            .filter_map(|g| g.text("id").filter(|i| !i.is_empty()))
            .collect();
        if ids.len() > 1 {
            named.extend(ids.into_iter().map(|i| (&b.address, i)));
        }
        for (at, id) in named {
            self.notes.less(
                at,
                format!("its list names the account of the canonical id {id}, which is not read"),
            );
        }
        for (permissions, uri) in entries {
            // Any AWS account of anyone's is `AuthenticatedUsers`.
            if !uri.is_some_and(|u| u.ends_with("/AllUsers") || u.ends_with("/AuthenticatedUsers"))
            {
                continue;
            }
            for p in permissions {
                if matches!(p, "WRITE" | "FULL_CONTROL") {
                    out.insert(Deed::Write);
                }
                if matches!(p, "WRITE_ACP" | "FULL_CONTROL") {
                    out.insert(Deed::Grant);
                }
            }
        }
        out
    }

    // ---- the public access block (Decision 4b) ---------------------------------------------------

    fn public(&mut self, bucket: &'a Address) -> Public {
        let mut out = Public {
            lists: self.list_deeds(bucket),
            ..Public::default()
        };
        for (owner, st) in self.policy_statements(bucket) {
            if st.effect != Effect::Allow {
                continue;
            }
            let items = self.given(&st, &owner, bucket);
            for p in principals_of(&st) {
                match self.named(&p) {
                    Named::Anyone if !for_services(&st) => {
                        out.surely |= !items.is_empty()
                            && !st.not_principal
                            && st.condition.iter().flatten().next().is_none();
                        out.policy.extend(items.iter().cloned());
                    }
                    Named::Outside { account, .. } if !items.is_empty() => {
                        out.others.extend(items.iter().map(|i| i.deed));
                        out.outside.insert(account);
                    }
                    _ => {}
                }
            }
        }
        out
    }

    /// The public access blocks of a bucket, its own and its account's: each denies the anonymous
    /// caller and the other accounts what its settings close, whoever changes it or names another
    /// principal in the policy lifts it.
    fn find_blocks(&mut self, bucket: &'a Address) {
        let b = self.resource(bucket);
        let public = self.public(bucket);
        let given: BTreeSet<Deed> = public
            .policy
            .iter()
            .map(|i| i.deed)
            .chain(public.others.iter().copied())
            .collect();
        let open_lists = !public.lists.is_empty();
        let home = self.declared_at(bucket);
        let account = Self::arn_account(home.arn);
        let mut blocks: Vec<(&'a Resource, Made)> = Vec::new();
        for r in self.ids.of_type("aws_s3_bucket_public_access_block") {
            if is_part_of(r, b) {
                blocks.push((*r, Made::Block));
            }
        }
        let mut hidden: Option<Dropped> = None;
        if blocks.is_empty() && (open_lists || !public.policy.is_empty()) {
            hidden = Some(self.notes.denies(
                bucket,
                "the state holds no aws_s3_bucket_public_access_block for it; read as off",
            ));
        }
        if self
            .ids
            .of_type("aws_s3_account_public_access_block")
            .is_empty()
            || (blocks.is_empty() && !public.others.is_empty())
        {
            hidden = Some(Dropped::without_note("a block that another state may hold"));
        }
        for r in self.ids.of_type("aws_s3_account_public_access_block") {
            blocks.push((*r, Made::AccountBlock));
        }
        let mut closed_lists = false;
        for (r, made) in blocks {
            let on = |k: &str| r.attrs.flag(k) == Some(true);
            let (restrict, ignore) = (on("restrict_public_buckets"), on("ignore_public_acls"));
            if restrict && !public.surely && !public.policy.is_empty() {
                hidden = Some(self.notes.denies(
                    &r.address,
                    format!(
                        "every Allow for anyone in the policy of {bucket} has a condition, and \
                         whether AWS calls that policy public is not read; restrict_public_buckets \
                         is read as leaving it open"
                    ),
                ));
            }
            closed_lists |= ignore && made == Made::Block;
            let restrict = restrict && public.surely;
            // A deed is closed when every way to it is.
            let closed: BTreeSet<Deed> = given
                .iter()
                .chain(&public.lists)
                .copied()
                .filter(|d| {
                    (restrict || !given.contains(d)) && (ignore || !public.lists.contains(d))
                })
                .collect();
            if closed.is_empty() {
                continue;
            }
            let anyone = self
                .outside
                .get("*", || "IdentityAnyone".to_string())
                .identity
                .clone();
            let mut bounds = vec![Grantee::Decl(anyone)];
            if restrict {
                for a in &public.outside {
                    bounds.push(Grantee::Decl(self.outside_account(a)));
                }
                // "Authorized users within the bucket owner's account" keep the policy's deeds.
                self.kept_in_account
                    .entry(bucket)
                    .or_default()
                    .extend(public.policy.iter().cloned());
            }
            let (word, over) = match (made, r.attrs.text("account_id")) {
                (Made::AccountBlock, Some(a)) if !a.is_empty() => {
                    ("AccountPublicAccessBlock", vec![self.account(a)])
                }
                (Made::AccountBlock, _) => {
                    hidden = Some(self.notes.denies(
                        &r.address,
                        "the state does not name its account; it is not read",
                    ));
                    continue;
                }
                _ => ("PublicAccessBlock", Vec::new()),
            };
            let what = match made {
                Made::AccountBlock => "the account's public access block",
                _ => "the public access block",
            };
            let draft = GuardDraft {
                identity: Identity::Guardrail {
                    key: format!("block:{}:{bucket}", r.address),
                    label: format!("{what} on {bucket}"),
                    terraform: Some(r.address.clone()),
                },
                base: format!("{}{word}", base_name(b)),
                label: format!("{what} on {bucket}"),
                deny: closed
                    .into_iter()
                    .map(|d| Item::on(d, Identity::Resource(bucket.clone()), Proof::Proven))
                    .collect(),
                allow: None,
                bounds,
                over,
                account: None,
                managed_from: Vec::new(),
            };
            self.push_guard(bucket, made, draft, account);
        }
        if let Some(hidden) = hidden {
            self.doubt_block(hidden, bucket, &given, &public);
        }
        if open_lists && !closed_lists {
            // What a list gives is marked ([`Self::list_deeds`]).
            self.notes.gave(
                bucket,
                "nothing in the state says that its access control lists are off or that public ones \
                 are ignored, so its objects are read as open to anyone; an \
                 aws_s3_bucket_ownership_controls with BucketOwnerEnforced settles it",
            );
        }
    }

    /// A public access block that the import does not read may close what is given to the anonymous caller and to other
    /// accounts.
    fn doubt_block(
        &mut self,
        dropped: Dropped,
        bucket: &'a Address,
        given: &BTreeSet<Deed>,
        public: &Public,
    ) {
        let deeds: Vec<Deed> = given
            .iter()
            .chain(&public.lists)
            .copied()
            .filter(|d| [Deed::Read, Deed::Write, Deed::Delete].contains(d))
            .collect();
        if deeds.is_empty() {
            return;
        }
        let anyone = self.outside.get("*", || "IdentityAnyone".to_string());
        let mut bounds = vec![Grantee::Decl(anyone.identity.clone())];
        for a in &public.outside {
            bounds.push(Grantee::Decl(self.outside_account(a)));
        }
        let target = Grantee::Decl(Identity::Resource(bucket.clone()));
        self.outside.doubt(Unread {
            base: format!("UnreadAccessBlockOf{}", base_name(self.resource(bucket))),
            label: format!("a public access block of {bucket} that is not read"),
            deny: deeds
                .into_iter()
                .map(|d| dropped.on(d, target.clone()))
                .collect(),
            bounds,
            over: Vec::new(),
            unseen: Unseen::No,
        });
    }

    fn push_guard(
        &mut self,
        of: &'a Address,
        made: Made,
        mut draft: GuardDraft,
        account: Option<&'a str>,
    ) {
        // Whose patterns reach it: the sets of the component's account, or, when the state does
        // not name it, those of every account of the state.
        match account {
            Some(a) => draft.account = Some(self.account(a)),
            None => {
                let own: Vec<&'a str> = self.own.iter().copied().collect();
                draft.managed_from = own.into_iter().map(|a| self.account(a)).collect();
            }
        }
        self.guards.push(Guard {
            of,
            made,
            draft,
            account,
        });
    }

    // ---- the Denies of a policy (Decision 4a) ------------------------------------------------------

    /// The guardrails of a policy's `Deny`s, one for each group of principals that is denied the
    /// same: the statements of one policy are rewritten together, so what binds a principal is read
    /// together (docs/guardrail-import.md, Decision 16).
    fn find_denies(&mut self, address: &'a Address, target: Target) {
        let mut binds: BTreeMap<Bind, Vec<usize>> = BTreeMap::new();
        let denies: Vec<(String, Statement)> = self
            .policy_statements(address)
            .into_iter()
            .filter(|(_, st)| st.effect == Effect::Deny)
            .collect();
        for (i, (owner, st)) in denies.iter().enumerate() {
            let everyone = || vec![Grantee::Pattern("*".to_string())];
            if st.not_principal {
                let dropped = self.notes.denies(
                    owner,
                    "a Deny with NotPrincipal is not read; it could only remove damage",
                );
                self.doubt_denies(dropped, address, std::slice::from_ref(st), everyone(), &[]);
                continue;
            }
            if !self.kept_deny(st) {
                let why = match st.resource {
                    Some(Match::Not(_)) => "a Deny with NotResource is dropped".to_string(),
                    _ => format!(
                        "a Deny whose condition on {} is not read is dropped",
                        self.conditions(st).1.join(", ")
                    ),
                };
                let dropped = self.notes.denies(owner, why);
                let bounds = self.may_bind(st);
                self.doubt_denies(dropped, address, std::slice::from_ref(st), bounds, &[]);
                continue;
            }
            for p in principals_of(st) {
                let bind = match self.named(&p) {
                    Named::Anyone => Bind::Everyone,
                    // "deny access to the entire account containing the principal" (IAM,
                    // NotPrincipal and account principals): the account's root is all of it.
                    Named::Account(a) => Bind::Account(a),
                    Named::Principal { of, session: false } => Bind::Set(of.address.clone()),
                    Named::Outside {
                        account,
                        whole: true,
                    } => Bind::Outside(self.outside_account(&account)),
                    Named::Service(_) => continue,
                    _ => {
                        let dropped = self.notes.denies(
                            owner,
                            format!(
                                "a Deny on {p}, which is no set of the state, is not read; it could \
                                 only remove damage"
                            ),
                        );
                        let bounds = self.may_be(&p);
                        self.doubt_denies(dropped, address, std::slice::from_ref(st), bounds, &[]);
                        continue;
                    }
                };
                binds.entry(bind).or_default().push(i);
            }
        }
        if binds.is_empty() {
            return;
        }
        // What each is denied, by its own statements and by those of the wider ones it is in.
        type Denied = (Vec<Item>, bool, bool);
        let mut denied: Vec<(Bind, Denied)> = Vec::new();
        for bind in binds.keys() {
            let wider: Vec<&Bind> = binds
                .keys()
                .filter(|w| {
                    *w != bind
                        && match (w, bind) {
                            (Bind::Everyone, _) => true,
                            (Bind::Account(a), Bind::Set(s)) => self.account_of_set(s) == Some(a),
                            _ => false,
                        }
                })
                .collect();
            let mut at: Vec<usize> = wider
                .iter()
                .chain([&bind])
                .flat_map(|b| binds[*b].clone())
                .collect();
            at.sort_unstable();
            at.dedup();
            let statements: Vec<Statement> = at.iter().map(|i| denies[*i].1.clone()).collect();
            let owner = denies[at[0]].0.clone();
            let mut items = self.doc_denies(&statements, &owner, Who::Set(address), Some(address));
            let own = binds[bind].iter().map(|i| denies[*i].1.clone());
            let own: Vec<Statement> = own.collect();
            let who = vec![self.bound(bind.clone())];
            let dropped = Dropped::without_note("what `doc_denies` leaves out of them");
            let read = self.doc_denies_quietly(&own, address);
            self.doubt_denies(dropped, address, &own, who, &read);
            let flat = Statements(
                statements
                    .iter()
                    .filter(|st| st.condition.iter().flatten().next().is_none())
                    .collect(),
            );
            let x = self.declared_at(address);
            let every = |rows: &dyn Fn(&Row) -> bool| {
                let covers: Vec<bool> = ROWS
                    .iter()
                    .filter(|r| rows(r))
                    .filter_map(|r| x.covered(&flat, r, false))
                    .collect();
                !covers.is_empty() && covers.iter().all(|c| *c)
            };
            let policy = every(&|r| Some(r.target) == target.policy());
            let block = every(&|r| {
                r.target == Target::BucketBlock || (r.deed == Deed::Grant && r.target == target)
            });
            for (w, (more, ..)) in &denied {
                if wider.contains(&w) {
                    items.retain(|i| !more.contains(i));
                }
            }
            denied.push((bind.clone(), (items, policy, block)));
        }
        let mut groups: Vec<(Denied, Vec<Bind>)> = Vec::new();
        for (bind, what) in denied {
            match groups.iter_mut().find(|(w, _)| *w == what) {
                Some((_, list)) => list.push(bind),
                None => groups.push((what, vec![bind])),
            }
        }
        groups.retain(|((items, ..), _)| !items.is_empty());
        let r = self.resource(address);
        let account = Self::arn_account(self.declared_at(address).arn);
        let holder = Address::new(denies[0].0.clone());
        let identity = |binds: &[Bind]| {
            let who: Vec<String> = binds
                .iter()
                .map(|b| match b {
                    Bind::Everyone => "everyone".to_string(),
                    Bind::Account(a) => format!("account {a}"),
                    Bind::Outside(Identity::Credential(l)) => l.clone(),
                    Bind::Outside(i) => format!("{i:?}"),
                    Bind::Set(s) => s.to_string(),
                })
                .collect();
            let label = format!("the Deny of the policy of {address} on {}", who.join(", "));
            Identity::Guardrail {
                key: format!("policy:{address}:{}", who.join(",")),
                label,
                terraform: Some(holder.clone()),
            }
        };
        let own: Vec<Identity> = groups.iter().map(|(_, b)| identity(b)).collect();
        for ((items, policy, block), binds) in groups {
            let guard = identity(&binds);
            let Identity::Guardrail { label, .. } = &guard else {
                unreachable!("made above")
            };
            let mut deny = items;
            if policy {
                deny.extend(
                    own.iter()
                        .map(|g| Item::on(Deed::Revoke, g.clone(), Proof::Proven)),
                );
            }
            let bounds = binds.into_iter().map(|b| self.bound(b)).collect();
            let draft = GuardDraft {
                base: format!("{}Deny", base_name(r)),
                label: label.clone(),
                identity: guard,
                deny,
                allow: None,
                bounds,
                over: Vec::new(),
                account: None,
                managed_from: Vec::new(),
            };
            self.push_guard(address, Made::Policy, draft, account);
            if block {
                self.block_kept.push(self.guards.len() - 1);
            }
        }
    }

    fn bound(&mut self, bind: Bind) -> Grantee {
        match bind {
            Bind::Everyone => Grantee::Pattern("*".to_string()),
            Bind::Account(a) => Grantee::Decl(self.account(&a)),
            Bind::Outside(i) => Grantee::Decl(i),
            Bind::Set(s) => Grantee::Decl(Identity::Resource(s)),
        }
    }

    /// Whom a Deny on the principal `p` may bind, where `p` is no set of its own: the role of a session, the account of
    /// a principal the state lacks, and anybody for an id that may be of a principal it holds.
    fn may_be(&mut self, p: &str) -> Vec<Grantee> {
        let set = |r: &Resource| Grantee::Decl(Identity::Resource(r.address.clone()));
        match self.named(p) {
            Named::Anyone => vec![Grantee::Pattern("*".to_string())],
            Named::Account(a) => vec![Grantee::Decl(self.account(&a))],
            Named::Principal { of, .. } => vec![set(of)],
            Named::Outside { account, .. } => {
                vec![Grantee::Decl(self.outside_account(&account))]
            }
            Named::Service(_) => Vec::new(),
            Named::Unknown(p) if p.starts_with("arn:") => {
                let account = Self::arn_account(&p).map(str::to_string);
                match account {
                    Some(a) if self.own.contains(a.as_str()) => {
                        vec![Grantee::Decl(self.account(&a))]
                    }
                    _ => vec![Grantee::Pattern("*".to_string())],
                }
            }
            Named::Unknown(p) => {
                let by_id = |r: &&&'a Resource| r.attrs.text("unique_id") == Some(p.as_str());
                match self.principals.iter().find(by_id) {
                    Some(r) => vec![set(r)],
                    None => vec![Grantee::Pattern("*".to_string())],
                }
            }
        }
    }

    /// Whom a statement of a resource policy may bind.
    fn may_bind(&mut self, st: &Statement) -> Vec<Grantee> {
        let named = principals_of(st);
        let mut out: Vec<Grantee> = named.iter().flat_map(|p| self.may_be(p)).collect();
        if let Principal::Object {
            federated,
            canonical,
            ..
        } = &st.principal
        {
            if !federated.is_empty() || !canonical.is_empty() {
                out.push(Grantee::Pattern("*".to_string()));
            }
        }
        out
    }

    /// What the Denies of statements of the policy of `address` surely deny, with no note.
    fn doc_denies_quietly(&mut self, statements: &[Statement], address: &'a Address) -> Vec<Item> {
        let notes = std::mem::take(&mut *self.notes);
        let out = self.doc_denies(statements, "", Who::Set(address), Some(address));
        *self.notes = notes;
        out
    }

    /// What the Denies of the policy of `address` may deny `bounds` beside `read`, which another guardrail denies them.
    fn doubt_denies(
        &mut self,
        dropped: Dropped,
        address: &'a Address,
        statements: &[Statement],
        bounds: Vec<Grantee>,
        read: &[Item],
    ) {
        let is = |a: &Item, b: &Item| a.deed == b.deed && a.target == b.target;
        let deny: Vec<Item> = statements
            .iter()
            .flat_map(|st| self.may_deny(dropped, st, Who::Set(address), Some(address)))
            .filter(|i| {
                let same = |r: &&Item| {
                    is(r, i) && (r.conditions.is_empty() || r.conditions == i.conditions)
                };
                !read.iter().any(|r| same(&r))
            })
            .collect();
        let whom: Vec<String> = bounds
            .iter()
            .map(|b| match b {
                Grantee::Pattern(_) => "everyone".to_string(),
                Grantee::Decl(Identity::Scope(a)) => a.replace("aws:", "account "),
                Grantee::Decl(Identity::Credential(l)) => l.clone(),
                Grantee::Decl(i) => i.terraform().map_or_else(String::new, |a| a.to_string()),
            })
            .collect();
        self.outside.doubt(Unread {
            base: format!("UnreadDeniesOf{}", base_name(self.resource(address))),
            label: format!(
                "what the policy of {address} may deny {} and is not read",
                whom.join(", ")
            ),
            deny,
            bounds,
            over: Vec::new(),
            unseen: Unseen::No,
        });
    }

    /// The guardrails of the components `by` lifts (an allow: through any way) or keeps in place (a
    /// deny: through every way), for the principals of `who`'s account.
    pub(super) fn guards_revoked(
        &mut self,
        by: &Statements<'_>,
        owner: &str,
        who: Who<'a>,
        allow: bool,
    ) -> Vec<(Deed, Grantee)> {
        let mine = self.account_of(who);
        let mut out = Vec::new();
        for i in 0..self.guards.len() {
            let g = &self.guards[i];
            if g.account.is_some() && g.account != mine {
                continue;
            }
            let x = self.declared_at(g.of);
            let rows: Vec<(&str, bool)> = ROWS
                .iter()
                .filter(|r| match g.made {
                    Made::Policy => Some(r.target) == x.target.policy(),
                    // A policy or a list that names one principal of another account is not a
                    // public one, so the block does not stop who writes it.
                    Made::Block => {
                        r.target == Target::BucketBlock
                            || (r.deed == Deed::Grant && r.target == x.target)
                    }
                    Made::AccountBlock => {
                        r.target == Target::AccountBlock
                            || (r.deed == Deed::Grant && r.target == x.target)
                    }
                })
                .filter_map(|r| Some((r.action, x.covered(by, r, allow)?)))
                .collect();
            let hit = if allow {
                rows.iter().any(|(_, c)| *c)
            } else {
                by.complete(&rows, owner, self.notes, || {
                    format!("revoke of {}", g.draft.label)
                })
            };
            if hit {
                out.push((Deed::Revoke, Grantee::Decl(g.draft.identity.clone())));
            }
        }
        out
    }

    /// The guardrails of the component's own policy, and of its public access block, that whoever
    /// the statement lets rewrite the policy, or change the block, lifts: a Deny goes with the policy
    /// it is in.
    pub(super) fn lifts_own(&self, st: &Statement, address: &Address) -> Vec<Item> {
        let x = self.declared_at(address);
        let by = Statements(vec![st]);
        self.guards
            .iter()
            .filter(|g| g.of == address && g.made != Made::AccountBlock)
            .filter(|g| {
                ROWS.iter()
                    .filter(|r| match g.made {
                        Made::Policy => Some(r.target) == x.target.policy(),
                        _ => {
                            r.target == Target::BucketBlock
                                || (r.deed == Deed::Grant && r.target == x.target)
                        }
                    })
                    .any(|r| x.covered(&by, r, true) == Some(true))
            })
            .map(|g| Item {
                deed: Deed::Revoke,
                target: Grantee::Decl(g.draft.identity.clone()),
                conditions: Vec::new(),
                proof: Proof::Proven,
            })
            .collect()
    }

    /// Whether the row counts for a pattern of its deed over everything: a `grant` or a `revoke` of
    /// a component's policy only where the state holds what it acts on, and never an action whose
    /// derived set only its caller assumes.
    pub(super) fn counts(&self, row: &Row) -> bool {
        use Target::*;
        if let RowReading::Way(_) = row.reading {
            // A role that a launch template puts on an instance is written by name.
            return row.deed != Deed::Pass && self.live(row);
        }
        match row.target {
            KeyGrantee | AccessGrants | DatabaseCopy => false,
            // A channel only where somebody may call by it.
            Calls | Url => self.declared.iter().any(|d| d.target == row.target),
            t if t.has_policy() && row.deed == Deed::Grant => self
                .declared
                .iter()
                .any(|d| d.target == t && d.acts(row.action)),
            BucketPolicy | TablePolicy | SecretPolicy | KeyPolicy | QueuePolicy | TopicPolicy
            | RepositoryPolicy => self.guards.iter().any(|g| {
                g.made == Made::Policy && self.declared_at(g.of).target.policy() == Some(row.target)
            }),
            BucketBlock => self.guards.iter().any(|g| g.made == Made::Block),
            AccountBlock => self.guards.iter().any(|g| g.made == Made::AccountBlock),
            _ => true,
        }
    }

    /// Writes the guardrails of the components.
    pub(super) fn write_guards(&mut self, drafts: &mut [Draft]) {
        for (bucket, items) in std::mem::take(&mut self.kept_in_account) {
            let home = Self::arn_account(self.declared_at(bucket).arn);
            for d in drafts.iter_mut() {
                let theirs = match (&d.account, home) {
                    (Some(Identity::Scope(a)), Some(h)) => *a == format!("aws:{h}"),
                    _ => true,
                };
                if theirs {
                    d.allow.extend(items.iter().cloned());
                }
            }
        }
        let kept = std::mem::take(&mut self.block_kept);
        let blocks: Vec<(&'a Address, Identity)> = self
            .guards
            .iter()
            .filter(|g| g.made == Made::Block)
            .map(|g| (g.of, g.draft.identity.clone()))
            .collect();
        for i in kept {
            let g = &mut self.guards[i];
            for (of, block) in &blocks {
                if *of == g.of {
                    let revoke = Item::on(Deed::Revoke, block.clone(), Proof::Proven);
                    g.draft.deny.push(revoke);
                }
            }
        }
        for g in std::mem::take(&mut self.guards) {
            self.outside.guards.push(g.draft);
        }
    }

    // ---- derived sets (Decision 3) -------------------------------------------------------------------

    /// The set of who holds a grant on each key some principal may create one on, and what S3 Access
    /// Grants give in each account where some principal may ask for it.
    fn find_derived(&mut self, sets: &[Vec<Policy>]) {
        let some = |b: &Self, action: &str, arn: &str| {
            let given = b.resource_policies.values().flat_map(|p| &p.statements);
            sets.iter()
                .flatten()
                .flat_map(|p| &p.statements)
                .chain(given.map(|(_, st)| st))
                .any(|st| {
                    st.effect == Effect::Allow
                        && Statements(vec![st]).covers_some(action, &Template(arn))
                })
        };
        let keys: Vec<(&'a Address, &'a str)> = self
            .declared
            .iter()
            .filter(|d| d.target == Target::Key)
            .map(|d| (d.address, d.arn))
            .collect();
        for (address, arn) in keys {
            let of = base_name(self.resource(address));
            let mut ways = vec![(
                "kms:CreateGrant",
                format!("{of}Grantee"),
                format!("a grantee of {address}"),
            )];
            // Whoever may write the key policy may then create a grant, which is how a principal of
            // another account uses the key with no policy of its own. Beside a store whose reader
            // needs the key, that is one more way to read it.
            if self.seals(address) {
                ways.push((
                    "kms:PutKeyPolicy",
                    format!("{of}NewGrantee"),
                    format!("a grantee of {address} under a new key policy"),
                ));
            }
            // Under a key policy the import does not know, whoever is granted `any` in the account may
            // take either action, though no statement of the state names it.
            let unknown = self.seals(address) && self.open_ended(address);
            for (action, base, label) in ways {
                if !unknown && !some(self, action, arn) {
                    continue;
                }
                self.derived.push(Derived {
                    identity: Identity::Credential(label.clone()),
                    base,
                    label,
                    action,
                    resource: arn.to_string(),
                    key: Some(address),
                    account: Self::arn_account(arn),
                    grantee: None,
                    // Which operations a grant that somebody makes holds is not known.
                    allow: vec![Item::on(
                        Deed::Read,
                        Identity::Resource(address.clone()),
                        Proof::Assumed,
                    )],
                    callers: BTreeMap::new(),
                });
            }
        }
        let buckets: Vec<&'a Address> = self
            .declared
            .iter()
            .filter(|d| d.target == Target::Bucket)
            .map(|d| d.address)
            .collect();
        if buckets.is_empty() {
            return;
        }
        let own: Vec<&'a str> = self.own.iter().copied().collect();
        for account in own {
            // `arn:aws:s3:<region>:<account>:access-grants/default`.
            let resource = format!("arn:aws:s3:?*:{account}:access-grants/default");
            if !some(self, "s3:GetDataAccess", &resource) {
                continue;
            }
            for (grantee, allow) in self.access_grants(account, &buckets) {
                let label = match &grantee {
                    Some(g) => format!("what the S3 Access Grants of {account} give {g}"),
                    None => format!("what the S3 Access Grants of {account} give"),
                };
                let suffix = grantee
                    .as_deref()
                    .map(|g| camel(g.rsplit('/').next().unwrap_or(g)))
                    .unwrap_or_default();
                self.derived.push(Derived {
                    identity: Identity::Credential(label.clone()),
                    base: format!("S3AccessGrants{account}{suffix}"),
                    label,
                    action: "s3:GetDataAccess",
                    resource: resource.clone(),
                    key: None,
                    account: Some(account),
                    grantee,
                    allow,
                    callers: BTreeMap::new(),
                });
            }
        }
    }

    /// What the access grants of an account give, by the principal each is for: `WRITE` holds the
    /// deletes, and the lists of the objects where the bucket's may be on (Decision 3). With no
    /// grant in the state, every bucket is read as granted to whoever asks.
    fn access_grants(
        &mut self,
        account: &str,
        buckets: &[&'a Address],
    ) -> Vec<(Option<String>, Vec<Item>)> {
        let lists: BTreeSet<&Address> = buckets
            .iter()
            .copied()
            .filter(|b| self.declared_at(b).lists)
            .collect();
        let on = |permission: Option<&str>, buckets: &[&Address]| -> Vec<Item> {
            let (reads, writes) = (permission != Some("WRITE"), permission != Some("READ"));
            buckets
                .iter()
                .flat_map(|b| {
                    [
                        (Deed::Read, reads),
                        (Deed::Write, writes),
                        (Deed::Delete, writes),
                        (Deed::Grant, writes && lists.contains(b)),
                    ]
                    .into_iter()
                    .filter(|&(_, given)| given)
                    // The role of the grants' location acts, and what it may do is not read.
                    .map(|(d, _)| Item::on(d, Identity::Resource((*b).clone()), Proof::Assumed))
                })
                .collect()
        };
        let grants: Vec<&Resource> = self
            .ids
            .of_type("aws_s3control_access_grant")
            .iter()
            .filter(|g| g.attrs.text("account_id").is_none_or(|a| a == account))
            .copied()
            .collect();
        if grants.is_empty() {
            self.notes.gave(
                format!("s3:GetDataAccess in {account}"),
                "no aws_s3control_access_grant is in the state; every bucket is read as granted to \
                 whoever may call it",
            );
            return vec![(None, on(None, buckets))];
        }
        let mut out: BTreeMap<Option<String>, Vec<Item>> = BTreeMap::new();
        for g in grants {
            let who = g.attrs.blocks("grantee").into_iter().next();
            let iam = who.is_some_and(|w| w.text("grantee_type") == Some("IAM"));
            let grantee = who
                .and_then(|w| w.text("grantee_identifier"))
                .filter(|a| iam && self.by_arn.contains_key(a))
                .map(str::to_string);
            if grantee.is_none() {
                self.notes.gave(
                    &g.address,
                    "its grantee is no role or user of the state; read as whoever may call \
                     s3:GetDataAccess",
                );
            }
            let scope = g
                .attrs
                .text("grant_scope")
                .and_then(|s| s.strip_prefix("s3://"))
                .and_then(|s| s.split('/').next());
            let named: Vec<&Address> = buckets
                .iter()
                .copied()
                .filter(|b| {
                    let name = self.resource(b).attrs.text("bucket");
                    scope.is_none_or(|s| s == "*" || Some(s) == name)
                })
                .collect();
            out.entry(grantee)
                .or_default()
                .extend(on(g.attrs.text("permission"), &named));
        }
        out.into_iter().filter(|(_, i)| !i.is_empty()).collect()
    }

    /// The assumes of the derived sets an `Allow` gives.
    pub(super) fn derives(
        &mut self,
        st: &Statement,
        who: Who<'a>,
        only: Option<&'a Address>,
        conditions: &[Condition],
    ) -> Vec<Item> {
        let mine = self.account_of(who);
        let caller = match who {
            Who::Set(s) if only.is_none() => Some(s),
            _ => None,
        };
        let arn = caller.and_then(|c| self.principals.iter().find(|r| &r.address == c)?.arn());
        let mut out = Vec::new();
        for i in 0..self.derived.len() {
            let d = &self.derived[i];
            if only.is_some() && d.key != only {
                continue;
            }
            if !Statements(vec![st]).covers_some(d.action, &Template(&d.resource)) {
                continue;
            }
            // What S3 Access Grants give is for the sets of their own account.
            if only.is_none()
                && d.key.is_none()
                && d.account.is_some()
                && mine.is_some()
                && d.account != mine
            {
                continue;
            }
            if caller.is_some() && d.grantee.is_some() && d.grantee.as_deref() != arn {
                continue;
            }
            // The key policy must let the caller's own policies count, or name it (Decision 6), in
            // the key's account as in another.
            let lets = match d.key {
                Some(key) if only.is_none() => self.creates_grants(key, d.action, who),
                _ => vec![Vec::new()],
            };
            if lets.is_empty() {
                continue;
            }
            let target = Grantee::Decl(self.derived[i].identity.clone());
            // A grant of the state that names the caller is the one fact that proves it: a grant on a key, or
            // one that the state lacks, somebody has to make first.
            let named = d.key.is_none() && d.grantee.is_some() && caller.is_some();
            let every = Statements(vec![st]).covers_every(d.action, &Template(&d.resource));
            let proof = Proof::when(named && every && self.is_read(st));
            for more in lets {
                let mut both = conditions.to_vec();
                both.extend(more);
                both.sort();
                both.dedup();
                out.push(Item {
                    deed: Deed::Assume,
                    target: target.clone(),
                    conditions: both,
                    proof,
                });
            }
            if let Some(c) = caller {
                self.derived[i].trusts(Identity::Resource(c.clone()), proof);
            }
        }
        out
    }

    /// The assumes of the derived sets `by` denies.
    pub(super) fn derived_denied(
        &self,
        by: &Statements<'_>,
        only: Option<&'a Address>,
    ) -> Vec<(Deed, Grantee)> {
        self.derived
            .iter()
            .filter(|d| only.is_none() || d.key == only)
            .filter(|d| by.covers_every(d.action, &Template(&d.resource)))
            .map(|d| (Deed::Assume, Grantee::Decl(d.identity.clone())))
            .collect()
    }

    /// The assumes of the derived sets that a Deny may touch.
    pub(super) fn derived_touched(
        &self,
        action: &Match,
        on: Option<&Match>,
        only: Option<&Address>,
    ) -> Vec<(Deed, Grantee)> {
        self.derived
            .iter()
            .filter(|d| only.is_none() || d.key == only)
            .filter(|d| d.key.is_none() && action.covers(d.action, false))
            .filter(|d| on.is_none_or(|m| m.covers_some(&Template(&d.resource), true)))
            .map(|d| (Deed::Assume, Grantee::Decl(d.identity.clone())))
            .collect()
    }

    /// Whether an action on a resource gives a derived set.
    pub(super) fn names_derived(&self, action: &Match, resource: &Match) -> bool {
        self.derived.iter().any(|d| {
            action.covers(d.action, false) && resource.covers_some(&Template(&d.resource), true)
        })
    }

    /// The account of what a derived set reaches: the key's, or that of the grants.
    pub(super) fn derived_account(&self, identity: &Identity) -> Option<&'a str> {
        self.derived
            .iter()
            .find(|d| &d.identity == identity)
            .and_then(|d| d.account)
            .or_else(|| self.copied_account(identity))
    }

    pub(super) fn write_derived(&mut self, drafts: &mut Vec<Draft>) {
        for d in std::mem::take(&mut self.derived) {
            let beside = d.key.map(|k| self.grantee_reads(k)).unwrap_or_default();
            let mut draft = Draft::new(
                d.identity.clone(),
                d.base.clone(),
                d.label.clone(),
                Some(d.callers.iter().map(|(i, p)| (i.clone(), *p)).collect()),
            );
            draft.allow = d.allow.clone();
            draft.allow.extend(beside);
            draft.account = Some(self.outside.derived_home());
            drafts.push(draft);
        }
    }

    // ---- what the policies give (Decision 4) ---------------------------------------------------------

    /// Gives an identity outside the state what a policy gives it.
    pub(super) fn give_outside(&mut self, identity: &Identity, items: &[Item]) {
        let d = self
            .outside
            .drafts
            .iter_mut()
            .find(|d| &d.identity == identity)
            .expect("made before it is given anything");
        d.allow.extend(items.iter().cloned());
        self.record_callers(identity, items);
    }

    /// Who a policy lets assume a derived set is trusted by it.
    pub(super) fn record_callers(&mut self, identity: &Identity, items: &[Item]) {
        for d in &mut self.derived {
            let target = Grantee::Decl(d.identity.clone());
            for i in items {
                if i.deed == Deed::Assume && i.target == target {
                    d.trusts(identity.clone(), i.proof);
                }
            }
        }
    }

    /// The `Allow`s of the policies of the stores, the functions and the projects, and the lists of the buckets.
    pub(super) fn read_store_policies(
        &mut self,
        drafts: &mut [Draft],
        grantable: &BTreeSet<Address>,
    ) {
        let found: Vec<(&'a Address, Target)> = self
            .declared
            .iter()
            .filter(|d| d.target.is_store() || d.target.hides_policy())
            .map(|d| (d.address, d.target))
            .collect();
        for (address, target) in found {
            for (owner, st) in self.policy_statements(address) {
                if st.effect != Effect::Allow {
                    continue;
                }
                let mut items = self.given(&st, &owner, address);
                items.extend(self.lifts_own(&st, address));
                if items.is_empty() {
                    continue;
                }
                self.read_principals(&st, &owner, address, &items, drafts, grantable);
            }
            // Whoever a service calls for, or an open URL lets in, has no statement of his own.
            if target.is_call() && self.p.sends_all(address) {
                let items = [Item::on(
                    Deed::Write,
                    Identity::Resource(address.clone()),
                    Proof::Assumed,
                )];
                self.give_anyone_items(&items);
            }
            if target != Target::Bucket {
                continue;
            }
            let lists = self.list_deeds(address);
            if !lists.is_empty() {
                let items: Vec<Item> = lists
                    .into_iter()
                    // What the lists of the objects say is in no state.
                    .map(|d| Item::on(d, Identity::Resource(address.clone()), Proof::Assumed))
                    .collect();
                self.give_anyone_items(&items);
            }
        }
    }

    pub(super) fn is_grant(&self, owner: &str) -> bool {
        self.ids
            .of_type("aws_kms_grant")
            .iter()
            .any(|g| g.address.as_str() == owner)
    }

    fn give_anyone_items(&mut self, items: &[Item]) {
        let anyone = self
            .outside
            .get("*", || "IdentityAnyone".to_string())
            .identity
            .clone();
        self.give_outside(&anyone, items);
    }

    /// Gives each principal of an `Allow` what it gives on the component.
    fn read_principals(
        &mut self,
        st: &Statement,
        owner: &str,
        address: &'a Address,
        items: &[Item],
        drafts: &mut [Draft],
        grantable: &BTreeSet<Address>,
    ) {
        if let Principal::Object {
            service,
            federated,
            canonical,
            ..
        } = &st.principal
        {
            // Its channel says who sends there.
            let called = self.declared_at(address).target.is_call();
            for s in service.iter().chain(federated).filter(|_| !called) {
                self.notes.less(
                    owner,
                    format!("it lets {s} act on {address}; that is not modeled"),
                );
            }
            for id in canonical {
                let label = format!("canonical user {id}");
                let short: String = id.chars().take(8).collect();
                let identity = self
                    .outside
                    .get(&label, || format!("IdentityCanonicalUser{}", camel(&short)))
                    .identity
                    .clone();
                let proof = self.notes.gives(
                    owner,
                    format!(
                        "the canonical user {id} is read as an account outside the state; the state \
                         does not say whose it is"
                    ),
                );
                let items: Vec<Item> = items.iter().cloned().map(|i| i.but(proof)).collect();
                self.give_outside(&identity, &items);
            }
        }
        // `NotPrincipal` spares whom it names.
        let named = Proof::when(!st.not_principal);
        let items: Vec<Item> = items.iter().cloned().map(|i| i.but(named)).collect();
        let items = items.as_slice();
        for p in principals_of(st) {
            match self.named(&p) {
                Named::Anyone if for_services(st) && self.declared_at(address).target.is_call() => {}
                Named::Anyone if for_services(st) => self.notes.less(
                    owner,
                    format!(
                        "its condition on {} lets only an AWS service act on {address}; that is not \
                         modeled",
                        st.condition_keys()
                            .into_iter()
                            .flatten()
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ),
                Named::Anyone => {
                    // No page says that Lambda or CodeBuild answers a request without a signature, and a caller of
                    // another account needs an `Allow` of its own: that anyone gets in is no proof.
                    let hidden = self.declared_at(address).target.hides_policy();
                    let sure = Proof::when(!hidden);
                    let items: Vec<Item> = items.iter().cloned().map(|i| i.but(sure)).collect();
                    let items = items.as_slice();
                    self.give_anyone_items(items);
                    self.give_everyone(address, items);
                }
                // The sets of the account whose own policies allow it, which are read as they are;
                // of another account of the state, through `cross`.
                Named::Account(_) => {}
                Named::Principal { of, session } => {
                    if let Some(i) = self.principals.iter().position(|r| r.address == of.address) {
                        // "The grantee principal can use the permissions in the grant just as they
                        // would if the permissions came from a key policy, IAM policy": of another
                        // account it needs no policy of its own.
                        if self.is_grant(owner) {
                            // Which operations it holds, and whether it is retired, the state may not say.
                            let items: Vec<Item> = items
                                .iter()
                                .cloned()
                                .map(|i| i.but(Proof::Assumed))
                                .collect();
                            let items = items.as_slice();
                            self.pass_boundary(of, session, items);
                            drafts[i].allow.extend(items.iter().cloned());
                            let set = Identity::Resource(of.address.clone());
                            self.record_callers(&set, items);
                            continue;
                        }
                        self.give_named(&mut drafts[i], (of, session), address, items.to_vec(), grantable);
                    }
                }
                Named::Outside { account, .. } => {
                    let identity = self.outside_account(&account);
                    // The policies of the other account are in no state.
                    let items: Vec<Item> = items
                        .iter()
                        .cloned()
                        .map(|i| i.but(Proof::Assumed))
                        .collect();
                    self.give_outside(&identity, &items);
                }
                Named::Service(s) => self.notes.less(
                    owner,
                    format!("it lets {s} act on {address}; that is not modeled"),
                ),
                Named::Unknown(_) if self.declared_at(address).target.is_call() => {}
                Named::Unknown(p) => self
                    .notes
                    .less(owner, format!("it names {p}, which is not in the state")),
            }
        }
    }

    // ---- what is left ----------------------------------------------------------------------------------

    /// The parts of a policy whose component the import does not declare; every one when the policies
    /// are not read (`all`).
    pub(super) fn unread_parts(&mut self, all: bool) {
        for (ty, target) in PARTS {
            for r in self.ids.of_type(ty) {
                let whole = matches!(
                    *ty,
                    "aws_s3_account_public_access_block" | "aws_s3control_access_grant"
                );
                let read = !all
                    && self.declared.iter().any(|d| {
                        d.target == *target && (whole || is_part_of(r, self.resource(d.address)))
                    });
                if !read {
                    self.outside.unmodeled.push(r.address.clone());
                }
            }
        }
    }
}
