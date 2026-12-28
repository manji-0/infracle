//! AWS Organizations (docs/guardrail-import.md, Decisions 1 to 7): the organization's structure
//! as `Account` declarations, the guardrails of SCPs and RCPs, one per attachment, member account
//! and group of statements with one principal condition, the SCP ceilings of each level the
//! state lists whole, and who may lift each of them.

use super::super::iam_sets::{give_anyone, Unread, Unseen};
use super::super::messaging::Dropped;
use super::{
    camel, iam, Draft, Effect, GuardDraft, Identity, Item, Match, Reading, Resource, Statement,
    Statements, Template, Who,
};
use crate::terraform::skeleton::{Deed, Grantee, Proof};
use std::collections::{BTreeMap, BTreeSet};

/// The `ids` of `data.aws_organizations_policies_for_target` that stands for the SCP AWS attaches
/// to every root, OU and account, which allows everything ("FullAWSAccess is attached by
/// default").
const FULL_ACCESS: &str = "p-FullAWSAccess";
const FULL_ACCESS_ARN: &str =
    "arn:aws:organizations::aws:policy/service_control_policy/p-FullAWSAccess";
const SCP: &str = "SERVICE_CONTROL_POLICY";
const RCP: &str = "RESOURCE_CONTROL_POLICY";
/// The services RCPs apply to, as the RCPs page lists those the action table has rows for or
/// could (s3, sqs, sns, sts, kms, secretsmanager, dynamodb, logs).
const RCP_SERVICES: &[&str] = &[
    "s3",
    "sqs",
    "sns",
    "sts",
    "kms",
    "secretsmanager",
    "dynamodb",
    "logs",
];
/// The principal keys Decision 6 reads into `bounds`.
const PRINCIPAL_KEYS: &[&str] = &[
    "aws:principalarn",
    "aws:principalaccount",
    "aws:principalorgid",
    "aws:principalisawsservice",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// The `Deny` statements of an SCP, one attachment and member account.
    Scp,
    /// The `Deny` statements of an RCP: bound by target (`over`).
    Rcp,
    /// The joined `Allow` statements of the SCPs of one level, for one member account below it.
    Ceiling,
}

/// The organization as the state shows it.
#[derive(Default)]
pub(super) struct Organization<'a> {
    pub resource: Option<&'a Resource>,
    pub id: Option<&'a str>,
    pub master: Option<&'a str>,
    /// The accounts the organization lists, the management account included, in state order.
    pub accounts: Vec<&'a str>,
    /// The parent of each OU and account, by id.
    parent: BTreeMap<&'a str, &'a str>,
    roots: Vec<&'a str>,
    /// The ARN of each root, OU and account, by id.
    arns: BTreeMap<&'a str, &'a str>,
    /// The accounts of which the state does not show each unit above them.
    unplaced: BTreeSet<&'a str>,
    /// The levels of which it holds a guardrail that the import does not write.
    lacking: BTreeSet<&'a str>,
    /// It holds one of which it does not say whom it binds.
    pub lost: bool,
    /// The accounts the delegation policy lets administer policies, with the policy types it
    /// limits them to (`None`: every type). `None`: the policy is not in the state.
    delegated: Option<Vec<(String, Option<Vec<String>>)>>,
}

/// A guardrail of the organization, before its statements are read.
pub(super) struct OrgGuard<'a> {
    pub identity: Identity,
    pub kind: Kind,
    /// The member account it binds (an SCP's) or applies over (an RCP's).
    pub account: &'a str,
    /// The policies it is made from.
    pub policies: Vec<&'a Resource>,
    /// The root, OU or account the policies are attached at.
    pub target: &'a str,
    pub managed_from: Vec<String>,
    /// The principal conditions of its statements (Decision 6); none for a ceiling.
    pub principal: Vec<iam::Condition>,
    pub label: String,
    pub base: String,
}

/// What a principal condition says of a set: holds, fails, or cannot be told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tri {
    Yes,
    No,
    Unknown,
}

/// What the principal keys are for one set: its ARN (or the pattern of those it may have), its
/// account, whether it is in the organization. All `None`: the anonymous caller.
struct Subject {
    arn: Option<String>,
    exact: bool,
    account: Option<String>,
    member: Option<bool>,
}

impl<'p, 'a> Reading<'p, 'a> {
    /// Reads the organization, declares its roots, OUs and accounts, and finds the guardrails of
    /// its SCPs and RCPs (Decisions 1, 2, 3, 4). Their statements are read later, once the sets'
    /// documents and created sets are known ([`Reading::write_org_guards`]).
    pub(super) fn read_organization(&mut self) {
        let ids = self.ids;
        let mut org = Organization::default();
        if let Some(o) = ids
            .of_type("aws_organizations_organization")
            .first()
            .copied()
        {
            org.resource = Some(o);
            org.id = o.attrs.text("id");
            org.master = o.attrs.text("master_account_id");
            for a in o.attrs.blocks("accounts") {
                if let Some(id) = a.text("id") {
                    org.accounts.push(id);
                    if let Some(arn) = a.text("arn") {
                        org.arns.insert(id, arn);
                    }
                }
            }
            for r in o.attrs.blocks("roots") {
                if let Some(id) = r.text("id") {
                    org.roots.push(id);
                    if let Some(arn) = r.text("arn") {
                        org.arns.insert(id, arn);
                    }
                }
            }
        }
        for ou in ids.of_type("aws_organizations_organizational_unit") {
            let Some(id) = ou.attrs.text("id") else {
                continue;
            };
            if let Some(p) = ou.attrs.text("parent_id") {
                org.parent.insert(id, p);
            }
            if let Some(arn) = ou.arn() {
                org.arns.insert(id, arn);
            }
            for a in ou.attrs.blocks("accounts") {
                if let Some(child) = a.text("id") {
                    org.parent.entry(child).or_insert(id);
                }
            }
        }
        for a in ids.of_type("aws_organizations_account") {
            let Some(id) = a.attrs.text("id") else {
                continue;
            };
            if let Some(p) = a.attrs.text("parent_id") {
                org.parent.insert(id, p);
            }
            if let Some(arn) = a.arn() {
                org.arns.entry(id).or_insert(arn);
            }
        }
        // A listed account with no parent the state gives lies below the root.
        let given: BTreeSet<&str> = org.parent.keys().copied().collect();
        if let [root] = org.roots[..] {
            for a in org.accounts.clone() {
                org.parent.entry(a).or_insert(root);
            }
        }
        let missing = |a: &&&str| !given.contains(**a);
        org.unplaced = org.accounts.iter().filter(missing).copied().collect();
        org.delegated = ids
            .of_type("aws_organizations_resource_policy")
            .first()
            .map(|r| self.read_delegation(r));
        self.declare_structure(&org);
        self.org = Some(org);
        self.find_org_guards();
    }

    /// The accounts the delegation policy lets call a lifting action, with the policy types its
    /// `organizations:PolicyType` condition limits them to (Decision 4). Another condition is
    /// not read and dropped, toward reachable.
    fn read_delegation(&mut self, r: &'a Resource) -> Vec<(String, Option<Vec<String>>)> {
        let owner = r.address.to_string();
        // It says who may lift a guardrail, which nobody does at work.
        let (statements, _) = self.parse(&owner, r.attrs.text("content"));
        let mut out = Vec::new();
        let lifting = [
            "organizations:AttachPolicy",
            "organizations:DetachPolicy",
            "organizations:UpdatePolicy",
            "organizations:DisablePolicyType",
        ];
        for st in statements.iter().filter(|s| s.effect == Effect::Allow) {
            if !lifting.iter().any(|a| st.action.covers(a, false)) {
                continue;
            }
            // Only an equality limits the types; another operator is read as every type, toward
            // reachable.
            let types: Option<Vec<String>> = st
                .condition
                .iter()
                .flatten()
                .find(|c| {
                    c.key == "organizations:policytype"
                        && matches!(c.operator.as_str(), "StringEquals" | "StringLike")
                })
                .map(|c| c.values.clone());
            let accounts: Vec<String> = match &st.principal {
                iam::Principal::Any => vec!["*".to_string()],
                _ => super::aws_principals(st)
                    .iter()
                    .filter_map(|p| {
                        let id = p
                            .strip_prefix("arn:aws:iam::")
                            .and_then(|rest| rest.split(':').next())
                            .unwrap_or(p);
                        (id.len() == 12 && id.chars().all(|c| c.is_ascii_digit()))
                            .then(|| id.to_string())
                    })
                    .collect(),
            };
            for a in accounts {
                out.push((a, types.clone()));
            }
        }
        out
    }

    /// The `Account` declarations of the root, the OUs and the accounts, each `partOf` its parent;
    /// the management account is labelled so.
    fn declare_structure(&mut self, org: &Organization<'a>) {
        let ous: Vec<&'a Resource> = self
            .ids
            .of_type("aws_organizations_organizational_unit")
            .to_vec();
        let ou_of = |id: &str| ous.iter().find(|o| o.attrs.text("id") == Some(id)).copied();
        let mut nodes: Vec<&'a str> = org.roots.clone();
        nodes.extend(ous.iter().filter_map(|o| o.attrs.text("id")));
        nodes.extend(org.accounts.iter().copied());
        for a in self.ids.of_type("aws_organizations_account") {
            nodes.extend(a.attrs.text("id"));
        }
        let mut seen = BTreeSet::new();
        nodes.retain(|n| seen.insert(*n));
        for n in &nodes {
            self.org_account(org, n, &ou_of);
        }
        for n in &nodes {
            if let Some(p) = org.parent.get(n) {
                if nodes.contains(p) {
                    let child = self.org_account(org, n, &ou_of);
                    let parent = self.org_account(org, p, &ou_of);
                    self.outside.accounts.set_parent(&child, parent);
                }
            }
        }
    }

    /// The `Account` of a root, an OU or an account of the organization.
    fn org_account(
        &mut self,
        org: &Organization<'a>,
        id: &str,
        ou_of: &dyn Fn(&str) -> Option<&'a Resource>,
    ) -> Identity {
        if org.roots.contains(&id) {
            return self.outside.accounts.get(
                &format!("aws-root:{id}"),
                || format!("AwsRoot{}", capitalized(id)),
                id,
            );
        }
        if let Some(ou) = ou_of(id) {
            let name = ou.attrs.text("name").unwrap_or(id).to_string();
            return self.outside.accounts.get(
                &format!("aws-ou:{id}"),
                || format!("AwsOu{}", camel(&name)),
                id,
            );
        }
        let identity = self.account(id);
        if org.master == Some(id) {
            self.outside
                .accounts
                .relabel(&identity, &format!("{id} (management)"));
        }
        identity
    }

    /// The member accounts below a root, an OU or an account (Decision 3): none on a guess.
    /// `None` when the state does not place the target.
    fn below(&self, target: &'a str) -> Option<Vec<&'a str>> {
        let org = self.org.as_ref()?;
        let master = org.master?;
        let mut known: Vec<&'a str> = org.accounts.clone();
        for a in self.ids.of_type("aws_organizations_account") {
            known.extend(a.attrs.text("id"));
        }
        // An account named as the target is below it, whether or not the state lists it.
        if target.len() == 12 && target.chars().all(|c| c.is_ascii_digit()) {
            known.push(target);
        }
        let mut seen = BTreeSet::new();
        known.retain(|a| seen.insert(*a));
        let is_node = org.roots.contains(&target)
            || org.parent.contains_key(target)
            || known.contains(&target);
        if !is_node {
            return None;
        }
        let under = |a: &str| {
            let mut at = Some(a);
            for _ in 0..=org.parent.len() {
                match at {
                    Some(x) if x == target => return true,
                    Some(x) => at = org.parent.get(x).copied(),
                    None => return false,
                }
            }
            false
        };
        Some(
            known
                .into_iter()
                .filter(|a| *a != master && under(a))
                .collect(),
        )
    }

    /// The accounts that administer a guardrail of the policy type `ty` that binds `bound`: the
    /// management account and the delegated ones (Decision 4). Without the delegation policy in
    /// the state, every member account may be delegated: those the organization lists, or when
    /// it lists none, every account the state names, `bound` included.
    fn managed_from(&self, ty: &str, bound: &str) -> Vec<String> {
        let Some(org) = self.org.as_ref() else {
            return Vec::new();
        };
        let mut members: Vec<&str> = org.accounts.clone();
        if members.is_empty() {
            for a in self.ids.of_type("aws_organizations_account") {
                members.extend(a.attrs.text("id"));
            }
            members.extend(self.own.iter().copied());
            members.push(bound);
        }
        let mut out: Vec<String> = org.master.into_iter().map(str::to_string).collect();
        let mut add = |a: &str| {
            if !out.iter().any(|o| o == a) {
                out.push(a.to_string());
            }
        };
        match &org.delegated {
            None => members.iter().for_each(|a| add(a)),
            Some(list) => {
                for (who, types) in list {
                    let typed = types
                        .as_ref()
                        .is_none_or(|t| t.iter().any(|t| iam::glob(t, ty, true)));
                    if !typed {
                        continue;
                    }
                    if who == "*" {
                        members.iter().for_each(|a| add(a));
                    } else {
                        add(who);
                    }
                }
            }
        }
        out
    }

    /// The guardrails of the SCP and RCP attachments and of the SCP levels the state lists whole.
    fn find_org_guards(&mut self) {
        let ids = self.ids;
        let policies: Vec<&'a Resource> = ids.of_type("aws_organizations_policy").to_vec();
        let policy_of = |id: &str| {
            policies
                .iter()
                .find(|p| p.attrs.text("id") == Some(id))
                .copied()
        };
        let type_of = |p: &Resource| p.attrs.text("type").unwrap_or(SCP).to_string();
        for p in &policies {
            let ty = type_of(p);
            if ty != SCP && ty != RCP {
                self.outside.unmodeled.push(p.address.clone());
            }
        }
        let attachments: Vec<&'a Resource> =
            ids.of_type("aws_organizations_policy_attachment").to_vec();
        for at in &attachments {
            let (Some(pid), Some(target)) =
                (at.attrs.text("policy_id"), at.attrs.text("target_id"))
            else {
                continue;
            };
            let Some(policy) = policy_of(pid) else {
                let dropped = self.notes.denies(
                    &at.address,
                    format!("the policy {pid} is not in the state; the attachment is not read"),
                );
                self.lacks_level(dropped, Some(target));
                continue;
            };
            let ty = type_of(policy);
            if ty != SCP && ty != RCP {
                self.outside.unmodeled.push(at.address.clone());
                continue;
            }
            if self.org.as_ref().and_then(|o| o.master).is_none() {
                let dropped = self.notes.denies(
                    &at.address,
                    "the organization's management account is not in the state, so which accounts \
                     the attachment binds is not known; it binds none",
                );
                self.lacks_level(dropped, None);
                continue;
            }
            let Some(accounts) = self.below(target) else {
                let dropped = self.notes.denies(
                    &at.address,
                    format!(
                        "the state does not place {target} in the organization; the attachment binds \
                         no account"
                    ),
                );
                self.lacks_level(dropped, None);
                continue;
            };
            let owner = policy.address.to_string();
            let (statements, lost) = self.parse(&owner, policy.attrs.text("content"));
            if let Some(lost) = lost {
                self.lacks_level(lost, Some(target));
            }
            let groups = principal_groups(&statements);
            let several = groups.len() > 1;
            let kind = if ty == SCP { Kind::Scp } else { Kind::Rcp };
            let short = camel(
                policy
                    .address
                    .as_str()
                    .rsplit('.')
                    .next()
                    .unwrap_or("policy"),
            );
            for a in accounts {
                for (i, (principal, _)) in groups.iter().enumerate() {
                    let mut label = format!("{} on {a}", policy.address);
                    if several && !principal.is_empty() {
                        label.push_str(&format!(" where {}", condition_text(principal)));
                    }
                    self.org_guards.push(OrgGuard {
                        identity: Identity::Guardrail {
                            key: format!("org:{}:{a}:{i}", at.address),
                            label: label.clone(),
                            terraform: Some(at.address.clone()),
                        },
                        kind,
                        account: a,
                        policies: vec![policy],
                        target,
                        managed_from: self.managed_from(&ty, a),
                        principal: principal.clone(),
                        label,
                        base: format!(
                            "{}{short}{a}",
                            if kind == Kind::Scp { "Scp" } else { "Rcp" }
                        ),
                    });
                }
            }
        }
        self.find_ceilings(&policies);
        if !self.org_guards.is_empty() {
            if let Some(org) = self.org.as_ref() {
                if org.delegated.is_none() {
                    if let Some(r) = org.resource {
                        self.notes.beside(
                            &r.address,
                            "the delegation policy (aws_organizations_resource_policy) is not in the \
                             state, so every member account may be a delegated administrator of \
                             policies",
                        );
                    }
                }
            }
        }
    }

    /// One ceiling per level and member account below it, for each level whose SCPs the state
    /// lists whole and none of which allows everything (Decision 2).
    fn find_ceilings(&mut self, policies: &[&'a Resource]) {
        let ids = self.ids;
        let Some(org) = self.org.as_ref() else {
            return;
        };
        let Some(master) = org.master else {
            return;
        };
        let listed: Vec<&'a Resource> = ids
            .of_type("aws_organizations_policies_for_target")
            .iter()
            .copied()
            .filter(|d| d.attrs.text("filter").unwrap_or(SCP) == SCP)
            .collect();
        let members: Vec<&'a str> = org
            .accounts
            .iter()
            .copied()
            .filter(|a| *a != master)
            .collect();
        let parent = org.parent.clone();
        let mut levels_seen: BTreeSet<&'a str> = BTreeSet::new();
        let mut lacking: Vec<(Dropped, &'a str)> = Vec::new();
        let attachments: Vec<&'a Resource> =
            ids.of_type("aws_organizations_policy_attachment").to_vec();
        for a in members {
            // The levels from the account up to the root.
            let mut path = vec![a];
            let mut at = a;
            while let Some(p) = parent.get(at) {
                if path.contains(p) {
                    break;
                }
                path.push(p);
                at = p;
            }
            for level in path {
                let Some(data) = listed
                    .iter()
                    .find(|d| d.attrs.text("target_id") == Some(level))
                    .copied()
                else {
                    // An allow-list SCP attached here, with no proof that it is the level's only
                    // one: no ceiling, and a note.
                    let allow_list = attachments.iter().any(|at| {
                        at.attrs.text("target_id") == Some(level)
                            && at
                                .attrs
                                .text("policy_id")
                                .and_then(|pid| {
                                    policies.iter().find(|p| p.attrs.text("id") == Some(pid))
                                })
                                .is_some_and(|p| {
                                    p.attrs.text("type").unwrap_or(SCP) == SCP
                                        && iam::statements(p.attrs.text("content").unwrap_or(""))
                                            .unwrap_or_default()
                                            .iter()
                                            .any(|s| s.effect == Effect::Allow)
                                })
                    });
                    if allow_list && levels_seen.insert(level) {
                        if let Some(at) = attachments
                            .iter()
                            .find(|at| at.attrs.text("target_id") == Some(level))
                        {
                            let dropped = self.notes.denies(
                                &at.address,
                                format!(
                                    "the state does not list every SCP attached at {level} \
                                     (data.aws_organizations_policies_for_target); no ceiling is \
                                     written for it"
                                ),
                            );
                            lacking.push((dropped, level));
                        }
                    }
                    continue;
                };
                let listed_ids = data.attrs.texts("ids");
                if listed_ids.contains(&FULL_ACCESS) {
                    continue;
                }
                let mut made: Vec<&'a Resource> = Vec::new();
                let mut whole = true;
                for pid in &listed_ids {
                    match policies.iter().find(|p| p.attrs.text("id") == Some(pid)) {
                        Some(p) => made.push(p),
                        None => whole = false,
                    }
                }
                if !whole {
                    if levels_seen.insert(level) {
                        let dropped = self.notes.denies(
                            &data.address,
                            format!(
                                "a policy listed at {level} is not in the state; no ceiling is \
                                 written for it"
                            ),
                        );
                        lacking.push((dropped, level));
                    }
                    continue;
                }
                let everything = made.iter().any(|p| {
                    iam::statements(p.attrs.text("content").unwrap_or(""))
                        .unwrap_or_default()
                        .iter()
                        .any(|s| {
                            s.effect == Effect::Allow
                                && s.condition.is_none()
                                && matches!(&s.action, Match::Is(a) if a.iter().any(|x| x == "*"))
                                && matches!(&s.resource, Some(Match::Is(r)) if r.iter().any(|x| x == "*"))
                        })
                });
                if everything || made.is_empty() {
                    continue;
                }
                let label = format!("the SCPs of {a} attached at {level}");
                self.org_guards.push(OrgGuard {
                    identity: Identity::Guardrail {
                        key: format!("ceiling:{}:{a}", data.address),
                        label: label.clone(),
                        terraform: Some(data.address.clone()),
                    },
                    kind: Kind::Ceiling,
                    account: a,
                    policies: made,
                    target: level,
                    managed_from: self.managed_from(SCP, a),
                    principal: Vec::new(),
                    label,
                    base: format!("ScpCeiling{a}"),
                });
            }
        }
        for (dropped, level) in lacking {
            self.lacks_level(dropped, Some(level));
        }
    }

    /// A guardrail of `level`, or of one the state does not name, is not written.
    fn lacks_level(&mut self, _dropped: Dropped, level: Option<&'a str>) {
        if let Some(org) = self.org.as_mut() {
            org.lacking.extend(level);
            org.lost |= level.is_none();
        }
    }

    /// Whether the state holds every guardrail that binds `account` or what is in it: the organization, the account's
    /// place in it, and either the states that `--guardrails` names, which are read as holding all, or a list of
    /// what is attached at each level. The management account is bound by none.
    pub(super) fn is_settled(&self, account: &str) -> bool {
        let Some(org) = self.org.as_ref() else {
            return false;
        };
        let Some(master) = org.master else {
            return false;
        };
        if org.lost {
            return false;
        }
        if master == account {
            return true;
        }
        let Some(path) = self.path_to_root(account) else {
            return false;
        };
        if path.iter().any(|at| org.lacking.contains(at)) {
            return false;
        }
        self.ids.guardrails
            || path
                .iter()
                .all(|at| [SCP, RCP].iter().all(|ty| self.lists(at, ty)))
    }

    /// Whether the state holds a trace of a guardrail that may bind `account` or what is in it, and does not say what
    /// it denies or whom it binds. Such a one is not among those that no state shows.
    pub(super) fn shows_a_guardrail(&self, account: &str) -> bool {
        const FULL: [&str; 2] = [FULL_ACCESS, "p-RCPFullAWSAccess"];
        let policies = self.ids.of_type("aws_organizations_policy");
        let attached = self.ids.of_type("aws_organizations_policy_attachment");
        let denies = |id: Option<&str>| {
            let of = policies.iter().find(|p| p.attrs.text("id") == id);
            let ty = of.and_then(|p| p.attrs.text("type"));
            !id.is_some_and(|id| FULL.contains(&id)) && ty.is_none_or(|ty| [SCP, RCP].contains(&ty))
        };
        let loose = policies.iter().any(|p| {
            let id = p.attrs.text("id");
            let mut all = attached.iter();
            denies(id) && (id.is_none() || !all.any(|a| a.attrs.text("policy_id") == id))
        });
        if loose {
            return true;
        }
        let path = self.path_to_root(account);
        // What is attached at a level is read once the level is known to lie above the account.
        let above = |at: Option<&str>| match (&path, at) {
            (Some(path), Some(at)) => path.contains(&at),
            _ => true,
        };
        let lacks = self.org.as_ref().is_some_and(|org| {
            org.lost && path.is_some() || org.lacking.iter().any(|at| above(Some(at)))
        });
        let unplaced = path.is_none() && attached.iter().any(|a| denies(a.attrs.text("policy_id")));
        let lists = self.ids.of_type("aws_organizations_policies_for_target");
        let listed = lists.iter().any(|d| {
            let (at, ty) = (d.attrs.text("target_id"), d.attrs.text("filter"));
            let known = at.zip(ty).is_some_and(|(at, ty)| self.lists(at, ty));
            ty.is_none_or(|ty| [SCP, RCP].contains(&ty)) && above(at) && !known
        });
        lacks || unplaced || listed
    }

    /// `account` and the levels above it, up to a root of the organization, when the state gives each of them and the
    /// management account.
    fn path_to_root(&self, account: &str) -> Option<Vec<&str>> {
        let org = self.org.as_ref()?;
        org.master?;
        let mut path = vec![*org.parent.get_key_value(account)?.0];
        while let Some(up) = path.last().and_then(|at| org.parent.get(at)) {
            if path.contains(up) {
                return None;
            }
            path.push(up);
        }
        let is_root = path.last().is_some_and(|at| org.roots.contains(at));
        (is_root && !org.unplaced.contains(account)).then_some(path)
    }

    /// Whether the state lists what is attached of the type at the level, and holds each with its attachment.
    fn lists(&self, level: &str, ty: &str) -> bool {
        let all = self.ids.of_type("aws_organizations_policies_for_target");
        let mut mine = all.iter().filter(|d| {
            d.attrs.text("target_id") == Some(level) && d.attrs.text("filter") == Some(ty)
        });
        let attached = self.ids.of_type("aws_organizations_policy_attachment");
        let policies = self.ids.of_type("aws_organizations_policy");
        let read = |id: &&str| {
            [FULL_ACCESS, "p-RCPFullAWSAccess"].contains(id)
                || (policies.iter().any(|p| p.attrs.text("id") == Some(*id))
                    && attached.iter().any(|a| {
                        a.attrs.text("policy_id") == Some(*id)
                            && a.attrs.text("target_id") == Some(level)
                    }))
        };
        mine.any(|d| d.attrs.has("ids") && d.attrs.texts("ids").iter().all(read))
    }

    /// The ways a principal of `account` may lift `g` (Decision 5), each an action and the ARNs
    /// its request names, `None` for one the state does not give. Leaving lifts every guardrail
    /// of the account; detaching an SCP's or an RCP's deny, attaching `FullAWSAccess` under a
    /// ceiling, updating one of its policies and disabling its policy type need an account of its
    /// `managedFrom`.
    pub(super) fn routes(
        &self,
        g: &OrgGuard<'a>,
        account: &str,
    ) -> Vec<(&'static str, Vec<Option<String>>)> {
        let Some(org) = self.org.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if g.account == account && org.master != Some(account) {
            // Its only resource is "*".
            out.push((
                "organizations:LeaveOrganization",
                vec![Some("*".to_string())],
            ));
        }
        if g.managed_from.iter().any(|m| m == account) {
            let target = org.arns.get(g.target).map(|a| a.to_string());
            for p in &g.policies {
                let arn = p.arn().map(str::to_string);
                if g.kind != Kind::Ceiling {
                    out.push((
                        "organizations:DetachPolicy",
                        vec![arn.clone(), target.clone()],
                    ));
                }
                out.push(("organizations:UpdatePolicy", vec![arn]));
            }
            if g.kind == Kind::Ceiling {
                out.push((
                    "organizations:AttachPolicy",
                    vec![Some(FULL_ACCESS_ARN.to_string()), target],
                ));
            }
            let mut roots: Vec<Option<String>> = org
                .roots
                .iter()
                .map(|r| org.arns.get(r).map(|a| a.to_string()))
                .collect();
            if roots.is_empty() {
                roots.push(None);
            }
            out.push(("organizations:DisablePolicyType", roots));
        }
        out
    }

    /// The revokes of the organization's guardrails that `by` gives (an allow: through any way
    /// that lifts it, on any ARN the request names) or denies (through every way, on every ARN),
    /// for the principals of `who`'s account.
    pub(super) fn org_revoked(
        &mut self,
        by: &Statements<'_>,
        owner: &str,
        who: Who<'a>,
        allow: bool,
    ) -> Vec<(Deed, Grantee)> {
        let Some(account) = self.account_of(who) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for i in 0..self.org_guards.len() {
            let routes = self.routes(&self.org_guards[i], account);
            let rows: Vec<(&str, bool)> = routes
                .iter()
                .map(|(action, arns)| {
                    // An ARN the state does not give may be any: an Allow of the action on
                    // anything may name it, and only a Deny of it on "*" surely does.
                    let covered = if allow {
                        arns.iter().any(|a| match a {
                            Some(a) => by.covers(action, a),
                            None => by.0.iter().any(|st| st.action.covers(action, false)),
                        })
                    } else {
                        arns.iter()
                            .all(|a| by.covers(action, a.as_deref().unwrap_or("*")))
                    };
                    (*action, covered)
                })
                .collect();
            let g = &self.org_guards[i];
            let hit = if allow {
                rows.iter().any(|(_, c)| *c)
            } else {
                by.complete(&rows, owner, self.notes, || {
                    format!("revoke of {}", g.label)
                })
            };
            if !hit {
                continue;
            }
            if allow
                && rows
                    .iter()
                    .any(|(a, c)| *c && *a == "organizations:LeaveOrganization")
            {
                self.notes.beside(
                    owner,
                    "organizations:LeaveOrganization is read as possible; its preconditions (a \
                     payment method, the account's age) are not in the state",
                );
            }
            out.push((Deed::Revoke, Grantee::Decl(g.identity.clone())));
        }
        out
    }

    /// Reads the statements of each guardrail of the organization and writes it (Decisions 1,
    /// 2, 6, 7). A guardrail that binds an `anyone` set and leaves a set out gives that set the
    /// `anyone` set's allow, as its own request (Decision 7).
    pub(super) fn write_org_guards(&mut self, drafts: &mut [Draft]) {
        for i in 0..self.org_guards.len() {
            let (kind, account, policies, principal) = {
                let g = &self.org_guards[i];
                (g.kind, g.account, g.policies.clone(), g.principal.clone())
            };
            let who = Who::Account(account);
            let mut deny = Vec::new();
            let mut allow = None;
            // What the statements deny, bound to whom they may be for.
            let mut whole: Vec<Item> = Vec::new();
            for p in &policies {
                let owner = p.address.to_string();
                // Read before, and a policy that is not JSON is a level that lacks one.
                let (statements, _) = self.parse(&owner, p.attrs.text("content"));
                match kind {
                    Kind::Ceiling => {
                        // A condition is dropped, which widens the ceiling: toward reachable
                        // (Decision 2).
                        let mut items = Vec::new();
                        for st in statements.iter().filter(|s| s.effect == Effect::Allow) {
                            let st = Statement {
                                condition: None,
                                ..st.clone()
                            };
                            self.read_statement(
                                &st,
                                &owner,
                                who,
                                None,
                                &mut items,
                                &mut Vec::new(),
                            );
                        }
                        let items = self.prove_ceiling(items, &statements);
                        allow.get_or_insert_with(Vec::new).extend(items);
                        let admitted = self.p.compute.admitted.iter().map(|a| a.to);
                        let admitted = admitted.filter(|to| self.is_admitted(who, to));
                        let writes: Vec<Item> = admitted
                            .map(|to| {
                                let to = Identity::Resource(to.clone());
                                Item::on(Deed::Write, to, Proof::Assumed)
                            })
                            .collect();
                        allow.get_or_insert_with(Vec::new).extend(writes);
                    }
                    Kind::Scp | Kind::Rcp => {
                        let mut group: Vec<Statement> = statements
                            .iter()
                            .filter(|s| s.effect == Effect::Deny)
                            .filter(|s| principal_of(s) == principal)
                            .map(strip_principal)
                            .collect();
                        if kind == Kind::Rcp {
                            group = group
                                .into_iter()
                                .filter_map(|s| self.rcp_services(s, &owner))
                                .collect();
                        }
                        let mut items = self.doc_denies(&group, &owner, who, None);
                        for st in &group {
                            let dropped =
                                Dropped::without_note("what `doc_denies` leaves out of it");
                            let may = self.may_deny(dropped, st, who, None);
                            whole.extend(may.iter().cloned());
                            items.extend(may);
                        }
                        if kind == Kind::Rcp {
                            // An RCP binds the resources of its account only. A bucket's ARN names
                            // none: `over` protects it once the model says it is there
                            // (docs/data-policies.md, Decision 13).
                            items.retain(|i| match self.item_account(i) {
                                Some(a) => a == account,
                                // `over` keeps a pattern to what is in the account.
                                None => {
                                    self.has_no_account(i)
                                        || matches!(i.target, Grantee::Pattern(_))
                                }
                            });
                        }
                        deny.extend(items);
                    }
                }
            }
            let (bounds, unsure) = self.org_bounds(kind, account, &principal);
            if !unsure.is_empty() {
                let dropped =
                    Dropped::without_note("whether a condition holds for them is not known");
                let base = &self.org_guards[i].base;
                let doubt = Unread {
                    base: format!("Unread{base}"),
                    label: format!("{}, for whom it may bind", self.org_guards[i].label),
                    deny: whole
                        .iter()
                        .map(|i| Item {
                            conditions: i.conditions.clone(),
                            ..dropped.on(i.deed, i.target.clone())
                        })
                        .collect(),
                    bounds: unsure,
                    over: match kind {
                        Kind::Rcp => vec![self.account(account)],
                        _ => Vec::new(),
                    },
                    unseen: Unseen::No,
                };
                self.outside.doubt(doubt);
            }
            if bounds.is_empty() {
                continue;
            }
            let account_id = self.account(account);
            let managed_from: Vec<Identity> = self.org_guards[i]
                .managed_from
                .clone()
                .into_iter()
                .map(|a| self.account(&a))
                .collect();
            give_anyone(&bounds, drafts, &mut self.outside.drafts);
            // The set a grant on a key gives lives in no account of the organization, and the
            // guardrail is on the caller that assumes it.
            let mut over = Vec::new();
            if kind == Kind::Rcp {
                over.push(account_id);
                if deny.iter().any(|i| self.derived_target(i).is_some()) {
                    over.push(self.outside.derived_home());
                }
            }
            let g = &self.org_guards[i];
            self.outside.guards.push(GuardDraft {
                identity: g.identity.clone(),
                base: g.base.clone(),
                label: g.label.clone(),
                deny,
                allow,
                bounds,
                over,
                account: None,
                managed_from,
            });
        }
    }

    /// The item acts on a store whose ARN names no account.
    fn has_no_account(&self, item: &Item) -> bool {
        matches!(&item.target, Grantee::Decl(Identity::Resource(address))
        if self.declared.iter().any(|d| {
            d.address == address && d.target.is_store() && Self::arn_account(d.arn).is_none()
        }))
    }

    /// The account of what the derived set an item assumes reaches.
    fn derived_target(&self, item: &Item) -> Option<&'a str> {
        match &item.target {
            Grantee::Decl(i) => self.derived_account(i),
            Grantee::Pattern(_) => None,
        }
    }

    /// The account of the declared resource an item acts on.
    fn item_account(&self, item: &Item) -> Option<&'a str> {
        if let Some(account) = self.derived_target(item) {
            return Some(account);
        }
        let Grantee::Decl(Identity::Resource(address)) = &item.target else {
            return None;
        };
        self.declared
            .iter()
            .find(|d| d.address == address)
            .and_then(|d| Self::arn_account(d.arn))
    }

    /// An RCP's statement on the services RCPs apply to; the rest gives nothing, with a note.
    fn rcp_services(&mut self, st: Statement, owner: &str) -> Option<Statement> {
        let Match::Is(actions) = &st.action else {
            return Some(st);
        };
        let (kept, left): (Vec<String>, Vec<String>) = actions.iter().cloned().partition(|a| {
            a.split_once(':')
                .is_some_and(|(s, _)| RCP_SERVICES.iter().any(|r| s.eq_ignore_ascii_case(r)))
        });
        if !left.is_empty() {
            self.notes.other(
                owner,
                format!(
                    "RCPs do not apply to {}; that part of the statement gives nothing",
                    left.join(", ")
                ),
            );
        }
        (!kept.is_empty()).then_some(Statement {
            action: Match::Is(kept),
            ..st
        })
    }

    /// The sets a guardrail binds (Decision 6): with no principal condition, the account (an
    /// SCP's) or `"*"` (an RCP's); with one, each set the condition surely selects, in the account
    /// for an SCP, anywhere for an RCP. Then the sets of which it cannot be told.
    fn org_bounds(
        &self,
        kind: Kind,
        account: &'a str,
        principal: &[iam::Condition],
    ) -> (Vec<Grantee>, Vec<Grantee>) {
        if kind == Kind::Ceiling || principal.is_empty() {
            let all = match kind {
                Kind::Rcp => Grantee::Pattern("*".to_string()),
                _ => Grantee::Decl(Identity::Scope(format!("aws:{account}"))),
            };
            return (vec![all], Vec::new());
        }
        let (mut bound, mut unsure) = (Vec::new(), Vec::new());
        let org = self.org.as_ref();
        let member = |a: &str| -> Option<bool> {
            let org = org?;
            (!org.accounts.is_empty()).then(|| org.accounts.contains(&a))
        };
        let mut subjects: Vec<(Identity, Subject)> = Vec::new();
        for r in &self.principals {
            let Some(arn) = r.arn() else {
                unsure.push(Grantee::Decl(Identity::Resource(r.address.clone())));
                continue;
            };
            let acct = Self::arn_account(arn).map(str::to_string);
            subjects.push((
                Identity::Resource(r.address.clone()),
                Subject {
                    arn: Some(arn.to_string()),
                    exact: true,
                    member: acct.as_deref().and_then(member),
                    account: acct,
                },
            ));
        }
        for c in &self.created {
            subjects.push((
                c.identity.clone(),
                Subject {
                    arn: Some(c.template()),
                    exact: false,
                    member: member(&c.account),
                    account: Some(c.account.clone()),
                },
            ));
        }
        if kind == Kind::Rcp {
            for d in &self.outside.drafts {
                let subject = if d.anyone {
                    Subject {
                        arn: None,
                        exact: false,
                        account: None,
                        member: None,
                    }
                } else if let Some(id) = d
                    .label
                    .strip_prefix("arn:aws:iam::")
                    .and_then(|r| r.strip_suffix(":root"))
                {
                    Subject {
                        arn: Some(format!("arn:aws:iam::{id}:?*")),
                        exact: false,
                        account: Some(id.to_string()),
                        member: member(id),
                    }
                } else {
                    unsure.push(Grantee::Decl(d.identity.clone()));
                    continue;
                };
                subjects.push((d.identity.clone(), subject));
            }
        }
        for (i, s) in subjects {
            // One whose ARN the state does not give may be of any account.
            if kind != Kind::Rcp && s.account.as_deref().is_some_and(|a| a != account) {
                continue;
            }
            let of = |c| holds(c, &s, org.and_then(|o| o.id));
            let all: Vec<Tri> = principal.iter().map(of).collect();
            if all.iter().all(|t| *t == Tri::Yes) && s.account.is_some() | (kind == Kind::Rcp) {
                bound.push(Grantee::Decl(i));
            } else if !all.contains(&Tri::No) {
                unsure.push(Grantee::Decl(i));
            }
        }
        (bound, unsure)
    }
}

/// The groups of a policy's `Deny` statements by their principal conditions (Decision 6), in the
/// order found: the conditions, and the statements' indices.
fn principal_groups(statements: &[Statement]) -> Vec<(Vec<iam::Condition>, Vec<usize>)> {
    let mut out: Vec<(Vec<iam::Condition>, Vec<usize>)> = Vec::new();
    for (i, st) in statements.iter().enumerate() {
        if st.effect != Effect::Deny {
            continue;
        }
        let p = principal_of(st);
        match out.iter_mut().find(|(c, _)| *c == p) {
            Some((_, list)) => list.push(i),
            None => out.push((p, vec![i])),
        }
    }
    out
}

/// The principal conditions of a statement.
fn principal_of(st: &Statement) -> Vec<iam::Condition> {
    st.condition
        .iter()
        .flatten()
        .filter(|c| PRINCIPAL_KEYS.contains(&c.key.as_str()))
        .cloned()
        .collect()
}

/// The statement without its principal conditions, which `bounds` holds.
fn strip_principal(st: &Statement) -> Statement {
    let condition = st.condition.as_ref().map(|list| {
        list.iter()
            .filter(|c| !PRINCIPAL_KEYS.contains(&c.key.as_str()))
            .cloned()
            .collect::<Vec<_>>()
    });
    Statement {
        condition: condition.filter(|c| !c.is_empty()),
        ..st.clone()
    }
}

/// `r-ex12` is `Rex12`: the id with its first letter capitalized, its other characters kept.
fn capitalized(id: &str) -> String {
    let kept: String = id.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    let mut chars = kept.chars();
    match chars.next() {
        Some(c) => c.to_ascii_uppercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

fn condition_text(conditions: &[iam::Condition]) -> String {
    conditions
        .iter()
        .map(|c| format!("{} {} {}", c.key, c.operator, c.values.join(" or ")))
        .collect::<Vec<_>>()
        .join(" and ")
}

/// Whether a principal condition holds for a set (Decision 6). A key the set does not carry is
/// true under an `…IfExists` operator ("If the key is not present, evaluate the condition element
/// as true") and not told otherwise.
fn holds(c: &iam::Condition, s: &Subject, org_id: Option<&str>) -> Tri {
    let op = c.operator.strip_suffix("IfExists").unwrap_or(&c.operator);
    let if_exists = op.len() != c.operator.len();
    let negated = op.contains("Not");
    let base = op.replace("Not", "");
    let flip = |t: Tri| match (negated, t) {
        (true, Tri::Yes) => Tri::No,
        (true, Tri::No) => Tri::Yes,
        (_, t) => t,
    };
    let absent = if if_exists { Tri::Yes } else { Tri::Unknown };
    match c.key.as_str() {
        "aws:principalisawsservice" => {
            // False for every set the import writes.
            let want_true = c.values.iter().any(|v| v.eq_ignore_ascii_case("true"));
            match base.as_str() {
                "Bool" => {
                    if want_true {
                        Tri::No
                    } else {
                        Tri::Yes
                    }
                }
                _ => Tri::Unknown,
            }
        }
        "aws:principalorgid" => {
            let (Some(org), Some(member)) = (org_id, s.member) else {
                return if s.account.is_none() {
                    absent
                } else {
                    Tri::Unknown
                };
            };
            if !matches!(base.as_str(), "StringEquals" | "StringLike") {
                return Tri::Unknown;
            }
            let names_ours = c.values.iter().any(|v| iam::glob(v, org, true));
            let t = match (member, names_ours) {
                (true, true) => Tri::Yes,
                (true, false) => Tri::No,
                // Outside the organization: another one's id, or none (the key is absent).
                (false, true) => {
                    if negated && if_exists {
                        return Tri::Yes;
                    }
                    if negated {
                        return Tri::Unknown;
                    }
                    Tri::No
                }
                (false, false) => Tri::Unknown,
            };
            flip(t)
        }
        "aws:principalaccount" | "aws:principalarn" => {
            let value = if c.key == "aws:principalaccount" {
                s.account.clone().map(|a| (a, true))
            } else {
                s.arn.clone().map(|a| (a, s.exact))
            };
            let Some((v, exact)) = value else {
                return absent;
            };
            let like = matches!(base.as_str(), "StringLike" | "ArnLike");
            let equals = matches!(base.as_str(), "StringEquals" | "ArnEquals");
            if !like && !equals {
                return Tri::Unknown;
            }
            let t = if exact {
                let hit = c.values.iter().any(|p| {
                    if like {
                        iam::glob(p, &v, true)
                    } else {
                        p == &v
                    }
                });
                if hit {
                    Tri::Yes
                } else {
                    Tri::No
                }
            } else {
                // A pattern of names: surely selected when every name matches, surely not when
                // none can.
                let m = Match::Is(c.values.clone());
                let t = Template(&v);
                if like && m.covers_every(&t, true) {
                    Tri::Yes
                } else if m.covers_some(&t, true) {
                    Tri::Unknown
                } else {
                    Tri::No
                }
            };
            flip(t)
        }
        _ => Tri::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cond(operator: &str, key: &str, values: &[&str]) -> iam::Condition {
        iam::Condition {
            operator: operator.to_string(),
            key: key.to_string(),
            values: values.iter().map(|v| v.to_string()).collect(),
        }
    }

    #[test]
    fn a_principal_condition_selects_a_set_only_when_it_surely_holds() {
        let admin = "arn:aws:iam::1:role/admin";
        let role = |arn: &str| Subject {
            arn: Some(arn.to_string()),
            exact: true,
            account: Some("1".to_string()),
            member: Some(true),
        };
        let created = Subject {
            arn: Some("arn:aws:iam::1:role/?*".to_string()),
            exact: false,
            account: Some("1".to_string()),
            member: Some(true),
        };
        let user = Subject {
            arn: Some("arn:aws:iam::1:user/?*".to_string()),
            exact: false,
            account: Some("1".to_string()),
            member: Some(true),
        };
        let anyone = Subject {
            arn: None,
            exact: false,
            account: None,
            member: None,
        };
        let not_admin = cond("ArnNotLike", "aws:principalarn", &[admin]);
        assert_eq!(
            holds(&not_admin, &role("arn:aws:iam::1:role/atk"), None),
            Tri::Yes
        );
        assert_eq!(holds(&not_admin, &role(admin), None), Tri::No);
        assert_eq!(holds(&not_admin, &created, None), Tri::Unknown);
        assert_eq!(holds(&not_admin, &user, None), Tri::Yes);
        assert_eq!(holds(&not_admin, &anyone, None), Tri::Unknown);
        let outside = cond("StringNotEqualsIfExists", "aws:principalorgid", &["o-1"]);
        assert_eq!(holds(&outside, &anyone, Some("o-1")), Tri::Yes);
        assert_eq!(holds(&outside, &role(admin), Some("o-1")), Tri::No);
        let stranger = Subject {
            arn: Some("arn:aws:iam::9:?*".to_string()),
            exact: false,
            account: Some("9".to_string()),
            member: Some(false),
        };
        assert_eq!(holds(&outside, &stranger, Some("o-1")), Tri::Yes);
        let strict = cond("StringNotEquals", "aws:principalorgid", &["o-1"]);
        assert_eq!(holds(&strict, &anyone, Some("o-1")), Tri::Unknown);
        assert_eq!(holds(&strict, &stranger, Some("o-1")), Tri::Unknown);
        let service = cond("Bool", "aws:principalisawsservice", &["false"]);
        assert_eq!(holds(&service, &role(admin), None), Tri::Yes);
    }
}
