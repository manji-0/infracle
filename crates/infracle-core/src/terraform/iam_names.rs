//! Whom a name of AWS IAM means (docs/iam-import.md, Names and accounts). "Names of users, groups,
//! roles, and instance profiles must be unique within the account" (IAM and AWS STS quotas), and a state
//! may hold several accounts. So every lookup by such a name goes through here: within an account where
//! the state gives both sides', and else as a thing each of the candidates may have.

use super::build::Ids;
use super::messaging::Notes;
use super::state::{Address, Resource};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const ROLE: &str = "aws_iam_role";
const USER: &str = "aws_iam_user";
const GROUP: &str = "aws_iam_group";
const PROFILE: &str = "aws_iam_instance_profile";

/// The attributes by which a resource with no ARN of its own names roles and users.
const NAMES: [(&str, &[&str]); 2] = [(ROLE, &["role", "roles"]), (USER, &["user", "users"])];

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

/// Two resources may be of one account.
pub(super) fn may_share_account(a: Option<&str>, b: Option<&str>) -> bool {
    a.is_none() || b.is_none() || a == b
}

/// Whether the things of one name whose accounts these are, `None` where the state does not say, are
/// one thing: there is one, or all are of one account.
fn is_one(accounts: &[Option<&str>]) -> bool {
    match accounts {
        [] | [_] => true,
        [first, rest @ ..] => first.is_some() && rest.iter().all(|a| a == first),
    }
}

/// `a`, `a and b`, `a, b and c`, by the word between the last two.
pub(super) fn joined(items: &[String], word: &str) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [front @ .., last] => format!("{} {word} {last}", front.join(", ")),
    }
}

/// The values of an attribute that holds one name or a list of them.
fn values<'a>(r: &'a Resource, key: &str) -> Vec<&'a str> {
    let list = r.attrs.texts(key);
    r.attrs.text(key).into_iter().chain(list).collect()
}

/// A group as a user of the state is, or may be, in it: a resource, or one the state does not hold,
/// which a membership of a user of that account names.
#[derive(Clone, Copy, PartialEq)]
pub(super) struct Group<'a> {
    pub name: &'a str,
    pub of: Option<&'a Resource>,
    account: Option<&'a str>,
}

/// Something on a principal, and whether the state shows that it is. What only may be on it lets it do
/// what it allows, and keeps nothing from it.
#[derive(Clone, Copy)]
pub(super) struct On<T> {
    pub what: T,
    pub sure: bool,
}

/// An inline policy of a principal: an `inline_policy` block of a role, or a resource.
#[derive(Clone, Copy)]
pub(super) struct Inline<'a> {
    pub name: &'a str,
    pub text: Option<&'a str>,
    pub by: Option<&'a Resource>,
}

/// A managed policy attached to a principal, by its ARN: an ARN the role lists, or a resource. Not the
/// resource when it attaches the policy to several principals.
#[derive(Clone, Copy)]
pub(super) struct Attached<'a> {
    pub arn: &'a str,
    pub by: Option<&'a Resource>,
}

/// What an inline policy or an attachment is on.
#[derive(Clone, Copy)]
enum Holder<'a> {
    Principal(&'a Resource),
    /// A group, as this user of it has what is on it.
    Group(Group<'a>, &'a Resource),
}

/// The names of a state.
pub(super) struct Names<'a> {
    ids: &'a Ids<'a>,
    /// By type and name, in state order.
    by_name: HashMap<(&'a str, &'a str), Vec<&'a Resource>>,
    /// By name, each group of the state and each its users need.
    groups: HashMap<&'a str, Vec<Group<'a>>>,
}

impl<'a> Names<'a> {
    pub(super) fn new(ids: &'a Ids<'a>) -> Self {
        let mut by_name: HashMap<(&'a str, &'a str), Vec<&'a Resource>> = HashMap::new();
        for ty in [ROLE, USER, GROUP, PROFILE] {
            for r in ids.of_type(ty).iter().copied() {
                if let Some(name) = r.attrs.text("name") {
                    by_name.entry((&r.tf_type, name)).or_default().push(r);
                }
            }
        }
        let mut names = Names {
            ids,
            by_name,
            groups: HashMap::new(),
        };
        let mut groups: HashMap<&'a str, Vec<Group<'a>>> = HashMap::new();
        for g in ids.of_type(GROUP).iter().copied() {
            if let Some(name) = g.attrs.text("name") {
                groups.entry(name).or_default().push(Group {
                    name,
                    of: Some(g),
                    account: account_in(g.arn()),
                });
            }
        }
        // The accounts that a user or a customer policy shows a group of a name in. `None`: some account,
        // as a user whose own the state does not give may be in a group of one where it holds no user of
        // the name.
        let mut seen: BTreeMap<&'a str, BTreeSet<Option<&'a str>>> = BTreeMap::new();
        for (membership, name) in names.memberships() {
            for On { what: user, .. } in names.users_of(membership) {
                let account = account_in(user.arn()).or_else(|| names.account(membership));
                if account.is_some() || !names.accounts_apart(user).is_empty() {
                    seen.entry(name).or_default().insert(account);
                } else if !groups.contains_key(name) {
                    seen.entry(name).or_default().insert(None);
                }
            }
        }
        for (ty, key) in [
            ("aws_iam_group_policy_attachment", "group"),
            ("aws_iam_policy_attachment", "groups"),
        ] {
            for a in ids.of_type(ty).iter().copied() {
                if let Some(one) = names.account(a) {
                    for name in values(a, key) {
                        seen.entry(name).or_default().insert(Some(one));
                    }
                }
            }
        }
        for (name, accounts) in seen {
            let known = groups.entry(name).or_default();
            let shown: Vec<Option<&str>> = known.iter().map(|g| g.account).collect();
            let open: Vec<Option<&'a str>> = accounts
                .into_iter()
                .filter(|a| a.is_none() || !shown.contains(a))
                .collect();
            // One group whose account the state does not give may be the one they show.
            if shown.contains(&None) && open.len() == 1 {
                continue;
            }
            known.extend(open.into_iter().map(|account| Group {
                name,
                of: None,
                account,
            }));
        }
        names.groups = groups;
        names
    }

    /// The things of a type and a name in `account`, where that is known: the one the state shows there,
    /// else those whose account it does not show.
    fn named(&self, ty: &str, name: &str, account: Option<&str>) -> Vec<&'a Resource> {
        let all = self.by_name.get(&(ty, name));
        let all = all.map_or(&[][..], Vec::as_slice).iter().copied();
        let there: Vec<&'a Resource> = all
            .clone()
            .filter(|r| account.is_some() && account_in(r.arn()) == account)
            .collect();
        if !there.is_empty() {
            return there;
        }
        all.filter(|r| may_share_account(account, account_in(r.arn())))
            .collect()
    }

    /// The accounts a thing whose own the state does not give is not of: those of the others of its name.
    fn accounts_apart(&self, r: &Resource) -> BTreeSet<&'a str> {
        let name = r.attrs.text("name").unwrap_or_default();
        let others = self.by_name.get(&(r.tf_type.as_str(), name));
        match account_in(r.arn()) {
            Some(_) => BTreeSet::new(),
            None => {
                let others = others.into_iter().flatten();
                others.filter_map(|o| account_in(o.arn())).collect()
            }
        }
    }

    /// The roles of a name, which may carry the role's path.
    pub(super) fn roles(&self, name: &str, account: Option<&str>) -> Vec<&'a Resource> {
        if name.contains('/') {
            let all = self.ids.of_type(ROLE).iter().copied();
            return all
                .filter(|r| {
                    let full = r.arn().and_then(|a| a.split_once(":role/")).map(|x| x.1);
                    r.attrs.text("name") == Some(name) || full == Some(name)
                })
                .filter(|r| may_share_account(account, account_in(r.arn())))
                .collect();
        }
        self.named(ROLE, name, account)
    }

    /// The roles of an instance profile that a thing of `account` has.
    pub(super) fn roles_of_profile(
        &self,
        profile: &'a Resource,
        account: Option<&str>,
    ) -> Vec<&'a Resource> {
        let account = account_in(profile.arn()).or(account);
        let name = profile.attrs.text("role");
        name.map(|n| self.roles(n, account)).unwrap_or_default()
    }

    pub(super) fn profiles(&self, name: &str, account: Option<&str>) -> Vec<&'a Resource> {
        self.named(PROFILE, name, account)
    }

    /// The things of `ty` an ARN names: the one that has it, else the ones of its name whose ARN the
    /// state does not give.
    fn by_arn(&self, ty: &str, kind: &str, arn: &str) -> Vec<&'a Resource> {
        if let Some(r) = self.ids.of_type(ty).iter().find(|r| r.arn() == Some(arn)) {
            return vec![r];
        }
        let Some(name) = arn
            .split_once(kind)
            .and_then(|(_, full)| full.rsplit('/').next())
        else {
            return Vec::new();
        };
        let mut found = self.named(ty, name, None);
        found.retain(|r| r.arn().is_none());
        found
    }

    pub(super) fn role_by_arn(&self, arn: &str) -> Vec<&'a Resource> {
        self.by_arn(ROLE, ":role/", arn)
    }

    pub(super) fn profile_by_arn(&self, arn: &str) -> Vec<&'a Resource> {
        self.by_arn(PROFILE, ":instance-profile/", arn)
    }

    /// The roles an instance or a function runs as: one, or each it may.
    pub(super) fn roles_run_by(&self, r: &Resource) -> Vec<&'a Resource> {
        if r.tf_type != "aws_instance" {
            let arn = r.attrs.text("role");
            return arn.map(|a| self.role_by_arn(a)).unwrap_or_default();
        }
        let account = account_of(r);
        let profile = r.attrs.text("iam_instance_profile");
        let mut out: Vec<&'a Resource> = Vec::new();
        for p in profile.iter().flat_map(|p| self.profiles(p, account)) {
            for role in self.roles_of_profile(p, account) {
                if !out.iter().any(|r| r.address == role.address) {
                    out.push(role);
                }
            }
        }
        out
    }

    /// Says of an instance or a function that may run as several roles that it does.
    pub(super) fn note_roles_run_by(&self, r: &Resource, roles: &[&Resource], notes: &mut Notes) {
        let accounts: Vec<Option<&str>> = roles.iter().map(|r| account_in(r.arn())).collect();
        if !is_one(&accounts) {
            notes.gave(
                &r.address,
                format!(
                    "the state does not show whether it runs as {}; it is read as running as each",
                    addresses(roles, "or")
                ),
            );
        }
    }

    /// The accounts a resource that gives none of its own may be of, by what it names: the account of the
    /// customer policy it attaches ("You can then attach the policies to identities (users, groups, and
    /// roles) in your AWS account", Define custom IAM permissions with customer managed policies), and
    /// the ones where the state holds every role and user it names, since one resource is of one account.
    /// `None`: the state does not say.
    fn accounts(&self, r: &'a Resource) -> Option<BTreeSet<&'a str>> {
        let policy = account_in(r.attrs.text("policy_arn")).filter(|a| *a != "aws");
        if let Some(own) = account_in(r.arn()).or(policy) {
            return Some(BTreeSet::from([own]));
        }
        let mut shared: Option<BTreeSet<&'a str>> = None;
        for (ty, keys) in NAMES {
            for name in keys.iter().flat_map(|k| values(r, k)) {
                let of = self.named(ty, name, None);
                let here: Option<BTreeSet<&'a str>> =
                    of.iter().map(|x| account_in(x.arn())).collect();
                let Some(here) = here.filter(|h| !h.is_empty()) else {
                    continue;
                };
                shared = Some(match shared {
                    Some(before) => before.intersection(&here).copied().collect(),
                    None => here,
                });
            }
        }
        // Names of no account together: some principal is not in the state.
        shared.filter(|s| !s.is_empty())
    }

    /// The account such a resource is of, where that is decided.
    fn account(&self, r: &'a Resource) -> Option<&'a str> {
        let accounts = self.accounts(r)?;
        match accounts.iter().copied().collect::<Vec<_>>()[..] {
            [one] => Some(one),
            _ => None,
        }
    }

    /// The things of a name that the resource `r` may mean.
    fn meant<T: Copy>(
        &self,
        r: &'a Resource,
        all: &[T],
        account: impl Fn(&T) -> Option<&'a str>,
    ) -> Vec<T> {
        let Some(accounts) = self.accounts(r) else {
            return all.to_vec();
        };
        if let Some(one) = self.account(r) {
            let there: Vec<T> = all
                .iter()
                .copied()
                .filter(|x| account(x) == Some(one))
                .collect();
            if !there.is_empty() {
                return there;
            }
        }
        all.iter()
            .copied()
            .filter(|x| account(x).is_none_or(|a| accounts.contains(a)))
            .collect()
    }

    /// The roles or the users of `name` that the resource `r` may mean.
    fn principals(&self, r: &'a Resource, ty: &str, name: &str) -> Vec<&'a Resource> {
        let all = self.by_name.get(&(ty, name));
        let all = all.map_or(&[][..], Vec::as_slice);
        let mut found = self.meant(r, all, |x| account_in(x.arn()));
        found.retain(|x| self.may_be_of(r, x));
        found
    }

    /// Whether the resource `r` may be of the account of the role or the user `x`.
    fn may_be_of(&self, r: &'a Resource, x: &Resource) -> bool {
        let Some(accounts) = self.accounts(r) else {
            return true;
        };
        match account_in(x.arn()) {
            Some(own) => accounts.contains(own),
            None => !accounts.is_subset(&self.accounts_apart(x)),
        }
    }

    /// The users the resource `r` is of.
    pub(super) fn users_of(&self, r: &'a Resource) -> Vec<On<&'a Resource>> {
        let mut out = Vec::new();
        for name in ["user", "users"].iter().flat_map(|k| values(r, k)) {
            let found = self.principals(r, USER, name);
            let accounts: Vec<Option<&str>> = found.iter().map(|x| account_in(x.arn())).collect();
            let sure = is_one(&accounts);
            out.extend(found.into_iter().map(|what| On { what, sure }));
        }
        out
    }

    /// Each membership resource with each group it names.
    fn memberships(&self) -> Vec<(&'a Resource, &'a str)> {
        let of_user = self.ids.of_type("aws_iam_user_group_membership").iter();
        let of_group = self.ids.of_type("aws_iam_group_membership").iter();
        of_user
            .flat_map(|m| m.attrs.texts("groups").into_iter().map(|g| (*m, g)))
            .chain(of_group.filter_map(|m| Some((*m, m.attrs.text("group")?))))
            .collect()
    }

    /// Every group of the state.
    pub(super) fn every_group(&self) -> &'a [&'a Resource] {
        self.ids.of_type(GROUP)
    }

    /// The groups a user is or may be in, by name.
    pub(super) fn groups_of(&self, user: &Resource) -> Vec<On<Group<'a>>> {
        let Some(name) = user.attrs.text("name") else {
            return Vec::new();
        };
        type Key<'t> = (&'t str, Option<&'t Address>, Option<&'t str>);
        let mut found: BTreeMap<Key<'a>, On<Group<'a>>> = BTreeMap::new();
        for (membership, group) in self.memberships() {
            if !["user", "users"]
                .iter()
                .any(|k| values(membership, k).contains(&name))
            {
                continue;
            }
            let users = self.users_of(membership);
            let Some(me) = users.iter().find(|u| u.what.address == user.address) else {
                continue;
            };
            let account = account_in(user.arn()).or_else(|| self.account(membership));
            let apart = self.accounts_apart(user);
            let all = self.groups.get(group).map_or(&[][..], Vec::as_slice).iter();
            let all = all.filter(|g| g.account.is_none_or(|a| !apart.contains(a)));
            let mut of: Vec<&Group<'a>> = all
                .clone()
                .filter(|g| account.is_some() && g.account == account)
                .collect();
            if of.is_empty() {
                of = all
                    .filter(|g| may_share_account(account, g.account))
                    .collect();
            }
            let accounts: Vec<Option<&str>> = of.iter().map(|g| g.account).collect();
            let sure = me.sure && is_one(&accounts);
            for what in of.into_iter().copied() {
                let at = found.entry((group, what.of.map(|g| &g.address), what.account));
                at.or_insert(On { what, sure }).sure |= sure;
            }
        }
        found.into_values().collect()
    }

    /// Whether the resource `r` may be on `holder`, and whether the state shows that it is. `key` is
    /// the attribute that names one holder, or a list of them.
    fn on(&self, r: &'a Resource, holder: Holder<'a>, key: &str) -> Option<bool> {
        let accounts: Vec<Option<&str>> = match holder {
            Holder::Principal(p) => {
                let name = p.attrs.text("name").unwrap_or_default();
                if !values(r, key).contains(&name) {
                    return None;
                }
                let of = self.principals(r, &p.tf_type, name);
                of.iter().find(|x| x.address == p.address)?;
                of.iter().map(|x| account_in(x.arn())).collect()
            }
            Holder::Group(g, user) => {
                if !values(r, key).contains(&g.name) || !self.may_be_of(r, user) {
                    return None;
                }
                let all = self.groups.get(g.name).map_or(&[][..], Vec::as_slice);
                let of = self.meant(r, all, |x| x.account);
                of.iter().find(|x| **x == g)?;
                of.iter().map(|x| x.account).collect()
            }
        };
        Some(is_one(&accounts))
    }

    /// The inline policies of a role or a user, by name: the blocks of a role, and the resources that
    /// name it. A resource takes the place of the role's block of its name, which a refresh writes.
    pub(super) fn inline(&self, principal: &'a Resource) -> Vec<On<Inline<'a>>> {
        let (ty, key) = match principal.tf_type.as_str() {
            ROLE => ("aws_iam_role_policy", "role"),
            _ => ("aws_iam_user_policy", "user"),
        };
        let mut blocks: BTreeMap<&'a str, Option<&'a str>> = BTreeMap::new();
        if principal.tf_type == ROLE {
            for block in principal.attrs.blocks("inline_policy") {
                if let Some(name) = block.text("name") {
                    blocks.insert(name, block.text("policy"));
                }
            }
        }
        self.inline_on(Holder::Principal(principal), ty, key, blocks)
    }

    /// The inline policies `user` has by `group`.
    pub(super) fn inline_of_group(
        &self,
        group: Group<'a>,
        user: &'a Resource,
    ) -> Vec<On<Inline<'a>>> {
        let holder = Holder::Group(group, user);
        self.inline_on(holder, "aws_iam_group_policy", "group", BTreeMap::new())
    }

    fn inline_on(
        &self,
        holder: Holder<'a>,
        ty: &str,
        key: &str,
        blocks: BTreeMap<&'a str, Option<&'a str>>,
    ) -> Vec<On<Inline<'a>>> {
        let mut out: Vec<On<Inline<'a>>> = blocks
            .into_iter()
            .map(|(name, text)| On {
                what: Inline {
                    name,
                    text,
                    by: None,
                },
                sure: true,
            })
            .collect();
        let mut by_name: BTreeMap<&'a str, Vec<(&'a Resource, bool)>> = BTreeMap::new();
        for p in self.ids.of_type(ty).iter().copied() {
            if let (Some(name), Some(sure)) = (p.attrs.text("name"), self.on(p, holder, key)) {
                by_name.entry(name).or_default().push((p, sure));
            }
        }
        for (name, resources) in by_name {
            let block = out.iter().position(|b| b.what.name == name);
            // "Policy names for inline policies must be unique to the user, group, or role they're
            // embedded in": of several, one is on it at most.
            if let [(p, true)] = resources[..] {
                let own = p.attrs.text("policy");
                let text = own.or(block.and_then(|i| out[i].what.text));
                let by = Some(p);
                let on = On {
                    what: Inline { name, text, by },
                    sure: true,
                };
                match block {
                    Some(i) => out[i] = on,
                    None => out.push(on),
                }
                continue;
            }
            for (p, _) in resources {
                let text = p.attrs.text("policy");
                if let Some(i) = block {
                    if out[i].what.text == text {
                        continue;
                    }
                    // The block is older than the resource, if that is the role's.
                    out[i].sure = false;
                }
                let by = Some(p);
                out.push(On {
                    what: Inline { name, text, by },
                    sure: false,
                });
            }
        }
        // A stable sort: the block, then the resources in state order.
        out.sort_by_key(|p| p.what.name);
        out
    }

    /// The managed policies attached to a role or a user, in the order found, each ARN once: first by
    /// what shows that it is.
    pub(super) fn attached(&self, principal: &'a Resource) -> Vec<On<Attached<'a>>> {
        let holder = Holder::Principal(principal);
        match principal.tf_type.as_str() {
            ROLE => {
                let own = principal.attrs.texts("managed_policy_arns");
                self.attached_to(
                    holder,
                    own,
                    ("aws_iam_role_policy_attachment", "role"),
                    "roles",
                )
            }
            _ => self.attached_to(
                holder,
                Vec::new(),
                ("aws_iam_user_policy_attachment", "user"),
                "users",
            ),
        }
    }

    /// The managed policies `user` has by `group`.
    pub(super) fn attached_to_group(
        &self,
        group: Group<'a>,
        user: &'a Resource,
    ) -> Vec<On<Attached<'a>>> {
        self.attached_to(
            Holder::Group(group, user),
            Vec::new(),
            ("aws_iam_group_policy_attachment", "group"),
            "groups",
        )
    }

    fn attached_to(
        &self,
        holder: Holder<'a>,
        own: Vec<&'a str>,
        (ty, key): (&str, &str),
        list: &str,
    ) -> Vec<On<Attached<'a>>> {
        let sure = |arn| On {
            what: Attached { arn, by: None },
            sure: true,
        };
        let mut all: Vec<On<Attached<'a>>> = own.into_iter().map(sure).collect();
        for a in self.ids.of_type(ty).iter().copied() {
            if let (Some(arn), Some(sure)) = (a.attrs.text("policy_arn"), self.on(a, holder, key)) {
                let by = Some(a);
                all.push(On {
                    what: Attached { arn, by },
                    sure,
                });
            }
        }
        // `aws_iam_policy_attachment` attaches one policy to several principals; each is read as if it
        // had its own attachment (P46, O7).
        for a in self
            .ids
            .of_type("aws_iam_policy_attachment")
            .iter()
            .copied()
        {
            if let (Some(arn), Some(sure)) = (a.attrs.text("policy_arn"), self.on(a, holder, list))
            {
                all.push(On {
                    what: Attached { arn, by: None },
                    sure,
                });
            }
        }
        let mut out: Vec<On<Attached<'a>>> = Vec::new();
        for a in all {
            match out.iter_mut().find(|o| o.what.arn == a.what.arn) {
                Some(o) if o.sure == a.sure => o.what.by = o.what.by.or(a.what.by),
                Some(o) if a.sure => *o = a,
                Some(_) => {}
                None => out.push(a),
            }
        }
        out
    }

    /// Says of each policy, attachment, membership and credential of the state that carries no account
    /// and may be of several what it is read as, once.
    pub(super) fn note_unplaced(&self, notes: &mut Notes) {
        const READ: &str = "what it allows is read on each, and what it denies on none";
        for (ty, principal, key) in [
            ("aws_iam_role_policy", ROLE, "role"),
            ("aws_iam_user_policy", USER, "user"),
            ("aws_iam_group_policy", GROUP, "group"),
            ("aws_iam_role_policy_attachment", ROLE, "role"),
            ("aws_iam_user_policy_attachment", USER, "user"),
            ("aws_iam_group_policy_attachment", GROUP, "group"),
            ("aws_iam_policy_attachment", ROLE, "roles"),
            ("aws_iam_policy_attachment", USER, "users"),
            ("aws_iam_policy_attachment", GROUP, "groups"),
        ] {
            for r in self.ids.of_type(ty).iter().copied() {
                for name in values(r, key) {
                    if let Some(whom) = self.candidates(r, principal, name) {
                        notes.gave(
                            &r.address,
                            format!("the state does not show whether it is on {whom}; {READ}"),
                        );
                    }
                }
            }
        }
        for ty in [
            "aws_iam_role_policy",
            "aws_iam_user_policy",
            "aws_iam_group_policy",
        ] {
            self.note_twins(ty, notes);
        }
        for role in self.ids.of_type(ROLE).iter().copied() {
            for p in self.inline(role) {
                if p.what.by.is_none() && !p.sure {
                    notes.gave(
                        &role.address,
                        format!(
                            "a policy of the name of its inline policy {}, with another document, may \
                             have taken its place; what each allows is read, and what each denies is not",
                            p.what.name
                        ),
                    );
                }
            }
        }
        for (r, group) in self.memberships() {
            const READ: &str =
                "each is read as doing what the group's policies allow, and as bound by none of what \
                 they deny";
            for name in ["user", "users"].iter().flat_map(|k| values(r, k)) {
                if let Some(whom) = self.candidates(r, USER, name) {
                    notes.gave(
                        &r.address,
                        format!("the state does not show whether it is of {whom}; {READ}"),
                    );
                }
            }
            for user in self.users_of(r).iter().filter(|u| u.sure) {
                let of = self.groups_of(user.what).into_iter();
                let of: Vec<Group<'a>> = of
                    .filter(|g| g.what.name == group && !g.sure)
                    .map(|g| g.what)
                    .collect();
                if !of.is_empty() {
                    notes.gave(
                        &r.address,
                        format!(
                            "the state does not show whether {} is in {}; {READ}",
                            user.what.address,
                            groups_text(&of)
                        ),
                    );
                }
            }
        }
        for ty in ["aws_iam_access_key", "aws_iam_user_login_profile"] {
            for r in self.ids.of_type(ty).iter().copied() {
                let whom = r.attrs.text("user");
                if let Some(whom) = whom.and_then(|n| self.candidates(r, USER, n)) {
                    notes.gave(
                        &r.address,
                        format!(
                            "the state does not show whether it is of {whom}; whoever has it is read \
                             as each"
                        ),
                    );
                }
            }
        }
    }

    /// The principals or the groups of a name that `r` may mean, when they are several.
    fn candidates(&self, r: &'a Resource, ty: &str, name: &str) -> Option<String> {
        if ty == GROUP {
            let all = self.groups.get(name).map_or(&[][..], Vec::as_slice);
            let of = self.meant(r, all, |x| x.account);
            let accounts: Vec<Option<&str>> = of.iter().map(|x| x.account).collect();
            return (!is_one(&accounts)).then(|| groups_text(&of));
        }
        let of = self.principals(r, ty, name);
        let accounts: Vec<Option<&str>> = of.iter().map(|x| account_in(x.arn())).collect();
        (!is_one(&accounts)).then(|| addresses(&of, "or"))
    }

    /// The inline policies of one name for one name of a principal the state holds once.
    fn note_twins(&self, ty: &str, notes: &mut Notes) {
        let (principal, key) = match ty {
            "aws_iam_role_policy" => (ROLE, "role"),
            "aws_iam_user_policy" => (USER, "user"),
            _ => (GROUP, "group"),
        };
        let mut twins: BTreeMap<(&'a str, &'a str), Vec<&'a Resource>> = BTreeMap::new();
        for r in self.ids.of_type(ty).iter().copied() {
            if let (Some(name), Some(on)) = (r.attrs.text("name"), r.attrs.text(key)) {
                let there = match principal {
                    GROUP => self.groups.contains_key(on),
                    _ => !self.principals(r, principal, on).is_empty(),
                };
                if there && self.candidates(r, principal, on).is_none() {
                    twins.entry((on, name)).or_default().push(r);
                }
            }
        }
        for ((on, name), of) in twins {
            if of.len() > 1 {
                notes.gave(
                    &of[0].address,
                    format!(
                        "{} have one name, {name}, for one {key}, {on}, so they are of several \
                         accounts; what each allows is read on the {on} of the state, and what it \
                         denies is not",
                        addresses(&of, "and")
                    ),
                );
            }
        }
    }
}

fn addresses(of: &[&Resource], word: &str) -> String {
    let of: Vec<String> = of.iter().map(|r| r.address.to_string()).collect();
    joined(&of, word)
}

fn groups_text(of: &[Group<'_>]) -> String {
    let of: Vec<String> = of
        .iter()
        .map(|g| match (g.of, g.account) {
            (Some(r), _) => r.address.to_string(),
            (None, Some(a)) => format!("a group {} of {a} that the state lacks", g.name),
            (None, None) => format!("a group {} that the state lacks", g.name),
        })
        .collect();
    joined(&of, "or")
}
