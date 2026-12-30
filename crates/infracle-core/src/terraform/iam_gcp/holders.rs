//! Who holds a permission on the calls of a service, on a topic, on a subscription or on a service account, for the
//! senders of the channels (docs/callers.md, Specification of P54d). It is the reading of the permission sets, made
//! before the topics and the services are declared.

use super::super::takers::Taker;
use super::*;
use calls::{is_opening, CALL, INVOKE, POLICIES, UPDATE_SUBSCRIPTION, UPDATE_TOPIC};

pub(in super::super) const PUBLISH: &str = "pubsub.topics.publish";
pub(in super::super) const CONSUME: &str = "pubsub.subscriptions.consume";

/// What lets somebody else act as a service account, or give that right away.
const ACTING: [&str; 8] = [
    "iam.serviceAccounts.getAccessToken",
    "iam.serviceAccounts.getOpenIdToken",
    "iam.serviceAccounts.signJwt",
    "iam.serviceAccounts.signBlob",
    "iam.serviceAccounts.implicitDelegation",
    "iam.serviceAccounts.actAs",
    "iam.serviceAccounts.setIamPolicy",
    "iam.serviceAccountKeys.create",
];

/// By the first of [`ACTING`] a pod acts as an account.
const TOKEN: &str = ACTING[0];

/// The permissions that are asked for, but those of accounts, each with the kind of what it is on.
const ASKED: [(&str, Kind); 9] = [
    (INVOKE, Kind::Calls),
    ("run.services.setIamPolicy", Kind::Calls),
    ("run.services.update", Kind::Calls),
    ("cloudfunctions.functions.update", Kind::Calls),
    (CALL, Kind::Calls),
    (PUBLISH, Kind::Topic),
    ("pubsub.topics.setIamPolicy", Kind::Topic),
    (UPDATE_TOPIC, Kind::Topic),
    (UPDATE_SUBSCRIPTION, Kind::Topic),
];

/// Somebody who holds a permission by one grant.
#[derive(Clone, Debug)]
pub(in super::super) struct Held {
    /// `None`: the grant does not say.
    pub member: Option<String>,
    /// The resource of the grant.
    pub owner: Address,
    pub role: String,
    pub permission: &'static str,
    /// The title of its condition, which is not read.
    pub condition: Option<String>,
    /// The content of the role is not known.
    pub unknown: bool,
    /// The import assumes the grant, and the state does not show it.
    pub assumed: bool,
    /// It is not granted yet: whoever is eligible may ask for it.
    pub on_request: bool,
    /// It is on the function itself, and the permission is one of the service below it.
    pub on_function: bool,
    /// It is on the thing itself, and not on its project or above that.
    pub direct: bool,
}

impl Held {
    /// The permission lets its holder call nothing, as far as a page says.
    pub(in super::super) fn is_call_of_1st(&self) -> bool {
        self.permission == CALL
    }

    /// It opens the ingress, and nothing else.
    pub(in super::super) fn is_opening(&self) -> bool {
        is_opening(self.permission, Kind::Calls)
    }
}

/// A part that is no compute of P51, and an account that it runs as, or may.
struct Run<'a> {
    part: &'a Address,
    account: Identity,
    sure: bool,
    /// The state names the account.
    named: bool,
}

pub(in super::super) struct Holders<'a> {
    /// By the topic, the resource of the calls or the account.
    on: BTreeMap<Identity, Vec<Held>>,
    /// Who consumes from each subscription.
    consumers: BTreeMap<&'a Address, Vec<Held>>,
    runs: Vec<Run<'a>>,
    by_email: HashMap<&'a str, &'a Resource>,
    projects: Vec<&'a str>,
}

/// The types of the grants that may be on a service, on a topic or on what is above them.
const ON_CHANNELS: [&str; 9] = [
    "google_project_iam_",
    "google_folder_iam_",
    "google_organization_iam_",
    "google_service_account_iam_",
    "google_pubsub_topic_iam_",
    "google_pubsub_subscription_iam_",
    "google_cloud_run_v2_service_iam_",
    "google_cloud_run_service_iam_",
    "google_cloudfunctions2_function_iam_",
];

/// The attribute that says what a grant of the type is on.
fn names_target(ty: &str) -> &'static str {
    match ON_CHANNELS.iter().position(|t| ty.starts_with(t)) {
        Some(0) => "project",
        Some(1) => "folder",
        Some(2) => "org_id",
        Some(3) => "service_account_id",
        Some(4) => "topic",
        Some(5) => "subscription",
        Some(6) => "name",
        Some(7) => "service",
        _ => "cloud_function",
    }
}

/// The roles that the grants of a resource give to somebody whom it does not say. `None`: it does not say the role.
fn unsaid(r: &Resource) -> Vec<Option<String>> {
    let a = &r.attrs;
    let role = a.text("role").map(str::to_string);
    if !r.tf_type.ends_with("_iam_policy") {
        let says = match r.tf_type.ends_with("_member") {
            true => a.text("member").is_some(),
            false => a.has("members") && !a.is_partial("members"),
        };
        return match says && role.is_some() {
            true => Vec::new(),
            false => vec![role],
        };
    }
    let data = a.text("policy_data");
    let doc = data.and_then(|d| serde_json::from_str::<serde_json::Value>(d).ok());
    let Some(doc) = doc.as_ref().and_then(|d| d.as_object()) else {
        return vec![None];
    };
    let bindings = match doc.get("bindings") {
        None => return Vec::new(),
        Some(b) => match b.as_array() {
            Some(all) => all,
            None => return vec![None],
        },
    };
    let of = |b: &serde_json::Value| {
        let role = b.get("role").and_then(|r| r.as_str()).map(str::to_string);
        let members = b.get("members").and_then(|m| m.as_array());
        let says = members.is_some_and(|all| all.iter().all(|m| m.is_string()));
        (!says || role.is_none()).then_some(role)
    };
    bindings.iter().filter_map(of).collect()
}

/// Reads them all. Its notes are those of the permission sets, which write them.
pub(in super::super) fn read<'a>(p: &Pass<'a>) -> Holders<'a> {
    let (mut notes, mut outside) = (Notes::default(), Outside::default());
    let mut reading = Reading::when(p, &mut notes, &mut outside, true);
    reading.read_ancestry();
    let grants = reading.read_grants();
    let mut out = Holders {
        on: BTreeMap::new(),
        consumers: BTreeMap::new(),
        runs: reading.accounts_of_parts(),
        by_email: reading.by_email.clone(),
        projects: state_projects(p.ids),
    };
    let mut known: HashMap<String, HashMap<&'static str, Vec<Identity>>> = HashMap::new();
    for g in &grants {
        let (held, unknown) = match role_content(p.ids, &g.role) {
            RoleContent::Held(held) => (held, false),
            RoleContent::Inactive(_) => continue,
            RoleContent::Unknown(_) => (read_permissions(), true),
        };
        let of = known.entry(format!("{:?}", g.scope)).or_default();
        let one = |permission: &'static str| Held {
            member: Some(g.member.clone()),
            owner: g.owner.as_ref().clone(),
            role: g.role.clone(),
            permission,
            condition: g.condition.clone(),
            unknown,
            assumed: matches!(g.owner, Cow::Owned(_)),
            on_request: false,
            on_function: Reading::is_on_function(&g.scope, permission),
            direct: g.scope.is_on_resource(),
        };
        for permission in asked().filter(|p| held.contains(p)) {
            let targets = of
                .entry(permission)
                .or_insert_with(|| reading.held_on(&g.scope, permission));
            for t in targets.iter() {
                out.on.entry(t.clone()).or_default().push(one(permission));
            }
        }
        if held.contains(&CONSUME) {
            for s in reading.subscriptions_under(&g.scope) {
                out.consumers.entry(s).or_default().push(one(CONSUME));
            }
        }
    }
    for r in p.ids.of_types(&GRANTS) {
        if !ON_CHANNELS.iter().any(|t| r.tf_type.starts_with(t)) {
            continue;
        }
        let anywhere = r.attrs.text(names_target(&r.tf_type)).is_none();
        let mut roles = unsaid(r);
        if anywhere {
            roles.extend(bindings_of(r).into_iter().map(|(role, ..)| Some(role)));
        }
        if roles.is_empty() {
            continue;
        }
        let (scope, _) = reading.scope_of_grant(r);
        if let Some(scope) = &scope {
            reading.assume_place(scope, &r.address);
        }
        for role in roles {
            let held = match role.as_deref().map(|role| role_content(p.ids, role)) {
                Some(RoleContent::Held(held)) => held,
                Some(RoleContent::Inactive(_)) => continue,
                Some(RoleContent::Unknown(_)) | None => read_permissions(),
            };
            for permission in asked().filter(|p| held.contains(p)) {
                let targets = match (&scope, anywhere) {
                    (_, true) => reading.any_of(&r.tf_type, permission),
                    (Some(scope), _) => reading.held_on(scope, permission),
                    (None, _) => Vec::new(),
                };
                for t in targets {
                    out.on.entry(t).or_default().push(Held {
                        member: None,
                        owner: r.address.clone(),
                        role: role.clone().unwrap_or_default(),
                        permission,
                        condition: None,
                        unknown: false,
                        assumed: false,
                        on_request: false,
                        on_function: false,
                        direct: true,
                    });
                }
            }
        }
    }
    reading.read_entitlements(&mut out);
    out.add_makers_of_tokens();
    out
}

fn asked() -> impl Iterator<Item = &'static str> {
    let on_channels = ASKED.iter().map(|(p, _)| *p);
    on_channels.chain(ACTING).chain(POLICIES)
}

/// "Privileged Access Manager": whoever is eligible may ask to be granted the roles of one.
const ENTITLEMENT: &str = "google_privileged_access_manager_entitlement";

/// The roles of an entitlement. `None`: one that the state does not say, or all of them.
fn roles_on_request(r: &Resource) -> Vec<Option<String>> {
    let mut out = Vec::new();
    let access = r.attrs.blocks("privileged_access").into_iter();
    for of in access.flat_map(|a| a.blocks("gcp_iam_access")) {
        let roles = of.blocks("role_bindings").into_iter();
        out.extend(roles.map(|b| b.text("role").map(str::to_string)));
        if of.is_partial("role_bindings") {
            out.push(None);
        }
    }
    match out.is_empty() {
        true => vec![None],
        false => out,
    }
}

impl<'p, 'a> Reading<'p, 'a> {
    /// What a permission of [`asked`] is on under `scope`.
    fn held_on(&mut self, scope: &Scope<'a>, permission: &'static str) -> Vec<Identity> {
        if POLICIES.contains(&permission) {
            return self.covered_by_policy(scope, permission);
        }
        match ASKED.iter().find(|(p, _)| *p == permission) {
            Some((_, kind)) => self.under(scope, *kind, permission),
            None => self.under(scope, Kind::Account, permission),
        }
    }

    /// Everything of the state that a grant of the type `ty` may be on.
    fn any_of(&mut self, ty: &str, permission: &'static str) -> Vec<Identity> {
        let above = ON_CHANNELS[..3].iter().any(|t| ty.starts_with(t));
        let is = |front: &str| above || ty.starts_with(front);
        let kind = ASKED.iter().find(|(p, _)| *p == permission);
        let of = |kind: Kind| {
            let all = self.declared.iter().filter(move |(_, k, _)| *k == kind);
            all.map(|(a, ..)| Identity::Resource((*a).clone()))
                .collect::<Vec<_>>()
        };
        if POLICIES.contains(&permission) {
            // On a folder or an organization, or on any project.
            let at = ON_CHANNELS.iter().position(|t| ty.starts_with(t));
            let place = POLICIES.iter().position(|p| *p == permission);
            return match at <= Some(2) && place <= at {
                true => self.everything(),
                false => Vec::new(),
            };
        }
        match kind {
            Some((UPDATE_SUBSCRIPTION, _)) => match is("google_pubsub_subscription_iam_") {
                true => of(Kind::Topic),
                false => Vec::new(),
            },
            Some((_, Kind::Topic)) if is("google_pubsub_topic_iam_") => of(Kind::Topic),
            Some((_, Kind::Calls)) if is("google_cloud_run_") || is("google_cloudfunctions2_") => {
                let mut all = of(Kind::Calls);
                if permission.starts_with("cloudfunctions.") || (!above && is("google_cloudf")) {
                    let of = |i: &Identity| i.source().and_then(|a| callees::of(self.ids, a));
                    all.retain(|i| of(i).is_some_and(|of| of.tf_type == FUNCTION));
                }
                all
            }
            None if is("google_service_account_iam_") => {
                let mut all = of(Kind::Account);
                let more = self.runtime.iter();
                all.extend(more.map(|x| Identity::Credential(x.label.clone())));
                all
            }
            _ => Vec::new(),
        }
    }

    /// The calls, the topics and the accounts of the state.
    fn everything(&self) -> Vec<Identity> {
        let kinds = [Kind::Calls, Kind::Topic, Kind::Account];
        let all = self.declared.iter().filter(|(_, k, _)| kinds.contains(k));
        let mut out: Vec<Identity> = all
            .map(|(a, ..)| Identity::Resource((*a).clone()))
            .collect();
        let more = self.runtime.iter();
        out.extend(more.map(|x| Identity::Credential(x.label.clone())));
        out
    }

    /// The entitlements whose roles call, publish or act as an account, on what their parent covers.
    fn read_entitlements(&mut self, out: &mut Holders<'a>) {
        for r in self.ids.of_type(ENTITLEMENT) {
            if r.is_data() {
                continue;
            }
            let parent = r.attrs.text("parent").and_then(|p| p.split_once('/'));
            let scope = match parent {
                Some(("projects", id)) => {
                    Some(Scope::Projects(self.projects_of_grant(id, &r.address).0))
                }
                Some(("folders", id)) => Some(Scope::Folder(id.to_string())),
                Some(("organizations", id)) => Some(Scope::Organization(id.to_string())),
                _ => None,
            };
            if let Some(scope) = &scope {
                self.assume_place(scope, &r.address);
            }
            for role in roles_on_request(r) {
                let held = match role.as_deref().map(|role| role_content(self.ids, role)) {
                    Some(RoleContent::Held(held)) => held,
                    Some(RoleContent::Inactive(_)) => continue,
                    Some(RoleContent::Unknown(_)) | None => read_permissions(),
                };
                // One that does not say its roles or its parent may be on anything.
                let on = scope.as_ref().filter(|_| role.is_some());
                for permission in asked().filter(|p| held.contains(p)) {
                    let targets = match on {
                        Some(scope) => self.held_on(scope, permission),
                        None => self.everything(),
                    };
                    for t in targets {
                        out.on.entry(t).or_default().push(Held {
                            member: None,
                            owner: r.address.clone(),
                            role: role.clone().unwrap_or_default(),
                            permission,
                            condition: None,
                            unknown: false,
                            assumed: false,
                            on_request: true,
                            on_function: false,
                            direct: true,
                        });
                    }
                }
            }
        }
    }

    /// The subscriptions that a grant on `scope` is on.
    pub(super) fn subscriptions_under(&mut self, scope: &Scope<'a>) -> Vec<&'a Address> {
        let all = self.ids.of_type("google_pubsub_subscription");
        if scope.is_on_resource() {
            return match scope {
                Scope::Subscription { of, .. } => vec![*of],
                _ => Vec::new(),
            };
        }
        let projects = self.projects_under(scope);
        let mut out = Vec::new();
        for s in all {
            let own = project_of_resource(s).or_else(|| callees::project_in_id(s));
            if own.is_none_or(|p| projects.iter().any(|x| x == p)) {
                out.push(&s.address);
            }
        }
        out
    }

    fn accounts_of_parts(&self) -> Vec<Run<'a>> {
        let mut out = Vec::new();
        for (r, runs) in &self.runs {
            let of_p51 = self.p.compute_gcp.get(&r.address);
            for x in runs.iter().filter(|x| !matches!(x, Runs::Pool(_))) {
                let accounts = self.accounts_of(x);
                let proved = of_p51.is_none_or(|c| c.proved.contains(x));
                let one = accounts.len() == 1 && !matches!(x, Runs::Unknown { .. });
                for account in accounts {
                    // The others of P51 are found by the email ([`takers::of_account`]).
                    let has_email = match &account {
                        Identity::Credential(label) => label.starts_with("serviceAccount:"),
                        _ => true,
                    };
                    if of_p51.is_none() || !has_email {
                        out.push(Run {
                            part: &r.address,
                            account,
                            sure: proved && one,
                            named: matches!(x, Runs::As(_)),
                        });
                    }
                }
            }
        }
        out
    }
}

impl<'a> Holders<'a> {
    /// Whoever makes ID tokens of an account calls what that may call.
    fn add_makers_of_tokens(&mut self) {
        let mut found: Vec<(Identity, Held)> = Vec::new();
        for (target, held) in &self.on {
            let by_account = held.iter().filter(|h| h.permission == INVOKE);
            let mut seen: BTreeSet<(&str, bool)> = BTreeSet::new();
            for h in by_account {
                let Some(account) = h.member.as_deref() else {
                    continue;
                };
                if !seen.insert((account, h.on_function)) {
                    continue;
                }
                let makers = self
                    .acting(account)
                    .filter(|m| m.permission == OPEN_ID_TOKEN);
                let mut makers: Vec<&Held> = makers.collect();
                makers.dedup_by(|a, b| a.member == b.member && a.owner == b.owner);
                found.extend(makers.into_iter().map(|m| {
                    let mut m = m.clone();
                    m.on_function = h.on_function;
                    m.direct = false;
                    (target.clone(), m)
                }));
            }
        }
        for (target, held) in found {
            self.on.entry(target).or_default().push(held);
        }
    }

    pub(in super::super) fn on(&self, target: &Address) -> &[Held] {
        let of = self.on.get(&Identity::Resource(target.clone()));
        of.map_or(&[], Vec::as_slice)
    }

    /// Who consumes from the subscription.
    pub(in super::super) fn consumers(&self, sub: &Address) -> &[Held] {
        self.consumers.get(sub).map_or(&[], Vec::as_slice)
    }

    /// The service account of the state of this email.
    pub(in super::super) fn account(&self, email: &str) -> Option<&'a Address> {
        self.by_email.get(email).map(|r| &r.address)
    }

    fn identity(&self, member: &str) -> Identity {
        let email = member.strip_prefix("serviceAccount:");
        match email.and_then(|e| self.account(e)) {
            Some(a) => Identity::Resource(a.clone()),
            None => Identity::Credential(member.to_string()),
        }
    }

    /// The parts, but for the compute of P51, that run as a member, or may.
    pub(in super::super) fn runs(&self, member: &str) -> Vec<Taker<'a>> {
        let account = self.identity(member);
        let all = self.runs.iter().filter(|r| r.account == account);
        all.map(|r| Taker {
            part: r.part,
            by: account.clone(),
            sure: r.sure,
        })
        .collect()
    }

    /// Those of them that the state names the account for.
    pub(in super::super) fn named_runs(&self, member: &str) -> Vec<&'a Address> {
        let account = self.identity(member);
        let all = self.runs.iter();
        let mine = all.filter(|r| r.named && r.account == account);
        mine.map(|r| r.part).collect()
    }

    /// Who may act as the member, or let somebody do so, by a grant that the state shows.
    pub(in super::super) fn acting(&self, member: &str) -> impl Iterator<Item = &Held> {
        let of = self.on.get(&self.identity(member));
        let own = member.to_string();
        let all = of.into_iter().flatten();
        all.filter(move |h| !h.assumed && h.member.as_deref() != Some(own.as_str()))
    }

    /// The pods that act as the member.
    pub(in super::super) fn pods(&self, member: &str) -> Vec<String> {
        let all = self.acting(member).filter(|h| h.permission == TOKEN);
        let all = all.filter_map(|h| h.member.clone());
        all.filter(|m| pool_of(m).is_some()).collect()
    }

    /// Whether the service account `email` is of a project of the state. A Compute Engine default account is: the state
    /// does not give the number of a project.
    pub(in super::super) fn is_own(&self, email: &str) -> bool {
        let (local, domain) = email.rsplit_once('@').unwrap_or_default();
        let is = |of: &str| self.projects.contains(&of);
        match domain {
            "developer.gserviceaccount.com" => local.ends_with("-compute"),
            "appspot.gserviceaccount.com" => is(local),
            _ => domain
                .strip_suffix(".iam.gserviceaccount.com")
                .is_some_and(is),
        }
    }
}

#[cfg(test)]
mod tests {
    /// A permission outside the projection of the role data would read as held by no predefined role.
    #[test]
    fn every_permission_that_is_asked_for_is_in_the_projection() {
        let read = super::read_permissions();
        for p in super::asked().chain([super::CONSUME]) {
            assert!(read.contains(&p), "{p}");
        }
    }
}
