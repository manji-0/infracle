//! The rows on the calls of a Cloud Run service or of a function of the 2nd generation, which runs as one, and on who
//! says who publishes to a topic (docs/callers.md, Specification of P54d, Which grants call).

use super::super::proves::Fact::LetsAnybodyIn;
use super::super::pubsub::callees;
use super::*;
use Source::{Inference, Page};

pub(super) const INVOKE: &str = "run.routes.invoke";
const UPDATE: &str = "run.services.update";
const UPDATE_FUNCTION: &str = "cloudfunctions.functions.update";
pub(super) const UPDATE_TOPIC: &str = "pubsub.topics.update";
pub(super) const UPDATE_SUBSCRIPTION: &str = "pubsub.subscriptions.update";
/// What gives its holder every right on what the project, the folder or the organization holds.
pub(super) const POLICIES: [&str; 3] = [
    "resourcemanager.projects.setIamPolicy",
    "resourcemanager.folders.setIamPolicy",
    "resourcemanager.organizations.setIamPolicy",
];
/// "Invoke HTTP functions" of the 1st generation. No page says that it does not call one of the 2nd.
pub(in super::super) const CALL: &str = "cloudfunctions.functions.call";
/// "2nd gen functions need the Cloud Run Invoker role instead."
const INVOKE_1ST: &str = "cloudfunctions.functions.invoke";

/// The rows. Those on a function by the service below it are of every grant on that service, on its project and above
/// it: to change the service changes the function.
pub(super) const ROWS: [(&str, Deed, Kind, Source, Proves); 11] = [
    (INVOKE, Deed::Write, Kind::Calls, Page, When(LetsAnybodyIn)),
    // Whoever has it lets himself in.
    (
        "run.services.setIamPolicy",
        Deed::Grant,
        Kind::Calls,
        Inference,
        NoStep,
    ),
    // They open the ingress of what everybody else may call already ([`Reading::calls_under`]).
    (UPDATE, Deed::Grant, Kind::Calls, Inference, No),
    (UPDATE_FUNCTION, Deed::Grant, Kind::Calls, Inference, No),
    (
        "pubsub.topics.setIamPolicy",
        Deed::Grant,
        Kind::Topic,
        Inference,
        NoStep,
    ),
    // A transformation of the topic rewrites each message, and one of a subscription those that it delivers.
    (UPDATE_TOPIC, Deed::Write, Kind::Topic, Inference, No),
    (UPDATE_SUBSCRIPTION, Deed::Write, Kind::Topic, Inference, No),
    (UPDATE, Deed::Write, Kind::Function, Inference, No),
    (
        "run.services.setIamPolicy",
        Deed::Write,
        Kind::Function,
        Inference,
        No,
    ),
    (
        "run.services.setIamPolicy",
        Deed::Delete,
        Kind::Function,
        Inference,
        No,
    ),
    (
        "run.services.delete",
        Deed::Delete,
        Kind::Function,
        Inference,
        No,
    ),
];

pub(super) fn rows() -> impl Iterator<Item = RowOf> {
    ROWS.iter().map(|(p, d, k, _, x)| (*p, *d, *k, false, *x))
}

/// The permissions that are read and that no row has.
pub(super) const BESIDE: [&str; 2] = [CALL, INVOKE_1ST];

/// Whether the permission opens the ingress of a service.
pub(super) fn is_opening(permission: &str, kind: Kind) -> bool {
    kind == Kind::Calls && [UPDATE, UPDATE_FUNCTION].contains(&permission)
}

fn member_is_account(m: &str) -> bool {
    m.starts_with("serviceAccount:") || !m.contains(':') && !m.starts_with("all")
}

impl<'p, 'a> Reading<'p, 'a> {
    /// Whether the permission, which a role holds, does nothing in this state, so that a role that holds no other is
    /// said to give nothing.
    pub(super) fn is_idle(&self, permission: &str) -> bool {
        let none = |types: &[&str]| types.iter().all(|t| self.ids.of_type(t).is_empty());
        BESIDE.contains(&permission)
            || (permission == INVOKE && none(&callees::CALLS))
            || ([
                "pubsub.topics.setIamPolicy",
                UPDATE_TOPIC,
                UPDATE_SUBSCRIPTION,
            ]
            .contains(&permission)
                && none(&["google_pubsub_topic"]))
    }

    /// What a grant of one of [`POLICIES`] on `scope` covers: the calls, the topics and the accounts of its projects.
    pub(super) fn covered_by_policy(
        &mut self,
        scope: &Scope<'a>,
        permission: &str,
    ) -> Vec<Identity> {
        let kind = match POLICIES.iter().position(|p| *p == permission) {
            Some(0) => Kind::Policy,
            Some(1) => Kind::FolderPolicy,
            _ => Kind::OrganizationPolicy,
        };
        // The projects, and those below the folders and the organizations, whose policy it sets.
        let set = self.under(scope, kind, permission);
        if set.is_empty() {
            return Vec::new();
        }
        let accounts = &self.outside.accounts;
        let mut projects = self.projects_where(|p| set.iter().any(|a| accounts.within(p, a)));
        let foreign = self.foreign().iter().cloned();
        let is_set = |p: &String| set.contains(&Identity::Scope(format!("gcp-project:{p}")));
        projects.extend(foreign.filter(is_set));
        let scope = &Scope::Projects(projects);
        let mut out = self.under(scope, Kind::Calls, INVOKE);
        out.extend(self.under(scope, Kind::Topic, holders::PUBLISH));
        out.extend(self.under(scope, Kind::Account, OPEN_ID_TOKEN));
        out
    }

    /// The topics whose subscriptions a grant on `scope` is on.
    pub(super) fn topics_subscribed(&mut self, scope: &Scope<'a>) -> Vec<Identity> {
        let subscriptions = self.subscriptions_under(scope);
        let all = self.ids.of_type("google_pubsub_subscription").iter();
        let mut out = Vec::new();
        for s in all.filter(|s| subscriptions.contains(&&s.address)) {
            let (name, project) = (s.attrs.text("topic"), s.attrs.text("project"));
            let project = project.or_else(|| callees::project_in_id(s));
            let mut found = callees::topics_named(self.ids, name, project);
            let sure = found.iter().any(|(_, same)| *same == Same::Yes);
            found.retain(|(_, same)| !sure || *same == Same::Yes);
            out.extend(
                found
                    .iter()
                    .map(|(t, _)| Identity::Resource(t.address.clone())),
            );
        }
        out.sort();
        out.dedup();
        out
    }

    /// The calls on which each service account has a `write`. Whoever may make an ID token of it makes them as well.
    pub(super) fn find_calls_of_accounts(&mut self, grants: &[Grant<'a>]) {
        for g in grants {
            if !member_is_account(&g.member)
                || !self.permissions(&g.role, &g.owner).contains(&INVOKE)
            {
                continue;
            }
            let Some(account) = self.holder(&g.member, &g.owner) else {
                continue;
            };
            let calls = self.under(&g.scope, Kind::Calls, INVOKE);
            self.calls_of.entry(account).or_default().extend(calls);
        }
    }

    /// What the grant gives by the ID tokens that its member may make.
    pub(super) fn by_id_token(&mut self, g: &Grant<'a>, holder: &Identity) -> Vec<Gave> {
        if self.calls_of.is_empty() || !self.permissions(&g.role, &g.owner).contains(&OPEN_ID_TOKEN)
        {
            return Vec::new();
        }
        let mut calls = BTreeSet::new();
        for account in self.under(&g.scope, Kind::Account, OPEN_ID_TOKEN) {
            if account != *holder {
                calls.extend(self.calls_of.get(&account).cloned().unwrap_or_default());
            }
        }
        let item = |target| Item {
            deed: Deed::Write,
            target: Grantee::Decl(target),
            conditions: Vec::new(),
            proof: Proof::Assumed,
        };
        let all = calls.into_iter();
        all.map(|c| (item(c), OPEN_ID_TOKEN, Need::Nothing))
            .collect()
    }

    /// The calls that a permission is on, under `scope`. A permission of Cloud Functions is on the function and not on
    /// the service below it. One whose project the state does not give is of any.
    pub(super) fn calls_under(&mut self, scope: &Scope<'a>, permission: &str) -> Vec<Identity> {
        let mut all: Vec<(&'a Address, &'a Resource, Option<&'a str>)> = Vec::new();
        for (a, _, project) in self.declared.iter().filter(|(_, k, _)| *k == Kind::Calls) {
            if is_opening(permission, Kind::Calls) && !self.opens.contains(*a) {
                continue;
            }
            let of = callees::of(self.ids, a);
            all.extend(of.map(|of| (*a, of, *project)));
        }
        let by_function = permission.starts_with("cloudfunctions.");
        all.retain(|(_, of, _)| !by_function || of.tf_type == FUNCTION);
        let projects = match scope.is_on_resource() {
            true => Vec::new(),
            false => self.projects_under(scope),
        };
        all.retain(|(_, of, project)| match scope {
            Scope::Resource(a) => **a == of.address,
            Scope::Each(those) => those.contains(&&of.address),
            Scope::Services(those) => !by_function && those.contains(&&of.address),
            _ if scope.is_on_resource() => false,
            _ => project.is_none_or(|p| projects.iter().any(|x| x == p)),
        });
        let found = all.into_iter();
        found
            .map(|(a, _, _)| Identity::Resource(a.clone()))
            .collect()
    }

    /// Whether the grant is on a function by its own policy, and the permission one of Cloud Run. No page says whether
    /// such a grant counts for the service below it.
    pub(super) fn is_on_function(scope: &Scope<'a>, permission: &str) -> bool {
        let is_function = |a: &&Address| a.tf_type() == FUNCTION;
        permission.starts_with("run.")
            && match scope {
                Scope::Resource(a) => is_function(a),
                Scope::Each(those) => those.iter().any(is_function),
                _ => false,
            }
    }

    /// A function of the 2nd generation is not called by the role that calls one of the 1st.
    pub(super) fn note_invokers(&mut self, grants: &[Grant<'a>]) {
        for g in grants {
            let on_function = Self::is_on_function(&g.scope, INVOKE);
            if on_function {
                let held = self.permissions(&g.role, &g.owner);
                if held.contains(&INVOKE_1ST) && !held.contains(&INVOKE) {
                    self.notes.less(
                        &g.owner,
                        format!(
                            "{} holds {INVOKE_1ST} and not {INVOKE}, which a function of the 2nd generation asks \
                             for; read as calling nothing",
                            g.role
                        ),
                    );
                }
            }
        }
    }
}
