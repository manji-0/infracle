//! The rows on the calls of a Cloud Run service or of a function of the 2nd generation, which runs as one, and on who
//! says who publishes to a topic (docs/callers.md, Specification of P54d, Which grants call).

use super::super::proves::Fact::LetsAnybodyIn;
use super::super::pubsub::callees;
use super::*;
use Source::{Inference, Page};

pub(super) const INVOKE: &str = "run.routes.invoke";
const UPDATE: &str = "run.services.update";
const UPDATE_FUNCTION: &str = "cloudfunctions.functions.update";
/// "Invoke HTTP functions" of the 1st generation. No page says that it does not call one of the 2nd.
pub(in super::super) const CALL: &str = "cloudfunctions.functions.call";
/// "2nd gen functions need the Cloud Run Invoker role instead."
const INVOKE_1ST: &str = "cloudfunctions.functions.invoke";

/// The rows. Those on a function by the service below it are of every grant on that service, on its project and above
/// it: to change the service changes the function.
pub(super) const ROWS: [(&str, Deed, Kind, Source, Proves); 9] = [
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

impl<'p, 'a> Reading<'p, 'a> {
    /// Whether the permission, which a role holds, does nothing in this state, so that a role that holds no other is
    /// said to give nothing.
    pub(super) fn is_idle(&self, permission: &str) -> bool {
        let none = |types: &[&str]| types.iter().all(|t| self.ids.of_type(t).is_empty());
        BESIDE.contains(&permission)
            || (permission == INVOKE && none(&callees::CALLS))
            || (permission == "pubsub.topics.setIamPolicy" && none(&["google_pubsub_topic"]))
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
