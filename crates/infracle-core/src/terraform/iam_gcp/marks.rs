//! What the state proves of a right that a grant of Google Cloud gives, and what a deny policy that the import does
//! not read whole may take away (docs/permission-questions.md, Decision 2).

use super::super::iam_sets::{Unread, Unseen};
use super::super::messaging::Dropped;
use super::super::proves::Fact;
use super::super::state::Attrs;
use super::*;

const EVERYONE: &str = "*";

impl<'p, 'a> Reading<'p, 'a> {
    /// Whether the permission of a row does its deed on `target`, as far as the state shows. A service account that
    /// the state does not hold may be disabled.
    fn row_proves(&self, proves: Proves, target: &Identity) -> Proof {
        match target {
            Identity::Resource(a) => {
                let mut all = self.ids.resources().iter();
                let r = all.find(|r| r.address == *a);
                r.map_or(Proof::Assumed, |r| proves.on(r, self.ids))
            }
            _ => Proof::when(proves == Proves::NoStep),
        }
    }

    /// Whether the grant surely reaches `target`: one on a project, a folder or an organization reaches what the
    /// state shows to lie there.
    fn is_reached(&mut self, scope: &Scope<'a>, target: &Identity) -> bool {
        if scope.is_on_resource() {
            return true;
        }
        let projects = self.projects_in(scope);
        let Identity::Resource(a) = target else {
            return true;
        };
        let mut all = self.ids.resources().iter();
        let of = all.find(|r| r.address == *a);
        let of = of.and_then(|r| match r.tf_type.as_str() {
            "google_service_account" => project_of_resource(r),
            _ => own_project(self.ids, r),
        });
        of.is_some_and(|p| projects.iter().any(|x| x == p)) && self.is_surely_in(target, &projects)
    }

    /// Whether a grant proves the deed of a row on `target`.
    pub(super) fn proof(&mut self, g: &Grant<'a>, proves: Proves, target: &Identity) -> Proof {
        let given = g.proof.and(Proof::when(g.condition.is_none()));
        if proves == Proves::NoStep || !given.is_proven() {
            return given;
        }
        // To pull takes "`pubsub.subscriptions.consume` on the requested subscription" (Pub/Sub, Access control),
        // which a grant on the topic does not give.
        let on_topic = matches!(g.scope, Scope::Resource(_) | Scope::Each(_));
        if on_topic && proves == Proves::When(Fact::Subscription) {
            return Proof::Assumed;
        }
        let role = role_content(self.ids, &g.role);
        given
            .and(Proof::when(matches!(role, RoleContent::Held(_))))
            .and(Proof::when(self.is_reached(&g.scope, target)))
            .and(self.row_proves(proves, target))
    }

    /// The denies of `permissions` on what is in `projects`, each of which may hold.
    fn may_deny(
        &mut self,
        dropped: Dropped,
        permissions: &BTreeSet<&'static str>,
        projects: Vec<String>,
    ) -> Vec<Item> {
        let scope = Scope::Projects(projects);
        let mut out: BTreeSet<(Deed, Identity)> = BTreeSet::new();
        for (permission, deed, kind, _, proves) in rows() {
            if proves.ever() && permissions.contains(permission) {
                let targets = self.under(&scope, kind, permission).into_iter();
                out.extend(targets.map(|t| (deed, t)));
            }
        }
        out.into_iter()
            .map(|(d, t)| dropped.on(d, Grantee::Decl(t)))
            .collect()
    }

    /// Writes what rule `n` of a deny policy may deny and the import does not read of it: `read` is what it does.
    /// `whom`: whom the rule may bind, everyone where the state does not say.
    pub(super) fn doubt_rule(
        &mut self,
        dropped: Dropped,
        policy: &Resource,
        rule: Option<(usize, &Attrs)>,
        projects: Vec<String>,
        whom: Option<Vec<Grantee>>,
        read: &[Item],
    ) {
        let all = policy.attrs.blocks("rules");
        let rules = all.iter().flat_map(|r| r.blocks("deny_rule"));
        let rules: Vec<&Attrs> = match rule {
            Some((_, one)) => vec![one],
            None => rules.collect(),
        };
        let mut permissions: BTreeSet<&'static str> = BTreeSet::new();
        for dr in rules {
            permissions.extend(deny::may_be_denied(dr));
        }
        if !policy.attrs.has("rules") {
            permissions.extend(rows().map(|(permission, ..)| permission));
        }
        let mut deny = self.may_deny(dropped, &permissions, projects);
        deny.retain(|i| {
            let mut all = read.iter();
            !all.any(|r| r.deed == i.deed && r.target == i.target)
        });
        let which = rule.map_or(String::new(), |(n, _)| format!(" rule {n}"));
        self.outside.doubt(Unread {
            base: format!("UnreadDeny{}", camel(&policy.name)),
            label: format!("what {}{which} may deny and is not read", policy.address),
            deny,
            bounds: whom.unwrap_or_else(|| vec![Grantee::Pattern(EVERYONE.to_string())]),
            over: Vec::new(),
            unseen: Unseen::No,
        });
    }

    /// Whether the organization keeps the public out of a bucket is in no state.
    pub(super) fn doubt_public(
        &mut self,
        dropped: Dropped,
        bucket: &Resource,
        open: &BTreeSet<Deed>,
        anyone: Vec<Grantee>,
    ) {
        let target = Grantee::Decl(Identity::Resource(bucket.address.clone()));
        let steps = [Deed::Read, Deed::Write, Deed::Delete];
        let deny = steps.iter().filter(|d| open.contains(d));
        self.outside.doubt(Unread {
            base: format!(
                "UnreadPublicAccessPreventionOf{}",
                super::super::build::base_name(bucket)
            ),
            label: format!(
                "the prevention of public access to {} by its organization, not in the state",
                bucket.address
            ),
            deny: deny.map(|d| dropped.on(*d, target.clone())).collect(),
            bounds: anyone,
            over: Vec::new(),
            unseen: Unseen::No,
        });
    }

    /// The deny policies and the other limits on each project that no state shows. The states that `--guardrails`
    /// names settle them for a project whose place they show ([`Self::is_settled`]).
    pub(super) fn doubt_guardrails(&mut self) {
        for project in state_projects(self.ids) {
            let account = self.project(project);
            if self.is_settled(&account) {
                continue;
            }
            let dropped = Dropped::without_note("no resource of a project shows what denies in it");
            self.outside.doubt(Unread {
                base: "UnreadGuardrails".to_string(),
                label: format!(
                    "deny policies and access boundaries of {project} and what is above it, not in the state"
                ),
                deny: vec![dropped.on(Deed::Any, Grantee::Pattern(EVERYONE.to_string()))],
                bounds: vec![Grantee::Pattern(EVERYONE.to_string())],
                over: vec![account.clone()],
                unseen: match self.ids.google_limits {
                    true => Unseen::No,
                    false => Unseen::In(vec![account]),
                },
            });
        }
    }

    fn is_settled(&self, project: &Identity) -> bool {
        let top = self.outside.accounts.top(project);
        let is_org = matches!(&top, Identity::Scope(k) if k.starts_with("gcp-organization:"));
        self.ids.guardrails && !self.ids.google_limits && is_org
    }

    /// A service account that is disabled does nothing.
    pub(super) fn doubt_account(&self, r: &Resource) -> Vec<Item> {
        if r.attrs.flag("disabled") == Some(false) {
            return Vec::new();
        }
        let dropped = Dropped::without_note("the state does not show that the account is enabled");
        let star = Grantee::Pattern(EVERYONE.to_string());
        let mut out = vec![dropped.on(Deed::Any, star)];
        // The pattern of a set stops at its account.
        let mine = project_of_resource(r);
        for (a, _, p) in &self.declared {
            if p.is_some() && *p != mine {
                let target = Grantee::Decl(Identity::Resource((*a).clone()));
                out.push(dropped.on(Deed::Any, target));
            }
        }
        out
    }
}
