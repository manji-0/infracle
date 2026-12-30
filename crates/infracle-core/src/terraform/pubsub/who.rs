//! Who calls a service or publishes to a topic by the grants of the state (docs/callers.md, Specification of P54d, Who
//! the callers are).

use super::super::build::{Ids, Pass};
use super::super::channels::who::Way;
use super::super::compute_gcp::{gke::pool_of, DEFAULT_ACCOUNT};
use super::super::iam_gcp::holders::{Held, Holders};
use super::super::iam_gcp::{self, Member};
use super::super::secrets::Login;
use super::super::skeleton::Identity;
use super::super::state::{Address, Resource};
use super::super::takers::{self, Taker};
use super::named::{Emails, EVENTARC, KEY, SUBSCRIPTION};
use super::{first, FUNCTIONS};
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

/// What the state shows of a service account.
struct Account<'a> {
    takers: Vec<Taker<'a>>,
    /// The resources that let somebody else act as it.
    others: Vec<String>,
}

pub(super) struct Who<'a> {
    ids: &'a Ids<'a>,
    pub holders: Rc<Holders<'a>>,
    logins: Vec<(Login, Taker<'a>)>,
    emails: Emails<'a>,
    /// The accounts by which a subscription or a trigger of the state calls.
    called_by: BTreeSet<&'a str>,
    accounts: HashMap<String, Rc<Account<'a>>>,
}

/// The accounts by which what the state holds calls a service: what fires that is read where it calls.
fn accounts_that_call<'a>(ids: &'a Ids<'a>) -> BTreeSet<&'a str> {
    let mut out: Vec<&'a str> = Vec::new();
    for s in ids.of_type(SUBSCRIPTION) {
        let token = first(&s.attrs, "push_config").and_then(|c| first(c, "oidc_token"));
        out.extend(token.and_then(|t| t.text("service_account_email")));
    }
    for f in ids.of_type(FUNCTIONS) {
        let triggers = f.attrs.blocks("event_trigger").into_iter();
        out.extend(triggers.filter_map(|t| t.text("service_account_email")));
    }
    for t in ids.of_type(EVENTARC) {
        out.extend(t.attrs.text("service_account"));
    }
    // An account by its full name too.
    out.into_iter()
        .filter_map(|e| e.rsplit('/').next())
        .collect()
}

/// An account that Google makes for one of its services, beside those that S3c knows by their domain:
/// `service-<number>@<service>.iam.gserviceaccount.com`, and one of a domain of Google that is of no project.
fn is_agent(email: &str) -> bool {
    let (local, domain) = email.rsplit_once('@').unwrap_or_default();
    // Any other domain of Google is of accounts that Google makes, as that of App Engine.
    if domain.ends_with("gserviceaccount.com") && !domain.ends_with(".iam.gserviceaccount.com") {
        return true;
    }
    let is_number = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    let of_service = local.strip_prefix("service-").is_some_and(is_number);
    of_service
}

impl<'a> Who<'a> {
    pub(super) fn new(p: &Pass<'a>) -> Self {
        let ids: &'a Ids<'a> = p.ids;
        Who {
            ids,
            holders: p.holders(),
            logins: takers::logins(p),
            emails: Emails::new(ids),
            called_by: accounts_that_call(ids),
            accounts: HashMap::new(),
        }
    }

    /// Adds whom a grant lets `verb` ("call", "publish to") to `way`. Whether that is anyone.
    pub(super) fn add(&mut self, p: &Pass<'a>, h: &Held, verb: &str, way: &mut Way<'a>) -> bool {
        let Some(name) = h.member.as_deref() else {
            way.traces.insert(match h.on_request {
                true => format!(
                    "{} lets whom it names ask for a role by which he may",
                    h.owner
                ),
                false => format!("{} does not say whom it lets do what on what", h.owner),
            });
            return false;
        };
        if name.starts_with("deleted:") {
            return false;
        }
        if name.starts_with("principalSet://cloudresourcemanager.googleapis.com/") {
            way.traces.insert(format!(
                "{} lets {name} {verb} it, which may be any account there",
                h.owner
            ));
            return false;
        }
        let outside = || Identity::Principal(name.to_string());
        let is_default = h.assumed && !name.starts_with("serviceAccount:") && self.is_default(name);
        match iam_gcp::member(name) {
            Member::Anyone => return true,
            Member::Outside if pool_of(name).is_some() => {
                self.take(p, name, verb, way);
                way.senders.outside.insert(outside());
            }
            Member::Outside => {
                way.senders.outside.insert(outside());
            }
            Member::ServiceAccount(_) if pool_of(name).is_some() => {
                self.take(p, name, verb, way);
                way.senders.outside.insert(outside());
            }
            Member::ServiceAccount(email)
                if h.assumed && is_agent(email) && !self.holders.is_own(email) => {}
            Member::ServiceAccount(email) => {
                let runs = self.take(p, name, verb, way);
                let is_own = self.holders.is_own(email);
                if runs || (is_own && self.called_by.contains(email)) {
                    // What runs as it, or calls by it, is of the state.
                } else if is_own || is_agent(email) {
                    way.traces.insert(format!(
                        "{email} may {verb} it, and no part of the state is proved to run as it"
                    ));
                } else {
                    way.senders.outside.insert(outside());
                }
            }
            // An agent whose email the state does not give is one that it does not show.
            Member::Managed if h.assumed => {}
            Member::Unread if is_default => {
                if !self.take(p, name, verb, way) {
                    way.traces.insert(format!(
                        "{name} may {verb} it, and no part of the state is proved to run as it"
                    ));
                }
            }
            Member::Unread if h.assumed => {}
            Member::Managed | Member::Unread => {
                way.traces
                    .insert(format!("{} lets {name} {verb} it", h.owner));
            }
        }
        false
    }

    /// Whether it is what stands for the default account of a project whose number the state does not give.
    fn is_default(&self, label: &str) -> bool {
        let mut projects = iam_gcp::state_projects(self.ids).into_iter();
        projects.any(|p| iam_gcp::default_label(self.ids, p) == label)
    }

    /// Adds the parts that act as an account or an identity of a pool, or may, and says who else may. Whether some part
    /// surely does.
    fn take(&mut self, p: &Pass<'a>, name: &str, verb: &str, way: &mut Way<'a>) -> bool {
        let account = match self.accounts.get(name) {
            Some(known) => known.clone(),
            None => {
                let read = Rc::new(self.account(p, name));
                self.accounts.insert(name.to_string(), read.clone());
                read
            }
        };
        takers::add(&account.takers, &mut way.senders.parts, &mut way.assumed);
        if !account.others.is_empty() {
            let name = name.strip_prefix("serviceAccount:").unwrap_or(name);
            way.traces.insert(format!(
                "{name} may {verb} it, and somebody else may act as it by {}",
                account.others.join(", ")
            ));
        }
        account.takers.iter().any(|t| t.sure)
    }

    fn account(&self, p: &Pass<'a>, name: &str) -> Account<'a> {
        let takers = self.takers(p, name);
        let mut others: BTreeSet<String> = BTreeSet::new();
        if pool_of(name).is_some() {
            return Account {
                takers,
                others: Vec::new(),
            };
        }
        for h in self.holders.acting(name) {
            // A pod that is a sender by it.
            let is_sender = h.member.as_ref().is_some_and(|m| {
                let by = Identity::Credential(m.clone());
                pool_of(m).is_some() && takers.iter().any(|t| t.by == by)
            });
            let nobody = h.member.as_ref().is_some_and(|m| m.starts_with("deleted:"));
            if !is_sender && !nobody {
                others.insert(h.owner.to_string());
            }
        }
        if let Some(email) = name.strip_prefix("serviceAccount:") {
            let account = self.holders.account(email);
            let mut accounts = self.ids.of_type("google_service_account").iter();
            let account = account.and_then(|a| accounts.find(|r| r.address == *a));
            for k in self.ids.of_type(KEY) {
                let of = k.attrs.text("service_account_id");
                let is = |id: &str| {
                    let same = |r: &&&Resource| {
                        let names = ["name", "id", "unique_id"].map(|key| r.attrs.text(key));
                        let last = id.rsplit('/').next();
                        names.contains(&Some(id)) || r.attrs.text("unique_id") == last
                    };
                    // "either the full email address of the service account or its name".
                    let last = id.rsplit('/').next();
                    last == Some(email)
                        || last == email.split('@').next()
                        || account.as_ref().is_some_and(same)
                };
                if of.is_none_or(is) {
                    others.insert(k.address.to_string());
                }
            }
            let runs: BTreeSet<&Address> = takers
                .iter()
                .map(|t| t.part)
                .chain(self.holders.named_runs(name))
                .collect();
            let is_read =
                |r: &Resource| runs.contains(&r.address) || p.compute_gcp.folds(&r.address);
            others.extend(self.emails.holding(email, is_read));
        } else if self.is_default(name) {
            // The state does not give its email. A key of a default account may be one of it.
            for k in self.ids.of_type(KEY) {
                let of = k.attrs.text("service_account_id");
                if of.is_none_or(|id| id.ends_with(DEFAULT_ACCOUNT)) {
                    others.insert(k.address.to_string());
                }
            }
        }
        Account {
            takers,
            others: others.into_iter().collect(),
        }
    }

    /// What runs, or may run, as a member, and what has a login of it.
    pub(super) fn takers(&self, p: &Pass<'a>, member: &str) -> Vec<Taker<'a>> {
        let mut out = self.holders.runs(member);
        let mut account = None;
        if pool_of(member).is_some() {
            out.extend(takers::of_account(p, "", None, &[member.to_string()]));
        } else if let Some(email) = member.strip_prefix("serviceAccount:") {
            account = self.holders.account(email);
            // "Workload Identity Federation for GKE" has a pod act as an account by a grant on that.
            let pods = self.holders.pods(member);
            out.extend(takers::of_account(p, email, account, &pods));
        }
        let mine = self.logins.iter().filter(|(l, _)| match l {
            Login::User(a) => account == Some(a),
            Login::Member(m) => m == member,
            _ => false,
        });
        out.extend(mine.map(|(_, t)| t.clone()));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::is_agent;

    #[test]
    fn an_agent_has_the_number_of_a_project_and_not_its_name() {
        for email in [
            "service-123@serverless-robot-prod.iam.gserviceaccount.com",
            "123@cloudbuild.gserviceaccount.com",
            "shop@appspot.gserviceaccount.com",
        ] {
            assert!(is_agent(email), "{email}");
        }
        for email in [
            "service-api@shop.iam.gserviceaccount.com",
            "123@shop.iam.gserviceaccount.com",
        ] {
            assert!(!is_agent(email), "{email}");
        }
    }
}
