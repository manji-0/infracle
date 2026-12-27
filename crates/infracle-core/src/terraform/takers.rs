//! Who may act as a role, a user or a service account of the state, for the senders of its channels
//! (docs/compute-roles.md, Implemented (P51f)): the part, the set of its `runsAs` by which it does, and whether
//! the state proves that. The compute of P51 is found by its own readers, and a login by what each part is given.

use super::build::Pass;
use super::compute_gcp::{gke, Runs, DEFAULT_ACCOUNT};
use super::gcp_names::{self, Same};
use super::iam::{self, Effect, Principal};
use super::iam_gcp;
use super::messaging::Notes;
use super::secrets::{Held, Login};
use super::skeleton::Identity;
use super::state::{Address, Resource};
use std::collections::{BTreeMap, BTreeSet};

/// A part that may act as somebody.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Taker<'a> {
    pub part: &'a Address,
    /// The set of its `runsAs`.
    pub by: Identity,
    /// The state proves it. Each other is a sender too, and a model may leave it out with the set.
    pub sure: bool,
}

/// The senders of a channel that the state does not prove, each with the sets by which it may send.
pub(super) type Assumed<'a> = BTreeMap<&'a Address, BTreeSet<Identity>>;

/// Adds `takers` to the senders `parts`, and those that the state does not prove to `assumed`.
pub(super) fn add<'a>(
    takers: &[Taker<'a>],
    parts: &mut BTreeSet<&'a Address>,
    assumed: &mut Assumed<'a>,
) {
    for t in takers {
        let known = parts.contains(t.part) && !assumed.contains_key(t.part);
        parts.insert(t.part);
        if t.sure {
            assumed.remove(t.part);
        } else if !known {
            assumed.entry(t.part).or_default().insert(t.by.clone());
        }
    }
}

/// Records what `drift` lets a model leave out of the senders of `channel`, and says of each such sender why it
/// is one.
pub(super) fn settle(p: &mut Pass<'_>, channels: &[(&Address, &Assumed<'_>)], notes: &mut Notes) {
    let mut by_part: BTreeMap<&Address, (BTreeSet<&Address>, BTreeSet<String>)> = BTreeMap::new();
    for (channel, assumed) in channels {
        for (part, sets) in assumed.iter() {
            let (to, by) = by_part.entry(part).or_default();
            to.insert(channel);
            by.extend(sets.iter().map(|s| {
                match s {
                    Identity::Credential(label) => label.clone(),
                    other => other
                        .terraform()
                        .map_or_else(String::new, |a| a.to_string()),
                }
            }));
            p.may_leave_sender(channel, part, (*sets).clone());
        }
    }
    for (part, (to, by)) in by_part {
        let to: Vec<&str> = to.iter().map(|a| a.as_str()).collect();
        let by: Vec<String> = by.into_iter().collect();
        notes.beside(
            part,
            format!(
                "the state does not prove that it acts as {}; it is read as a sender of {} by that, and an \
                 override of the senders there narrows it, beside one of its runsAs",
                by.join(", "),
                to.join(", ")
            ),
        );
    }
}

/// The logins of each part that the state gives it, by what it is given itself, by the secrets injected into it
/// and by what the parts beside it are given.
pub(super) fn logins<'a>(p: &Pass<'a>) -> Vec<(Login, Taker<'a>)> {
    let unlocks = p.unlocks();
    let resources = p.ids.resources();
    let find = |a: &Address| resources.iter().find(|r| &r.address == a);
    let set_of = |l: &Login| match l {
        Login::User(a) => Some(Identity::Resource(a.clone())),
        Login::Member(m) => Some(Identity::Credential(m.clone())),
        // Neither puts a message anywhere.
        Login::Database(_) | Login::Signing(_) => None,
    };
    let mut out = Vec::new();
    for g in &unlocks.given {
        let Some(part) = find(&g.of).map(|r| &r.address) else {
            continue;
        };
        let around = unlocks.given.iter().filter(|o| g.beside.contains(&o.of));
        for (o, own) in std::iter::once((g, true)).chain(around.map(|o| (o, false))) {
            let mut add = |held: &Held, by: Option<&Identity>| {
                let proven = held.proven.iter().map(|l| (l, own));
                for (l, sure) in proven.chain(held.assumed.iter().map(|l| (l, false))) {
                    if let Some(set) = set_of(l) {
                        let by = by.cloned().unwrap_or(set);
                        out.push((l.clone(), Taker { part, by, sure }));
                    }
                }
            };
            add(&o.inside, None);
            // What it is given by its secrets is in the set of its environment.
            let environment = Identity::Credential(super::logins::environment_label(&o.of));
            for held in o.secrets.iter().filter_map(|(s, _)| unlocks.secrets.get(s)) {
                add(held, Some(&environment));
            }
        }
    }
    out
}

/// The parts that take `role`: the compute that runs as it, the hosts of tasks that do, and the clusters whose
/// pods may, by the issuer that its trust names.
pub(super) fn of_role<'a>(p: &Pass<'a>, role: &'a Resource) -> Vec<Taker<'a>> {
    let mut out = Vec::new();
    let own = Identity::Resource(role.address.clone());
    for c in &p.compute.list {
        let part = &c.of.address;
        if c.roles.iter().any(|r| r.address == role.address) {
            out.push(Taker {
                part,
                by: own.clone(),
                sure: c.proved.contains(&role.address),
            });
        }
        for issuer in c.issuers.iter().filter(|i| vouches(role, i)) {
            out.push(Taker {
                part,
                by: Identity::Credential(issuer.clone()),
                sure: c.issuers_proved,
            });
        }
    }
    for (host, (tasks, _)) in &p.compute.instances {
        if tasks.iter().any(|r| r.address == role.address) {
            out.push(Taker {
                part: host,
                by: own.clone(),
                sure: false,
            });
        }
    }
    out
}

/// Whether the trust of `role` lets in whom `issuer` vouches for.
fn vouches(role: &Resource, issuer: &str) -> bool {
    let trust = role.attrs.text("assume_role_policy").map(iam::statements);
    let Some(Ok(statements)) = trust else {
        return false;
    };
    let allows = |st: &&iam::Statement| st.effect == Effect::Allow;
    statements
        .iter()
        .filter(allows)
        .any(|st| match &st.principal {
            Principal::Object { federated, .. } => federated.iter().any(|f| f == issuer),
            _ => false,
        })
}

/// The compute of Google Cloud that runs, or may run, as the service account `email`. `pods`: the identities
/// of workload pools that may act as it.
pub(super) fn of_account<'a>(
    p: &Pass<'a>,
    email: &str,
    account: Option<&Address>,
    pods: &[String],
) -> Vec<Taker<'a>> {
    let ids = p.ids;
    let label = format!("serviceAccount:{email}");
    let set = account.map_or(Identity::Credential(label), |a| {
        Identity::Resource(a.clone())
    });
    let number = email.strip_suffix(DEFAULT_ACCOUNT);
    let mut out: Vec<Taker<'a>> = Vec::new();
    for c in &p.compute_gcp.list {
        for x in &c.runs {
            let proved = c.proved.contains(x);
            let in_project = |of: &Resource, project: &str| {
                let written = gcp_names::projects_written(of);
                let one = (!written.is_empty()).then_some(());
                one.map_or(Same::Maybe, |()| {
                    let any = written.iter().map(|w| same_project(ids, w, project));
                    any.max().unwrap_or(Same::Maybe)
                })
            };
            let same = match x {
                Runs::Nobody => Same::No,
                Runs::As(e) if *e == email => Same::Yes,
                Runs::As(_) => Same::No,
                Runs::Default(of) => number.map_or(Same::No, |n| in_project(of, n)),
                Runs::Unknown { of, .. } => {
                    let project = number.or_else(|| {
                        let domain = email.rsplit('@').next()?;
                        domain.strip_suffix(".iam.gserviceaccount.com")
                    });
                    project
                        .map_or(Same::Maybe, |n| in_project(of, n))
                        .min(Same::Maybe)
                }
                Runs::Pool(pool) => {
                    for pod in pods {
                        if pool.is_none() || gke::pool_of(pod) == *pool {
                            out.push(Taker {
                                part: &c.of.address,
                                by: Identity::Credential(pod.clone()),
                                sure: proved,
                            });
                        }
                    }
                    Same::No
                }
            };
            if same == Same::No {
                continue;
            }
            out.push(Taker {
                part: &c.of.address,
                by: set.clone(),
                sure: proved && same == Same::Yes,
            });
            // Where the state does not give the number of the project, its default account has a set by what
            // it is.
            if number.is_none() {
                continue;
            }
            if let Runs::Default(of) | Runs::Unknown { of, .. } = x {
                for project in gcp_names::projects_written(of) {
                    out.push(Taker {
                        part: &c.of.address,
                        by: Identity::Credential(iam_gcp::default_label(ids, project)),
                        sure: proved && same == Same::Yes,
                    });
                }
            }
        }
    }
    out
}

fn same_project<'t>(ids: &super::build::Ids<'t>, a: &'t str, b: &'t str) -> Same {
    gcp_names::same_project(ids, Some(a), &[b])
}
