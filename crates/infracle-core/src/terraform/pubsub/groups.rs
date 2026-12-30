//! The serverless network endpoint groups, by which a load balancer calls a service or a function (docs/callers.md,
//! Specification of P54d, Load balancers in front of a service). The service asks IAM behind one as well.

use super::super::build::Ids;
use super::super::gcp_names::{Same, Thing};
use super::super::state::{Address, Resource};
use super::callees::{self, Callee, Ingress};
use super::first;
use super::named::{Short, GROUP};

/// What a group of the state sends to.
pub(in super::super) struct Group<'a> {
    pub of: &'a Resource,
    /// Those that fulfil the backend service, by their place among the callees: the one that it is of, or, where it
    /// names none, each that it may be of.
    pub members: Vec<usize>,
    /// Whether it names none: the URL of a request does (`url_mask`), or the state does not give the name. None of the
    /// members then stands in for another.
    pub unnamed: bool,
    /// Each that it may be of, where the state does not settle that.
    pub maybe: Vec<usize>,
}

/// The groups of the state that are of some service or function of it, or may be.
pub(in super::super) fn of_state<'a>(ids: &'a Ids<'a>, all: &[Callee<'a>]) -> Vec<Group<'a>> {
    let groups = ids.of_type(GROUP).iter();
    groups.filter_map(|g| read(ids, all, g)).collect()
}

fn read<'a>(ids: &'a Ids<'a>, all: &[Callee<'a>], g: &'a Resource) -> Option<Group<'a>> {
    let a = &g.attrs;
    if a.text("network_endpoint_type")
        .is_some_and(|t| t != "SERVERLESS")
    {
        return None;
    }
    // One of another platform, as API Gateway, by the name of what it is on.
    if let Some(of) = first(a, "serverless_deployment") {
        let is = |c: &Callee<'a>| {
            let of = |thing| Short {
                thing,
                name: of.text("resource"),
                region: a.text("region"),
                project: a.text("project"),
            };
            let same = [Thing::Service, Thing::Function].map(|t| of(t).is(ids, c));
            same.into_iter().max().unwrap_or(Same::No)
        };
        let maybe: Vec<usize> = (0..all.len())
            .filter(|i| is(&all[*i]) != Same::No)
            .collect();
        return (!maybe.is_empty()).then_some(Group {
            of: g,
            members: Vec::new(),
            unnamed: false,
            maybe,
        });
    }
    let blocks = [
        (Thing::Service, "cloud_run", "service"),
        (Thing::Function, "cloud_function", "function"),
    ];
    let (thing, block, key) = blocks
        .into_iter()
        .find_map(|(thing, block, key)| Some((thing, first(a, block)?, key)))?;
    let short = Short {
        thing,
        name: block.text(key),
        region: a.text("region"),
        project: a.text("project"),
    };
    let found = callees::which(all, |c| short.is(ids, c));
    let sure = |i: &usize| short.is(ids, &all[*i]) == Same::Yes;
    let name = block.text(key);
    let (members, maybe) = match (name, &found[..]) {
        (_, []) => return None,
        (Some(_), [one]) if sure(one) => (vec![*one], Vec::new()),
        (Some(_), [one]) => (vec![*one], found),
        // Two of one name: the last.
        (Some(_), [.., last]) if sure(last) => (vec![*last], Vec::new()),
        (Some(_), _) => (Vec::new(), found),
        (None, _) => (found.clone(), found),
    };
    Some(Group {
        of: g,
        members,
        unnamed: name.is_none(),
        maybe,
    })
}

/// Whether a reference, the `group` of a backend, is the group.
pub(in super::super) fn is_group(ids: &Ids<'_>, reference: &str, g: &Resource) -> bool {
    ids.by_id(reference).is_some_and(|r| r.address == g.address)
}

/// The groups of a backend service, and whether it has no backend beside them.
pub(in super::super) fn behind<'g, 'a>(
    ids: &Ids<'a>,
    backend: &Resource,
    groups: &'g [Group<'a>],
) -> (Vec<&'g Group<'a>>, bool) {
    let mut found = Vec::new();
    let mut alone = !backend.attrs.is_partial("backend");
    for b in backend.attrs.blocks("backend") {
        let named = b.text("group");
        let group = named.and_then(|n| groups.iter().find(|g| is_group(ids, n, g.of)));
        match group {
            Some(g) => found.push(g),
            None => alone = false,
        }
    }
    (found, alone)
}

/// Whether Identity-Aware Proxy asks who calls by the backend service.
pub(in super::super) fn has_iap(backend: &Resource) -> bool {
    first(&backend.attrs, "iap").is_some_and(|iap| iap.flag("enabled") == Some(true))
}

/// Whether the ingress lets in what comes by a load balancer of the scheme. One that the state does not give may be
/// any.
pub(in super::super) fn lets_in(ingress: Ingress, scheme: Option<&str>) -> bool {
    ingress != Ingress::Internal || scheme.is_none_or(|s| s.starts_with("INTERNAL"))
}

/// Why a load balancer lets nobody in by the backend service whom nothing else lets in. `None`: it does. `open`: whether
/// anyone may call the callee, but for its ingress.
pub(in super::super) fn shuts<'a>(
    ids: &Ids<'a>,
    backend: &Resource,
    groups: &[Group<'a>],
    all: &[Callee<'a>],
    scheme: Option<&str>,
    open: impl Fn(&Address) -> bool,
) -> Option<&'static str> {
    let (mine, alone) = behind(ids, backend, groups);
    if mine.is_empty() || !alone {
        return None;
    }
    if has_iap(backend) {
        return Some("Identity-Aware Proxy asks who calls");
    }
    let members = mine.iter().flat_map(|g| &g.members);
    let members: Vec<&Callee<'a>> = members.map(|i| &all[*i]).collect();
    if members.is_empty() {
        return Some("the state does not say which service is behind it");
    }
    let mut opened = members.iter().filter(|c| open(&c.calls.address)).peekable();
    if opened.peek().is_none() {
        return Some("IAM asks who calls behind a load balancer as well, and no service there is open to anyone");
    }
    let mut let_in = opened.map(|c| lets_in(callees::ingress(c.of), scheme));
    (!let_in.any(|x| x)).then_some("the ingress of the service lets no such load balancer in")
}
