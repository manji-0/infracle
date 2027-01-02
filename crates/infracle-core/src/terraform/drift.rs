//! Where a model and a state disagree (docs/terraform.md, Drift check).
//!
//! The state is read by [`build`], the same pass `import` uses. For each declaration of the
//! model that writes a `terraform` address, the declaration the state generates for that
//! address is the expected one. Only what the generator makes from a state is compared: `in`,
//! `partOf`, `attaches`, `between`, the routes it proves and the zones and
//! attachments of the parts of a role; the roles of resources a component fulfils, and the
//! ones a load balancer requires, which must be among its targets; for a Cloudflare role,
//! `needs`, its members and whether it requires the edge of its zone.
//! Numbers, other `requires` and hand-written roles are the model's own.
//!
//! A model with a `resistsCompromise`, or a `cannot` with footholds, is compared on its security too (docs/compromise.md, S2a,
//! Drift check): the firewalls, `guardedBy`, and a load balancer's `forwardsTo` and
//! `keepsSource`; and, for a queue or a topic, who may send and who reads it (docs/compromise.md,
//! S3b). Any other model is compared as before S2a: a firewall's address is checked to be in the
//! state, and nothing else of it.

use super::build::{build, BuildError};
use super::channels::account_label;
use super::cloudflare::normal;
use super::gcp_names;
use super::gcp_security::implied_deny_label;
use super::given;
use super::secrets::login_label;
use super::skeleton::{
    entry_label, one_of, Decl, Deed, Field, Grantee, Hold, Identity, KeyNeed, Kind, Origin, Preset,
    Proof, RouteKey, Skeleton, Target, Ty, UnreadZone,
};
use super::state::{Address, State};
use crate::diag::Code;
use crate::ids::{
    AccountId, ComponentId, DomainId, FirewallId, GuardrailId, LinkId, NetworkId, PermissionSetId,
    PolicyId, RoleId,
};
use crate::model::{
    Condition as ModelCondition, Grantee as ModelGrantee, Hop, Model, RouteKey as ModelRouteKey,
    Sender, Senders, Source, Target as Required,
};
use crate::num::{fixed, Ratio};
use infracle_syntax::Span;
use std::collections::{BTreeMap, BTreeSet};

/// The resource type of a Google Cloud VPC firewall rule.
const GCP_FIREWALL: &str = "google_compute_firewall";

/// One difference between a model and a state. `span` is the declaration of the model, or
/// none for a resource the model does not declare.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub code: Code,
    pub span: Option<Span>,
    pub message: String,
}

/// The hops of one route table entry. For the model, the hops it writes. For the state, the
/// hops the state proves, and the ones the model may add.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Hops {
    proven: BTreeSet<Address>,
    may_add: BTreeSet<Address>,
    /// For the model, the hops written `uncertain(...)`.
    marked: BTreeSet<Address>,
    /// For the model, some hop has the mark. For the state, it does not show the route.
    unread: bool,
    /// The entry is `drop` (docs/tgw-route-tables.md).
    drop: bool,
}

/// A place of the model that a part is in, or may be in.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Spot {
    Zone {
        label: String,
        regions: BTreeSet<String>,
    },
    /// Any zone of this region.
    Region(String),
}

/// Where a declaration sits: one of its own, or a member of a role that no resource backs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Seat {
    places: BTreeSet<String>,
    /// For the model: the one zone it is in, or what its `oneOf` names.
    spots: Vec<Spot>,
    /// For the model: the user wrote the zone. An import marks what it writes, and an `override` is the user's.
    is_users: bool,
    /// For the state: what it says of the zone, where it does not hold it.
    unread: Option<UnreadZone>,
    /// For the state: the networks it attaches to.
    attaches: BTreeSet<Address>,
}

impl Seat {
    /// Whether the model writes zones that agree with what this one, of the state, says of the zone that it does not hold.
    fn is_settled_by(&self, model: &Seat) -> bool {
        let Some(unread) = &self.unread else {
            return false;
        };
        // The name of a zone begins with its region's. One of another label is a second zone, which the loss of the real
        // one does not reach.
        let named = |r: &String| unread.region.as_ref().is_none_or(|own| own == r);
        let agrees = |spot: &Spot| match spot {
            Spot::Zone { label, regions } => {
                let in_region = regions
                    .iter()
                    .any(|r| named(r) && label.starts_with(r.as_str()));
                let among = !unread.is_one_of_them || unread.networks.contains_key(label);
                in_region && among && unread.apart_from.as_ref() != Some(label)
            }
            Spot::Region(region) => named(region) && !unread.is_one_of_them,
        };
        // An import wrote a zone that it did not know, before it wrote `oneOf`.
        model.is_users && !model.spots.is_empty() && model.spots.iter().all(agrees)
    }

    /// The networks of this one, of the state, in the zones that `model` writes: those of the other zones are not its own.
    fn attaches_as(&self, model: &Seat) -> BTreeSet<Address> {
        let Some(unread) = self.unread.as_ref().filter(|_| self.is_settled_by(model)) else {
            return self.attaches.clone();
        };
        let is_there = |zone: &String| {
            model.spots.iter().any(|spot| match spot {
                Spot::Zone { label, .. } => label == zone,
                Spot::Region(_) => true,
            })
        };
        let elsewhere = unread.networks.iter().filter(|(zone, _)| !is_there(zone));
        let elsewhere: BTreeSet<&Address> = elsewhere.flat_map(|(_, on)| on).collect();
        let own = self.attaches.iter().filter(|a| !elsewhere.contains(a));
        own.cloned().collect()
    }

    fn agrees(&self, model: &Seat) -> bool {
        self.places == model.places || self.is_settled_by(model)
    }
}

/// Which of `theirs` each of `ours` goes with, one for one, so that `fits` holds of every pair. `None` when there is no
/// such pairing.
fn pairing(ours: usize, theirs: usize, fits: impl Fn(usize, usize) -> bool) -> Option<Vec<usize>> {
    fn place(
        one: usize,
        fits: &dyn Fn(usize, usize) -> bool,
        taken: &mut [Option<usize>],
        tried: &mut [bool],
    ) -> bool {
        for to in 0..taken.len() {
            if tried[to] || !fits(one, to) {
                continue;
            }
            tried[to] = true;
            if taken[to].is_none_or(|other| place(other, fits, taken, tried)) {
                taken[to] = Some(one);
                return true;
            }
        }
        false
    }
    let mut taken = vec![None; theirs];
    if ours != theirs
        || !(0..ours).all(|one| place(one, &fits, &mut taken, &mut vec![false; theirs]))
    {
        return None;
    }
    let mut out = vec![0; ours];
    for (to, one) in taken.into_iter().enumerate() {
        if let Some(one) = one {
            out[one] = to;
        }
    }
    Some(out)
}

/// The networks of the members of one role, or of one shard, in the zones that the model settles. `None` when the members
/// of the model do not agree with those of the state, one for one.
fn settled_attaches(state: &[Seat], model: &[Seat]) -> Option<BTreeSet<Address>> {
    let pairs = pairing(state.len(), model.len(), |s, m| state[s].agrees(&model[m]))?;
    // What the state says of them together has to hold in some of the places that they may be in.
    let spots = || model.iter().flat_map(|m| &m.spots);
    let in_any = spots().any(|s| matches!(s, Spot::Region(_)));
    let zones: BTreeSet<&String> = spots()
        .filter_map(|s| match s {
            Spot::Zone { label, .. } => Some(label),
            Spot::Region(_) => None,
        })
        .collect();
    let agrees = |u: &UnreadZone| {
        let holds_one = u.one_is_in.as_ref().is_none_or(|z| zones.contains(z));
        holds_one && !(u.is_apart && zones.len() < 2)
    };
    if !in_any && !state.iter().filter_map(|s| s.unread.as_ref()).all(agrees) {
        return None;
    }
    let attaches = state.iter().zip(&pairs);
    Some(
        attaches
            .flat_map(|(s, m)| s.attaches_as(&model[*m]))
            .collect(),
    )
}

/// What is compared of a declaration, whether it is read from the model or from the state.
/// A reference to a declaration with no address is not part of it: the Internet of the
/// generated file has none, and a hand-written network cannot be told from the resource.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct View {
    /// The regions, zones and locations of `in`, by label.
    places: BTreeSet<String>,
    /// For a component, the same with what a zone that the state does not hold is compared by.
    seat: Seat,
    part_of: Option<Address>,
    attaches: BTreeSet<Address>,
    /// Whether it attaches to the Internet. `None` when that is not compared: the Internet has
    /// no address, and only a Google Cloud declaration's attachment to it is read from the
    /// state (an instance's external IP, a load balancer's scheme).
    internet: Option<bool>,
    /// It may be on the Internet: `uncertain(Internet)`.
    may_be_on_internet: bool,
    /// Those of `attaches` that are written `uncertain(X)`.
    may_be_on: BTreeSet<Address>,
    /// For the model: it attaches to some network, one written by hand among them.
    placed: bool,
    /// The two ends of a link.
    between: BTreeSet<Address>,
    /// Where a Transit Gateway attachment lands, by address: a zone copy of a route table by
    /// the table's (the gateway's, for the default table), a subnet by its own.
    enters_at: BTreeSet<Address>,
    /// The entries of the route table, by destination. The route to every destination is always
    /// compared; the others are the ones the state has an entry for.
    routes: BTreeMap<RouteKey, Hops>,
    /// For a role: the zones of the members no resource backs. `None` for a role that has none.
    member_zones: Option<BTreeSet<String>>,
    /// Its members, or those of its shards, are `apart`, as the import writes it. One that the user writes is their word.
    is_apart: bool,
    /// For a role: where each of those members sits. One list, or one for each shard.
    member_seats: Vec<Vec<Seat>>,
    /// For a shards role, each member's weight: for the state, the slots of each shard of a
    /// cluster-mode cache, when it gives every shard's; for the model, each member's share
    /// (docs/shares.md, P40). `None` for any other role.
    shares: Option<Vec<Ratio>>,
    /// For a role: the networks the members no resource backs attach to, and whether one
    /// attaches to the Internet (`None` when that is not compared). `None` for a role that has
    /// no such member.
    member_attaches: Option<(BTreeSet<Address>, Option<bool>)>,
    /// For a role: one of those members may be on the Internet, `uncertain(Internet)`.
    member_may_be_on_internet: bool,
    /// For a role of the model: how the marks of the `attaches` of those members are compared.
    member_marks: Marks,
    /// For a role whose members are resources (a backend service): the zones of each member,
    /// by address. `None` when the state does not say which resources fulfil the role.
    members: Option<BTreeMap<Address, BTreeSet<String>>>,
    /// For a Cloudflare role: `needs`, and the members by address. `None` for any other.
    needs: Option<u32>,
    origins: Option<BTreeSet<Origin>>,
    /// For the model: a member of a Cloudflare role that the state no longer has was left out.
    /// The state then makes an origin outside it from the same address, which is not compared:
    /// the missing declaration is the one finding of that cause.
    lost_member: bool,
    /// For a Cloudflare role: the zones whose edge it requires. For the state, the edge it was
    /// generated with; for the model, the zones of the members of the roles it requires (not
    /// softly). `None` for any other role.
    edges: Option<BTreeSet<Address>>,
    /// For a firewall: `allowsAll`, and the sources of `allows` by [key](identity_key). `None`
    /// when not compared.
    allows: Option<(bool, BTreeSet<String>)>,
    /// The firewalls of `guardedBy`, by key. `None` when not compared.
    guarded: Option<BTreeSet<String>>,
    /// For a role: the firewalls of the `guardedBy` of the members no resource backs. `None`
    /// when not compared.
    member_guarded: Option<BTreeSet<String>>,
    /// For a load balancer: the roles of `forwardsTo` by key, `keepsSource` and `passthrough`.
    /// `None` when not compared.
    relay: Option<(BTreeSet<String>, bool, bool)>,
    /// For a queue or a topic: who may send and who reads it. `None` when not compared.
    channel: Option<ChannelView>,
    /// For a component: the roles it fulfils whose members are the resources that name them
    /// ([`fulfilled_by_resources`]), such as target groups. A hand-written role is the model's
    /// own. `None` for any other declaration.
    roles: Option<BTreeSet<Address>>,
    /// For the model: the roles of resources a component requires. For the state: those it
    /// generates `requires` on, the targets of a load balancer, among which the model may keep
    /// only those a service needs (docs/terraform.md, P21). `None` for a declaration the state
    /// gives none.
    requires: Option<BTreeSet<Address>>,
    /// For a permission set of a model with a `cannot`: its statements and `trusts` by key
    /// (docs/iam-import.md, drift). `None` when not compared.
    permissions: Option<SetView>,
    /// For the model: it writes `marked: true`, so its marks are compared, and the fields that an
    /// `override X { ... }` writes, which say what the user claims of them.
    marked: bool,
    claimed: BTreeSet<String>,
    /// For a component of a model with a `cannot`: the sets it runs as, by key. `None` when not
    /// compared.
    runs_as: Option<BTreeSet<String>>,
    /// For the state: those of `runs_as` it does not prove, which a model may leave out.
    may_run_as: BTreeSet<String>,
    /// For the state: those it writes with a mark.
    marked_runs_as: BTreeSet<String>,
    /// For a guardrail of a model with a `cannot` (docs/guardrail-import.md, Decision 15).
    /// `None` when not compared.
    guard: Option<GuardView>,
    /// For a component with a resource policy, of a model with a `cannot`: `shareable`, and the
    /// account the state names. An `override const` drops both silently otherwise
    /// (docs/data-policies.md, Decision 5). For the state, `None` when it does not write
    /// `shareable`.
    shared: Option<(bool, Option<String>)>,
    /// For a KMS key, of a model with a `cannot`: whom its `admits` lets in, or that it is left
    /// out (docs/data-policies.md, Decision 6). `None` when not compared: a component of another
    /// kind has no such policy, so what a model writes there is its own.
    admits: Option<Option<BTreeSet<Grant>>>,
    /// For a component of AWS, of a model with a `cannot`: the keys of its `encryptedWith`, and
    /// whether each is `caller(K)` (Decision 7). `None` when not compared.
    keys: Option<BTreeMap<String, KeyNeed>>,
    /// For a component of a model with a `cannot`: the sets its reader holds, and whether the state
    /// proves each (Decision 9). `None` when not compared.
    unlocks: Option<BTreeMap<String, bool>>,
    /// For a component of a model with a `cannot`: the components that hold its code, by key (docs/compute-roles.md,
    /// Decision 7). For the state, whether it proves each, and for the model, whether each is a resource. `None`
    /// when not compared.
    code: Option<BTreeMap<String, bool>>,
    /// It is compute, whose code the state names.
    runs: bool,
    /// For the state: the sets whose place it knows about, so that one of them the model writes and
    /// the state does not is a difference. Any other is the model's own.
    logins: BTreeSet<String>,
    /// For the model: those of `runs_as`, of `unlocks` and of `code` that are written `uncertain(X)`.
    uncertain: BTreeSet<(&'static str, String)>,
}

/// What is compared of a guardrail: its statements as a set's, the sets and accounts it binds,
/// the accounts it applies over, and those that administer it, by key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct GuardView {
    deny: BTreeSet<Grant>,
    /// `None`: no ceiling.
    allow: Option<BTreeSet<Grant>>,
    bounds: BTreeSet<String>,
    over: BTreeSet<String>,
    managed_from: BTreeSet<String>,
    /// Where the denials lie that no state shows, which an account may say are not there.
    unseen_in: BTreeSet<String>,
}

/// How a guardrail is named in a comparison: its address and its label, since the guardrails of
/// one attachment, or a boundary and its role, share an address (Decision 15).
fn guard_key(terraform: Option<&str>, label: &str) -> String {
    match terraform {
        Some(t) => format!("{t} ({label})"),
        None => label.to_string(),
    }
}

/// One statement for one target: the deed, the target's [key](identity_key) (a pattern in
/// quotes), the conditions as written with keys (`.from(aws_vpc.main)`), and whether it is marked
/// `.uncertain()`.
type Grant = (String, String, String, bool);

/// How the statements and the names of a field are compared (docs/permission-questions.md, Decision 2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Marks {
    /// The declaration has no `marked: true`: a file from before the marks, or a hand-written one. The state is
    /// read as it was then ([`State`]'s `unmarked`), and a mark of the model is left out.
    #[default]
    None,
    /// Every mark is the state's.
    Written,
    /// An `override X { ... }` writes the field: what the state only assumes may be there, marked or not, or be
    /// left out.
    Claimed,
}

impl Marks {
    /// Whether the statements of `found` are those of the state.
    fn same(self, found: &BTreeSet<Grant>, state: &BTreeSet<Grant>, deny: bool) -> bool {
        match self {
            Marks::Written => found == state,
            Marks::None => {
                let mut widest = found.clone();
                widest.retain(|g| !(deny && g.3));
                let widest: BTreeSet<Grant> =
                    widest.into_iter().map(|g| (g.0, g.1, g.2, false)).collect();
                &widest == state
            }
            Marks::Claimed => {
                let covers = |by: &Grant, g: &Grant| {
                    (by.0 == g.0 || by.0 == Deed::Any.word())
                        && (by.1 == g.1 || by.1 == "\"*\"")
                        && (by.2.is_empty() || by.2 == g.2)
                };
                let there = |g: &Grant| found.iter().any(|f| !(deny && f.3) && covers(f, g));
                state.iter().filter(|g| !g.3).all(there)
                    && found.iter().all(|f| state.iter().any(|g| covers(g, f)))
            }
        }
    }

    /// The same for names, each with whether it is marked.
    fn same_names(self, found: &BTreeMap<String, bool>, state: &BTreeMap<String, bool>) -> bool {
        match self {
            Marks::Written => found == state,
            Marks::None => found.keys().eq(state.keys()),
            Marks::Claimed => {
                state.iter().all(|(k, open)| *open || found.contains_key(k))
                    && found.keys().all(|k| state.contains_key(k))
            }
        }
    }
}

/// What is compared of a permission set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SetView {
    allow: BTreeSet<Grant>,
    deny: BTreeSet<Grant>,
    /// `None`: left out. The sets and the accounts it names.
    trusts: Option<BTreeMap<String, bool>>,
    /// The account it lives in, by label (docs/grant-scope.md, Scope).
    account: Option<String>,
    /// The `Policy` declarations attached to it, by key.
    policies: BTreeSet<String>,
}

/// Who may put a message in a channel and who reads it, by [key](identity_key): a component by
/// its address, an account by its label.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ChannelView {
    send_all: bool,
    /// Somebody may send whom `senders` does not name (`sendersUnread`).
    unread: bool,
    senders: BTreeSet<String>,
    /// The members of the roles it delivers to, by address.
    delivers: BTreeSet<String>,
}

impl ChannelView {
    /// How this channel, the model's, differs from `state` in who may send. `said`: an `override` says who does. Where the
    /// state does not show who else may, that is the user's word: whom it adds, and that there is nobody else, is no
    /// difference. Whom the state shows has to be there all the same.
    fn differences_of_senders(&self, state: &ChannelView, said: bool) -> Vec<String> {
        let settled = said && state.unread && !self.unread;
        let mut out = Vec::new();
        if self.send_all != state.send_all && !(settled && self.send_all) {
            out.push(format!(
                "sendersAll: model {}, state {}",
                self.send_all, state.send_all
            ));
        } else if !state.send_all && !self.send_all {
            let same = match settled {
                true => state.senders.is_subset(&self.senders),
                false => state.senders == self.senders,
            };
            if !same {
                out.push(format!(
                    "senders: model {}, state {}",
                    list(&self.senders),
                    list(&state.senders)
                ));
            }
        }
        if self.unread != state.unread && !settled {
            out.push(format!(
                "sendersUnread: model {}, state {}",
                self.unread, state.unread
            ));
        }
        out
    }

    /// Takes out the senders that the state does not prove and that `found` does not have, where the model gives
    /// them none of the sets by which they may send (docs/compute-roles.md, Implemented (P51f)).
    fn leave_out<'m>(
        &mut self,
        found: &ChannelView,
        skeleton: &Skeleton,
        channel: &Address,
        runs_as: impl Fn(&Address) -> Option<&'m BTreeSet<String>>,
    ) {
        for ((of, part), by) in &skeleton.assumed.senders {
            if of != channel || found.senders.contains(part.as_str()) {
                continue;
            }
            let mut by = by.iter().map(identity_key);
            if runs_as(part).is_none_or(|sets| !by.any(|k| sets.contains(&k))) {
                self.senders.remove(part.as_str());
            }
        }
    }
}

impl View {
    /// Takes out the networks and the firewalls of the component at `address` that the state does not prove and that
    /// `found`, the model, does not have (docs/compute-roles.md, Implemented (P51f)). It has to be in some network and
    /// behind some firewall: without `attaches` or `guardedBy` it would be out of reach, or no source of a firewall.
    fn narrow(&mut self, found: &View, skeleton: &Skeleton, address: &Address) {
        self.settle_zones(found);
        if let Some(may_go) = skeleton.assumed.networks.get(address) {
            if found.placed {
                let kept = |a: &Address| !may_go.contains(a) || found.attaches.contains(a);
                self.attaches.retain(kept);
            }
            // The members of a role that are no resource, as those of a database with a standby.
            if let (Some((own, _)), Some((theirs, on_internet))) =
                (&mut self.member_attaches, &found.member_attaches)
            {
                if !theirs.is_empty() || *on_internet == Some(true) {
                    own.retain(|a| !may_go.contains(a) || theirs.contains(a));
                }
            }
        }
        let (Some(own), Some(theirs)) = (&mut self.guarded, &found.guarded) else {
            return;
        };
        let Some(may_go) = skeleton.assumed.guards.get(address) else {
            return;
        };
        if theirs.is_empty() {
            return;
        }
        // Rules that the state does not hold may be any.
        if may_go.iter().any(|g| matches!(g, Identity::Stand(_))) {
            own.extend(theirs.iter().cloned());
        }
        let may_go: BTreeSet<String> = may_go.iter().map(identity_key).collect();
        own.retain(|k| !may_go.contains(k) || theirs.contains(k));
    }

    /// Reads this view of the state as if it held the zones that `found` writes where it holds none, those that agree
    /// with what it says of them (docs/terraform.md, A zone that the state does not hold).
    fn settle_zones(&mut self, found: &View) {
        if self.seat.is_settled_by(&found.seat) {
            self.places = found.places.clone();
        }
        let (ours, theirs) = (&self.member_seats, &found.member_seats);
        if ours.iter().flatten().all(|s| s.unread.is_none()) {
            return;
        }
        let agree = |s: usize, m: usize| settled_attaches(&ours[s], &theirs[m]).is_some();
        let Some(pairs) = pairing(ours.len(), theirs.len(), agree) else {
            return;
        };
        let settled: BTreeSet<Address> = ours
            .iter()
            .zip(pairs)
            .filter_map(|(s, m)| settled_attaches(s, &theirs[m]))
            .flatten()
            .collect();
        self.member_zones = found.member_zones.clone();
        if let Some((attaches, _)) = &mut self.member_attaches {
            *attaches = settled;
        }
    }

    /// The references to `apart` are not compared. For the model, `apart` is the addresses the
    /// state does not have: the missing declaration is the one finding of their cause. For the
    /// state, it is the resources no declaration writes: the `DriftUnmodeled` warning is.
    fn without(mut self, apart: &BTreeSet<Address>) -> View {
        if self.part_of.as_ref().is_some_and(|a| apart.contains(a)) {
            self.part_of = None;
        }
        self.attaches.retain(|a| !apart.contains(a));
        self.between.retain(|a| !apart.contains(a));
        self.enters_at.retain(|a| !apart.contains(a));
        if let Some(members) = &mut self.members {
            members.retain(|a, _| !apart.contains(a));
        }
        for roles in [&mut self.roles, &mut self.requires].into_iter().flatten() {
            roles.retain(|a| !apart.contains(a));
        }
        if let Some((attaches, _)) = &mut self.member_attaches {
            attaches.retain(|a| !apart.contains(a));
        }
        for seat in self.member_seats.iter_mut().flatten() {
            let zones = seat.unread.iter_mut().flat_map(|u| u.networks.values_mut());
            for networks in zones.chain([&mut seat.attaches]) {
                networks.retain(|a| !apart.contains(a));
            }
        }
        if let Some(origins) = &mut self.origins {
            let before = origins.len();
            origins.retain(|o| !matches!(o, Origin::Resource(a) if apart.contains(a)));
            self.lost_member |= origins.len() != before;
        }
        if let Some(edges) = &mut self.edges {
            edges.retain(|a| !apart.contains(a));
        }
        let keep = |keys: &mut BTreeSet<String>| keys.retain(|k| !apart.contains(&Address::new(k)));
        if let Some((_, sources)) = &mut self.allows {
            keep(sources);
        }
        for keys in [&mut self.guarded, &mut self.member_guarded]
            .into_iter()
            .flatten()
        {
            keep(keys);
        }
        if let Some((roles, _, _)) = &mut self.relay {
            keep(roles);
        }
        if let Some(channel) = &mut self.channel {
            keep(&mut channel.senders);
            keep(&mut channel.delivers);
        }
        if let Some(sets) = &mut self.runs_as {
            keep(sets);
        }
        if let Some(sets) = &mut self.unlocks {
            sets.retain(|k, _| !apart.contains(&Address::new(k)));
        }
        if let Some(sources) = &mut self.code {
            sources.retain(|k, _| !apart.contains(&Address::new(k)));
        }
        if let Some(set) = &mut self.permissions {
            let named = |g: &Grant| !apart.contains(&Address::new(&g.1));
            set.allow.retain(named);
            set.deny.retain(named);
            if let Some(trusts) = &mut set.trusts {
                trusts.retain(|k, _| !apart.contains(&Address::new(k)));
            }
        }
        self.routes.retain(|key, _| match key {
            RouteKey::Network(a) => !apart.contains(a),
            RouteKey::Cidr { far, .. } | RouteKey::Propagated { far } => !apart.contains(far),
            RouteKey::Default | RouteKey::Internet | RouteKey::Foreign(_) => true,
        });
        for hops in self.routes.values_mut() {
            hops.proven.retain(|a| !apart.contains(a));
            hops.may_add.retain(|a| !apart.contains(a));
            hops.marked.retain(|a| !apart.contains(a));
        }
        self
    }

    /// The routes in which `self`, read from the model, differs from `state`: a route the state
    /// proves is missing, or one the state does not allow is there. A key only the model has is
    /// compared too, so a route removed from the state is a difference. Hops with no address
    /// are the model's own and never compared; a route that the state does not show may be left out; behind a side the table takes propagated routes
    /// from, that side's connections are allowed.
    fn route_differences(&self, state: &View) -> Vec<RouteKey> {
        let mut compared: BTreeSet<&RouteKey> = state
            .routes
            .keys()
            .chain(self.routes.keys())
            .filter(|k| !matches!(k, RouteKey::Propagated { .. }))
            .collect();
        compared.insert(&RouteKey::Default);
        // The state writes `Internet: drop` or nothing. Another entry of the model is its own, and so is a `drop` beside
        // a default route that the state does not show.
        let drops = self.routes.get(&RouteKey::Internet).is_some_and(|h| h.drop);
        let is_open = state
            .routes
            .get(&RouteKey::Default)
            .is_some_and(|h| h.unread);
        if !state.routes.contains_key(&RouteKey::Internet) && (!drops || is_open) {
            compared.remove(&RouteKey::Internet);
        }
        let none = Hops::default();
        compared
            .into_iter()
            .filter(|key| {
                let model = self.routes.get(*key).unwrap_or(&none);
                let propagated = match key {
                    RouteKey::Cidr { far, .. } => {
                        state.routes.get(&RouteKey::Propagated { far: far.clone() })
                    }
                    _ => None,
                };
                let state = state.routes.get(*key).or(propagated).unwrap_or(&none);
                // That the route goes nowhere is the user's word where the state does not show it.
                (model.drop != state.drop && !(model.drop && state.unread))
                    || !(state.proven.is_subset(&model.proven)
                        && model.proven.is_subset(&(&state.proven | &state.may_add)))
                    // A mark where the state settles the route, or on what cannot carry it.
                    || !model.marked.is_subset(&state.may_add)
                    || (model.unread && !state.unread && state.may_add.is_empty())
            })
            .cloned()
            .collect()
    }

    /// The fields in which `self`, read from the model, differs from `state`.
    fn differences(&self, state: &View) -> Vec<String> {
        let mut out = Vec::new();
        if self.places != state.places {
            out.push(format!(
                "in: model {}, state {}",
                list(&self.places),
                list(&state.places)
            ));
        }
        if self.part_of != state.part_of {
            out.push(format!(
                "partOf: model {}, state {}",
                one(&self.part_of),
                one(&state.part_of)
            ));
        }
        let on = |v: &View| (v.internet, v.may_be_on_internet);
        let internet = internet_sides(on(self), on(state), self.marks("attaches"));
        // A mark is out of date where the state has come to settle the question.
        let mut both = self.attaches.intersection(&state.attaches);
        let unmarks = self.marks("attaches") == Marks::Written
            && both.any(|a| self.may_be_on.contains(a) != state.may_be_on.contains(a));
        if self.attaches != state.attaches || internet.0 != internet.1 || unmarks {
            out.push(format!(
                "attaches: model {}, state {}",
                attached(&self.attaches, &self.may_be_on, internet.0),
                attached(&state.attaches, &state.may_be_on, internet.1)
            ));
        }
        if self.between != state.between {
            out.push(format!(
                "between: model {}, state {}",
                list(&self.between),
                list(&state.between)
            ));
        }
        if self.enters_at != state.enters_at {
            out.push(format!(
                "entersAt: model {}, state {}",
                list(&self.enters_at),
                list(&state.enters_at)
            ));
        }
        let keys = self.route_differences(state);
        if !keys.is_empty() {
            out.push(format!(
                "routes: model {}, state {}",
                route(&self.routes, &keys),
                route(&state.routes, &keys)
            ));
        }
        if let Some(expected) = &state.member_zones {
            let found = self.member_zones.clone().unwrap_or_default();
            if &found != expected {
                out.push(format!(
                    "member zones: model {}, state {}",
                    list(&found),
                    list(expected)
                ));
            }
        }
        // Without it the model says less than the state, which is no harm.
        if self.is_apart && !state.is_apart {
            out.push("apart: model \"zone\", state none".to_string());
        }
        if let (Some(expected), Some(found)) = (&state.shares, &self.shares) {
            // A shard added or removed is a difference of `member zones`.
            if found.len() == expected.len() && !within_a_slot(found, expected) {
                out.push(format!(
                    "shares: model {}, state {}",
                    percents(found),
                    percents(expected)
                ));
            }
        }
        if let Some((expected, expected_internet)) = &state.member_attaches {
            let (found, found_internet) = self.member_attaches.clone().unwrap_or_default();
            let internet = internet_sides(
                (found_internet, self.member_may_be_on_internet),
                (*expected_internet, state.member_may_be_on_internet),
                self.member_marks,
            );
            if &found != expected || internet.0 != internet.1 {
                out.push(format!(
                    "member attaches: model {}, state {}",
                    attached(&found, &BTreeSet::new(), internet.0),
                    attached(expected, &BTreeSet::new(), internet.1)
                ));
            }
        }
        if let Some(expected) = &state.members {
            let zones = |m: Option<&BTreeMap<Address, BTreeSet<String>>>| -> BTreeSet<String> {
                m.into_iter()
                    .flat_map(|m| m.values().flatten().cloned())
                    .collect()
            };
            let (found, expected) = (zones(self.members.as_ref()), zones(Some(expected)));
            if found != expected {
                out.push(format!(
                    "member zones: model {}, state {}",
                    list(&found),
                    list(&expected)
                ));
            }
        }
        if let Some(expected) = &state.roles {
            let found = self.roles.clone().unwrap_or_default();
            if &found != expected {
                out.push(format!(
                    "fulfils: model {}, state {}",
                    list(&found),
                    list(expected)
                ));
            }
        }
        if let Some(allowed) = &state.requires {
            let found = self.requires.clone().unwrap_or_default();
            if !found.is_subset(allowed) {
                out.push(format!(
                    "requires: model {}, state {}",
                    list(&found),
                    list(allowed)
                ));
            }
        }
        if let Some(expected) = state.needs {
            if self.needs != Some(expected) {
                out.push(format!(
                    "needs: model {}, state {expected}",
                    self.needs.map_or("none".to_string(), |n| n.to_string())
                ));
            }
        }
        if let Some(expected) = &state.origins {
            let found = self.origins.clone().unwrap_or_default();
            let differ = if self.lost_member {
                !found.is_subset(expected)
                    || expected
                        .difference(&found)
                        .any(|o| matches!(o, Origin::Resource(_)))
            } else {
                &found != expected
            };
            if differ {
                out.push(format!(
                    "members: model {}, state {}",
                    origins(&found),
                    origins(expected)
                ));
            }
        }
        if let Some(expected) = &state.edges {
            let found = self.edges.clone().unwrap_or_default();
            if let Some(zone) = expected.iter().find(|z| !found.contains(*z)) {
                out.push(format!(
                    "requires: model has no edge of {}",
                    quoted(zone.as_str())
                ));
            }
        }
        out.extend(self.security_differences(state));
        out.extend(self.permission_differences(state));
        out
    }

    /// The differences of a model with a `cannot` (docs/iam-import.md, drift).
    fn permission_differences(&self, state: &View) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(expected) = &state.permissions {
            let found = self.permissions.clone().unwrap_or_default();
            for (field, f, e) in [
                ("allow", &found.allow, &expected.allow),
                ("deny", &found.deny, &expected.deny),
            ] {
                if !self.marks(field).same(f, e, field == "deny") {
                    out.push(format!("{field}: model {}, state {}", grants(f), grants(e)));
                }
            }
            let marks = self.marks("trusts");
            let same = match (&found.trusts, &expected.trusts) {
                (Some(f), Some(e)) => marks.same_names(f, e),
                (f, e) => f == e,
            };
            if !same {
                let text = |t: &Option<BTreeMap<String, bool>>| {
                    t.as_ref().map_or("left out".to_string(), marked_list)
                };
                out.push(format!(
                    "trusts: model {}, state {}",
                    text(&found.trusts),
                    text(&expected.trusts)
                ));
            }
            if found.account != expected.account {
                let text =
                    |a: &Option<String>| a.as_ref().map_or("none".to_string(), |a| quoted(a));
                out.push(format!(
                    "account: model {}, state {}",
                    text(&found.account),
                    text(&expected.account)
                ));
            }
            if found.policies != expected.policies {
                out.push(format!(
                    "policies: model {}, state {}",
                    list(&found.policies),
                    list(&expected.policies)
                ));
            }
        }
        if let Some(expected) = &state.guard {
            let found = self.guard.clone().unwrap_or_default();
            if !self.marks("deny").same(&found.deny, &expected.deny, true) {
                out.push(format!(
                    "deny: model {}, state {}",
                    grants(&found.deny),
                    grants(&expected.deny)
                ));
            }
            let same = match (&found.allow, &expected.allow) {
                (Some(f), Some(e)) => self.marks("allow").same(f, e, false),
                (f, e) => f == e,
            };
            if !same {
                let text =
                    |a: &Option<BTreeSet<Grant>>| a.as_ref().map_or("none".to_string(), grants);
                out.push(format!(
                    "allow: model {}, state {}",
                    text(&found.allow),
                    text(&expected.allow)
                ));
            }
            for (field, f, e) in [
                ("bounds", &found.bounds, &expected.bounds),
                ("over", &found.over, &expected.over),
                ("managedFrom", &found.managed_from, &expected.managed_from),
            ] {
                if f != e {
                    out.push(format!("{field}: model {}, state {}", list(f), list(e)));
                }
            }
            // Fewer accounts settle less: a file from before the field says nothing wrong.
            let (f, e) = (&found.unseen_in, &expected.unseen_in);
            if !f.is_subset(e) && !self.claimed.contains("unseenIn") {
                out.push(format!("unseenIn: model {}, state {}", list(f), list(e)));
            }
        }
        if let (Some((_, account)), Some((shareable, found))) = (&state.shared, &self.shared) {
            if !shareable {
                out.push("shareable: model false, state true".to_string());
            }
            if let Some(expected) = account.as_ref().filter(|a| Some(*a) != found.as_ref()) {
                out.push(format!(
                    "account: model {}, state {expected}",
                    found.as_deref().unwrap_or("none")
                ));
            }
        }
        if let Some(expected) = &state.admits {
            let found = self.admits.clone().unwrap_or_default();
            let same = match (&found, expected) {
                (Some(f), Some(e)) => self.marks("admits").same(f, e, false),
                (f, e) => f == e,
            };
            if !same {
                let text =
                    |a: &Option<BTreeSet<Grant>>| a.as_ref().map_or("left out".to_string(), grants);
                out.push(format!(
                    "admits: model {}, state {}",
                    text(&found),
                    text(expected)
                ));
            }
        }
        if let Some(expected) = &state.keys {
            let found = self.keys.clone().unwrap_or_default();
            // `caller(K)` where the state does not prove it is the model's claim (Decision 7).
            let written = self.marks("encryptedWith") == Marks::Written;
            let same = found.len() == expected.len()
                && expected.iter().all(|(k, need)| match (found.get(k), need) {
                    (None, _) => false,
                    (Some(f), KeyNeed::Caller) => *f == KeyNeed::Caller,
                    (Some(f), KeyNeed::Maybe) => !written || *f != KeyNeed::No,
                    (Some(_), KeyNeed::No) => true,
                });
            if !same {
                let text = |keys: &BTreeMap<String, KeyNeed>| {
                    let keys: Vec<String> = keys
                        .iter()
                        .map(|(k, need)| match need {
                            KeyNeed::Caller => format!("caller({})", quoted(k)),
                            KeyNeed::Maybe => format!("uncertain(caller({}))", quoted(k)),
                            KeyNeed::No => quoted(k),
                        })
                        .collect();
                    format!("[{}]", keys.join(", "))
                };
                out.push(format!(
                    "encryptedWith: model {}, state {}",
                    text(&found),
                    text(expected)
                ));
            }
        }
        if let Some(expected) = &state.unlocks {
            // A set the state does not prove, only does not rule out, may be left out: that is the
            // claim the import's note asks for (Decision 9).
            let found: BTreeSet<String> = self
                .unlocks
                .iter()
                .flatten()
                .map(|(k, _)| k.clone())
                .collect();
            let lost = expected
                .iter()
                .any(|(k, proven)| *proven && !found.contains(k));
            let more = |k: &&String| state.logins.contains(*k) && !expected.contains_key(*k);
            let state_marks = expected.iter().map(|(k, proven)| (k, !proven));
            if lost
                || found.iter().any(|k| more(&k))
                || self.unmarks("unlocks", &found, state_marks)
            {
                let expected = expected.iter().map(|(k, proven)| (k.clone(), !proven));
                out.push(format!(
                    "unlocks: model {}, state {}",
                    self.names_text("unlocks", &found),
                    marked_list(&expected.collect())
                ));
            }
        }
        if let Some(expected) = &state.code {
            let found = self.code.clone().unwrap_or_default();
            // One that the state does not prove may be left out. One that is no resource of the state is the
            // model's own: a repository of code that somebody wrote by hand.
            let lost = |(k, proven): (&String, &bool)| *proven && !found.contains_key(k);
            // The state proves nothing of what else fills a bucket.
            let more = |(k, resource): (&String, &bool)| {
                state.runs && *resource && !expected.contains_key(k)
            };
            let state_marks = expected.iter().map(|(k, proven)| (k, !proven));
            let names: BTreeSet<String> = found.keys().cloned().collect();
            if expected.iter().any(lost)
                || found.iter().any(more)
                || self.unmarks("codeFrom", &names, state_marks)
            {
                let expected = expected.iter().map(|(k, proven)| (k.clone(), !proven));
                out.push(format!(
                    "codeFrom: model {}, state {}",
                    self.names_text("codeFrom", &names),
                    marked_list(&expected.collect())
                ));
            }
        }
        if let Some(expected) = &state.runs_as {
            let found = self.runs_as.clone().unwrap_or_default();
            let lost = expected.difference(&found);
            let lost = lost.filter(|k| !state.may_run_as.contains(*k)).count();
            let open = |k: &String| state.marked_runs_as.contains(k);
            let state_marks = expected.iter().map(|k| (k, open(k)));
            if lost > 0 || !found.is_subset(expected) || self.unmarks("runsAs", &found, state_marks)
            {
                let expected = expected.iter().map(|k| (k.clone(), open(k)));
                out.push(format!(
                    "runsAs: model {}, state {}",
                    self.names_text("runsAs", &found),
                    marked_list(&expected.collect())
                ));
            }
        }
        out
    }

    /// How the marks of a field of this declaration of the model are compared.
    fn marks(&self, field: &str) -> Marks {
        match self.claimed.contains(field) {
            _ if !self.marked => Marks::None,
            true => Marks::Claimed,
            false => Marks::Written,
        }
    }

    /// Whether a name of `found` is marked where the state's is not, or the other way round.
    fn unmarks<'s>(
        &self,
        field: &'static str,
        found: &BTreeSet<String>,
        mut state: impl Iterator<Item = (&'s String, bool)>,
    ) -> bool {
        self.marks(field) == Marks::Written
            && state.any(|(k, open)| {
                found.contains(k) && self.uncertain.contains(&(field, k.clone())) != open
            })
    }

    fn names_text(&self, field: &'static str, found: &BTreeSet<String>) -> String {
        let marked = |k: &String| self.marked && self.uncertain.contains(&(field, k.clone()));
        marked_list(&found.iter().map(|k| (k.clone(), marked(k))).collect())
    }

    /// Leaves the permissions out: a model with no `cannot` is not compared on them.
    fn without_permissions(self) -> View {
        View {
            permissions: None,
            runs_as: None,
            guard: None,
            shared: None,
            admits: None,
            keys: None,
            unlocks: None,
            code: None,
            ..self
        }
    }

    /// The differences of a model with a `resistsCompromise` (docs/compromise.md, S2a).
    fn security_differences(&self, state: &View) -> Vec<String> {
        let mut out = Vec::new();
        if let Some((all, sources)) = &state.allows {
            let (found_all, found) = self.allows.clone().unwrap_or_default();
            if found_all != *all {
                out.push(format!("allowsAll: model {found_all}, state {all}"));
            } else if !all && &found != sources {
                out.push(format!(
                    "allows: model {}, state {}",
                    list(&found),
                    list(sources)
                ));
            }
        }
        let sets = [
            ("guardedBy", &self.guarded, &state.guarded),
            (
                "member guardedBy",
                &self.member_guarded,
                &state.member_guarded,
            ),
        ];
        for (field, found, expected) in sets {
            if let Some(expected) = expected {
                let found = found.clone().unwrap_or_default();
                if &found != expected {
                    out.push(format!(
                        "{field}: model {}, state {}",
                        list(&found),
                        list(expected)
                    ));
                }
            }
        }
        if let Some(expected) = &state.channel {
            let found = self.channel.clone().unwrap_or_default();
            let mut fields = ["senders", "sendersAll", "sendersUnread"].into_iter();
            let said = fields.any(|f| self.claimed.contains(f));
            out.extend(found.differences_of_senders(expected, said));
            if found.delivers != expected.delivers {
                out.push(format!(
                    "deliversTo: model {}, state {}",
                    list(&found.delivers),
                    list(&expected.delivers)
                ));
            }
        }
        if let Some((roles, keeps, passthrough)) = &state.relay {
            let (found, found_keeps, found_passthrough) = self.relay.clone().unwrap_or_default();
            if &found != roles {
                out.push(format!(
                    "forwardsTo: model {}, state {}",
                    list(&found),
                    list(roles)
                ));
            }
            if found_keeps != *keeps {
                out.push(format!("keepsSource: model {found_keeps}, state {keeps}"));
            }
            if found_passthrough != *passthrough {
                out.push(format!(
                    "passthrough: model {found_passthrough}, state {passthrough}"
                ));
            }
        }
        out
    }

    /// Leaves the security out: a model with no check of connections ([`Model::asks_of_connections`]) is not compared on it.
    fn without_security(self) -> View {
        View {
            allows: None,
            guarded: None,
            member_guarded: None,
            relay: None,
            channel: None,
            ..self
        }
    }
}

/// The key of the Internet as a source of `allows`: the generated network has no address, and
/// the model's is the network named `Internet` with no `terraform` (docs/compromise.md, S2c).
const INTERNET_KEY: &str = "Internet";

/// How a reference of a firewall, `guardedBy` or `forwardsTo` is compared: the address of a
/// declaration of a resource, the CIDR of a destination network or of an external source, and
/// the label the generator gives a part of a role.
fn identity_key(identity: &Identity) -> String {
    match identity {
        Identity::Resource(a) => a.to_string(),
        Identity::Cidr { cidr, .. } | Identity::External(cidr) => cidr.clone(),
        // The label the generator gives the part.
        Identity::Member { role, part } => format!("{role} ({part})"),
        // The label the generator gives it: a model compares a firewall with no address by its
        // label.
        Identity::ImpliedDeny(network) => implied_deny_label(network),
        Identity::Stand(stand) => stand.label().to_string(),
        Identity::Door(label) => label.clone(),
        Identity::Internet => INTERNET_KEY.to_string(),
        Identity::Entry(of) => entry_label(of),
        Identity::Account(id) => account_label(id),
        // The label the generator gives it: the `member` of the grant.
        Identity::Principal(member) => member.clone(),
        // A permission set outside the state, by its label.
        Identity::Credential(label) => label.clone(),
        // The labels the generator gives an account, a document with no resource of its own, and
        // a created set (docs/grant-scope.md): none of them has a `terraform`.
        Identity::Scope(key) => scope_label(key),
        Identity::Document {
            terraform: Some(t), ..
        } => t.to_string(),
        Identity::Document { doc, holder, .. } => format!("{doc} on {}", identity_key(holder)),
        Identity::Guardrail {
            terraform, label, ..
        } => guard_key(terraform.as_ref().map(Address::as_str), label),
        Identity::Created(key) => match key.split_once(':') {
            Some((kind, at)) => format!(
                "a {} created in {at}",
                if kind == "serviceAccount" {
                    "service account"
                } else {
                    kind
                }
            ),
            None => key.clone(),
        },
        other => format!("{other:?}"),
    }
}

/// The label the generator gives the account of `key` (`aws:111111111111` is `111111111111`,
/// `gcp-folder:123` is `folders/123`).
fn scope_label(key: &str) -> String {
    match key.split_once(':') {
        Some(("gcp-folder", id)) => format!("folders/{id}"),
        Some(("gcp-organization", id)) => format!("organizations/{id}"),
        Some((_, rest)) => rest.to_string(),
        None => key.to_string(),
    }
}

/// Whether a declaration of the state attaches to the Internet, and whether the state proves it.
fn internet_of(decl: &Decl) -> Option<Proof> {
    decl.attaches().into_iter().find_map(|t| match t {
        Target::Internet(proof) => Some(*proof),
        _ => None,
    })
}

/// How the model and the state attach to the Internet, as far as that is compared: each side is what its view says
/// ([`View::internet`]) and whether it only may be there. A state that shows whether a declaration is there is compared
/// with the model. Where it does not show it, a model that settles the question is right, and so is one with no marks;
/// what the import wrote has to say the same.
fn internet_sides(
    model: (Option<bool>, bool),
    state: (Option<bool>, bool),
    marks: Marks,
) -> (Option<Proof>, Option<Proof>) {
    let proof = |(on, maybe): (Option<bool>, bool)| match (maybe, on) {
        (true, _) => Some(Proof::Assumed),
        (false, Some(true)) => Some(Proof::Proven),
        _ => None,
    };
    let (found, expected) = (proof(model), proof(state));
    if marks == Marks::Written && (model.1 || state.1) {
        return (found, expected);
    }
    if state.0.is_none() || state.1 {
        return (None, None);
    }
    let widest = |p: Option<Proof>| p.map(|_| Proof::Proven);
    (widest(found), widest(expected))
}

/// The addresses a declaration attaches to, those of `may_be_on` marked, and the Internet when it does.
fn attached(
    addresses: &BTreeSet<Address>,
    may_be_on: &BTreeSet<Address>,
    internet: Option<Proof>,
) -> String {
    let one = |a: &Address| match may_be_on.contains(a) {
        true => format!("uncertain({})", quoted(a.as_str())),
        false => quoted(a.as_str()),
    };
    let mut items: Vec<String> = addresses.iter().map(one).collect();
    items.extend(internet.map(|proof| match proof {
        Proof::Proven => "Internet".to_string(),
        Proof::Assumed => "uncertain(Internet)".to_string(),
    }));
    format!("[{}]", items.join(", "))
}

/// Statements one per target: `[read(`aws_sqs_queue.jobs`).from(`aws_vpc.main`)]`.
fn grants(items: &BTreeSet<Grant>) -> String {
    let items: Vec<String> = items
        .iter()
        .map(|(deed, target, conditions, marked)| {
            let target = if target.starts_with('"') {
                target.clone()
            } else {
                quoted(target)
            };
            let mark = if *marked { ".uncertain()" } else { "" };
            format!("{deed}({target}){conditions}{mark}")
        })
        .collect();
    format!("[{}]", items.join(", "))
}

/// The key of a target or a set of a generated statement.
fn grantee_key(g: &Grantee) -> String {
    match g {
        Grantee::Decl(identity) => identity_key(identity),
        Grantee::Pattern(p) => format!("\"{p}\""),
    }
}

/// The conditions of a statement as compared: `.from(k, ...)`, keys in order.
fn condition_text(conditions: impl Iterator<Item = (bool, BTreeSet<String>)>) -> String {
    let mut parts: Vec<String> = conditions
        .map(|(negated, keys)| {
            let keys: Vec<String> = keys.iter().map(|k| quoted(k)).collect();
            format!(
                ".{}({})",
                if negated { "notFrom" } else { "from" },
                keys.join(", ")
            )
        })
        .collect();
    parts.sort();
    parts.concat()
}

/// The key of an identity of the state: an account by the label its declaration has (an
/// organization's management account says so, docs/guardrail-import.md), anything else by
/// [`identity_key`].
fn state_key(skeleton: &Skeleton, identity: &Identity) -> String {
    if matches!(identity, Identity::Scope(_)) {
        if let Some(d) = skeleton
            .decls
            .iter()
            .find(|d| d.ty == Ty::Account && &d.identity == identity)
        {
            return d.label.clone();
        }
    }
    identity_key(identity)
}

/// The declaration is of a secret the state proves and holds no resource of.
fn is_made(identity: &Identity) -> bool {
    matches!(identity, Identity::Resource(a) if a.is_made())
}

fn is_secret(tf_type: &str) -> bool {
    tf_type == "aws_secretsmanager_secret" || gcp_names::SECRETS.contains(&tf_type)
}

/// The sets a secret of the state may be seen to unlock: the login of each of its databases, and
/// its IAM users and service accounts.
fn known_logins(skeleton: &Skeleton) -> BTreeSet<String> {
    let addresses = skeleton.decls.iter().filter_map(|d| d.address());
    addresses
        .filter_map(|a| match a.tf_type() {
            "aws_db_instance" | "aws_rds_cluster" | "google_sql_database_instance" => {
                Some(login_label(a))
            }
            "aws_iam_user" | "google_service_account" => Some(a.to_string()),
            _ => None,
        })
        .collect()
}

/// The statements of a generated `allow` or `deny`, one per target.
fn state_grants(skeleton: &Skeleton, statements: &[super::skeleton::Statement]) -> BTreeSet<Grant> {
    statements
        .iter()
        .flat_map(|st| {
            let conditions = condition_text(
                st.conditions
                    .iter()
                    .map(|c| (c.negated, c.networks.iter().map(identity_key).collect())),
            );
            st.targets.iter().map(move |t| {
                let key = match t {
                    Grantee::Decl(i) => state_key(skeleton, i),
                    Grantee::Pattern(_) => grantee_key(t),
                };
                let marked = !st.proof.is_proven();
                (st.deed.word().to_string(), key, conditions.clone(), marked)
            })
        })
        .collect()
}

/// The same with `uncertain(X)` for each that is marked.
fn marked_list(items: &BTreeMap<String, bool>) -> String {
    let items: Vec<String> = items
        .iter()
        .map(|(k, marked)| match marked {
            true => format!("uncertain({})", quoted(k)),
            false => quoted(k),
        })
        .collect();
    format!("[{}]", items.join(", "))
}

fn list<T: std::fmt::Display>(items: &BTreeSet<T>) -> String {
    let items: Vec<String> = items.iter().map(|i| quoted(&i.to_string())).collect();
    format!("[{}]", items.join(", "))
}

/// Whether each share of `found`, as slots of the total of `slots`, is within one slot of a
/// count of `slots`. Shards have no names to match on, so both are compared in order of size.
fn within_a_slot(found: &[Ratio], slots: &[Ratio]) -> bool {
    let total: Ratio = slots.iter().sum();
    let weight: Ratio = found.iter().sum();
    let mut found: Vec<Ratio> = found.iter().map(|w| w * &total / &weight).collect();
    let mut slots = slots.to_vec();
    found.sort();
    slots.sort();
    let one = Ratio::from_integer(1.into());
    found
        .iter()
        .zip(&slots)
        .all(|(f, s)| num_traits::Signed::abs(&(f - s)) <= one)
}

/// Weights as shares of their total, largest first: `[50%, 25%, 25%]`.
fn percents(weights: &[Ratio]) -> String {
    let total: Ratio = weights.iter().sum();
    let mut shares: Vec<Ratio> = weights.iter().map(|w| w / &total).collect();
    shares.sort_by(|a, b| b.cmp(a));
    let text: Vec<String> = shares
        .iter()
        .map(|s| {
            let t = fixed(&(s * Ratio::from_integer(100.into())), 1);
            format!("{}%", t.strip_suffix(".0").unwrap_or(&t))
        })
        .collect();
    format!("[{}]", text.join(", "))
}

/// The members of a Cloudflare role: addresses of the state, and the addresses of origins
/// outside it.
fn origins(items: &BTreeSet<Origin>) -> String {
    let items: Vec<String> = items
        .iter()
        .map(|o| match o {
            Origin::Resource(a) => quoted(a.as_str()),
            Origin::External(host) => format!("origin {}", quoted(host)),
        })
        .collect();
    format!("[{}]", items.join(", "))
}

fn one(item: &Option<Address>) -> String {
    item.as_ref()
        .map_or("none".to_string(), |a| quoted(a.as_str()))
}

/// The entries of `routes` for `keys`, written as a route table.
fn route(routes: &BTreeMap<RouteKey, Hops>, keys: &[RouteKey]) -> String {
    let text = |key: &RouteKey| -> String {
        let hops: Vec<String> = routes
            .get(key)
            .map(|h| {
                if h.drop {
                    vec!["drop".to_string()]
                } else {
                    let marked = h.marked.iter();
                    let marked = marked.map(|a| format!("uncertain({})", quoted(a.as_str())));
                    let named = h.proven.iter().map(|a| quoted(a.as_str()));
                    let all: Vec<String> = named.chain(marked).collect();
                    match all.is_empty() && h.unread {
                        true => vec!["not known".to_string()],
                        false => all,
                    }
                }
            })
            .unwrap_or_default();
        let name = match key {
            RouteKey::Default => "default".to_string(),
            RouteKey::Internet => "the Internet".to_string(),
            RouteKey::Network(a) => quoted(a.as_str()),
            RouteKey::Cidr { far, cidr } => format!("{cidr} behind {}", quoted(far.as_str())),
            RouteKey::Foreign(id) => quoted(id),
            RouteKey::Propagated { far } => format!("everything behind {}", quoted(far.as_str())),
        };
        let hops = if hops.is_empty() {
            "none".to_string()
        } else {
            hops.join(", ")
        };
        format!("{name}: {hops}")
    };
    if matches!(keys, [RouteKey::Default])
        && routes
            .get(&RouteKey::Default)
            .is_none_or(|h| h.proven.is_empty() && !h.unread)
    {
        return "no default route".to_string();
    }
    format!(
        "{{ {} }}",
        keys.iter().map(text).collect::<Vec<_>>().join("; ")
    )
}

/// An address or a name in a message. Addresses hold quotes, so backticks mark them.
fn quoted(text: &str) -> String {
    format!("`{text}`")
}

/// The view of what the state generates for a declaration.
fn state_view(skeleton: &Skeleton, decl: &Decl) -> View {
    let routes = decl
        .routes()
        .into_iter()
        .flatten()
        // A VPC outside the state has no address, so a route to it cannot be compared.
        .filter(|e| !matches!(e.key, RouteKey::Foreign(_)))
        .map(|e| {
            let named = e.hops.iter().filter_map(|h| h.terraform()).cloned();
            let mut hops = Hops {
                may_add: e.may_add.iter().cloned().collect(),
                unread: e.unread,
                drop: e.drop,
                ..Hops::default()
            };
            match e.unread {
                true => hops.may_add.extend(named),
                false => hops.proven.extend(named),
            }
            (e.key.clone(), hops)
        })
        .collect();
    let addresses = |targets: Vec<&Target>| -> BTreeSet<Address> {
        targets
            .into_iter()
            .filter_map(|t| match t {
                Target::Resource(a) | Target::MayBeOn(a) => Some(a.clone()),
                Target::Internet(_) | Target::Foreign(_) | Target::MayBeOnForeign(_) => None,
            })
            .collect()
    };
    let seat = |d: &Decl| Seat {
        places: d.places(),
        spots: Vec::new(),
        is_users: false,
        unread: d.unread_zone().cloned(),
        attaches: addresses(d.attaches()),
    };
    let mut shard_seats: BTreeMap<&str, Vec<Seat>> = BTreeMap::new();
    let mut seats: Vec<Seat> = Vec::new();
    for d in decl
        .address()
        .into_iter()
        .flat_map(|a| skeleton.parts_of(a))
    {
        let shard = d.fulfils().into_iter().find_map(|f| match &f.role {
            Identity::Shard { shard, .. } => Some(shard.as_str()),
            _ => None,
        });
        match shard {
            Some(shard) => shard_seats.entry(shard).or_default().push(seat(d)),
            None => seats.push(seat(d)),
        }
    }
    let member_seats: Vec<Vec<Seat>> = match shard_seats.is_empty() {
        true => vec![seats],
        false => shard_seats.into_values().collect(),
    };
    let member_zones = decl.address().and_then(|role| {
        let parts: Vec<&Decl> = skeleton.parts_of(role).collect();
        // The nodes of a cluster-mode cache: the zones of each shard (docs/cluster-mode.md).
        let mut shards: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        for d in &parts {
            for f in d.fulfils() {
                if let Identity::Shard { shard, .. } = &f.role {
                    shards.entry(shard.as_str()).or_default().extend(d.places());
                }
            }
        }
        if !shards.is_empty() {
            return Some(shard_zones(shards.into_values()));
        }
        (!parts.is_empty()).then(|| parts.iter().flat_map(|d| d.places()).collect())
    });
    let is_shard = |d: &Decl| matches!(&d.identity, Identity::Shard { group, .. } if Some(group) == decl.address());
    let is_apart = decl.is_apart() || skeleton.decls.iter().any(|d| is_shard(d) && d.is_apart());
    // The slots of each shard of a cluster-mode cache, when the state gives every shard's.
    let shares = decl.address().and_then(|group| {
        let slots: Option<Vec<Ratio>> = skeleton
            .decls
            .iter()
            .filter(|d| matches!(&d.identity, Identity::Shard { group: g, .. } if g == group))
            .map(|d| {
                d.fields.iter().find_map(|f| match f {
                    Field::Slots(n) => Some(Ratio::from_integer((*n).into())),
                    _ => None,
                })
            })
            .collect();
        slots.filter(|s| !s.is_empty())
    });
    let member_attaches = decl.address().and_then(|role| {
        let parts: Vec<&Decl> = skeleton.parts_of(role).collect();
        (!parts.is_empty()).then(|| {
            let attaches = parts.iter().flat_map(|d| addresses(d.attaches())).collect();
            let internet = skeleton
                .internet_compared
                .contains(role)
                .then(|| parts.iter().any(|d| internet_of(d).is_some()));
            (attaches, internet)
        })
    });
    let internet = decl
        .address()
        .filter(|a| skeleton.internet_compared.contains(*a))
        .map(|_| internet_of(decl).is_some());
    let may_be = |d: &Decl| internet_of(d) == Some(Proof::Assumed);
    let member_may_be_on_internet = decl
        .address()
        .is_some_and(|role| skeleton.parts_of(role).any(may_be));
    let members = decl.members().map(|members| {
        members
            .iter()
            .map(|a| {
                let zones = skeleton.decl(a).map(|m| m.places()).unwrap_or_default();
                (a.clone(), zones)
            })
            .collect()
    });
    let origins = decl.origins();
    let identity_keys = |identities: Vec<&Identity>| -> BTreeSet<String> {
        identities.into_iter().map(identity_key).collect()
    };
    let guarded_resource = decl.address().filter(|a| skeleton.guarded.contains(*a));
    let (guarded, member_guarded) = match (guarded_resource, decl.ty.kind()) {
        (Some(_), Kind::Component) => (Some(identity_keys(decl.guarded_by())), None),
        (Some(role), Kind::Role) => (
            None,
            Some(
                skeleton
                    .parts_of(role)
                    .flat_map(|d| identity_keys(d.guarded_by()))
                    .collect(),
            ),
        ),
        _ => (None, None),
    };
    let is_entry = decl.address().is_some_and(|a| skeleton.entries.contains(a));
    let relay = decl
        .address()
        .filter(|a| skeleton.relays.contains(*a))
        .map(|_| {
            let (roles, keeps, passthrough) = decl.relay();
            (identity_keys(roles), keeps, passthrough)
        });
    let channel = decl
        .channel()
        .map(|(send_all, senders, roles)| ChannelView {
            send_all,
            unread: decl.senders_unread(),
            senders: senders.into_iter().map(identity_key).collect(),
            delivers: roles
                .into_iter()
                .flat_map(|role| skeleton.fulfilling(role))
                .map(|a| a.to_string())
                .collect(),
        });
    let roles = (decl.ty.kind() == Kind::Component).then(|| {
        decl.fulfils()
            .into_iter()
            .filter_map(|f| match &f.role {
                Identity::Resource(role) => Some(role),
                _ => None,
            })
            .filter(|role| fulfilled_by_resources(skeleton, role))
            .cloned()
            .collect()
    });
    let requires: BTreeSet<Address> = decl
        .fields
        .iter()
        .filter_map(|f| match f {
            super::skeleton::Field::Requires(roles) => Some(roles.iter()),
            _ => None,
        })
        .flatten()
        .filter_map(|i| match i {
            Identity::Resource(role) => Some(role.clone()),
            _ => None,
        })
        .collect();
    let allows = (decl.ty == Ty::Firewall).then(|| {
        let (all, sources) = decl.allows();
        (all, sources.into_iter().map(identity_key).collect())
    });
    let permissions = decl.permissions().map(|(allow, deny, trusts)| SetView {
        allow: state_grants(skeleton, allow),
        deny: state_grants(skeleton, deny),
        trusts: trusts.map(|t| {
            let names = t.iter();
            names
                .map(|(i, proof)| (state_key(skeleton, i), !proof.is_proven()))
                .collect()
        }),
        account: decl.fields.iter().find_map(|f| match f {
            Field::Account(a) => Some(state_key(skeleton, a)),
            _ => None,
        }),
        policies: decl
            .fields
            .iter()
            .filter_map(|f| match f {
                Field::Policies(p) => Some(p.iter().map(identity_key)),
                _ => None,
            })
            .flatten()
            .collect(),
    });
    let runs_as = decl
        .address()
        .filter(|a| skeleton.runs_as.contains(*a))
        .map(|_| {
            decl.runs_as()
                .into_iter()
                .map(|(i, _)| identity_key(i))
                .collect()
        });
    let held = |is: fn(Hold) -> bool| {
        let all = decl.runs_as().into_iter().filter(|(_, hold)| is(*hold));
        all.map(|(i, _)| identity_key(i)).collect()
    };
    let may_run_as = held(|hold| hold == Hold::Assumed);
    let marked_runs_as = held(|hold| hold != Hold::Proven);
    let guard = (decl.ty == Ty::Guardrail).then(|| {
        let mut g = GuardView::default();
        for f in &decl.fields {
            match f {
                Field::Deny(s) => g.deny = state_grants(skeleton, s),
                Field::Allow(s) => g.allow = Some(state_grants(skeleton, s)),
                Field::Bounds(b) => {
                    g.bounds = b
                        .iter()
                        .map(|t| match t {
                            Grantee::Decl(i) => state_key(skeleton, i),
                            Grantee::Pattern(_) => grantee_key(t),
                        })
                        .collect();
                }
                Field::Over(o) => g.over = o.iter().map(|i| state_key(skeleton, i)).collect(),
                Field::ManagedFrom(m) => {
                    g.managed_from = m.iter().map(|i| state_key(skeleton, i)).collect();
                }
                Field::UnseenIn(a) => {
                    g.unseen_in = a.iter().map(|i| state_key(skeleton, i)).collect();
                }
                _ => {}
            }
        }
        g
    });
    let shared = decl.fields.contains(&Field::Shareable).then(|| {
        let account = decl.fields.iter().find_map(|f| match f {
            Field::Account(a) => Some(state_key(skeleton, a)),
            _ => None,
        });
        (true, account)
    });
    let kind = decl.terraform().map(Address::tf_type);
    let admits = (kind == Some("aws_kms_key")).then(|| {
        decl.fields.iter().find_map(|f| match f {
            Field::Admits(entries) => Some(state_grants(skeleton, entries)),
            _ => None,
        })
    });
    let of_cloud = kind.is_some_and(|k| k.starts_with("aws_") || k.starts_with("google_"));
    let keyed = of_cloud || is_made(&decl.identity);
    let keys = (decl.ty.kind() == Kind::Component && keyed).then(|| {
        decl.fields
            .iter()
            .filter_map(|f| match f {
                Field::EncryptedWith(keys) => Some(keys),
                _ => None,
            })
            .flatten()
            .map(|(k, need)| (state_key(skeleton, k), *need))
            .collect()
    });
    let runs = kind.is_some_and(given::is_given);
    // A bucket may be filled from another one.
    let filled = runs || matches!(kind, Some("aws_s3_bucket" | "google_storage_bucket"));
    let code = filled.then(|| {
        decl.fields
            .iter()
            .filter_map(|f| match f {
                Field::CodeFrom(sources) => Some(sources),
                _ => None,
            })
            .flatten()
            .map(|(source, proven)| (state_key(skeleton, source), *proven))
            .collect()
    });
    let opens = |k: &str| is_secret(k) || given::is_given(k);
    let unlocks = (kind.is_some_and(opens) || is_made(&decl.identity)).then(|| {
        decl.fields
            .iter()
            .filter_map(|f| match f {
                Field::Unlocks(sets) => Some(sets),
                _ => None,
            })
            .flatten()
            .map(|(set, proven)| (state_key(skeleton, set), *proven))
            .collect()
    });
    let logins = match unlocks {
        Some(_) => known_logins(skeleton),
        None => BTreeSet::new(),
    };
    View {
        permissions,
        runs_as,
        may_run_as,
        marked_runs_as,
        guard,
        shared,
        admits,
        keys,
        unlocks,
        runs,
        code,
        logins,
        // The state's marks stand in each view beside what they are of.
        uncertain: BTreeSet::new(),
        marked: false,
        claimed: BTreeSet::new(),
        allows,
        channel,
        guarded,
        member_guarded,
        relay,
        places: decl.places(),
        seat: seat(decl),
        part_of: decl.part_of().cloned(),
        placed: !decl.attaches().is_empty(),
        attaches: addresses(decl.attaches()),
        internet,
        may_be_on_internet: may_be(decl),
        may_be_on: decl
            .attaches()
            .into_iter()
            .filter_map(|t| match t {
                Target::MayBeOn(a) => Some(a.clone()),
                _ => None,
            })
            .collect(),
        member_may_be_on_internet,
        member_marks: Marks::None,
        between: addresses(decl.between()),
        enters_at: decl
            .enters_at()
            .into_iter()
            .filter_map(|i| i.terraform())
            .cloned()
            .collect(),
        routes,
        member_zones,
        is_apart,
        member_seats,
        shares,
        member_attaches,
        members,
        needs: origins.and_then(|_| {
            decl.fields.iter().find_map(|f| match f {
                super::skeleton::Field::Needs(n) => Some(*n),
                _ => None,
            })
        }),
        origins: origins.map(|o| o.iter().cloned().collect()),
        lost_member: false,
        edges: origins.map(|_| decl.edges().into_iter().cloned().collect()),
        roles,
        // A load balancer's `requires` are its targets: none is an answer, so a model that
        // still requires one is a mismatch. Elsewhere an empty set says nothing.
        requires: (is_entry || !requires.is_empty()).then_some(requires),
    }
}

/// The zones of the shards of a cluster-mode cache, one entry per set of zones, with the number of
/// shards that have it when more than one does: `[ap-northeast-1a, ap-northeast-1c] ×3`.
fn shard_zones(shards: impl Iterator<Item = BTreeSet<String>>) -> BTreeSet<String> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for zones in shards {
        let key = format!("[{}]", zones.into_iter().collect::<Vec<_>>().join(", "));
        *counts.entry(key).or_default() += 1;
    }
    counts
        .into_iter()
        .map(|(key, n)| if n == 1 { key } else { format!("{key} ×{n}") })
        .collect()
}

/// Whether the members of `role` are the resources whose `fulfils` names it, as for a target
/// group. The members of a Cloudflare record or load balancer ([`View::origins`]) and of a
/// backend service ([`View::members`]) are compared on the role, so that one change of the state
/// gives one finding; a database's are its parts, and a resource the model adds is its own.
fn fulfilled_by_resources(skeleton: &Skeleton, role: &Address) -> bool {
    skeleton.decl(role).is_some_and(|d| {
        d.origins().is_none() && d.members().is_none() && skeleton.parts_of(role).next().is_none()
    })
}

/// What a declaration of the model says, with the same fields.
struct ModelView<'m> {
    model: &'m Model,
    /// The network the generated file declares as `Internet`, which has no address: the
    /// network of that name without a `terraform`.
    internet: Option<NetworkId>,
}

impl ModelView<'_> {
    fn may_be_on_internet(&self, id: ComponentId) -> bool {
        let uncertain = self.model.component(id).attaches.uncertain();
        self.internet.is_some_and(|i| uncertain.contains(&i))
    }

    fn address_of_network(&self, id: NetworkId) -> Option<Address> {
        let t = self.model.network(id).terraform.as_ref()?;
        Some(Address::new(&t.address))
    }

    fn address_of_component(&self, id: ComponentId) -> Option<Address> {
        let t = self.model.component(id).terraform.as_ref()?;
        Some(Address::new(&t.address))
    }

    /// How the model's reference to a firewall, a component, a network or a role is compared
    /// with the state's ([`identity_key`]): by its `terraform` address; a network with none by
    /// its `cidr`; any other by its label.
    fn firewall_key(&self, id: FirewallId) -> String {
        let f = self.model.firewall(id);
        f.terraform
            .as_ref()
            .map_or_else(|| f.label.clone(), |t| t.address.clone())
    }

    fn component_key(&self, id: ComponentId) -> String {
        let c = self.model.component(id);
        c.terraform
            .as_ref()
            .map_or_else(|| c.label.clone(), |t| t.address.clone())
    }

    fn network_key(&self, id: NetworkId) -> String {
        // The generated `Internet`, as a source a firewall allows (docs/compromise.md, S2c).
        if self.internet == Some(id) {
            return INTERNET_KEY.to_string();
        }
        let n = self.model.network(id);
        match (&n.terraform, &n.cidr) {
            (Some(t), _) => t.address.clone(),
            (None, Some(cidr)) => cidr.clone(),
            (None, None) => n.label.clone(),
        }
    }

    fn role_key(&self, id: RoleId) -> String {
        let r = self.model.role(id);
        r.terraform
            .as_ref()
            .map_or_else(|| r.label.clone(), |t| t.address.clone())
    }

    fn guards(&self, id: ComponentId) -> BTreeSet<String> {
        self.model
            .component(id)
            .guarded_by
            .iter()
            .map(|f| self.firewall_key(*f))
            .collect()
    }

    fn firewall(&self, id: FirewallId) -> View {
        let f = self.model.firewall(id);
        let sources = f
            .allows
            .iter()
            .map(|s| match *s {
                Source::Firewall(g) => self.firewall_key(g),
                Source::Component(c) => self.component_key(c),
                Source::Network(n) => self.network_key(n),
            })
            .collect();
        View {
            allows: Some((f.allows_all, sources)),
            ..View::default()
        }
    }

    fn address_of_link(&self, id: LinkId) -> Option<Address> {
        let t = self.model.link(id).terraform.as_ref()?;
        Some(Address::new(&t.address))
    }

    /// The regions and zones a declaration sits in, by label. A domain of another level (a
    /// rack, say) is the model's own. A link may also sit in a domain with no level: the
    /// location of a dedicated line.
    fn places(&self, placed: &[crate::ids::DomainId], locations: bool) -> BTreeSet<String> {
        placed
            .iter()
            .map(|d| self.model.domain(*d))
            .filter(|d| match d.level.as_deref() {
                Some("zone" | "region") => true,
                None => locations,
                Some(_) => false,
            })
            .map(|d| d.label.clone())
            .collect()
    }

    /// [`ModelView::places`] of a component.
    fn places_of(&self, id: ComponentId) -> BTreeSet<String> {
        let c = self.model.component(id);
        match &c.one_of {
            Some(places) => BTreeSet::from([one_of(self.places(&places.written, false))]),
            None => self.places(&c.placed, false),
        }
    }

    fn seat(&self, id: ComponentId) -> Seat {
        let c = self.model.component(id);
        let spot = |d: &DomainId| {
            let d = self.model.domain(*d);
            match d.level.as_deref() {
                Some("zone") => {
                    let above = d.parents.iter().map(|d| self.model.domain(*d));
                    let regions = above.filter(|d| d.level.as_deref() == Some("region"));
                    Some(Spot::Zone {
                        label: d.label.clone(),
                        regions: regions.map(|d| d.label.clone()).collect(),
                    })
                }
                Some("region") => Some(Spot::Region(d.label.clone())),
                _ => None,
            }
        };
        let spots: Option<Vec<Spot>> = match (&c.one_of, &c.placed[..]) {
            (Some(one_of), _) => one_of.written.iter().map(spot).collect(),
            // A part `in` the region is in no zone, and not in one of them.
            (None, [one]) => spot(one)
                .filter(|s| matches!(s, Spot::Zone { .. }))
                .map(|s| vec![s]),
            (None, _) => None,
        };
        Seat {
            places: self.places_of(id),
            spots: spots.unwrap_or_default(),
            is_users: !c.marked || self.claimed(c.span).contains("in"),
            unread: None,
            attaches: BTreeSet::new(),
        }
    }

    /// The key of a route table entry as the state writes it: the network by its address, or a
    /// destination network by its CIDR and the far side it is part of. `None` for a network
    /// that is neither: the model's own.
    fn route_key(&self, key: ModelRouteKey) -> Option<RouteKey> {
        match key {
            ModelRouteKey::Default => Some(RouteKey::Default),
            ModelRouteKey::Network(id) if self.internet == Some(id) => Some(RouteKey::Internet),
            ModelRouteKey::Network(id) => {
                if let Some(address) = self.address_of_network(id) {
                    return Some(RouteKey::Network(address));
                }
                let n = self.model.network(id);
                Some(RouteKey::Cidr {
                    far: self.address_of_network(n.part_of?)?,
                    cidr: n.cidr.clone()?,
                })
            }
        }
    }

    fn network(&self, id: NetworkId) -> View {
        let n = self.model.network(id);
        let mut routes: BTreeMap<RouteKey, Hops> = BTreeMap::new();
        for r in &n.routes {
            let Some(key) = self.route_key(r.key) else {
                continue;
            };
            let entry = routes.entry(key).or_default();
            for h in &r.hops {
                let address = match h.hop {
                    Hop::Component(c) => self.address_of_component(c),
                    Hop::Link(l) => self.address_of_link(l),
                    Hop::Role(_) => None,
                };
                entry.unread |= h.uncertain;
                match h.uncertain {
                    true => entry.marked.extend(address),
                    false => entry.proven.extend(address),
                }
            }
            entry.drop |= r.drop;
        }
        View {
            places: self.places(&n.placed, false),
            part_of: n.part_of.and_then(|p| self.address_of_network(p)),
            routes,
            ..View::default()
        }
    }

    fn link(&self, id: LinkId) -> View {
        let l = self.model.link(id);
        View {
            places: self.places(&l.placed, true),
            part_of: l.part_of.and_then(|(p, _)| self.address_of_network(p)),
            enters_at: l
                .enters_at
                .iter()
                .filter_map(|&(n, _)| self.address_of_network(n))
                .collect(),
            between: l
                .between
                .into_iter()
                .flat_map(|(a, b)| [a, b])
                .filter_map(|n| self.address_of_network(n))
                .collect(),
            ..View::default()
        }
    }

    /// Who may send to the component and who it delivers to. A channel that writes neither
    /// `senders` nor `sendersAll` is read as one anyone may send to.
    fn channel(&self, id: ComponentId) -> ChannelView {
        let c = self.model.component(id);
        let senders = match &c.senders {
            Senders::Named(named) => named
                .iter()
                .flat_map(|s| match *s {
                    Sender::Component(c) => vec![c],
                    Sender::Role(r) => self.model.role(r).members.clone(),
                })
                .map(|c| self.component_key(c))
                .collect(),
            Senders::All | Senders::Unwritten => BTreeSet::new(),
        };
        let delivers = c
            .delivers_to
            .iter()
            .flat_map(|r| self.model.role(*r).members.iter())
            .filter_map(|m| self.address_of_component(*m))
            .map(|a| a.to_string())
            .collect();
        ChannelView {
            send_all: matches!(c.senders, Senders::All | Senders::Unwritten),
            unread: c.senders_unread,
            senders,
            delivers,
        }
    }

    fn set_key(&self, id: PermissionSetId) -> String {
        let s = self.model.permission_set(id);
        s.terraform
            .as_ref()
            .map_or_else(|| s.label.clone(), |t| t.address.clone())
    }

    /// The fields that an `override X { ... }` writes of the declaration whose name is at `span`.
    fn claimed(&self, span: Span) -> BTreeSet<String> {
        let overrides = self.model.field_overrides.get(&span).into_iter();
        let clauses = overrides.flat_map(|o| &o.clauses);
        clauses.flat_map(|c| c.fields.iter().cloned()).collect()
    }

    fn grants<'s>(
        &self,
        statements: impl IntoIterator<Item = &'s crate::model::Statement>,
    ) -> BTreeSet<Grant> {
        statements
            .into_iter()
            .flat_map(|st| {
                let conditions = condition_text(st.conditions.iter().map(|c| match c {
                    ModelCondition::From(n) => {
                        (false, n.iter().map(|n| self.network_key(*n)).collect())
                    }
                    ModelCondition::NotFrom(n) => {
                        (true, n.iter().map(|n| self.network_key(*n)).collect())
                    }
                }));
                st.targets.iter().map(move |t| {
                    (
                        st.action.word().to_string(),
                        self.grantee_key(t),
                        conditions.clone(),
                        st.uncertain,
                    )
                })
            })
            .collect()
    }

    fn grantee_key(&self, t: &ModelGrantee) -> String {
        match t {
            ModelGrantee::Component(c) => self.component_key(*c),
            ModelGrantee::Role(r) => self.role_key(*r),
            ModelGrantee::Set(s) => self.set_key(*s),
            ModelGrantee::Account(a) => self.account_key(*a),
            ModelGrantee::Policy(x) => self.policy_key(*x),
            ModelGrantee::Guardrail(g) => {
                let g = self.model.guardrail(*g);
                guard_key(g.terraform.as_ref().map(|t| t.address.as_str()), &g.label)
            }
            ModelGrantee::Pattern(p, _) => format!("\"{p}\""),
        }
    }

    /// A `Guardrail`: its statements, `bounds`, `over` and `managedFrom` (Decision 15).
    fn guardrail(&self, id: GuardrailId) -> View {
        self.guardrail_view(self.model.guardrail(id))
    }

    fn guardrail_view(&self, g: &crate::model::Guardrail) -> View {
        View {
            guard: Some(GuardView {
                deny: self.grants(g.deny.iter().chain(&g.maybe_deny)),
                allow: g.ceiling.as_ref().map(|c| self.grants(c)),
                bounds: g.bounds.iter().map(|b| self.grantee_key(b)).collect(),
                over: g
                    .over
                    .iter()
                    .flatten()
                    .map(|a| self.account_key(*a))
                    .collect(),
                managed_from: g
                    .managed_from
                    .iter()
                    .map(|a| self.account_key(*a))
                    .collect(),
                unseen_in: g.unseen_in.iter().map(|a| self.account_key(*a)).collect(),
            }),
            marked: g.marked,
            // What an account settles is as if an `override` wrote `deny: []`.
            claimed: match g.taken.is_empty() {
                true => self.claimed(g.span),
                false => self
                    .claimed(g.span)
                    .into_iter()
                    .chain(["deny".to_string()])
                    .collect(),
            },
            ..View::default()
        }
    }

    fn account_key(&self, id: AccountId) -> String {
        let a = self.model.account(id);
        a.terraform
            .as_ref()
            .map_or_else(|| a.label.clone(), |t| t.address.clone())
    }

    fn policy_key(&self, id: PolicyId) -> String {
        let x = self.model.policy(id);
        x.terraform
            .as_ref()
            .map_or_else(|| x.label.clone(), |t| t.address.clone())
    }

    fn permission_set(&self, id: PermissionSetId) -> View {
        let s = self.model.permission_set(id);
        View {
            permissions: Some(SetView {
                allow: self.grants(&s.allow),
                deny: self.grants(s.deny.iter().chain(&s.maybe_deny)),
                trusts: s.trusts.as_ref().map(|t| {
                    let sets = t.iter();
                    let sets = sets.map(|x| (self.set_key(*x), s.uncertain_trusts.contains(x)));
                    let accounts = s.trust_accounts.iter().map(|a| {
                        let open = s.uncertain_trust_accounts.contains(a);
                        (self.account_key(*a), open)
                    });
                    sets.chain(accounts).collect()
                }),
                account: s.account.map(|a| self.account_key(a)),
                policies: s.policies.iter().map(|p| self.policy_key(*p)).collect(),
            }),
            marked: s.marked,
            claimed: self.claimed(s.span),
            ..View::default()
        }
    }

    /// A `Policy`: its statements and its account, compared as a set's are.
    fn policy(&self, id: PolicyId) -> View {
        let x = self.model.policy(id);
        View {
            permissions: Some(SetView {
                allow: self.grants(&x.allow),
                deny: self.grants(x.deny.iter().chain(&x.maybe_deny)),
                trusts: None,
                account: x.account.map(|a| self.account_key(a)),
                policies: BTreeSet::new(),
            }),
            marked: x.marked,
            claimed: self.claimed(x.span),
            ..View::default()
        }
    }

    fn component(&self, id: ComponentId) -> View {
        let c = self.model.component(id);
        let open = &c.uncertain;
        let sets = |field, sets: &[PermissionSetId]| -> Vec<(&'static str, String)> {
            sets.iter().map(|s| (field, self.set_key(*s))).collect()
        };
        let mut uncertain: BTreeSet<(&'static str, String)> = BTreeSet::new();
        uncertain.extend(sets("runsAs", &open.runs_as));
        uncertain.extend(sets("unlocks", &open.unlocks));
        let code = open.code_from.iter();
        uncertain.extend(code.map(|k| ("codeFrom", self.component_key(*k))));
        View {
            marked: c.marked,
            claimed: self.claimed(c.span),
            uncertain,
            runs_as: Some(c.runs_as.iter().map(|s| self.set_key(*s)).collect()),
            shared: Some((c.shareable, c.account.map(|a| self.account_key(a)))),
            admits: Some(c.admits.as_deref().map(|a| self.grants(a))),
            unlocks: Some(c.unlocks.iter().map(|s| (self.set_key(*s), true)).collect()),
            code: Some(
                c.code_from
                    .iter()
                    .map(|k| {
                        let resource = self.model.component(*k).terraform.is_some();
                        (self.component_key(*k), resource)
                    })
                    .collect(),
            ),
            keys: Some(
                c.encrypted_with
                    .iter()
                    .map(|k| {
                        let need = match (k.caller, k.caller_uncertain) {
                            (true, _) => KeyNeed::Caller,
                            (false, true) => KeyNeed::Maybe,
                            (false, false) => KeyNeed::No,
                        };
                        (self.component_key(k.key), need)
                    })
                    .collect(),
            ),
            channel: Some(self.channel(id)),
            places: self.places_of(id),
            seat: self.seat(id),
            attaches: c
                .attaches
                .widest()
                .iter()
                .filter_map(|n| self.address_of_network(*n))
                .collect(),
            internet: Some(
                self.internet
                    .is_some_and(|i| c.attaches.widest().contains(&i)),
            ),
            may_be_on_internet: self.may_be_on_internet(id),
            may_be_on: c
                .attaches
                .uncertain()
                .iter()
                .filter_map(|n| self.address_of_network(*n))
                .collect(),
            placed: !c.attaches.is_unwritten(),
            guarded: Some(self.guards(id)),
            relay: Some((
                c.forwards_to.iter().map(|r| self.role_key(*r)).collect(),
                c.keeps_source,
                c.passthrough,
            )),
            roles: Some(
                (0..self.model.roles.len() as u32)
                    .map(RoleId)
                    .filter(|r| self.model.role(*r).members.contains(&id))
                    .filter_map(|r| self.address_of_role(r))
                    .collect(),
            ),
            requires: Some(
                c.requires
                    .iter()
                    // Nobody wrote the end of a flow there.
                    .filter(|d| d.end_of.is_none())
                    .filter_map(|d| match d.target {
                        Required::Role(r) => self.address_of_role(r),
                        Required::Flow(_) | Required::Component(_) => None,
                    })
                    .collect(),
            ),
            ..View::default()
        }
    }

    fn address_of_role(&self, id: RoleId) -> Option<Address> {
        let t = self.model.role(id).terraform.as_ref()?;
        Some(Address::new(&t.address))
    }

    fn role(&self, id: RoleId) -> View {
        // A cluster-mode cache's parts are the nodes of its shards (docs/cluster-mode.md).
        let members = &self.model.flat_members(id);
        let zones_of = |members: &[ComponentId]| -> BTreeSet<String> {
            members
                .iter()
                .filter(|m| self.model.component(**m).terraform.is_none())
                .flat_map(|m| self.places_of(*m))
                .collect()
        };
        let seats_of = |members: &[ComponentId]| -> Vec<Seat> {
            let parts = members
                .iter()
                .filter(|m| self.model.component(**m).terraform.is_none());
            parts.map(|m| self.seat(*m)).collect()
        };
        let shard_roles = &self.model.role(id).shard_roles;
        let member_seats = match shard_roles.is_empty() {
            true => vec![seats_of(members)],
            false => {
                let shards = shard_roles.iter();
                shards
                    .map(|&s| seats_of(&self.model.flat_members(s)))
                    .collect()
            }
        };
        let zones = if shard_roles.is_empty() {
            zones_of(members)
        } else {
            shard_zones(
                shard_roles
                    .iter()
                    .map(|&s| zones_of(&self.model.flat_members(s))),
            )
        };
        let parts = members
            .iter()
            .filter(|m| self.model.component(**m).terraform.is_none());
        let member_attaches = parts
            .clone()
            .flat_map(|m| self.model.component(*m).attaches.widest())
            .filter_map(|n| self.address_of_network(*n))
            .collect();
        let member_internet = parts.clone().any(|m| {
            self.internet
                .is_some_and(|i| self.model.component(*m).attaches.widest().contains(&i))
        });
        let member_may_be_on_internet = parts.clone().any(|m| self.may_be_on_internet(*m));
        let written = |m: &ComponentId| {
            let c = self.model.component(*m);
            c.marked && !self.claimed(c.span).contains("attaches")
        };
        let member_marks = match parts.clone().all(written) {
            true => Marks::Written,
            false => Marks::None,
        };
        // The members that are resources; a hand-written one is the model's own.
        let addressed = members
            .iter()
            .filter_map(|m| {
                let address = self.address_of_component(*m)?;
                Some((address, self.places_of(*m)))
            })
            .collect();
        let role = self.model.role(id);
        let is_generated = members.iter().any(|m| self.model.component(*m).marked);
        let writes_apart =
            |r: &crate::model::Role| r.apart.is_some() && !self.claimed(r.span).contains("apart");
        let mut roles = shard_roles
            .iter()
            .map(|&s| self.model.role(s))
            .chain([role]);
        let is_apart = is_generated && roles.any(writes_apart);
        // A member is a resource by its `terraform`, or an origin outside the state by its
        // `address`; one with neither is the model's own.
        let origins = members
            .iter()
            .filter_map(|m| {
                let c = self.model.component(*m);
                match (&c.terraform, &c.address) {
                    (Some(t), _) => Some(Origin::Resource(Address::new(&t.address))),
                    (None, Some(host)) => Some(Origin::External(normal(host))),
                    (None, None) => None,
                }
            })
            .collect();
        let edges = role
            .requires
            .iter()
            // The end of a flow counts: the role stops with it (docs/network.md).
            .filter(|d| !d.soft())
            .filter_map(|d| match d.target {
                Required::Role(r) => Some(r),
                Required::Flow(_) | Required::Component(_) => None,
            })
            .flat_map(|r| self.model.role(r).members.iter())
            .filter_map(|m| self.address_of_component(*m))
            .collect();
        let member_guarded = members
            .iter()
            .filter(|m| self.model.component(**m).terraform.is_none())
            .flat_map(|m| self.guards(*m))
            .collect();
        View {
            member_guarded: Some(member_guarded),
            member_zones: Some(zones),
            is_apart,
            member_seats,
            shares: role
                .shards
                .then(|| role.shard_members().into_iter().map(|(_, w)| w).collect()),
            member_attaches: Some((member_attaches, Some(member_internet))),
            member_may_be_on_internet,
            member_marks,
            members: Some(addressed),
            needs: Some(role.needs),
            origins: Some(origins),
            edges: Some(edges),
            ..View::default()
        }
    }
}

/// Whether `drift` reads the field `field` of a declaration of `kind` to build a [`View`]: the
/// fields [`ModelView`] reads, by the name a file writes them with, and the `terraform` address
/// that makes a declaration one `drift` follows. An `override X { ... }` that writes one of them
/// is where a difference with the state is reported ([`location`]).
///
/// Keep this in step with [`ModelView`]. Left out on purpose: `label`, `cidr` and `address`,
/// which are read only as the key of a declaration with no `terraform`, and such a declaration
/// is never one `drift` reports. A component's `fulfils` and `requires` are read for the roles
/// of resources it fulfils and requires.
pub(crate) fn compared(kind: Kind, field: &str, security: bool, permissions: bool) -> bool {
    // Read only for a model with a `cannot` (docs/iam-import.md, drift).
    let permitted: &[&str] = match kind {
        Kind::Component => &[
            "runsAs",
            "shareable",
            "admits",
            "encryptedWith",
            "unlocks",
            "codeFrom",
            "account",
            "marked",
        ],
        Kind::PermissionSet => &["allow", "deny", "trusts", "account", "policies", "marked"],
        Kind::Policy => &["allow", "deny", "account", "marked"],
        Kind::Guardrail => &[
            "deny",
            "allow",
            "bounds",
            "over",
            "managedFrom",
            "unseenIn",
            "marked",
        ],
        _ => &[],
    };
    if permissions && permitted.contains(&field) {
        return true;
    }
    let fields: &[&str] = match kind {
        Kind::Network => &["in", "partOf", "routes"],
        Kind::Link => &["in", "between", "partOf", "entersAt"],
        Kind::Component => &["in", "attaches", "fulfils", "requires"],
        Kind::Role => &["needs", "requires", "apart"],
        Kind::Firewall
        | Kind::Domain
        | Kind::PermissionSet
        | Kind::Account
        | Kind::Policy
        | Kind::Guardrail => &[],
    };
    // Read only for a model that checks who connects.
    let secured: &[&str] = match kind {
        Kind::Component => &[
            "guardedBy",
            "forwardsTo",
            "keepsSource",
            "passthrough",
            "senders",
            "sendersAll",
            "sendersUnread",
            "deliversTo",
        ],
        Kind::Firewall => &["allows", "allowsAll"],
        _ => &[],
    };
    field == "terraform" || fields.contains(&field) || (security && secured.contains(&field))
}

/// Where a difference of the declaration whose name is at `span` is reported: at the last
/// `override X { ... }` of it that writes a field `drift` compares, the variant's to fix, or else
/// at the declaration (docs/variants.md, Drift).
fn location(model: &Model, span: Span, kind: Kind, security: bool, permissions: bool) -> Span {
    model
        .field_overrides
        .get(&span)
        .and_then(|overrides| {
            overrides.clauses.iter().rev().find(|o| {
                o.fields
                    .iter()
                    .any(|f| compared(kind, f, security, permissions))
            })
        })
        .map_or(span, |o| o.at)
}

/// One declaration of the model that writes a `terraform` address.
struct Tracked {
    kind: Kind,
    name: String,
    /// Its `label`: the zone copies of one resource are told apart by it.
    label: String,
    span: Span,
    address: Address,
    /// The type of the declaration and the types it extends.
    types: Vec<String>,
    view: View,
}

fn tracked(model: &Model, security: bool, permissions: bool) -> Vec<Tracked> {
    let internet = model
        .networks
        .iter()
        .position(|n| n.name == "Internet" && n.terraform.is_none())
        .map(|i| NetworkId(i as u32));
    let views = ModelView { model, internet };
    let mut out = Vec::new();
    let mut add = |kind,
                   name: &str,
                   label: &str,
                   span,
                   terraform: &Option<crate::model::TerraformRef>,
                   view| {
        if let Some(t) = terraform {
            out.push(Tracked {
                kind,
                name: name.to_string(),
                label: label.to_string(),
                span: location(model, span, kind, security, permissions),
                address: Address::new(&t.address),
                types: t.types.clone(),
                view,
            });
        }
    };
    for (i, n) in model.networks.iter().enumerate() {
        let view = views.network(NetworkId(i as u32));
        add(Kind::Network, &n.name, &n.label, n.span, &n.terraform, view);
    }
    for (i, l) in model.links.iter().enumerate() {
        let view = views.link(LinkId(i as u32));
        add(Kind::Link, &l.name, &l.label, l.span, &l.terraform, view);
    }
    for (i, c) in model.components.iter().enumerate() {
        let view = views.component(ComponentId(i as u32));
        add(
            Kind::Component,
            &c.name,
            &c.label,
            c.span,
            &c.terraform,
            view,
        );
    }
    for (i, r) in model.roles.iter().enumerate() {
        let view = views.role(RoleId(i as u32));
        add(Kind::Role, &r.name, &r.label, r.span, &r.terraform, view);
    }
    for (i, s) in model.permission_sets.iter().enumerate() {
        let view = views.permission_set(PermissionSetId(i as u32));
        add(
            Kind::PermissionSet,
            &s.name,
            &s.label,
            s.span,
            &s.terraform,
            view,
        );
    }
    for (i, x) in model.policies.iter().enumerate() {
        let view = views.policy(PolicyId(i as u32));
        add(Kind::Policy, &x.name, &x.label, x.span, &x.terraform, view);
    }
    for (i, g) in model.guardrails.iter().enumerate() {
        let view = views.guardrail(GuardrailId(i as u32));
        add(
            Kind::Guardrail,
            &g.name,
            &g.label,
            g.span,
            &g.terraform,
            view,
        );
    }
    for (i, f) in model.firewalls.iter().enumerate() {
        let view = views.firewall(FirewallId(i as u32));
        add(
            Kind::Firewall,
            &f.name,
            &f.label,
            f.span,
            &f.terraform,
            view,
        );
    }
    out.sort_by_key(|t| (t.span.file, t.span.start));
    out
}

/// A declaration of the kind the state makes but not of the type the state calls for, among
/// the types the generator chooses between ([`Preset::group`](super::skeleton::Preset::group)):
/// a Transit Gateway whose attachments are in one zone only, written as the Multi-AZ type, or a
/// memory-optimized instance written as `GceInstance`. The finding names the first type of the
/// group the declaration extends without the state calling for it, or does not extend while
/// the state does.
///
/// A Cloudflare zone is chosen among [`Preset::PROXIES`], whose default is a root `Component`:
/// a plan with no SLA.
fn group_finding(t: &Tracked, skeleton: &Skeleton, decl: &Decl, at: &str) -> Option<Finding> {
    let chosen = match decl.ty {
        Ty::Preset(p) => Some(p),
        _ => None,
    };
    let (group, default) = match decl.address() {
        Some(a) if skeleton.typed.contains_key(a) => (skeleton.typed[a], None),
        _ => {
            let group = chosen?.group()?;
            (group, Some(*group.last()?))
        }
    };
    let extends = |p: &Preset| t.types.iter().any(|n| *n == p.qualified());
    // A type outside the group says nothing of what the group tells apart: right when the
    // state calls for the default.
    if chosen == default && !group.iter().any(extends) {
        return None;
    }
    let wrong = group.iter().find(|p| extends(p) != (Some(**p) == chosen))?;
    Some(Finding {
        code: Code::DriftKind,
        span: Some(t.span),
        message: format!(
            "`{}` {} `{}`, but the state's {at} is a `{}`",
            t.name,
            if extends(wrong) {
                "extends"
            } else {
                "does not extend"
            },
            wrong.name(),
            decl.ty.name()
        ),
    })
}

/// The declaration of the state a tracked declaration is compared with. A resource the state
/// writes once is its declaration. The zone copies of a Transit Gateway attachment or route
/// table, and the default table that writes its gateway's address, share an address: the one
/// with the same label, else one of the same kind the model's declaration does not differ from,
/// else the first of the same kind (docs/tgw-route-tables.md, Drift).
fn paired<'s>(skeleton: &'s Skeleton, t: &Tracked) -> Option<&'s Decl> {
    let all: Vec<&Decl> = skeleton.decls_of(&t.address);
    if all.len() <= 1 {
        return all.first().copied();
    }
    if let Some(d) = all.iter().find(|d| d.label == t.label) {
        return Some(d);
    }
    let same: Vec<&Decl> = all
        .iter()
        .copied()
        .filter(|d| d.ty.kind() == t.kind)
        .collect();
    same.iter()
        .copied()
        .find(|d| t.view.differences(&state_view(skeleton, d)).is_empty())
        .or_else(|| same.first().copied())
        .or_else(|| skeleton.decl(&t.address))
        .or_else(|| all.first().copied())
}

/// The declarations of the model that take marks, each with whether it says that they are written, and whether
/// it names a resource.
fn taking_marks(model: &Model) -> impl Iterator<Item = (bool, bool)> + '_ {
    let components = model.components.iter();
    let sets = model.permission_sets.iter();
    let policies = model.policies.iter();
    let guardrails = model.guardrails.iter();
    components
        .map(|c| (c.marked, c.terraform.is_some()))
        .chain(sets.map(|s| (s.marked, s.terraform.is_some())))
        .chain(policies.map(|x| (x.marked, x.terraform.is_some())))
        .chain(guardrails.map(|g| (g.marked, g.terraform.is_some())))
}

/// Every declaration that takes marks says that they are written.
fn is_marked(model: &Model) -> bool {
    taking_marks(model).all(|(marked, _)| marked)
}

fn written_with_marks(model: &Model) -> bool {
    taking_marks(model).any(|(marked, _)| marked)
}

/// How many declarations of resources have no `marked: true`, of a model whose permissions are compared: those of a
/// file that `import terraform` wrote before it wrote marks, and hand-written ones. Their marks are not compared.
pub fn without_marks(model: &Model) -> usize {
    match model.asks_of_permissions() {
        true => taking_marks(model)
            .filter(|(marked, resource)| *resource && !marked)
            .count(),
        false => 0,
    }
}

/// The guardrails that no state shows, by label: one that the model lacks would leave a check without a doubt that
/// the state calls for. One that the state settles only keeps a check from being decided.
fn unread_differences(model: &Model, skeleton: &Skeleton) -> Vec<Finding> {
    let views = ModelView {
        model,
        internet: None,
    };
    let mut out = Vec::new();
    for decl in skeleton.decls.iter().filter(|d| d.is_unread()) {
        let mut all = model.unread_guardrails.iter();
        let Some(g) = all.find(|g| g.label == decl.label) else {
            out.push(Finding {
                code: Code::DriftUnmodeled,
                span: None,
                message: format!(
                    "the state does not show {}, and no guardrail has that label",
                    quoted(&decl.label)
                ),
            });
            continue;
        };
        let differences = views
            .guardrail_view(g)
            .permission_differences(&state_view(skeleton, decl));
        if !differences.is_empty() {
            out.push(Finding {
                code: Code::DriftMismatch,
                span: Some(g.span),
                message: format!(
                    "`{}` differs from what the state leaves out: {}",
                    g.name,
                    differences.join("; ")
                ),
            });
        }
    }
    out
}

/// The differences between `model` and `state`, in the order of the declarations of the model,
/// then the resources of the state the model does not declare.
pub fn drift(model: &Model, state: &State) -> Result<Vec<Finding>, BuildError> {
    // The security is compared only for a model that checks it.
    let security = model.asks_of_connections();
    // The permissions are compared only for a model that asks about them (Decision D-existing).
    let permissions = model.asks_of_permissions();
    let written = build(state)?;
    // What a declaration without `marked: true` is compared with.
    let before = match permissions && !is_marked(model) {
        true => Some(build(&state.without_marks())?),
        false => None,
    };
    let read_for = |found: &View| match &before {
        Some(before) if !found.marked => before,
        _ => &written,
    };
    let skeleton = &written;
    let compared = |d: &&Decl| security || d.ty != Ty::Firewall;
    let in_state: BTreeSet<&Address> = state.resources.iter().map(|r| &r.address).collect();
    let tracked = tracked(model, security, permissions);
    let missing: BTreeSet<Address> = tracked
        .iter()
        .filter(|t| !in_state.contains(&t.address))
        .map(|t| t.address.clone())
        .collect();

    // The firewalls of a model that checks the security whose rule the state has but makes no
    // `Firewall` of: disabled, a deny rule, or an egress rule (docs/compromise.md, S2b). Each is
    // a `DriftKind`, and, as a firewall the state does not have, no reference to it is compared.
    let no_firewall: BTreeSet<Address> = tracked
        .iter()
        .filter(|t| security && t.kind == Kind::Firewall && !missing.contains(&t.address))
        .filter(|t| {
            state
                .get(&t.address)
                .is_some_and(|r| r.tf_type == GCP_FIREWALL)
                && skeleton.decl(&t.address).is_none()
        })
        .map(|t| t.address.clone())
        .collect();
    // The Cloudflare roles of the model whose record or load balancer the state has but makes no
    // role of (C2's `DriftKind`). A zone's `forwardsTo` is compared without them, so that one
    // change of the state gives one finding (docs/compromise.md, S2c drift check).
    let no_role: BTreeSet<Address> = tracked
        .iter()
        .filter(|t| t.kind == Kind::Role && !missing.contains(&t.address))
        .filter(|t| {
            state.get(&t.address).is_some_and(|r| {
                matches!(
                    r.tf_type.as_str(),
                    "cloudflare_dns_record" | "cloudflare_load_balancer"
                )
            }) && skeleton.decl(&t.address).is_none()
        })
        .map(|t| t.address.clone())
        .collect();
    let apart: BTreeSet<Address> = &(&missing | &no_firewall) | &no_role;

    let written: BTreeSet<&Address> = tracked.iter().map(|t| &t.address).collect();
    // The resources of a declaring type that no declaration writes. The model cannot name
    // them, so a reference to one from a resource that is written is not a difference.
    let unwritten: BTreeSet<Address> = state
        .resources
        .iter()
        .filter(|r| {
            skeleton.decls_of(&r.address).iter().any(compared) && !written.contains(&r.address)
        })
        .map(|r| r.address.clone())
        .collect();

    let mut findings = Vec::new();
    for t in &tracked {
        let at = quoted(t.address.as_str());
        if missing.contains(&t.address) {
            findings.push(Finding {
                code: Code::DriftMissing,
                span: Some(t.span),
                message: format!(
                    "`{}` writes terraform {at}, which the state does not have",
                    t.name
                ),
            });
            continue;
        }
        // A firewall of a model with no `resistsCompromise` is only checked to be in the state.
        if t.kind == Kind::Firewall && !security {
            continue;
        }
        // The guardrails of one resource are told apart by label: one the state no longer makes
        // is gone, though its resource is there (an account moved out of an SCP's target). As
        // for sets, this is checked with or without a `cannot`; the fields only with one
        // (docs/guardrail-import.md, Decision 15).
        if t.kind == Kind::Guardrail
            && !skeleton
                .decls_of(&t.address)
                .iter()
                .any(|d| d.ty == Ty::Guardrail && d.label == t.label)
        {
            findings.push(Finding {
                code: Code::DriftMissing,
                span: Some(t.span),
                message: format!(
                    "`{}` writes terraform {at} as {}, which the state does not make",
                    t.name,
                    quoted(&t.label)
                ),
            });
            continue;
        }
        // A resource of a type no mapping declares is in the state, but there is nothing to
        // compare it with. A DNS record and a load balancer are the exceptions: the role of one
        // the state makes none for says traffic goes through Cloudflare when it no longer does.
        let skeleton = read_for(&t.view);
        let Some(decl) = paired(skeleton, t).filter(compared) else {
            if no_firewall.contains(&t.address) {
                findings.push(Finding {
                    code: Code::DriftKind,
                    span: Some(t.span),
                    message: format!(
                        "`{}` is a firewall, but the state's {at} makes none: a rule is a \
                         firewall when it is an enabled ingress rule that allows",
                        t.name
                    ),
                });
                continue;
            }
            let why = match state.get(&t.address).map(|r| r.tf_type.as_str()) {
                Some("cloudflare_dns_record") => Some(
                    "a record is a role when Cloudflare proxies it (type A, AAAA or CNAME), it \
                     is the first of its host name, and no load balancer has the name",
                ),
                Some("cloudflare_load_balancer") => {
                    Some("a load balancer is a role when it is enabled and no rule answers every request with a fixed response")
                }
                _ => None,
            };
            if let Some(why) = why.filter(|_| t.kind == Kind::Role) {
                findings.push(Finding {
                    code: Code::DriftKind,
                    span: Some(t.span),
                    message: format!(
                        "`{}` is a role, but the state's {at} makes none: {why}",
                        t.name
                    ),
                });
            }
            continue;
        };
        if decl.ty.kind() != t.kind {
            findings.push(Finding {
                code: Code::DriftKind,
                span: Some(t.span),
                message: format!(
                    "`{}` is a {}, but the state's {at} is a {} (`{}`)",
                    t.name,
                    t.kind.word(),
                    decl.ty.kind().word(),
                    decl.ty.name()
                ),
            });
            continue;
        }
        if let Some(finding) = group_finding(t, skeleton, decl, &at) {
            findings.push(finding);
            continue;
        }
        let mut expected = state_view(skeleton, decl).without(&unwritten);
        if !security {
            expected = expected.without_security();
        }
        if !permissions {
            expected = expected.without_permissions();
        }
        let mut found = t.view.clone().without(&apart);
        if let Some(roles) = &mut found.roles {
            roles.retain(|role| fulfilled_by_resources(skeleton, role));
        }
        if let (Some(expected), Some(found)) = (&mut expected.channel, &found.channel) {
            expected.leave_out(found, skeleton, &t.address, |part| {
                let own = tracked.iter().find(|x| &x.address == part)?;
                own.view.runs_as.as_ref()
            });
        }
        expected.narrow(&found, skeleton, &t.address);
        let differences = found.differences(&expected);
        if !differences.is_empty() {
            findings.push(Finding {
                code: Code::DriftMismatch,
                span: Some(t.span),
                message: format!(
                    "`{}` differs from the state's {at}: {}",
                    t.name,
                    differences.join("; ")
                ),
            });
        }
    }

    // The permission sets of the model outside the state, written with no `terraform`, are
    // compared with the identity of the same label (docs/iam-import.md, drift).
    if permissions {
        let views = ModelView {
            model,
            internet: None,
        };
        for (i, s) in model.permission_sets.iter().enumerate() {
            if s.terraform.is_some() {
                continue;
            }
            let identity = Identity::Credential(s.label.clone());
            let found = views
                .permission_set(PermissionSetId(i as u32))
                .without(&apart);
            let skeleton = read_for(&found);
            let Some(decl) = skeleton.decls.iter().find(|d| d.identity == identity) else {
                continue;
            };
            let expected = state_view(skeleton, decl).without(&unwritten);
            let differences = found.permission_differences(&expected);
            if !differences.is_empty() {
                findings.push(Finding {
                    code: Code::DriftMismatch,
                    span: Some(s.span),
                    message: format!(
                        "`{}` differs from the state's identity {}: {}",
                        s.name,
                        quoted(&s.label),
                        differences.join("; ")
                    ),
                });
            }
        }
    }

    // A secret the state proves and holds no resource of has no `terraform` either, and is compared
    // with the declaration of its label (docs/data-policies.md, Decision 9). So are the calls of a function
    // (docs/callers.md, Decision 5), of which a check of the connections asks who sends.
    for decl in &skeleton.decls {
        let calls = decl.channel().is_some();
        if !is_made(&decl.identity) || !(permissions || (security && calls)) {
            continue;
        }
        let views = ModelView {
            model,
            internet: None,
        };
        let same = |c: &crate::model::Component| c.terraform.is_none() && c.label == decl.label;
        let Some(i) = model.components.iter().position(same) else {
            findings.push(Finding {
                code: Code::DriftUnmodeled,
                span: None,
                message: format!(
                    "the state {} {}, and no declaration has the label {}",
                    if calls { "shows" } else { "proves" },
                    decl.label,
                    quoted(&decl.label)
                ),
            });
            continue;
        };
        let id = ComponentId(i as u32);
        let found = views.component(id).without(&apart);
        let skeleton = read_for(&found);
        let same = |d: &&Decl| d.identity == decl.identity;
        let decl = skeleton.decls.iter().find(same).unwrap_or(decl);
        let mut expected = state_view(skeleton, decl).without(&unwritten);
        let mut differences = Vec::new();
        if let (true, Identity::Resource(at)) = (security && calls, &decl.identity) {
            if let (Some(expected), Some(found)) = (&mut expected.channel, &found.channel) {
                expected.leave_out(found, skeleton, at, |part| {
                    let own = tracked.iter().find(|x| &x.address == part)?;
                    own.view.runs_as.as_ref()
                });
            }
            differences.extend(found.security_differences(&expected));
        }
        if permissions {
            differences.extend(found.permission_differences(&expected));
        }
        if !differences.is_empty() {
            findings.push(Finding {
                code: Code::DriftMismatch,
                span: Some(model.components[i].span),
                message: format!(
                    "`{}` differs from {} of the state: {}",
                    model.components[i].name,
                    decl.label,
                    differences.join("; ")
                ),
            });
        }
    }

    if permissions && written_with_marks(model) {
        findings.extend(unread_differences(model, skeleton));
    }

    // The zone copies of a Transit Gateway table or attachment, and the default table under its
    // gateway, share an address: one the model leaves out is a copy fewer, not an unwritten
    // resource. A copy whose label no declaration has is reported, as many as are missing.
    for r in &state.resources {
        let copies: Vec<&Decl> = skeleton
            .decls_of(&r.address)
            .into_iter()
            .filter(|d| compared(d))
            .collect();
        let mine: Vec<&Tracked> = tracked.iter().filter(|t| t.address == r.address).collect();
        if copies.len() <= 1 || mine.is_empty() || mine.len() >= copies.len() {
            continue;
        }
        let gone = copies
            .iter()
            .filter(|d| !mine.iter().any(|t| t.label == d.label))
            .take(copies.len() - mine.len());
        for d in gone {
            findings.push(Finding {
                code: Code::DriftUnmodeled,
                span: None,
                message: format!(
                    "{} ({}) is in the state, and no declaration writes its copy `{}`",
                    quoted(r.address.as_str()),
                    r.tf_type,
                    d.label
                ),
            });
        }
    }

    for r in &state.resources {
        if unwritten.contains(&r.address) {
            findings.push(Finding {
                code: Code::DriftUnmodeled,
                span: None,
                message: format!(
                    "{} ({}) is in the state, and no declaration writes it as `terraform`",
                    quoted(r.address.as_str()),
                    r.tf_type
                ),
            });
        }
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::{compared, ChannelView, Kind};
    use crate::types::Root;

    /// The fields of a kind that `drift` does not read.
    fn not_compared(kind: Kind) -> &'static [&'static str] {
        match kind {
            Kind::Component => &[
                "scope",
                "backupInterval",
                "maxRestore",
                "retention",
                "flushes",
                "backsUp",
                "compromisable",
                "address",
                // The user's word, as `noUnseenDenials` of an account is.
                "noUnseenCallers",
            ],
            Kind::PermissionSet => &["anyone", "createdBy", "requires"],
            Kind::Role => &[
                "degradedBelow",
                "replicas",
                "spreadOver",
                "acks",
                "interchangeable",
                "slaAcross",
                "mode",
                "switchover",
                "failback",
                "withoutStandby",
                "fencing",
                "replication",
                "maxLag",
                // A shard role's members and zones are compared at its nodes
                // (docs/cluster-mode.md).
                "quorum",
                "fulfils",
            ],
            Kind::Network => &["cidr"],
            // Decision 15 compares what binds and lifts it; its own patterns' scope is the set's
            // account, compared at the set.
            Kind::Guardrail => &["account"],
            _ => &[],
        }
    }

    /// Who may send, where the state shows it in part: an `override` that settles it is no difference, and one that leaves
    /// out whom the state shows is.
    #[test]
    fn who_else_sends_is_the_users_word_where_the_state_does_not_show_it() {
        let view = |send_all, unread, senders: &[&str]| ChannelView {
            send_all,
            unread,
            senders: senders.iter().map(|s| s.to_string()).collect(),
            ..ChannelView::default()
        };
        let state = view(false, true, &["a"]);
        let none: Vec<String> = Vec::new();
        assert_eq!(state.differences_of_senders(&state, false), none);
        for settled in [
            view(false, false, &["a"]),
            view(false, false, &["a", "b"]),
            view(true, false, &[]),
        ] {
            assert_eq!(settled.differences_of_senders(&state, true), none);
            assert!(!settled.differences_of_senders(&state, false).is_empty());
        }
        assert_eq!(
            view(false, false, &["b"]).differences_of_senders(&state, true),
            ["senders: model [`b`], state [`a`]"]
        );
        // The state shows everybody who may send, so there is nothing to settle.
        let whole = view(false, false, &["a"]);
        assert_eq!(
            state.differences_of_senders(&whole, true),
            ["sendersUnread: model true, state false"]
        );
        assert_eq!(
            view(true, false, &[]).differences_of_senders(&whole, true),
            ["sendersAll: model true, state false"]
        );
    }

    /// Every field of a kind `drift` follows is either in [`compared`] or named as one it does
    /// not read, so a new field is not left out of [`compared`] unnoticed, and a misspelt name in
    /// [`compared`] leaves its field in neither.
    #[test]
    fn every_field_is_known_to_be_compared_or_not() {
        let figures = [
            "label",
            "description",
            "type",
            "sla",
            "estimate",
            "mtbf",
            "mttr",
            "maxRepair",
            "monthlyCost",
        ];
        let kinds = [
            (Root::Network, Kind::Network),
            (Root::Link, Kind::Link),
            (Root::Component, Kind::Component),
            (Root::Role, Kind::Role),
            (Root::Firewall, Kind::Firewall),
            (Root::PermissionSet, Kind::PermissionSet),
            (Root::Guardrail, Kind::Guardrail),
        ];
        for (root, kind) in kinds {
            for spec in root.fields() {
                let read = compared(kind, spec.name, true, true);
                let unread =
                    figures.contains(&spec.name) || not_compared(kind).contains(&spec.name);
                assert!(
                    read != unread,
                    "`{}` of a {}: list it in `compared` or as a field drift does not read",
                    spec.name,
                    root.word()
                );
            }
        }
        // The security is read only for a model that checks who connects.
        assert!(!compared(Kind::Component, "guardedBy", false, true));
        assert!(!compared(Kind::Firewall, "allows", false, true));
        assert!(compared(Kind::Firewall, "terraform", false, false));
        // The permissions are read only for a model with a `cannot`.
        assert!(!compared(Kind::Component, "runsAs", true, false));
        assert!(!compared(Kind::PermissionSet, "allow", true, false));
        assert!(compared(Kind::PermissionSet, "trusts", false, true));
        assert!(!compared(Kind::Guardrail, "bounds", true, false));
        assert!(compared(Kind::Guardrail, "managedFrom", false, true));
    }
}
