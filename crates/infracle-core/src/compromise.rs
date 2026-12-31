//! Compromise resilience (docs/compromise.md): how many components an attacker must take over
//! to connect to a target, as exact minimal compromise sets.
//!
//! The attacker stands on positions: the network it starts on, a component it took over, or a
//! relay it sends requests through. From a position it connects to a component when the route
//! tables carry packets from a network of the position to one of the component's, and one of
//! the component's firewalls admits the source the packet shows: the position's, or the last
//! NAT on the way (docs/forwarding.md, G1). Every element is up. Routes come from
//! [`crate::network::arrivals`]; nothing here reads a route table.
//!
//! A channel (a queue or a topic, `deliversTo`, docs/compromise.md S3) is entered by permission,
//! not by connection: the attacker puts a message in it from the origin or from a component it
//! took over when the channel's senders allow, whatever the routes and firewalls say, and the
//! message is delivered to the members of the roles the channel delivers to.
//!
//! A call through the provider is such a message, and the two kinds of step meet at a relay (docs/callers.md, Decision 2):
//! a message that is delivered to one puts the attacker there, and a relay puts its requests into the channels it forwards
//! to. What the model does not say, who else sends to a channel (`sendersUnread`) and who calls a function that the import
//! wrote, is supposed the wide way before a check is called met ([`Attack::rests_on`]).

use crate::diag::{Code, Diagnostic};
use crate::ids::*;
use crate::minimal::minimal_sets;
use crate::model::*;
use crate::network::{ancestors_or_self, arrivals, on_the_way, Seen};
use crate::permissions::join::{Joined, Outcome};
use crate::stop::{Stop, Stopped};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

/// The largest minimal compromise set listed when nothing asks for another.
pub const DEFAULT_MAX_SET: usize = 3;

/// Who opens a connection: the attacker on its starting network, or a component, which is a
/// taken-over component or a relay passing a request on in its own name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Actor {
    Network(NetworkId),
    Component(ComponentId),
    /// Whoever sent the message that got to a relay which keeps the source: nobody says from which address, so it may be
    /// any that a firewall names.
    Unsaid,
}

/// The sources a relay that keeps the source (`keepsSource`) carries to what it forwards to:
/// whoever connected to it, and what that one carried. Empty for any other position.
pub(crate) type Kept = BTreeSet<Actor>;

/// Where the attacker stands.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Position {
    Origin(NetworkId),
    /// A component the attacker took over: it connects anywhere the routes and firewalls let
    /// the component.
    Owned(ComponentId),
    /// A relay the attacker sends requests through: it connects only to the members of the
    /// roles it forwards to, and a firewall there admits it or one of the sources it kept.
    Relay(ComponentId, Kept),
    /// A channel the attacker can put a message in. It delivers to its consumers: a consumer
    /// that is a channel carries the message on, one that runs code can be taken over.
    Channel(ComponentId),
}

/// The minimal compromise sets of one `resistsCompromise`.
#[derive(Clone, Debug)]
pub struct CompromiseReport {
    /// The index of the check in `model.compromise`.
    pub check: usize,
    /// With permissions: how the first set of an unmet check gets there.
    pub chain: Vec<String>,
    /// The largest set searched: `--max-set`, or `n` when it is larger.
    pub limit: usize,
    /// Every minimal compromise set of at most `limit` components, by size and then by
    /// name; each set's components by name. The empty set, when there is one, is the only set.
    pub sets: Vec<Vec<ComponentId>>,
    pub verdict: CompromiseVerdict,
}

/// The verdict of one `resistsCompromise`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompromiseVerdict {
    /// No minimal set has `n` components or fewer.
    Met,
    Unmet,
    /// Nothing is known about reaching the target: it (every member, for a role) attaches to
    /// no network, so no route reaches it, and a model that forgot `attaches` is not called
    /// safe.
    NotDecided(&'static str),
    /// With permissions: the sets are those of what the model says, and it leaves out what could add a smaller one.
    Unsaid(String),
}

/// Why a check whose target is on no network is not decided.
pub const NO_NETWORK: &str = "the target attaches to no network";
/// Why a check whose origin reaches nothing is not decided (docs/compromise.md, S2a): the routes
/// carry the attacker to no component, firewalls aside.
pub const NO_REACH: &str = "the origin reaches no component";
/// Why a check given up (`Stop`) is not decided.
pub const STOPPED: &str = "Stopped: given up at the deadline or on a cancel";

/// Whom the model does not name, where somebody may send or call: the channels with `sendersUnread`, and the functions and
/// services of an import that may have callers no state shows (docs/callers.md, Decisions 3 and 4).
pub(crate) fn unnamed(model: &Model) -> HashSet<ComponentId> {
    let all = (0..model.components.len() as u32).map(ComponentId);
    all.filter(|&x| {
        let c = model.component(x);
        c.senders_unread && !c.delivers_to.is_empty() || model.may_have_unseen_callers(x)
    })
    .collect()
}

/// Why a check that rests on what the model leaves open is not decided: the channels and the called parts of `opened`, and
/// the parts on no network of `loose`. Each part is named once.
pub(crate) fn unsaid(
    model: &Model,
    opened: &BTreeSet<ComponentId>,
    loose: &BTreeSet<ComponentId>,
) -> String {
    let names = |parts: &mut dyn Iterator<Item = &ComponentId>| {
        let mut names: Vec<&str> = parts.map(|&c| model.component(c).name.as_str()).collect();
        names.sort_unstable();
        (names.len(), names.join(", "))
    };
    let unread = |c: &&ComponentId| model.component(**c).senders_unread;
    let mut out = Vec::new();
    let (n, channels) = names(&mut opened.iter().filter(unread));
    if n > 0 {
        out.push(format!("the senders of {channels} are not all read"));
    }
    let (n, called) = names(&mut opened.iter().filter(|c| !unread(c)));
    if n > 0 {
        out.push(format!(
            "{called} may have callers that the model does not name"
        ));
    }
    let (n, loose) = names(&mut loose.iter().filter(|c| !opened.contains(c)));
    if n > 0 {
        let verb = if n == 1 { "attaches" } else { "attach" };
        out.push(format!("{loose} {verb} to no network"));
    }
    out.join("; ")
}

/// What the attacker gets to from somewhere without taking anything over.
#[derive(Default)]
struct Free {
    /// The target is among it.
    hits: bool,
    /// What he can take over next.
    near: HashSet<ComponentId>,
}

/// The connections of one model, worked out once and kept.
pub struct Attack<'m> {
    model: &'m Model,
    /// For each destination network, the networks the routes carry packets to it from, and the
    /// sources those packets can show there.
    reach: HashMap<NetworkId, HashMap<NetworkId, HashSet<Seen>>>,
    /// The sources `actor`'s packets can show at `x`; empty when no route carries them.
    routes: HashMap<(Actor, ComponentId), Vec<Seen>>,
    admits: HashMap<(Actor, ComponentId), bool>,
    /// The components that deliver (`deliversTo`): never the target of a connection.
    channels: Vec<ComponentId>,
    /// By channel that names its senders, the components they are.
    senders: HashMap<ComponentId, HashSet<ComponentId>>,
    /// What some channel delivers to.
    fed: HashSet<ComponentId>,
    /// By relay, what it forwards to.
    behind: HashMap<ComponentId, HashSet<ComponentId>>,
    /// What the provider calls ([`Model::is_called`]).
    called: HashSet<ComponentId>,
    /// The components on no network that are read as on every one ([`Attack::anywhere`]).
    loose: HashSet<ComponentId>,
    /// The channels and the called components that a plain check reads as open to anybody ([`Attack::rests_on`]).
    opened: HashSet<ComponentId>,
    /// The attacker of the plain checks where all that the model leaves open is.
    wide: Option<Box<Attack<'m>>>,
    /// What the checks with permissions ask, from the first of them on.
    joined: Option<Box<Joined<'m>>>,
    stop: Stop,
}

impl<'m> Attack<'m> {
    pub fn new(model: &'m Model) -> Self {
        let all = || (0..model.components.len() as u32).map(ComponentId);
        let members = |roles: &[RoleId]| -> HashSet<ComponentId> {
            roles.iter().flat_map(|&r| model.flat_members(r)).collect()
        };
        let channels: Vec<ComponentId> = all()
            .filter(|&c| !model.component(c).delivers_to.is_empty())
            .collect();
        let senders = channels.iter().filter_map(|&ch| {
            let Senders::Named(list) = &model.component(ch).senders else {
                return None;
            };
            let named = list.iter().flat_map(|s| match *s {
                Sender::Component(c) => vec![c],
                Sender::Role(r) => model.flat_members(r),
            });
            Some((ch, named.collect()))
        });
        let relays = all().filter(|&c| !model.component(c).forwards_to.is_empty());
        Attack {
            model,
            reach: HashMap::new(),
            routes: HashMap::new(),
            admits: HashMap::new(),
            senders: senders.collect(),
            fed: channels
                .iter()
                .flat_map(|&c| members(&model.component(c).delivers_to))
                .collect(),
            behind: relays
                .map(|c| (c, members(&model.component(c).forwards_to)))
                .collect(),
            called: all().filter(|&c| model.is_called(c)).collect(),
            channels,
            opened: HashSet::new(),
            wide: None,
            loose: HashSet::new(),
            joined: None,
            stop: Stop::never(),
        }
    }

    /// The same attacker, where each component of `loose`, none of which attaches to a network, may be on
    /// any: what a check asks to find out whether its `met` rests on a missing `attaches`
    /// (docs/permission-questions.md, Implemented (P52e)). Not to each does anybody connect
    /// ([`Attack::may_enter`]).
    pub(crate) fn anywhere(model: &'m Model, loose: HashSet<ComponentId>) -> Self {
        Attack {
            loose,
            ..Attack::new(model)
        }
    }

    pub(crate) fn is_loose(&self, x: ComponentId) -> bool {
        self.loose.contains(&x)
    }

    /// Whether some channel delivers to `x`.
    fn is_fed(&self, x: ComponentId) -> bool {
        self.fed.contains(&x)
    }

    /// Whether some relay forwards to `x`.
    fn is_behind(&self, x: ComponentId) -> bool {
        self.behind.values().any(|members| members.contains(&x))
    }

    /// Whether anybody may connect to `x`, which is on no network and read as on any. To what the provider calls nobody
    /// does (docs/callers.md, Decision 4): a relay in front of it calls it ([`Attack::invoked`]).
    fn may_enter(&self, x: ComponentId) -> bool {
        !self.called.contains(&x) && !self.by_message_alone(x)
    }

    /// Whether a relay that forwards to `x` is on no network, so that nobody knows who gets to it.
    fn is_behind_the_unknown(&self, x: ComponentId) -> bool {
        let mut relays = self.behind.iter();
        relays.any(|(&r, to)| to.contains(&x) && self.model.component(r).attaches.is_unwritten())
    }

    /// Whether the messages of a channel are all that gets to `x`, by what the model says: somebody wrote it, a
    /// channel delivers to it, and it has no firewall, forwards nothing and is behind no relay, each of which speaks of
    /// connections. The import leaves `attaches` out for a function or a service that the internet may call, so what
    /// it wrote says nothing here.
    fn by_message_alone(&self, x: ComponentId) -> bool {
        let c = self.model.component(x);
        self.is_fed(x)
            && c.terraform.is_none()
            && !c.marked
            && c.guarded_by.is_empty()
            && c.forwards_to.is_empty()
            && !self.is_behind(x)
    }

    /// The same attacker, giving up a check when `stop` says so before it starts.
    pub fn stopping(mut self, stop: Stop) -> Self {
        self.stop = stop;
        self
    }

    /// Every check's report, in the order of `model.compromise`.
    pub fn reports(&mut self, max_set: usize) -> Vec<CompromiseReport> {
        (0..self.model.compromise.len())
            .map(|i| self.report(i, max_set))
            .collect()
    }

    /// The minimal compromise sets of one check, up to `max(max_set, n)` components.
    pub fn report(&mut self, check: usize, max_set: usize) -> CompromiseReport {
        let c = &self.model.compromise[check];
        let (target, origin, n) = (c.target, c.origin, c.n as usize);
        let limit = max_set.max(n);
        if self.stop.check().is_err() {
            return CompromiseReport {
                check,
                limit,
                chain: Vec::new(),
                sets: Vec::new(),
                verdict: CompromiseVerdict::NotDecided(STOPPED),
            };
        }
        let model = self.model;
        if c.permissions {
            return self.joined_report(check, limit);
        }
        let undecided = |why| CompromiseReport {
            check,
            limit,
            chain: Vec::new(),
            sets: Vec::new(),
            verdict: CompromiseVerdict::NotDecided(why),
        };
        let members = self.members(target);
        // A channel attaches to no network and is reached by sending, not by routes; so is a
        // member of a role some channel delivers to (docs/compromise.md, Additions to S3a). Whoever calls a function is
        // another doubt, which names it, or the model says that it holds them all.
        let silent = members.iter().all(|&m| {
            model.component(m).attaches.is_unwritten() && !self.is_channel(m) && !self.is_fed(m)
        });
        let called = |&m: &ComponentId| self.called.contains(&m) && !self.is_behind_the_unknown(m);
        if silent
            && !members.iter().any(|&m| model.may_have_unseen_callers(m))
            && !(members.iter().all(called) && !members.is_empty())
        {
            return undecided(NO_NETWORK);
        }
        let Ok(sets) = self.minimal_sets(target, origin, limit) else {
            return undecided(STOPPED);
        };
        let verdict = if sets.iter().any(|s| s.len() <= n) {
            CompromiseVerdict::Unmet
        } else if self.is_lost(origin) {
            return undecided(NO_REACH);
        } else {
            match self.rests_on(target, origin, n) {
                Ok(None) => CompromiseVerdict::Met,
                Ok(Some(why)) => CompromiseVerdict::Unsaid(why),
                Err(Stopped) => return undecided(STOPPED),
            }
        };
        CompromiseReport {
            check,
            limit,
            chain: Vec::new(),
            sets,
            verdict,
        }
    }

    fn members(&self, target: Asset) -> Vec<ComponentId> {
        match target {
            Asset::Component(c) => vec![c],
            Asset::Role(r) => self.model.flat_members(r),
        }
    }

    /// Whether the routes carry the attacker on `origin` to no component: one may be missing. In a model that somebody
    /// wrote, a channel that anybody may use says that he thought of the ways in (docs/compromise.md, Points interpreted
    /// in S3a). A function of an import, and senders that are not read, say no such thing (docs/callers.md, Implemented
    /// (P54a)).
    fn is_lost(&mut self, origin: NetworkId) -> bool {
        let sends = self.channels.iter().any(|&c| self.may_send(c, None));
        if sends && !self.model.reads_calls() {
            return false;
        }
        let all = (0..self.model.components.len() as u32).map(ComponentId);
        let starts = self.starts(origin);
        !all.into_iter().any(|x| {
            let mut starts = starts.iter();
            starts.any(|&n| !self.routes_carry(Actor::Network(n), x).is_empty())
        })
    }

    /// What a plain check that no set of at most `n` takeovers reaches rests on: the parts of which the model leaves
    /// something open, so that he reaches the target with `n` when it is so. None when he does not even then.
    ///
    /// Every rule only adds, so all that is open at once is the widest reading, and it is asked first. Of what the way
    /// there uses, each that can be closed again is left out, so the check changes with all that are named and with no
    /// fewer.
    fn rests_on(
        &mut self,
        target: Asset,
        origin: NetworkId,
        n: usize,
    ) -> Result<Option<String>, Stopped> {
        let model = self.model;
        let opened = unnamed(model);
        // Nobody knows to whom a relay on no network connects. That matters once a message gets to it.
        let relays = self.behind.iter();
        let lost = relays.filter(|(&x, to)| self.is_sent_astray(x, to));
        let loose: HashSet<ComponentId> = lost.map(|(&x, _)| x).collect();
        if opened.is_empty() && loose.is_empty() {
            return Ok(None);
        }
        let stop = self.stop.clone();
        let wide = self
            .wide
            .get_or_insert_with(|| Box::new(Attack::new(model).stopping(stop)));
        wide.suppose(opened, loose);
        let Some(way) = wide.way(target, origin, n)? else {
            return Ok(None);
        };
        let on_the_way = |set: &HashSet<ComponentId>| -> BTreeSet<ComponentId> {
            way.iter().copied().filter(|x| set.contains(x)).collect()
        };
        let (mut opened, mut loose) = (on_the_way(&wide.opened), on_the_way(&wide.loose));
        for x in way {
            let without = |set: &BTreeSet<ComponentId>| -> HashSet<ComponentId> {
                set.iter().copied().filter(|&y| y != x).collect()
            };
            let (fewer, attached) = (without(&opened), without(&loose));
            if (fewer.len(), attached.len()) == (opened.len(), loose.len()) {
                continue;
            }
            wide.suppose(fewer, attached);
            if wide.way(target, origin, n)?.is_some() {
                opened.remove(&x);
                loose.remove(&x);
            }
        }
        Ok(Some(unsaid(model, &opened, &loose)))
    }

    /// Whether `x` is a relay on no network that a message gets to: the model speaks of who uses it, and not of where it is.
    fn is_sent_astray(&self, x: ComponentId, to: &HashSet<ComponentId>) -> bool {
        let comp = self.model.component(x);
        comp.attaches.is_unwritten()
            && !self.is_channel(x)
            && crate::permissions::join::needs_a_network(comp)
            && (self.is_fed(x) || self.called.contains(&x))
            && !to.is_empty()
    }

    /// Reads each of `opened` as open to anybody, and each of `loose` as on every network.
    fn suppose(&mut self, opened: HashSet<ComponentId>, loose: HashSet<ComponentId>) {
        if self.loose != loose {
            self.routes.clear();
            self.admits.clear();
        }
        self.opened = opened;
        self.loose = loose;
    }

    /// The components on a way to the target with at most `n` takeovers, in the order of the way, and the members of the
    /// target. None when there is no way.
    fn way(
        &mut self,
        target: Asset,
        origin: NetworkId,
        n: usize,
    ) -> Result<Option<Vec<ComponentId>>, Stopped> {
        let Some(set) = self.search(target, origin, n, true)?.pop() else {
            return Ok(None);
        };
        let allowed: HashSet<ComponentId> = set.into_iter().collect();
        let mut from: HashMap<Position, Position> = HashMap::new();
        let mut next: VecDeque<Position> = self
            .starts(origin)
            .into_iter()
            .map(Position::Origin)
            .collect();
        let starts: HashSet<Position> = next.iter().cloned().collect();
        while let Some(p) = next.pop_front() {
            if self.hits(&p, target) {
                let steps = std::iter::successors(Some(&p), |p| from.get(p));
                let mut way: Vec<ComponentId> = steps
                    .filter_map(|p| match p {
                        Position::Origin(_) => None,
                        Position::Owned(c) | Position::Relay(c, _) | Position::Channel(c) => {
                            Some(*c)
                        }
                    })
                    .collect();
                way.reverse();
                way.extend(self.members(target));
                let mut seen = HashSet::new();
                way.retain(|&x| seen.insert(x));
                return Ok(Some(way));
            }
            for to in self.moves(&p) {
                let closed = matches!(to, Position::Owned(c) if !allowed.contains(&c));
                if !closed && !starts.contains(&to) && !from.contains_key(&to) {
                    from.insert(to.clone(), p.clone());
                    next.push_back(to);
                }
            }
        }
        unreachable!("the search came to the target with this set")
    }

    fn joined(&mut self) -> &mut Joined<'m> {
        let (model, stop) = (self.model, &self.stop);
        self.joined
            .get_or_insert_with(|| Box::new(Joined::new(model, false, stop)))
    }

    /// [`Attack::report`] of a check with permissions.
    fn joined_report(&mut self, check: usize, limit: usize) -> CompromiseReport {
        let mut report = CompromiseReport {
            check,
            limit,
            chain: Vec::new(),
            sets: Vec::new(),
            verdict: CompromiseVerdict::NotDecided(STOPPED),
        };
        if let Ok((sets, outcome)) = self.joined().resists(check, limit) {
            report.sets = sets;
            report.verdict = match outcome {
                Outcome::Met => CompromiseVerdict::Met,
                Outcome::NotDecided(why) => CompromiseVerdict::Unsaid(why),
                Outcome::Unmet(chain) => {
                    report.chain = chain;
                    CompromiseVerdict::Unmet
                }
            };
        }
        report
    }

    /// The warnings of `check`, `compromise` and `verify` that need the attacker: `Unguarded` and
    /// `Untyped`, for the components the attacker of some check can
    /// connect to, allowed to take over anything, by his permissions too where the check reads them: `Unguarded` for a compromisable one with no
    /// firewall, `Untyped` for one with no `type` and no `compromisable`; then
    /// `UnrestrictedChannel` for each channel with no `senders` and no `sendersAll`. One per
    /// component and code, in declaration order, in that order of codes. A channel is never
    /// connected to, so it is neither `Unguarded` nor `Untyped`; what a channel delivers to is
    /// reached by a message, not a connection, so it is neither unless a taken-over component
    /// connects to it.
    pub fn warnings(&mut self) -> Vec<Diagnostic> {
        let model = self.model;
        let origins: BTreeSet<NetworkId> = model
            .compromise
            .iter()
            .filter(|c| !c.permissions)
            .map(|c| c.origin)
            .collect();
        let all: HashSet<ComponentId> = self.compromisable().collect();
        let mut found: BTreeSet<ComponentId> = BTreeSet::new();
        let mut untyped: BTreeSet<ComponentId> = BTreeSet::new();
        for origin in origins {
            for p in self.closure(origin, &all) {
                if matches!(p, Position::Channel(_)) {
                    continue;
                }
                let (actor, pool, kept) = self.pool(&p);
                let own = self.own(&p);
                for x in pool {
                    let comp = model.component(x);
                    if Actor::Component(x) == actor
                        || !(comp.untyped || comp.guarded_by.is_empty() && comp.compromisable)
                        || !self.can_connect(actor, own, kept, x)
                    {
                        continue;
                    }
                    if comp.untyped {
                        untyped.insert(x);
                    } else {
                        found.insert(x);
                    }
                }
            }
        }
        if model.joins_permissions() {
            for x in self.joined().near() {
                let comp = model.component(x);
                if comp.untyped {
                    untyped.insert(x);
                } else if comp.guarded_by.is_empty() && comp.compromisable {
                    found.insert(x);
                }
            }
        }
        found
            .into_iter()
            .map(|x| {
                let comp = model.component(x);
                Diagnostic::new(
                    Code::Unguarded,
                    comp.span,
                    format!(
                        "`{}` has no `guardedBy`: anyone the routes carry can connect to it",
                        comp.name
                    ),
                )
            })
            .chain(untyped.into_iter().map(|x| {
                let comp = model.component(x);
                Diagnostic::new(
                    Code::Untyped,
                    comp.span,
                    format!(
                        "`{}` has no `type` and no `compromisable`, and the attacker can connect \
                         to it: it is counted as one that cannot be taken over",
                        comp.name
                    ),
                )
            }))
            .chain(self.channels.iter().filter_map(|&x| {
                let comp = model.component(x);
                (comp.senders == Senders::Unwritten).then(|| {
                    Diagnostic::new(
                        Code::UnrestrictedChannel,
                        comp.span,
                        format!(
                            "`{}` has `deliversTo` and neither `senders` nor `sendersAll`: anyone \
                             is counted as able to put a message in it",
                            comp.name
                        ),
                    )
                })
            }))
            .chain(self.dead_entries())
            .chain(self.connects_to_functions())
            .chain(self.unattached())
            .chain(self.permissions_not_read())
            .collect()
    }

    /// `NeverConnects`: a firewall's `allows`, or a channel's `senders`, that names only parts
    /// that never act in the compromise checks. A part connects when it can be taken over or
    /// relays (`forwardsTo`); it sends only when it can be taken over, since a relay sends to
    /// what it forwards to alone. The subject
    /// of a `cannot` with footholds does both. A firewall that allows itself is left alone. Only in a
    /// model with a check.
    fn dead_entries(&self) -> Vec<Diagnostic> {
        let model = self.model;
        if !model.asks_of_connections() {
            return Vec::new();
        }
        let joins = model.joins_permissions();
        let subjects = crate::permissions::join::subjects(model);
        let acts = |x: ComponentId| model.component(x).compromisable || subjects.contains(&x);
        // What leaves by a NAT comes from it. A model without a check that joins the two halves is told as before.
        let carries = |x: ComponentId| joins && model.component(x).ty.as_deref() == Some("nat");
        let connects =
            |x: ComponentId| acts(x) || carries(x) || !model.component(x).forwards_to.is_empty();
        let guarded = |f: FirewallId| -> Vec<ComponentId> {
            (0..model.components.len() as u32)
                .map(ComponentId)
                .filter(|&x| model.component(x).guarded_by.contains(&f))
                .collect()
        };
        let mut out = Vec::new();
        for (i, fw) in model.firewalls.iter().enumerate() {
            let me = FirewallId(i as u32);
            for source in &fw.allows {
                let dead = match *source {
                    Source::Component(x) => (!connects(x)).then(|| model.component(x).name.clone()),
                    Source::Firewall(g) if g != me => {
                        let parts = guarded(g);
                        (!parts.is_empty() && !parts.iter().any(|&x| connects(x)))
                            .then(|| model.firewall(g).name.clone())
                    }
                    _ => None,
                };
                if let Some(name) = dead {
                    // Compute that a `pass` starts can be put behind the firewall that is named.
                    let started = joins && matches!(source, Source::Firewall(_));
                    let admits = match started {
                        true => "only compute that somebody starts by a `pass`",
                        false => "no attacker",
                    };
                    out.push(Diagnostic::new(
                        Code::NeverConnects,
                        fw.span,
                        format!(
                            "`{}` allows `{name}`, but nothing there can connect: no part can be \
                             taken over or has `forwardsTo`, so the rule admits {admits}",
                            fw.name
                        ),
                    ));
                }
            }
        }
        for &ch in &self.channels {
            let comp = model.component(ch);
            let Senders::Named(list) = &comp.senders else {
                continue;
            };
            for sender in list {
                let (name, parts) = match *sender {
                    Sender::Component(x) => (model.component(x).name.clone(), vec![x]),
                    Sender::Role(r) => {
                        let role = model.role(r);
                        (role.name.clone(), model.flat_members(r))
                    }
                };
                let sends = |&x: &ComponentId| acts(x) || self.calls(x, ch);
                if !parts.is_empty() && !parts.iter().any(sends) {
                    out.push(Diagnostic::new(
                        Code::NeverConnects,
                        comp.span,
                        format!(
                            "`{}` names `{name}` in `senders`, but it cannot be taken over, so \
                             the attacker never sends through it; if any caller's request \
                             becomes a message, write `sendersAll: true`",
                            comp.name
                        ),
                    ));
                }
            }
        }
        out
    }

    /// `ConnectsToFunction`: a relay that forwards to a function that somebody wrote, and to no channel that delivers to
    /// it. One that the import wrote is called ([`Attack::invoked`]). Only in a model with a check.
    fn connects_to_functions(&self) -> Vec<Diagnostic> {
        let model = self.model;
        if !model.asks_of_connections() {
            return Vec::new();
        }
        let function = |x: ComponentId| {
            let ty = model.component(x).ty.as_deref();
            !self.is_channel(x) && ty == Some("function") && !self.called.contains(&x)
        };
        let mut out = Vec::new();
        for (i, relay) in model.components.iter().enumerate() {
            let itself = ComponentId(i as u32);
            let Some(to) = self.behind.get(&itself) else {
                continue;
            };
            let calls = to.iter().filter(|&&x| self.is_channel(x));
            let called: HashSet<ComponentId> = calls.flat_map(|&ch| self.delivered(ch)).collect();
            let connected = to
                .iter()
                .filter(|&&x| x != itself && function(x) && !called.contains(&x));
            let mut names: Vec<&str> = connected
                .map(|&x| model.component(x).name.as_str())
                .collect();
            if names.is_empty() {
                continue;
            }
            names.sort_unstable();
            out.push(Diagnostic::new(
                Code::ConnectsToFunction,
                relay.span,
                format!(
                    "`{}` forwards to `{}`, which the provider calls: this is read as a connection, which a firewall or a \
                     missing route stops, and a call is stopped by neither; let `forwardsTo` name a role that a channel \
                     fulfils, with `senders: []` and `deliversTo` the role of what is called",
                    relay.name,
                    names.join("`, `")
                ),
            ));
        }
        out
    }

    /// `Unattached`: a component the compromise checks connect to or through (it has
    /// `guardedBy` or `forwardsTo`, is a member of a role some relay forwards to, or is a
    /// target) that attaches no network. A channel (one that writes `senders` or `deliversTo`,
    /// even empty) and a member of a role a channel delivers to are reached by a message, not
    /// a connection, so they are left alone, but for a relay, which then connects to what is behind it. To what the
    /// provider calls nobody connects, so it is told only where a firewall says that it is in a network. The permissions
    /// decide a store that is the target of a check with
    /// permissions. Only in a model with a check.
    fn unattached(&self) -> Vec<Diagnostic> {
        let model = self.model;
        if !model.asks_of_connections() {
            return Vec::new();
        }
        let joins = model.joins_permissions();
        let mut wanted: BTreeSet<ComponentId> = BTreeSet::new();
        for (i, c) in model.components.iter().enumerate() {
            let x = ComponentId(i as u32);
            if !c.guarded_by.is_empty() || !c.forwards_to.is_empty() {
                wanted.insert(x);
            }
            for &r in &c.forwards_to {
                wanted.extend(model.flat_members(r));
            }
        }
        for check in &model.compromise {
            let members = match check.target {
                Asset::Component(x) => vec![x],
                Asset::Role(r) => model.flat_members(r),
            };
            let asked = members.into_iter().filter(|&x| {
                !check.permissions || crate::permissions::join::needs_a_network(model.component(x))
            });
            wanted.extend(asked);
        }
        let mut by_message: HashSet<ComponentId> = HashSet::new();
        for (i, c) in model.components.iter().enumerate() {
            if c.senders != Senders::Unwritten || !c.delivers_to.is_empty() {
                by_message.insert(ComponentId(i as u32));
            }
            for &r in &c.delivers_to {
                by_message.extend(model.flat_members(r));
            }
        }
        let astray = |x: ComponentId| {
            let to = self.behind.get(&x);
            to.is_some_and(|to| self.is_sent_astray(x, to))
        };
        wanted
            .into_iter()
            .filter(|&x| {
                let c = model.component(x);
                let entered = by_message.contains(&x)
                    || self.called.contains(&x) && c.guarded_by.is_empty();
                c.attaches.is_unwritten() && !self.is_channel(x) && (!entered || astray(x))
            })
            .map(|x| {
                let comp = model.component(x);
                let read = match (joins, crate::permissions::join::needs_a_network(comp)) {
                    (false, _) if by_message.contains(&x) => "so nobody knows who connects to it, or to whom it passes on what a message brings, and a check that this decides is not decided",
                    (false, _) if self.called.contains(&x) => "so the compromise checks read it as connecting to nothing",
                    (false, _) => "so nothing connects to it or through it and the compromise checks read it as out of reach",
                    (true, false) => "so nothing connects to it or through it and a check that reads no permissions counts it as out of reach",
                    (true, true) => "so no check knows who connects to it or through it: one that reads permissions as well is not decided where that matters, and any other counts it as out of reach",
                };
                Diagnostic::new(
                    Code::Unattached,
                    comp.span,
                    format!("`{}` attaches no network, {read}; write `attaches`", comp.name),
                )
            })
            .collect()
    }

    /// `PermissionsNotRead`: a check that reads no permissions, in a model where some component that can be taken over
    /// runs as a set. A check with permissions of the same target and origin, and of as many components or more, has
    /// answered it: what is `met` there is `met` without them.
    fn permissions_not_read(&self) -> Vec<Diagnostic> {
        let model = self.model;
        let runs = |c: &&Component| c.compromisable && !c.runs_as.is_empty();
        let mut holders = model.components.iter().filter(runs);
        let Some(first) = holders.next() else {
            return Vec::new();
        };
        let more = match holders.count() {
            0 => "runs as a permission set".to_string(),
            1 => "and 1 other run as permission sets".to_string(),
            n => format!("and {n} others run as permission sets"),
        };
        let plain = model.compromise.iter().filter(|c| !c.permissions);
        plain
            .filter(|c| {
                !model.compromise.iter().any(|w| {
                    w.permissions && w.target == c.target && w.origin == c.origin && w.n >= c.n
                })
            })
            .map(|c| {
                Diagnostic::new(
                    Code::PermissionsNotRead,
                    c.span,
                    format!(
                        "this check follows connections and messages alone, and `{}` {more}: what these let an \
                         attacker do after a takeover is not counted; write `.withPermissions()`, here or on a \
                         second check of the same target",
                        first.name
                    ),
                )
            })
            .collect()
    }

    pub(crate) fn channels(&self) -> &[ComponentId] {
        &self.channels
    }

    pub(crate) fn is_channel(&self, c: ComponentId) -> bool {
        self.channels.contains(&c)
    }

    /// The attacker may put a message in channel `ch`, from the origin (`None`) or from a
    /// component it took over: the channel lets everyone send, or names the component or a
    /// role it is a member of, or is what the code of a relay forwards to. A relay itself has no credentials, so that
    /// `senders` names it gives nothing.
    pub(crate) fn may_send(&self, ch: ComponentId, owned: Option<ComponentId>) -> bool {
        self.opened.contains(&ch)
            || match self.senders.get(&ch) {
                None => true,
                Some(named) => owned.is_some_and(|x| named.contains(&x) || self.calls(x, ch)),
            }
    }

    /// Whether the relay `r` puts what it gets into channel `ch` (docs/callers.md, Decision 2).
    pub(crate) fn calls(&self, r: ComponentId, ch: ComponentId) -> bool {
        self.behind.get(&r).is_some_and(|to| to.contains(&ch))
    }

    /// The functions and services of an import that the attacker at `p` calls with no channel between: what a relay
    /// forwards to, through it or with code on it. A load balancer calls a function that is its target, and its firewall
    /// is not asked. In order, since the first way that is found is the one whose parts are named.
    pub(crate) fn invoked(&self, p: &Position) -> BTreeSet<ComponentId> {
        let (Position::Relay(r, _) | Position::Owned(r)) = p else {
            return BTreeSet::new();
        };
        let to = self.behind.get(r).into_iter().flatten();
        to.copied()
            .filter(|x| x != r && self.called.contains(x) && !self.is_channel(*x))
            .collect()
    }

    /// Where a message, or a call through the provider, puts the attacker at `m`: in the next channel, through a relay, and
    /// into what runs code, at the cost of taking it over. Its routes and firewalls are not read. Any other part is only
    /// reached. A channel that runs code is entered from the message in it ([`Attack::is_run`]).
    fn handed(&self, m: ComponentId) -> Vec<Position> {
        let mut out: Vec<Position> = self.through(m).into_iter().collect();
        if !self.is_channel(m) && self.model.component(m).compromisable {
            out.push(Position::Owned(m));
        }
        out
    }

    /// The position a message at `m` gives without a takeover, when `m` is a channel or a relay. What a relay that keeps
    /// the source shows of a message is not said.
    pub(crate) fn through(&self, m: ComponentId) -> Option<Position> {
        if self.is_channel(m) {
            return Some(Position::Channel(m));
        }
        let comp = self.model.component(m);
        let keeps = comp.keeps_source || comp.passthrough;
        (!comp.forwards_to.is_empty())
            .then(|| Position::Relay(m, keeps.then_some(Actor::Unsaid).into_iter().collect()))
    }

    /// Whether a message in the channel `ch` runs code of its own, whoever put it there: a function that sends on does, and
    /// a queue has nothing to take over.
    pub(crate) fn is_run(&self, ch: ComponentId) -> bool {
        self.model.component(ch).compromisable
    }

    /// Where a message in channel `ch` goes: the members of the roles it delivers to.
    fn delivered(&self, ch: ComponentId) -> Vec<ComponentId> {
        let model = self.model;
        let roles = model.component(ch).delivers_to.iter();
        roles.flat_map(|&r| model.flat_members(r)).collect()
    }

    /// The components an attacker can take over: the compromisable ones.
    fn compromisable(&self) -> impl Iterator<Item = ComponentId> + 'm {
        let model = self.model;
        (0..model.components.len() as u32)
            .map(ComponentId)
            .filter(move |&c| model.component(c).compromisable)
    }

    fn minimal_sets(
        &mut self,
        target: Asset,
        origin: NetworkId,
        limit: usize,
    ) -> Result<Vec<Vec<ComponentId>>, Stopped> {
        self.search(target, origin, limit, false)
    }

    /// [`Attack::minimal_sets`], or with `first` one of the smallest.
    fn search(
        &mut self,
        target: Asset,
        origin: NetworkId,
        limit: usize,
        first: bool,
    ) -> Result<Vec<Vec<ComponentId>>, Stopped> {
        let model = self.model;
        // What he gets to from a position rests on nothing else, so the closure of a set is what he gets to from the
        // origin and from each component of the set that this lets him enter.
        let stop = self.stop.clone();
        let starts = self.starts(origin).into_iter().map(Position::Origin);
        let first_steps = self.free(starts.collect(), target);
        let mut after: HashMap<ComponentId, Free> = HashMap::new();
        let mut next: Vec<ComponentId> = first_steps.near.iter().copied().collect();
        while let Some(c) = next.pop() {
            if after.contains_key(&c) {
                continue;
            }
            stop.check()?;
            let free = self.free(vec![Position::Owned(c)], target);
            next.extend(&free.near);
            after.insert(c, free);
        }
        // A component never taken over when everything may be is in no minimal set: removing
        // it from a set leaves what the attacker reaches unchanged. Nor is one from which no way leads to the target.
        let mut leads: HashSet<ComponentId> = HashSet::new();
        loop {
            let more: Vec<ComponentId> = after
                .iter()
                .filter(|(c, free)| {
                    !leads.contains(*c) && (free.hits || !free.near.is_disjoint(&leads))
                })
                .map(|(&c, _)| c)
                .collect();
            if more.is_empty() {
                break;
            }
            leads.extend(more);
        }
        let mut candidates: Vec<ComponentId> = leads.into_iter().collect();
        candidates.sort_by(|a, b| model.component(*a).name.cmp(&model.component(*b).name));
        let steps: Vec<&Free> = candidates.iter().map(|c| &after[c]).collect();
        let (mut done, mut asked) = (false, 0usize);
        let mut found: Vec<Vec<ComponentId>> = minimal_sets(candidates.len(), limit, |set| {
            asked += 1;
            done |= asked.is_multiple_of(1024) && stop.check().is_err();
            if done {
                return false;
            }
            let mut in_hand = vec![false; set.len()];
            let mut from = vec![&first_steps];
            while let Some(free) = from.pop() {
                if free.hits {
                    done = first;
                    return true;
                }
                for (&i, mine) in set.iter().zip(&mut in_hand) {
                    if !*mine && free.near.contains(&candidates[i]) {
                        *mine = true;
                        from.push(steps[i]);
                    }
                }
            }
            false
        })
        .into_iter()
        .map(|set| set.into_iter().map(|i| candidates[i]).collect())
        .collect();
        let name = |c: &ComponentId| model.component(*c).name.as_str();
        for set in &mut found {
            set.sort_by(|a, b| name(a).cmp(name(b)));
        }
        found.sort_by(|a, b| {
            a.len()
                .cmp(&b.len())
                .then_with(|| a.iter().map(name).cmp(b.iter().map(name)))
        });
        stop.check()?;
        Ok(found)
    }

    /// The networks an attacker somewhere on `origin` may be on: it and every network that is
    /// part of it, at any depth (audit G2).
    pub(crate) fn starts(&self, origin: NetworkId) -> Vec<NetworkId> {
        let model = self.model;
        let within = |mut n: NetworkId| loop {
            if n == origin {
                return true;
            }
            match model.network(n).part_of {
                Some(p) => n = p,
                None => return false,
            }
        };
        (0..model.networks.len() as u32)
            .map(NetworkId)
            .filter(|&n| within(n))
            .collect()
    }

    /// What the attacker at `starts` gets to without taking anything over.
    fn free(&mut self, starts: Vec<Position>, target: Asset) -> Free {
        let mut free = Free::default();
        let mut seen: HashSet<Position> = starts.iter().cloned().collect();
        let mut stack = starts;
        while let Some(p) = stack.pop() {
            free.hits |= self.hits(&p, target);
            for next in self.moves(&p) {
                match next {
                    Position::Owned(c) => {
                        free.near.insert(c);
                    }
                    _ if seen.insert(next.clone()) => stack.push(next),
                    _ => {}
                }
            }
        }
        free
    }

    /// Every position the attacker reaches from `origin` when it may take over exactly the
    /// components of `allowed`. Relays are passed through any number of times. Each network of
    /// [`Self::starts`] is a start.
    fn closure(&mut self, origin: NetworkId, allowed: &HashSet<ComponentId>) -> Vec<Position> {
        let starts: Vec<Position> = self
            .starts(origin)
            .into_iter()
            .map(Position::Origin)
            .collect();
        let mut seen: HashSet<Position> = starts.iter().cloned().collect();
        let mut order = starts.clone();
        let mut stack = starts;
        while let Some(p) = stack.pop() {
            for next in self.moves(&p) {
                if let Position::Owned(c) = next {
                    if !allowed.contains(&c) {
                        continue;
                    }
                }
                if seen.insert(next.clone()) {
                    order.push(next.clone());
                    stack.push(next);
                }
            }
        }
        order
    }

    /// Who connects from a position, to which components it may try, and the sources it kept.
    fn pool<'p>(&self, p: &'p Position) -> (Actor, Vec<ComponentId>, &'p Kept) {
        static NONE: Kept = BTreeSet::new();
        let model = self.model;
        let everyone = || {
            (0..model.components.len() as u32)
                .map(ComponentId)
                .filter(|&c| !self.is_channel(c))
                .collect()
        };
        match p {
            Position::Origin(n) => (Actor::Network(*n), everyone(), &NONE),
            Position::Owned(c) => (Actor::Component(*c), everyone(), &NONE),
            Position::Relay(c, kept) => (
                Actor::Component(*c),
                model
                    .component(*c)
                    .forwards_to
                    .iter()
                    .flat_map(|&r| model.flat_members(r))
                    .filter(|&m| !self.is_channel(m))
                    .collect(),
                kept,
            ),
            Position::Channel(_) => unreachable!("a channel connects to nothing"),
        }
    }

    /// Where the attacker can go from `p`: through a relay it connects to, at no cost, and
    /// into a compromisable component it connects to, at the cost of taking it over.
    fn moves(&mut self, p: &Position) -> Vec<Position> {
        let model = self.model;
        if let Position::Channel(ch) = p {
            let to = self.delivered(*ch).into_iter();
            let run = self.is_run(*ch).then_some(Position::Owned(*ch));
            return to.flat_map(|m| self.handed(m)).chain(run).collect();
        }
        let mut out: Vec<Position> = self.sends(p).into_iter().map(Position::Channel).collect();
        if let Position::Origin(_) = p {
            // In order, since the first way that is found is the one whose parts are named.
            let called: BTreeSet<_> = self.opened.intersection(&self.called).collect();
            out.extend(called.into_iter().flat_map(|&x| self.handed(x)));
        }
        out.extend(self.invoked(p).into_iter().flat_map(|x| self.handed(x)));
        for (x, relay) in self.connected(p) {
            out.extend(relay);
            if model.component(x).compromisable {
                out.push(Position::Owned(x));
            }
        }
        out
    }

    /// The channels into which the attacker at `p` puts a message: from the origin or a component taken over, those it may
    /// send to, and through a relay those it forwards to.
    pub(crate) fn sends(&self, p: &Position) -> Vec<ComponentId> {
        let may = |ch: ComponentId| match p {
            Position::Origin(_) => self.may_send(ch, None),
            Position::Owned(c) => ch != *c && self.may_send(ch, Some(*c)),
            Position::Relay(r, _) => self.calls(*r, ch),
            Position::Channel(_) => false,
        };
        self.channels
            .iter()
            .copied()
            .filter(|&ch| may(ch))
            .collect()
    }

    /// The components that the attacker at `p`, no channel, connects to, each with the position it gets by
    /// sending requests through it, for a relay.
    pub(crate) fn connected(&mut self, p: &Position) -> Vec<(ComponentId, Option<Position>)> {
        let model = self.model;
        let (actor, pool, kept) = self.pool(p);
        let own = self.own(p);
        let mut out = Vec::new();
        for x in pool {
            if Actor::Component(x) == actor || !self.can_connect(actor, own, kept, x) {
                continue;
            }
            let comp = model.component(x);
            let relay = (!comp.forwards_to.is_empty()).then(|| {
                // A relay that keeps the source, or passes it through, carries whoever connected
                // to it, and what that one carried; any other relay carries nothing.
                let mut carried = Kept::new();
                if comp.keeps_source || comp.passthrough {
                    carried.clone_from(kept);
                    carried.insert(actor);
                }
                Position::Relay(x, carried)
            });
            out.push((x, relay));
        }
        out
    }

    /// The components that compute of the attacker's own connects to, which a `pass` starts: on any network,
    /// and behind any firewall, so one that admits what another firewall guards admits it. What a firewall
    /// admits by network is found from that network ([`Position::Origin`]).
    pub(crate) fn admits_started(&self, x: ComponentId) -> bool {
        let model = self.model;
        let comp = model.component(x);
        let placed = match comp.attaches.is_unwritten() {
            true => self.loose.contains(&x) && self.may_enter(x),
            false => true,
        };
        let open = |f: &FirewallId| {
            let fw = model.firewall(*f);
            fw.allows_all || fw.allows.iter().any(|s| matches!(s, Source::Firewall(_)))
        };
        placed
            && !self.is_channel(x)
            && (comp.guarded_by.is_empty() || comp.guarded_by.iter().any(open))
    }

    /// Whether the routes carry a packet of `n` to some component, firewalls aside.
    pub(crate) fn carries_somewhere(&mut self, n: NetworkId) -> bool {
        let all = (0..self.model.components.len() as u32).map(ComponentId);
        all.filter(|&x| !self.is_channel(x))
            .collect::<Vec<_>>()
            .into_iter()
            .any(|x| !self.routes_carry(Actor::Network(n), x).is_empty())
    }

    /// Whether the attacker at `p` connects to the target: to any member, for a role.
    fn hits(&mut self, p: &Position, target: Asset) -> bool {
        let members = self.members(target);
        let called = |m: &ComponentId| self.opened.contains(m) && self.called.contains(m);
        if matches!(p, Position::Origin(_)) && members.iter().any(called) {
            return true;
        }
        // From a channel, a member that is the channel or is delivered to by it is reached.
        if let Position::Channel(ch) = p {
            let to = self.delivered(*ch);
            return members.iter().any(|m| m == ch || to.contains(m));
        }
        let invoked = self.invoked(p);
        if members.iter().any(|m| invoked.contains(m)) {
            return true;
        }
        let (actor, pool, kept) = self.pool(p);
        let own = self.own(p);
        members
            .into_iter()
            .any(|m| pool.contains(&m) && self.can_connect(actor, own, kept, m))
    }

    /// Whether a firewall sees the actor of `p` as the source of what it sends: always, but for
    /// a passthrough relay, which never puts its own address on a packet (docs/compromise.md,
    /// S2b, `passthrough`).
    fn own(&self, p: &Position) -> bool {
        match p {
            Position::Relay(c, _) => !self.model.component(*c).passthrough,
            Position::Origin(_) | Position::Owned(_) | Position::Channel(_) => true,
        }
    }

    /// The routes carry `actor`'s packets to `x`, and `x`'s firewalls admit the source they show.
    /// On a way with no NAT that is `actor` (when `own`, it is the source firewalls see) or one of
    /// the sources `kept` that a relay `actor` kept (docs/compromise.md, S2a, `keepsSource`; S2b,
    /// `passthrough`); past a NAT it is the NAT (docs/forwarding.md, G1).
    fn can_connect(&mut self, actor: Actor, own: bool, kept: &Kept, x: ComponentId) -> bool {
        self.routes_carry(actor, x)
            .into_iter()
            .any(|seen| match seen {
                Seen::Sender => {
                    own && self.admitted(x, actor) || kept.iter().any(|&k| self.admitted(x, k))
                }
                Seen::Nat(nat) => self.admitted(x, Actor::Component(nat)),
            })
    }

    fn admitted(&mut self, x: ComponentId, actor: Actor) -> bool {
        if let Some(&hit) = self.admits.get(&(actor, x)) {
            return hit;
        }
        let ok = self.admits(x, actor);
        self.admits.insert((actor, x), ok);
        ok
    }

    fn every_network(&self) -> Vec<NetworkId> {
        (0..self.model.networks.len() as u32)
            .map(NetworkId)
            .collect()
    }

    fn networks_of(&self, actor: Actor) -> Vec<NetworkId> {
        match actor {
            Actor::Network(n) => vec![n],
            Actor::Component(c) if self.loose.contains(&c) => self.every_network(),
            Actor::Component(c) => self.model.component(c).attaches.widest().to_vec(),
            Actor::Unsaid => Vec::new(),
        }
    }

    fn routes_carry(&mut self, actor: Actor, x: ComponentId) -> Vec<Seen> {
        if let Some(hit) = self.routes.get(&(actor, x)) {
            return hit.clone();
        }
        let model = self.model;
        let from = self.networks_of(actor);
        let mut shown: Vec<Seen> = Vec::new();
        let on = match self.loose.contains(&x) {
            true if !self.may_enter(x) => Vec::new(),
            true => self.every_network(),
            false => model.component(x).attaches.widest().to_vec(),
        };
        // In a model without a network, what may be anywhere reaches what may be.
        if let Actor::Component(c) = actor {
            let both = self.loose.contains(&c) && self.loose.contains(&x);
            if model.networks.is_empty() && both && self.may_enter(x) {
                shown.push(Seen::Sender);
            }
        }
        for d in on {
            let reach = self.reach.entry(d).or_insert_with(|| arrivals(model, d));
            for s in from.iter().filter_map(|s| reach.get(s)).flatten() {
                if !shown.contains(s) {
                    shown.push(*s);
                }
            }
        }
        self.routes.insert((actor, x), shown.clone());
        shown
    }

    /// Whether the model says, and does not assume, that whoever is on `from` connects to `x`: a route
    /// leads to each network of `x`, and a firewall that somebody wrote admits every source a packet may
    /// show there. What the import wrote says less than that: it reads no port and no network ACL, and
    /// errs toward reachable (docs/permission-questions.md, Decision 4).
    pub fn surely_connects(&mut self, from: NetworkId, x: ComponentId) -> bool {
        let model = self.model;
        let imported = |n: NetworkId| {
            let above = std::iter::successors(Some(n), |&n| model.network(n).part_of);
            above
                .take(model.networks.len())
                .any(|n| model.network(n).terraform.is_some())
        };
        let part = |c: ComponentId| {
            let c = model.component(c);
            c.terraform.is_some() || c.marked || !c.attaches.uncertain().is_empty()
        };
        let carried = |hop: Hop| match hop {
            Hop::Component(c) => part(c),
            Hop::Link(l) => model.link(l).terraform.is_some(),
            Hop::Role(r) => {
                model.role(r).terraform.is_some() || model.flat_members(r).iter().any(|&c| part(c))
            }
        };
        let written: Vec<FirewallId> = model.component(x).guarded_by.clone();
        let written: Vec<FirewallId> = written
            .into_iter()
            .filter(|&g| model.firewall(g).terraform.is_none())
            .collect();
        let on = &model.component(x).attaches;
        if on.sure().is_empty() {
            return false;
        }
        on.widest().iter().all(|&d| {
            let reach = self.reach.entry(d).or_insert_with(|| arrivals(model, d));
            let shown = reach.get(&from).cloned().unwrap_or_default();
            // Nor does a network, a link or a hop that the import wrote, wherever it is on the way.
            let (networks, hops) = on_the_way(model, from, d);
            if networks.into_iter().any(imported)
                || hops.iter().any(|h| h.uncertain || carried(h.hop))
            {
                return false;
            }
            !shown.is_empty()
                && shown.into_iter().all(|seen| {
                    let actor = match seen {
                        Seen::Sender => Actor::Network(from),
                        Seen::Nat(nat) => Actor::Component(nat),
                    };
                    self.let_in(&written, actor)
                })
        })
    }

    /// No firewall guards `x`, or one of them admits `actor` (docs/compromise.md, When a firewall allows a source).
    fn admits(&self, x: ComponentId, actor: Actor) -> bool {
        let model = self.model;
        let guards = &model.component(x).guarded_by;
        guards.is_empty() || self.let_in(guards, actor)
    }

    /// One of `guards` admits `actor`.
    fn let_in(&self, guards: &[FirewallId], actor: Actor) -> bool {
        let model = self.model;
        if actor == Actor::Unsaid {
            let mut rules = guards.iter().map(|&f| model.firewall(f));
            return rules.any(|fw| fw.allows_all || !fw.allows.is_empty());
        }
        let on: Vec<NetworkId> = self
            .networks_of(actor)
            .into_iter()
            .flat_map(|n| ancestors_or_self(model, n))
            .collect();
        guards.iter().any(|&f| {
            let fw = model.firewall(f);
            fw.allows_all
                || fw.allows.iter().any(|source| match (*source, actor) {
                    (Source::Network(n), _) => on.contains(&n),
                    (Source::Component(c), Actor::Component(p)) => c == p,
                    (Source::Firewall(g), Actor::Component(p)) => {
                        model.component(p).guarded_by.contains(&g)
                    }
                    (_, Actor::Network(_) | Actor::Unsaid) => false,
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The closure never shrinks when more components may be taken over (docs/compromise.md,
    /// S3, Monotonicity): on a model with a topic, a queue, a channel the workers write and one
    /// anyone may write, for every pair of sets of compromisable components where one holds
    /// the other.
    #[test]
    fn the_closure_is_monotone_in_the_components_that_may_be_taken_over() {
        let extra = r#"
const Topic: Component = { label: "topic", type: "topic", in: Tokyo, senders: [ApiRole], deliversTo: [Jobs] }
const Reporting: Role = { label: "reporting", needs: 1 }
const Audit: Component = { label: "audit", type: "vm", in: Az2, attaches: [PrivateC], guardedBy: [WorkerSg], fulfils: [Reporting] }
const Results: Component = { label: "results", type: "queue", in: Tokyo, senders: [Workers], deliversTo: [Reporting] }
const Open: Component = { label: "open", type: "queue", in: Tokyo, deliversTo: [Reporting] }
"#;
        let text = format!(
            "{}{extra}",
            include_str!("../../../samples/compromise/queue.infra")
        )
        .replace(
            "senders: [ApiRole], deliversTo: [Workers]",
            "senders: [], deliversTo: [Workers]",
        );
        let (model, diags) = crate::load(vec![("m.infra".into(), text)]);
        assert!(
            diags
                .iter()
                .all(|d| d.severity() == crate::Severity::Warning),
            "{diags:?}"
        );
        let origin = model.compromise[0].origin;
        let mut attack = Attack::new(&model);
        let comps: Vec<ComponentId> = attack.compromisable().collect();
        assert!(comps.len() >= 5 && comps.len() <= 8, "{}", comps.len());
        let closures: Vec<HashSet<Position>> = (0..1u32 << comps.len())
            .map(|mask| {
                let allowed = comps
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask >> i & 1 == 1)
                    .map(|(_, &c)| c)
                    .collect();
                attack.closure(origin, &allowed).into_iter().collect()
            })
            .collect();
        for a in 0..closures.len() {
            for b in 0..closures.len() {
                if a & b == a {
                    assert!(closures[a].is_subset(&closures[b]), "{a:b} within {b:b}");
                }
            }
        }
        // The model does something: a channel is entered, and taking more over reaches more.
        assert!(closures
            .iter()
            .any(|c| c.iter().any(|p| matches!(p, Position::Channel(_)))));
        assert!(closures.iter().any(|c| c.len() > closures[0].len()));
    }

    /// A function outside every network is decided when a channel delivers to it
    /// (docs/compromise.md, Additions to S3a): the message reaches it though no route does.
    #[test]
    fn a_member_of_a_role_a_channel_delivers_to_is_decided_without_a_network() {
        let verdict = |function_fulfils: &str| {
            let text = format!(
                r#"
const Internet: Network = {{ label: "internet" }}
const Readers: Role = {{ label: "readers", needs: 1 }}
const Others: Role = {{ label: "others", needs: 1 }}
const Api: Component = {{ label: "api", type: "vm", attaches: [Internet] }}
const Queue: Component = {{ label: "queue", type: "queue", senders: [Api], deliversTo: [Readers] }}
const Reader: Component = {{ label: "reader", type: "function", fulfils: [Readers] }}
const Function: Component = {{ label: "function", type: "function", fulfils: [{function_fulfils}] }}
resistsCompromise(Function, 1)
"#
            );
            let (model, diags) = crate::load(vec![("m.infra".into(), text)]);
            assert!(
                diags
                    .iter()
                    .all(|d| d.severity() == crate::Severity::Warning),
                "{diags:?}"
            );
            Attack::new(&model).report(0, 3).verdict
        };
        assert_eq!(verdict("Readers"), CompromiseVerdict::Unmet);
        assert_eq!(verdict("Others"), CompromiseVerdict::NotDecided(NO_NETWORK));
    }
}
