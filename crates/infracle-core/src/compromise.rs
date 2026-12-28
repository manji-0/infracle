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

use crate::diag::{Code, Diagnostic};
use crate::ids::*;
use crate::minimal::minimal_sets;
use crate::model::*;
use crate::network::{ancestors_or_self, arrivals, on_the_way, Seen};
use crate::permissions::join::{Joined, Outcome};
use crate::stop::Stop;
use std::collections::{BTreeSet, HashMap, HashSet};

/// The largest minimal compromise set listed when nothing asks for another.
pub const DEFAULT_MAX_SET: usize = 3;

/// Who opens a connection: the attacker on its starting network, or a component, which is a
/// taken-over component or a relay passing a request on in its own name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Actor {
    Network(NetworkId),
    Component(ComponentId),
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
    /// The components on no network that are read as on every one ([`Attack::anywhere`]).
    loose: HashSet<ComponentId>,
    /// What the checks with permissions ask, from the first of them on.
    joined: Option<Box<Joined<'m>>>,
    stop: Stop,
}

impl<'m> Attack<'m> {
    pub fn new(model: &'m Model) -> Self {
        Attack {
            model,
            reach: HashMap::new(),
            routes: HashMap::new(),
            admits: HashMap::new(),
            channels: (0..model.components.len() as u32)
                .map(ComponentId)
                .filter(|&c| !model.component(c).delivers_to.is_empty())
                .collect(),
            loose: HashSet::new(),
            joined: None,
            stop: Stop::never(),
        }
    }

    /// The same attacker, where each component of `loose`, none of which attaches to a network, may be on
    /// any: what a check asks to find out whether its `met` rests on a missing `attaches`
    /// (docs/permission-questions.md, Implemented (P52e)). What only a channel
    /// leads to is entered by a message, so nobody connects to it ([`Attack::by_message_alone`]).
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
        let model = self.model;
        self.channels.iter().any(|&ch| {
            let to = &model.component(ch).delivers_to;
            to.iter().any(|&r| model.flat_members(r).contains(&x))
        })
    }

    /// Whether the messages of a channel are all that gets to `x`, by what the model says: somebody wrote it, a
    /// channel delivers to it, and it has no firewall, forwards nothing and is behind no relay, each of which speaks of
    /// connections. The import leaves `attaches` out for a function or a service that the internet may call, so what
    /// it wrote says nothing here.
    fn by_message_alone(&self, x: ComponentId) -> bool {
        let model = self.model;
        let c = model.component(x);
        let behind = |r: &Component| {
            let to = &r.forwards_to;
            to.iter().any(|&r| model.flat_members(r).contains(&x))
        };
        self.is_fed(x)
            && c.terraform.is_none()
            && !c.marked
            && c.guarded_by.is_empty()
            && c.forwards_to.is_empty()
            && !model.components.iter().any(behind)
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
        let members: Vec<ComponentId> = match target {
            Asset::Component(c) => vec![c],
            Asset::Role(r) => model.flat_members(r),
        };
        // A channel attaches to no network and is reached by sending, not by routes; so is a
        // member of a role some channel delivers to (docs/compromise.md, Additions to S3a).
        if members.iter().all(|&m| {
            model.component(m).attaches.is_empty() && !self.is_channel(m) && !self.is_fed(m)
        }) {
            return CompromiseReport {
                check,
                limit,
                chain: Vec::new(),
                sets: Vec::new(),
                verdict: CompromiseVerdict::NotDecided(NO_NETWORK),
            };
        }
        let everyone = 0..model.components.len() as u32;
        // The routes carry the attacker nowhere, and no channel lets it send.
        let sends = self.channels.iter().any(|&c| self.may_send(c, None));
        if !sends
            && !everyone.map(ComponentId).any(|x| {
                self.starts(origin)
                    .into_iter()
                    .any(|n| !self.routes_carry(Actor::Network(n), x).is_empty())
            })
        {
            return CompromiseReport {
                check,
                limit,
                chain: Vec::new(),
                sets: Vec::new(),
                verdict: CompromiseVerdict::NotDecided(NO_REACH),
            };
        }
        let sets = self.minimal_sets(target, origin, limit);
        let verdict = if sets.iter().all(|s| s.len() > n) {
            CompromiseVerdict::Met
        } else {
            CompromiseVerdict::Unmet
        };
        CompromiseReport {
            check,
            limit,
            chain: Vec::new(),
            sets,
            verdict,
        }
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
            .chain(self.unattached())
            .chain(self.permissions_not_read())
            .collect()
    }

    /// `NeverConnects`: a firewall's `allows`, or a channel's `senders`, that names only parts
    /// that never act in the compromise checks. A part connects when it can be taken over or
    /// relays (`forwardsTo`); it sends only when it can be taken over, since a relay never
    /// sends. The subject of a `cannot` with footholds does both. A firewall that allows itself is left alone. Only in a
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
                if !parts.is_empty() && !parts.iter().any(|&x| acts(x)) {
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

    /// `Unattached`: a component the compromise checks connect to or through (it has
    /// `guardedBy` or `forwardsTo`, is a member of a role some relay forwards to, or is a
    /// target) that attaches no network. A channel (one that writes `senders` or `deliversTo`,
    /// even empty) and a member of a role a channel delivers to are reached by a message, not
    /// a connection, so they are left alone. The permissions decide a store that is the target of a check with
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
        wanted
            .into_iter()
            .filter(|&x| {
                model.component(x).attaches.is_empty()
                    && !self.is_channel(x)
                    && !by_message.contains(&x)
            })
            .map(|x| {
                let comp = model.component(x);
                let read = match (joins, crate::permissions::join::needs_a_network(comp)) {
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
    /// role it is a member of. A relay never sends.
    pub(crate) fn may_send(&self, ch: ComponentId, owned: Option<ComponentId>) -> bool {
        match &self.model.component(ch).senders {
            Senders::All | Senders::Unwritten => true,
            Senders::Named(list) => owned.is_some_and(|x| {
                list.iter().any(|s| match *s {
                    Sender::Component(c) => c == x,
                    Sender::Role(r) => self.model.flat_members(r).contains(&x),
                })
            }),
        }
    }

    /// Where a message in channel `ch` goes: the members of the roles it delivers to. A member
    /// that is a channel carries it on, one that can be taken over is entered at the cost of
    /// taking it over, any other is only reached.
    fn deliveries(&self, ch: ComponentId) -> Vec<Position> {
        let model = self.model;
        model
            .component(ch)
            .delivers_to
            .iter()
            .flat_map(|&r| model.flat_members(r))
            .filter_map(|m| {
                if self.is_channel(m) {
                    Some(Position::Channel(m))
                } else if model.component(m).compromisable {
                    Some(Position::Owned(m))
                } else {
                    None
                }
            })
            .collect()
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
    ) -> Vec<Vec<ComponentId>> {
        let model = self.model;
        // A component never taken over when everything may be is in no minimal set: removing
        // it from a set leaves what the attacker reaches unchanged.
        let all: HashSet<ComponentId> = self.compromisable().collect();
        let mut candidates: Vec<ComponentId> = self
            .closure(origin, &all)
            .into_iter()
            .filter_map(|p| match p {
                Position::Owned(c) => Some(c),
                _ => None,
            })
            .collect();
        candidates.sort_by(|a, b| model.component(*a).name.cmp(&model.component(*b).name));
        let mut found: Vec<Vec<ComponentId>> = minimal_sets(candidates.len(), limit, |set| {
            let allowed: HashSet<ComponentId> = set.iter().map(|&i| candidates[i]).collect();
            let positions = self.closure(origin, &allowed);
            positions.iter().any(|p| self.hits(p, target))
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
        found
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
            return self.deliveries(*ch);
        }
        // From the origin or a component taken over, a message goes into a channel it may send
        // to. A relay never sends.
        let sender = match p {
            Position::Origin(_) => Some(None),
            Position::Owned(c) => Some(Some(*c)),
            Position::Relay(..) | Position::Channel(_) => None,
        };
        let mut out: Vec<Position> = match sender {
            Some(from) => self
                .channels
                .iter()
                .filter(|&&ch| Some(ch) != from && self.may_send(ch, from))
                .map(|&ch| Position::Channel(ch))
                .collect(),
            None => Vec::new(),
        };
        for (x, relay) in self.connected(p) {
            out.extend(relay);
            if model.component(x).compromisable {
                out.push(Position::Owned(x));
            }
        }
        out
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
        let placed = match comp.attaches.is_empty() {
            true => self.loose.contains(&x) && !self.by_message_alone(x),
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
        let model = self.model;
        let members: Vec<ComponentId> = match target {
            Asset::Component(c) => vec![c],
            Asset::Role(r) => model.flat_members(r),
        };
        // From a channel, a member that is the channel or is delivered to by it is reached.
        if let Position::Channel(ch) = p {
            return members.iter().any(|&m| {
                m == *ch
                    || model
                        .component(*ch)
                        .delivers_to
                        .iter()
                        .any(|&r| model.flat_members(r).contains(&m))
            });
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
            Actor::Component(c) => self.model.component(c).attaches.clone(),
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
            true if self.by_message_alone(x) => Vec::new(),
            true => self.every_network(),
            false => model.component(x).attaches.clone(),
        };
        // In a model without a network, what may be anywhere reaches what may be.
        if let Actor::Component(c) = actor {
            let both = self.loose.contains(&c) && self.loose.contains(&x);
            if model.networks.is_empty() && both && !self.by_message_alone(x) {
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
            c.terraform.is_some() || c.marked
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
        if on.is_empty() {
            return false;
        }
        on.iter().all(|&d| {
            let reach = self.reach.entry(d).or_insert_with(|| arrivals(model, d));
            let shown = reach.get(&from).cloned().unwrap_or_default();
            // Nor does a network, a link or a hop that the import wrote, wherever it is on the way.
            let (networks, hops) = on_the_way(model, from, d);
            if networks.into_iter().any(imported) || hops.into_iter().any(carried) {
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
                    (_, Actor::Network(_)) => false,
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
