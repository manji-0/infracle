//! Routes and paths: how a flow gets from its start to its end (docs/network.md#how-routes-are-chosen).
//!
//! This is the only place that reads route tables. [`finish`] runs once, at the end of name
//! resolution, and stores every flow's simple paths in the model; the circuit, the recovery
//! time, the dependency check and `infracle paths` all read those paths and never route.

use crate::diag::{Code, Diagnostic};
use crate::ids::*;
use crate::model::*;
use std::collections::{BTreeSet, HashMap, HashSet};

/// The network that stands for the internet, by name: where the attacker of a `resistsCompromise` without `.from`
/// starts, and what the Terraform import calls it.
pub const INTERNET: &str = "Internet";

/// The most paths one flow may have. A flow with more is an error.
pub const PATH_LIMIT: usize = 1024;

/// The most moves the search of one flow makes. A search that needs more is an error, as one
/// that finds more paths is: route tables that branch this much and end nowhere would
/// otherwise keep the search going for as long as it takes.
pub const WALK_LIMIT: usize = 1 << 20;

/// `n`, the network it is part of, and so on up. `finish` breaks every `partOf` cycle before
/// anything calls this.
pub fn ancestors_or_self(model: &Model, n: NetworkId) -> Vec<NetworkId> {
    let mut out = vec![n];
    let mut at = n;
    while let Some(parent) = model.network(at).part_of {
        out.push(parent);
        at = parent;
    }
    out
}

/// How deep `n` is in the `partOf` tree: 1 for a network that is part of none.
fn depth(model: &Model, n: NetworkId) -> usize {
    ancestors_or_self(model, n).len()
}

/// What a network does with traffic bound for a destination network.
#[derive(Clone, Copy, Debug)]
pub enum Choice<'m> {
    /// The network is the destination.
    Deliver,
    /// The two share an ancestor, whose fabric carries the traffic straight to the
    /// destination. The ancestor is the deepest one they share.
    Local(NetworkId),
    /// The network's route table sends it through these hops.
    Route(&'m Route),
}

/// The entry `at` uses for traffic bound for `dest`: among the local route and the entries
/// whose key is `dest` or a network `dest` is part of, the one whose key is deepest in the
/// `partOf` tree, and `default` at depth 0. `None` when nothing fits.
///
/// No two candidates are as deep: a key that is `at` or one of its ancestors is an error, so
/// the shared ancestor of the local route is never a key, and a key is written once.
pub fn choose<'m>(model: &'m Model, at: NetworkId, dest: NetworkId) -> Option<Choice<'m>> {
    choose_below(model, at, dest, usize::MAX).map(|(_, choice)| choice)
}

/// What `at` may do with traffic bound for `dest` in `reading`. An entry that may be missing leaves the traffic to
/// the next broader one, so whoever may use either does (docs/network.md, Routes that may be missing). A flow takes
/// the first alone, whose hops then carry nothing.
fn choices(model: &Model, at: NetworkId, dest: NetworkId, reading: Reading) -> Vec<Choice<'_>> {
    let mut out = Vec::new();
    let mut below = usize::MAX;
    while let Some((depth, choice)) = choose_below(model, at, dest, below) {
        out.push(choice);
        let goes_on = matches!(choice, Choice::Route(r) if r.may_be_missing());
        if !goes_on || depth == 0 || matches!(reading, Reading::Sure) {
            break;
        }
        below = depth;
    }
    out
}

/// [`choose`] among the entries whose key is less deep than `below`, with the depth of the key.
fn choose_below<'m>(
    model: &'m Model,
    at: NetworkId,
    dest: NetworkId,
    below: usize,
) -> Option<(usize, Choice<'m>)> {
    if at == dest {
        return Some((usize::MAX, Choice::Deliver));
    }
    let mine = ancestors_or_self(model, at);
    let theirs = ancestors_or_self(model, dest);
    let mut best: Option<(usize, Choice<'m>)> = None;
    let mut consider = |depth: usize, choice: Choice<'m>| {
        if depth < below && best.is_none_or(|(d, _)| depth > d) {
            best = Some((depth, choice));
        }
    };
    // The deepest ancestor of `dest` that `at` shares: the first of `theirs` that is in `mine`.
    if let Some(&shared) = theirs.iter().find(|a| mine.contains(a)) {
        consider(depth(model, shared), Choice::Local(shared));
    }
    for route in &model.network(at).routes {
        match route.key {
            RouteKey::Default => consider(0, Choice::Route(route)),
            RouteKey::Network(k) if theirs.contains(&k) => {
                consider(depth(model, k), Choice::Route(route))
            }
            RouteKey::Network(_) => {}
        }
    }
    best
}

/// A packet in `n` reaches `target` without another hop: `n` is the target, or its local route
/// leads there. All a packet that came over a peering may still do.
fn delivers(model: &Model, target: NetworkId, n: NetworkId, reading: Reading) -> bool {
    let mut all = choices(model, n, target, reading).into_iter();
    all.any(|c| matches!(c, Choice::Deliver | Choice::Local(_)))
}

/// The step crosses a link with `type: "peering"`: what comes over it is delivered in the
/// network it arrives in or by the local route, and takes no other hop (docs/forwarding.md, N7).
fn peering(model: &Model, step: &Step) -> bool {
    matches!(step, Step::Hop(Hop::Link(l)) if model.link(*l).ty.as_deref() == Some("peering"))
}

/// The step crosses an edge link, a link with `type: "vpn"` or `"directconnect"`: what comes over
/// it is not sent through a NAT until it has crossed some other hop (docs/edge-to-edge.md, P42).
fn edge_link(model: &Model, step: &Step) -> bool {
    matches!(step, Step::Hop(Hop::Link(l))
        if matches!(model.link(*l).ty.as_deref(), Some("vpn" | "directconnect")))
}

/// A network a packet is in, and whether it came over an edge link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct At {
    network: NetworkId,
    edge: bool,
}

impl At {
    /// A packet that starts in `network`: it came over no link.
    fn fresh(network: NetworkId) -> At {
        At {
            network,
            edge: false,
        }
    }
}

/// Where a packet that goes through `hop` from network `from` comes out: a component carries
/// it to every network it is on but `from`, a role as its members do (they are on the same
/// networks, which `check_role_hops` makes sure of), and a link to its other end. A link's end is
/// `from` or a network `from` is part of; `finish` rejects a route through any other link.
fn next_networks(model: &Model, hop: Hop, from: NetworkId, reading: Reading) -> Vec<NetworkId> {
    match hop {
        Hop::Component(c) => model
            .component(c)
            .attaches
            .read(reading)
            .into_iter()
            .filter(|&m| m != from)
            .collect(),
        Hop::Role(r) => match model.flat_members(r).first() {
            Some(&c) => next_networks(model, Hop::Component(c), from, reading),
            None => Vec::new(),
        },
        Hop::Link(l) => {
            let Some((a, b)) = model.link(l).between else {
                return Vec::new();
            };
            // The packet is at the end nearest `from`, which may be part of the other end: the
            // order of `between` says nothing (audit N6).
            let here = ancestors_or_self(model, from);
            let at = |n: NetworkId| here.iter().position(|&h| h == n);
            let end = match (at(a), at(b)) {
                (Some(i), Some(j)) if i <= j => b,
                (Some(_), Some(_)) | (None, Some(_)) => a,
                (Some(_), None) => b,
                (None, None) => return Vec::new(),
            };
            // Crossing toward the end a route table is part of, the packet is looked up in that
            // table (audit N4). `check_enters` makes sure each entry is part of one end only;
            // several under the end it crosses toward are alternatives, as several hops are.
            let lands: Vec<NetworkId> = model
                .link(l)
                .enters_at
                .iter()
                .map(|&(n, _)| n)
                .filter(|&n| n != end && ancestors_or_self(model, n).contains(&end))
                .collect();
            if lands.is_empty() {
                vec![end]
            } else {
                lands
            }
        }
    }
}

/// What a search for the paths of a flow found, and where it ran out.
#[derive(Debug, Default)]
pub struct Found {
    pub paths: Vec<Path>,
    /// The networks where no entry fit, or every way on led back to a network already crossed.
    pub dead_ends: BTreeSet<NetworkId>,
    /// There are more than [`PATH_LIMIT`] paths. `paths` holds the first ones.
    pub over_limit: bool,
    /// The search made more than [`WALK_LIMIT`] moves and stopped.
    pub over_budget: bool,
}

/// Every simple path between two ends, and where the search ran out.
///
/// A network is only entered when the destination can be reached from it by some way of
/// following the route tables, ignoring the networks already crossed. The networks that cannot
/// are not walked: the ones where routing ends from there are the dead ends.
///
/// `reading` says which attachments of the ends and of the hops carry the packet.
pub fn find_paths(model: &Model, from: Endpoint, to: Endpoint, reading: Reading) -> Found {
    let mut walker = Walker {
        model,
        target: NetworkId(0),
        for_paths: true,
        reading,
        found: Found::default(),
        carried: Vec::new(),
        next: HashMap::new(),
        reaches: HashSet::new(),
        sinks: HashMap::new(),
        stops: HashMap::new(),
        moves: 0,
    };
    let targets = model.endpoint_networks(to, reading);
    for start in model.endpoint_networks(from, reading) {
        for &target in &targets {
            walker.aim(target);
            if walker.reaches.contains(&At::fresh(start)) {
                walker.walk(&mut vec![start], &mut Vec::new());
            } else {
                let ends = walker.sinks_from(At::fresh(start));
                walker.found.dead_ends.extend(ends);
            }
        }
    }
    walker.found
}

/// The source a packet shows when it arrives: its sender, or the last NAT on its way, which put
/// its own address on it (docs/forwarding.md, G1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Seen {
    Sender,
    Nat(ComponentId),
}

/// For every network the route tables carry a packet from to `target` (`target` included), the
/// sources it can show on arrival, with every element up. Compromise reads only this, never the
/// paths (docs/compromise.md).
pub fn arrivals(model: &Model, target: NetworkId) -> HashMap<NetworkId, HashSet<Seen>> {
    let walker = Walker::aimed(model, target);
    let mut before: HashMap<At, Vec<(At, Option<ComponentId>)>> = HashMap::new();
    for (&n, successors) in &walker.next {
        for &(m, nat) in successors {
            before.entry(m).or_default().push((n, nat));
        }
    }
    // Backwards from the target: what a packet shows at the target depends on the last NAT,
    // so the part of the way still ahead decides it.
    let mut out: HashMap<At, HashSet<Seen>> = HashMap::new();
    let mut stack = Vec::new();
    for at in [false, true].map(|edge| At {
        network: target,
        edge,
    }) {
        out.entry(at).or_default().insert(Seen::Sender);
        stack.push((at, Seen::Sender));
    }
    while let Some((m, ahead)) = stack.pop() {
        for &(n, nat) in before.get(&m).into_iter().flatten() {
            let shown = match (ahead, nat) {
                (Seen::Nat(_), _) | (Seen::Sender, None) => ahead,
                (Seen::Sender, Some(c)) => Seen::Nat(c),
            };
            if out.entry(n).or_default().insert(shown) {
                stack.push((n, shown));
            }
        }
    }
    // A position sends packets of its own, which came over no link.
    out.into_iter()
        .filter(|(at, _)| !at.edge)
        .map(|(at, shown)| (at.network, shown))
        .collect()
}

/// The networks that a packet from `from` to `target` may be in, both ends among them, and the hops that may
/// carry it on, those that may be missing among them. Both are empty when the route tables do not carry it there.
pub fn on_the_way(
    model: &Model,
    from: NetworkId,
    target: NetworkId,
) -> (HashSet<NetworkId>, Vec<RouteHop>) {
    let walker = Walker::aimed(model, target);
    let mut seen: HashSet<At> = HashSet::new();
    let mut stack = vec![At::fresh(from)];
    while let Some(at) = stack.pop() {
        if walker.reaches.contains(&at) && seen.insert(at) {
            stack.extend(walker.next[&at].iter().map(|&(to, _)| to));
        }
    }
    let networks: HashSet<NetworkId> = seen.into_iter().map(|at| at.network).collect();
    let mut hops = Vec::new();
    for &n in networks.iter().filter(|&&n| n != target) {
        for choice in choices(model, n, target, Reading::Widest) {
            if let Choice::Route(route) = choice {
                hops.extend(&route.hops);
            }
        }
    }
    (networks, hops)
}

/// The networks from which a request of somebody on each network can come, by network: that network, and each one
/// a hop puts his packets into on the way to some network, all with their parts. What goes on from the internet
/// shows an address of the internet, so it comes from no network beyond it. A `.from(N)` of a statement is met by
/// an address, and the address of what leaves through a NAT, or over a line, is one of the networks on its way.
pub fn sent_from(model: &Model) -> Vec<BTreeSet<NetworkId>> {
    let all = || (0..model.networks.len() as u32).map(NetworkId);
    let abroad: Vec<bool> = all()
        .map(|n| {
            let above = ancestors_or_self(model, n);
            above.iter().any(|&x| model.network(x).name == INTERNET)
        })
        .collect();
    let mut out: Vec<BTreeSet<NetworkId>> = all().map(|n| BTreeSet::from([n])).collect();
    for target in all() {
        let walker = Walker::aimed(model, target);
        for from in all() {
            let mut seen: HashSet<At> = HashSet::new();
            let mut stack = vec![At::fresh(from)];
            while let Some(at) = stack.pop() {
                if !walker.reaches.contains(&at) || !seen.insert(at) || abroad[at.network.index()] {
                    continue;
                }
                // A local route is not a hop: what it delivers shows the address it left with.
                let mut all = choices(model, at.network, target, Reading::Widest).into_iter();
                if all.any(|c| matches!(c, Choice::Route(_))) {
                    for &(to, _) in &walker.next[&at] {
                        out[from.index()].insert(to.network);
                        stack.push(to);
                    }
                }
            }
        }
    }
    for on in &mut out {
        let parts = all().filter(|&n| ancestors_or_self(model, n).iter().any(|x| on.contains(x)));
        *on = parts.collect();
    }
    out
}

/// What a hop shows as the source: the NAT itself for a component with `type: "nat"`, `None`
/// (the source it came with) for any other hop, and for a role hop what each member would show.
fn nats(model: &Model, hop: Hop) -> Vec<Option<ComponentId>> {
    let shown = |c: ComponentId| (model.component(c).ty.as_deref() == Some("nat")).then_some(c);
    match hop {
        Hop::Component(c) => vec![shown(c)],
        Hop::Role(r) => {
            let mut all: Vec<Option<ComponentId>> =
                model.flat_members(r).iter().map(|&c| shown(c)).collect();
            all.sort_unstable();
            all.dedup();
            all
        }
        Hop::Link(_) => vec![None],
    }
}

/// What `hop` shows as the source, as [`nats`], for a packet that came over an edge link when
/// `edge`: no NAT takes such a packet, so a NAT, a role of NATs only and the NAT members of a role
/// drop out (docs/edge-to-edge.md). Empty when the hop does not move the packet.
fn carriers(model: &Model, hop: Hop, edge: bool) -> Vec<Option<ComponentId>> {
    let mut shown = nats(model, hop);
    if edge {
        shown.retain(Option::is_none);
    }
    shown
}

/// For a packet that came over an edge link (`edge`), when `hop` is a role with a NAT member: the
/// members that carry it, those that are not NATs, and how many of them a path needs, the role's
/// quorum `k` (docs/edge-to-edge.md, P43). `None` when the hop reads as before: no edge link, not
/// a role, no NAT member, or a role of copies or shards, which P43 leaves as it was.
fn needed_carriers(model: &Model, hop: Hop, edge: bool) -> Option<(Vec<ComponentId>, usize)> {
    let Hop::Role(r) = hop else { return None };
    let role = model.role(r);
    if !edge || role.replicas.is_some() || role.shards || role.majority {
        return None;
    }
    let is_nat = |c: ComponentId| model.component(c).ty.as_deref() == Some("nat");
    let members = model.flat_members(r);
    if !members.iter().any(|&c| is_nat(c)) {
        return None;
    }
    let carriers = members.into_iter().filter(|&c| !is_nat(c)).collect();
    Some((carriers, model.quorum(r).k as usize))
}

/// The sets of `k` of `items`, in order: `[a, b], [a, c], [b, c]` for `k` = 2 of three. One empty
/// set when `k` is 0, none when there are fewer than `k` items.
struct Choose<'a> {
    items: &'a [ComponentId],
    picks: Option<Vec<usize>>,
}

impl<'a> Choose<'a> {
    fn new(items: &'a [ComponentId], k: usize) -> Self {
        Choose {
            items,
            picks: (k <= items.len()).then(|| (0..k).collect()),
        }
    }
}

impl Iterator for Choose<'_> {
    type Item = Vec<ComponentId>;

    fn next(&mut self) -> Option<Vec<ComponentId>> {
        let picks = self.picks.as_mut()?;
        let set = picks.iter().map(|&i| self.items[i]).collect();
        let (n, k) = (self.items.len(), picks.len());
        // The last pick that can still move right moves, and those after it follow it.
        match (0..k).rev().find(|&i| picks[i] < n - k + i) {
            Some(i) => {
                picks[i] += 1;
                let base = picks[i];
                for (d, p) in picks[i + 1..].iter_mut().enumerate() {
                    *p = base + d + 1;
                }
            }
            None => self.picks = None,
        }
        Some(set)
    }
}

struct Walker<'m> {
    model: &'m Model,
    target: NetworkId,
    /// The walk finds paths, which need `k` carriers of a role after an edge link; compromise
    /// asks only whether one gets the packet through (docs/edge-to-edge.md, P43).
    for_paths: bool,
    /// Which attachments of a hop carry a packet on.
    reading: Reading,
    found: Found,
    /// The carriers each step of the path walked so far needs, beside its `steps`.
    carried: Vec<Vec<ComponentId>>,
    /// Where a packet bound for `target` can go from each network, by whether it came over an
    /// edge link and whatever else it crossed before, and the NAT the move goes through, if any
    /// (docs/forwarding.md, G1).
    next: HashMap<At, Vec<(At, Option<ComponentId>)>>,
    /// The states from which `target` can be reached along `next`.
    reaches: HashSet<At>,
    /// The networks routing ends at when it starts from a state, memoised.
    sinks: HashMap<At, Vec<NetworkId>>,
    /// The dead ends that `next` leaves out, per state: where a packet bound for `target`
    /// arrives over a peering and is not sent on (N7), and the network itself when the packet
    /// came over an edge link and a hop is a NAT (docs/edge-to-edge.md).
    stops: HashMap<At, Vec<NetworkId>>,
    moves: usize,
}

impl Walker<'_> {
    /// A walker that asks no more than whether a packet gets to `target`.
    fn aimed(model: &Model, target: NetworkId) -> Walker<'_> {
        let mut walker = Walker {
            model,
            target,
            for_paths: false,
            reading: Reading::Widest,
            found: Found::default(),
            carried: Vec::new(),
            next: HashMap::new(),
            reaches: HashSet::new(),
            sinks: HashMap::new(),
            stops: HashMap::new(),
            moves: 0,
        };
        walker.aim(target);
        walker
    }

    /// Works out where packets bound for `target` can go from every network, by how they
    /// arrived, and from which states they reach it.
    fn aim(&mut self, target: NetworkId) {
        self.target = target;
        self.sinks.clear();
        self.next.clear();
        self.stops.clear();
        for n in 0..self.model.networks.len() {
            for edge in [false, true] {
                let at = At {
                    network: NetworkId(n as u32),
                    edge,
                };
                let successors = self.moves_from(at);
                self.next.insert(at, successors);
            }
        }
        let mut before: HashMap<At, Vec<At>> = HashMap::new();
        for (&n, successors) in &self.next {
            for &(m, _) in successors {
                before.entry(m).or_default().push(n);
            }
        }
        let ends = [false, true].map(|edge| At {
            network: target,
            edge,
        });
        self.reaches = HashSet::from(ends);
        let mut stack = ends.to_vec();
        while let Some(n) = stack.pop() {
            for &m in before.get(&n).into_iter().flatten() {
                if self.reaches.insert(m) {
                    stack.push(m);
                }
            }
        }
    }

    /// Where a packet bound for the target can go from `at`, and the NAT each move goes through.
    /// Records in `stops` the dead ends the moves leave out.
    fn moves_from(&mut self, at: At) -> Vec<(At, Option<ComponentId>)> {
        let model = self.model;
        let target = self.target;
        let mut successors = Vec::new();
        for choice in choices(model, at.network, target, self.reading) {
            let route = match choice {
                Choice::Deliver => continue,
                // A local route is not a hop: the packet keeps how it arrived.
                Choice::Local(_) => {
                    let to = At {
                        network: target,
                        edge: at.edge,
                    };
                    successors.push((to, None));
                    continue;
                }
                Choice::Route(route) => route,
            };
            for rh in route.hops_in(self.reading) {
                let carried = carriers(model, rh.hop, at.edge);
                if carried.is_empty() || self.too_few_carriers(rh.hop, at.edge) {
                    // It came over an edge link, and the hop is a NAT, or a role with fewer
                    // carriers than a path needs.
                    self.stops.entry(at).or_default().push(at.network);
                    continue;
                }
                let step = Step::Hop(rh.hop);
                let over_peering = peering(model, &step);
                let edge = edge_link(model, &step);
                for m in next_networks(model, rh.hop, at.network, self.reading) {
                    if !over_peering || delivers(model, target, m, self.reading) {
                        let to = At { network: m, edge };
                        successors.extend(carried.iter().map(|&nat| (to, nat)));
                    } else {
                        // It arrives in `m` and goes no further.
                        self.stops.entry(at).or_default().push(m);
                    }
                }
            }
        }
        successors
    }

    /// The networks, reachable from `n`, where routing to the target ends: no entry fits, or
    /// nothing leads on. When `n` is in a cycle that leads nowhere, `n`'s network itself.
    fn sinks_from(&mut self, n: At) -> Vec<NetworkId> {
        if let Some(hit) = self.sinks.get(&n) {
            return hit.clone();
        }
        let mut seen = HashSet::from([n]);
        let mut stack = vec![n];
        let mut ends = Vec::new();
        while let Some(at) = stack.pop() {
            let successors = &self.next[&at];
            let stopped = self.stops.get(&at).map_or(&[][..], Vec::as_slice);
            ends.extend_from_slice(stopped);
            if successors.is_empty() && stopped.is_empty() && at.network != self.target {
                ends.push(at.network);
            }
            for &(m, _) in successors {
                if seen.insert(m) {
                    stack.push(m);
                }
            }
        }
        if ends.is_empty() {
            ends.push(n.network);
        }
        self.sinks.insert(n, ends.clone());
        ends
    }

    fn finish_path(&mut self, networks: &[NetworkId], steps: &[Step]) {
        if self.found.paths.len() == PATH_LIMIT {
            self.found.over_limit = true;
            return;
        }
        self.found.paths.push(Path {
            networks: networks.to_vec(),
            steps: steps.to_vec(),
            carriers: self.carried.clone(),
        });
    }

    /// A path through `hop` needs more carriers than the role has (docs/edge-to-edge.md, P43).
    /// Never for compromise, which one carrier lets through.
    fn too_few_carriers(&self, hop: Hop, edge: bool) -> bool {
        self.for_paths && needed_carriers(self.model, hop, edge).is_some_and(|(c, k)| c.len() < k)
    }

    fn walk(&mut self, networks: &mut Vec<NetworkId>, steps: &mut Vec<Step>) {
        self.moves += 1;
        if self.moves > WALK_LIMIT {
            self.found.over_budget = true;
        }
        if self.found.over_limit || self.found.over_budget {
            return;
        }
        let at = *networks.last().expect("a path has a start");
        let all = choices(self.model, at, self.target, self.reading);
        if all.is_empty() {
            self.found.dead_ends.insert(at);
        }
        for choice in all {
            self.follow(choice, at, networks, steps);
        }
    }

    /// Goes on from `at`, the last of `networks`, by one of its choices.
    fn follow(
        &mut self,
        choice: Choice<'_>,
        at: NetworkId,
        networks: &mut Vec<NetworkId>,
        steps: &mut Vec<Step>,
    ) {
        match choice {
            Choice::Deliver => self.finish_path(networks, steps),
            Choice::Local(shared) => {
                if networks.contains(&self.target) {
                    self.found.dead_ends.insert(at);
                    return;
                }
                networks.push(self.target);
                steps.push(Step::Local(shared));
                self.carried.push(Vec::new());
                self.finish_path(networks, steps);
                self.carried.pop();
                steps.pop();
                networks.pop();
            }
            Choice::Route(_) if steps.last().is_some_and(|s| peering(self.model, s)) => {
                // A packet that came over a peering is never sent on (audit N7).
                self.found.dead_ends.insert(at);
            }
            Choice::Route(route) => {
                let came_over_edge = steps.last().is_some_and(|s| edge_link(self.model, s));
                let mut moved = false;
                for rh in route.hops_in(self.reading) {
                    if carriers(self.model, rh.hop, came_over_edge).is_empty()
                        || self.too_few_carriers(rh.hop, came_over_edge)
                    {
                        // A packet that came over an edge link is not sent through a NAT, and a
                        // role then needs `k` members that are not NATs (docs/edge-to-edge.md).
                        self.found.dead_ends.insert(at);
                        continue;
                    }
                    // The sets of carriers a path through the hop may need: one empty set when
                    // it needs none.
                    let (pool, k) =
                        needed_carriers(self.model, rh.hop, came_over_edge).unwrap_or_default();
                    let edge = edge_link(self.model, &Step::Hop(rh.hop));
                    for next in next_networks(self.model, rh.hop, at, self.reading) {
                        if networks.contains(&next) {
                            continue;
                        }
                        moved = true;
                        let state = At {
                            network: next,
                            edge,
                        };
                        if !self.reaches.contains(&state) {
                            let ends = self.sinks_from(state);
                            self.found.dead_ends.extend(ends);
                            continue;
                        }
                        networks.push(next);
                        steps.push(Step::Hop(rh.hop));
                        for set in Choose::new(&pool, k) {
                            if self.found.over_limit || self.found.over_budget {
                                break;
                            }
                            self.carried.push(set);
                            self.walk(networks, steps);
                            self.carried.pop();
                        }
                        steps.pop();
                        networks.pop();
                    }
                }
                if !moved {
                    self.found.dead_ends.insert(at);
                }
            }
        }
    }
}

/// Checks the networks, links and flows against each other and finds every flow's paths.
///
/// `broken` says an error already stands in the fields these checks read (a name that does not
/// resolve, a `between` that is not two networks). The checks that read them would only add
/// errors the first one causes, so the paths are not searched then, and a model with a broken
/// structure never reports a flow `Unreachable` for the sake of a table it could not read.
pub(crate) fn finish(model: &mut Model, diags: &mut Vec<Diagnostic>, broken: bool) {
    let mut sound = !broken;
    sound &= break_part_of_cycles(model, diags);
    sound &= check_routes(model, diags);
    sound &= check_enters(model, diags);
    sound &= check_link_part_of(model, diags);
    sound &= check_attached(model, diags);
    if !sound {
        return;
    }
    for f in 0..model.flows.len() {
        let flow = &model.flows[f];
        let (Some(from), Some(to)) = (flow.from, flow.to) else {
            continue;
        };
        let found = find_paths(model, from, to, Reading::Sure);
        let flow = &model.flows[f];
        if found.over_limit {
            diags.push(Diagnostic::new(
                Code::PathLimit,
                flow.span,
                format!(
                    "flow `{}` has at least {} paths; a flow may have at most {PATH_LIMIT}",
                    flow.name,
                    PATH_LIMIT + 1
                ),
            ));
        } else if found.over_budget {
            diags.push(Diagnostic::new(
                Code::PathLimit,
                flow.span,
                format!(
                    "flow `{}` needs more than {WALK_LIMIT} moves to search its paths; its route tables branch too much",
                    flow.name
                ),
            ));
        } else if found.paths.is_empty() {
            let named = |set: Vec<NetworkId>| {
                let mut names: Vec<&str> = set
                    .into_iter()
                    .map(|n| model.network(n).name.as_str())
                    .collect();
                names.sort_unstable();
                names.dedup();
                names.join(", ")
            };
            // A dead end whose entry for the destination is `drop` dropped the packet.
            let targets = model.endpoint_networks(to, Reading::Sure);
            let (dropped, stuck): (Vec<NetworkId>, Vec<NetworkId>) =
                found.dead_ends.iter().partition(|&&n| {
                    targets
                        .iter()
                        .any(|&t| matches!(choose(model, n, t), Some(Choice::Route(r)) if r.drop))
                });
            let dest = named(targets);
            let why = match (stuck.is_empty(), dropped.is_empty()) {
                (_, true) => format!("routing runs out at {}", named(stuck)),
                (true, false) => format!("it is dropped at {}", named(dropped)),
                (false, false) => format!(
                    "routing runs out at {}, and it is dropped at {},",
                    named(stuck),
                    named(dropped)
                ),
            };
            let wide = find_paths(model, from, to, Reading::Widest);
            let hint = match wide.paths.is_empty() {
                true => "",
                false => "; there is one over an `attaches` or a route that is `uncertain(...)`, which carries no flow: write the name without the mark if the component is on that network, or the route goes that way",
            };
            diags.push(Diagnostic::new(
                Code::Unreachable,
                flow.span,
                format!(
                    "flow `{}` has no path: {why} on the way to {dest}{hint}",
                    flow.name
                ),
            ));
        } else {
            model.flows[f].paths = found.paths;
        }
    }
    crate::flow_ends::add(model, diags);
}

/// `partOf` cycles are errors, reported at the member declared first as `A -> B -> A`. The
/// cycle is cut there, so that every walk up the tree ends.
fn break_part_of_cycles(model: &mut Model, diags: &mut Vec<Diagnostic>) -> bool {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        New,
        OnPath,
        Done,
    }
    let mut marks = vec![Mark::New; model.networks.len()];
    let mut sound = true;
    for start in 0..model.networks.len() {
        let mut path: Vec<usize> = Vec::new();
        let mut at = Some(start);
        while let Some(cur) = at {
            match marks[cur] {
                Mark::Done => break,
                Mark::OnPath => {
                    let from = path.iter().position(|&p| p == cur).expect("on the path");
                    let mut members: Vec<usize> = path[from..].to_vec();
                    let last = *members.last().expect("a cycle has a member");
                    let first = (0..members.len())
                        .min_by_key(|&i| members[i])
                        .expect("a cycle has a member");
                    members.rotate_left(first);
                    let names: Vec<&str> = members
                        .iter()
                        .chain([&members[0]])
                        .map(|&i| model.networks[i].name.as_str())
                        .collect();
                    diags.push(Diagnostic::new(
                        Code::PartOfCycle,
                        model.networks[members[0]].span,
                        names.join(" -> "),
                    ));
                    model.networks[last].part_of = None;
                    sound = false;
                    break;
                }
                Mark::New => {
                    marks[cur] = Mark::OnPath;
                    path.push(cur);
                    at = model.networks[cur].part_of.map(NetworkId::index);
                }
            }
        }
        for p in path {
            marks[p] = Mark::Done;
        }
    }
    sound
}

/// Each network of `entersAt` is part of exactly one end of its link, and not the end itself:
/// the route table of the side the packet arrives on.
fn check_enters(model: &Model, diags: &mut Vec<Diagnostic>) -> bool {
    let mut sound = true;
    for link in &model.links {
        let Some((a, b)) = link.between else {
            continue;
        };
        for &(table, span) in &link.enters_at {
            let above = ancestors_or_self(model, table);
            let below = |end: NetworkId| end != table && above.contains(&end);
            if below(a) == below(b) {
                sound = false;
                diags.push(Diagnostic::new(
                    Code::InvalidClause,
                    span,
                    format!(
                        "`entersAt` of `{}` must be part of exactly one of its ends, `{}` or `{}`",
                        link.name,
                        model.network(a).name,
                        model.network(b).name
                    ),
                ));
            }
        }
    }
    sound
}

/// A link `partOf` a network fails exactly when that network does, so the network is one of its
/// ends and the link has no figure of its own (docs/tgw-route-tables.md). A scenario cannot fail
/// such a link by itself.
fn check_link_part_of(model: &mut Model, diags: &mut Vec<Diagnostic>) -> bool {
    let mut sound = true;
    for link in &model.links {
        let Some((parent, span)) = link.part_of else {
            continue;
        };
        if link
            .between
            .is_some_and(|(a, b)| parent != a && parent != b)
        {
            sound = false;
            diags.push(Diagnostic::new(
                Code::InvalidClause,
                span,
                format!(
                    "`partOf` of link `{}` must be one of its ends: the link fails when `{}` does",
                    link.name,
                    model.network(parent).name
                ),
            ));
        }
        let f = &link.figures;
        if f.sla.is_some()
            || f.estimate.is_some()
            || f.mtbf_hours.is_some()
            || f.mttr_hours.is_some()
        {
            sound = false;
            diags.push(Diagnostic::new(
                Code::InvalidClause,
                span,
                format!(
                    "link `{}` is `partOf` `{}`, so it fails exactly when that network does and takes no `sla`, `estimate`, `mtbf` or `mttr`",
                    link.name,
                    model.network(parent).name
                ),
            ));
        }
    }
    for s in 0..model.scenarios.len() {
        let scenario = &model.scenarios[s];
        let mut vacuous: Vec<Basic> = Vec::new();
        for &b in scenario.fails.iter().chain(&scenario.destroys) {
            if matches!(b, Basic::Link(l) if !model.link(l).has_event()) && !vacuous.contains(&b) {
                vacuous.push(b);
            }
        }
        for b in &vacuous {
            let Basic::Link(l) = *b else { continue };
            diags.push(Diagnostic::new(
                Code::VacuousScenario,
                scenario.span,
                format!(
                    "link `{}` is `partOf` a network, so it has no event of its own and scenario `{}` cannot stop it; name the network",
                    model.link(l).name,
                    scenario.name
                ),
            ));
        }
        let scenario = &mut model.scenarios[s];
        scenario.fails.retain(|b| !vacuous.contains(b));
        scenario.destroys.retain(|b| !vacuous.contains(b));
        scenario.at.retain(|(b, _)| !vacuous.contains(b));
        scenario.eventless.extend(vacuous);
    }
    sound
}

/// A route table may not override the local route, and may send only through a link that is
/// attached to the network or to one it is part of.
fn check_routes(model: &Model, diags: &mut Vec<Diagnostic>) -> bool {
    let mut sound = true;
    for (n, net) in model.networks.iter().enumerate() {
        let here = ancestors_or_self(model, NetworkId(n as u32));
        for route in &net.routes {
            if let RouteKey::Network(k) = route.key {
                if here.contains(&k) {
                    diags.push(Diagnostic::new(
                        Code::InvalidClause,
                        route.span,
                        format!(
                            "network `{}` cannot route to `{}`: it is the network itself or one it is part of, and the local route cannot be overridden",
                            net.name,
                            model.network(k).name
                        ),
                    ));
                    sound = false;
                }
            }
            for rh in &route.hops {
                if let Hop::Role(r) = rh.hop {
                    sound &= role_hop_attached(model, NetworkId(n as u32), r, rh, diags);
                }
                let Hop::Link(l) = rh.hop else { continue };
                let link = model.link(l);
                let Some((a, b)) = link.between else { continue };
                if !here.contains(&a) && !here.contains(&b) {
                    diags.push(Diagnostic::new(
                        Code::LinkNotAttached,
                        rh.span,
                        format!(
                            "link `{}` is attached to neither `{}` nor a network it is part of",
                            link.name, net.name
                        ),
                    ));
                    sound = false;
                }
            }
        }
    }
    sound
}

/// A role a route sends through carries packets as each member would: every member is on the
/// same networks as the others, and on one at least, so whichever serves, the packet comes out
/// in the same places (docs/transitions.md).
fn role_hop_attached(
    model: &Model,
    net: NetworkId,
    r: RoleId,
    rh: &RouteHop,
    diags: &mut Vec<Diagnostic>,
) -> bool {
    let role = model.role(r);
    let members = model.flat_members(r);
    let networks = |c: ComponentId| {
        let attaches = &model.component(c).attaches;
        let (mut on, mut may_be_on) = (attaches.sure(), attaches.uncertain().to_vec());
        on.sort();
        may_be_on.sort();
        (on, may_be_on)
    };
    let first = members.first().map(|&c| networks(c));
    let sound = first
        .as_ref()
        .is_some_and(|first| !first.0.is_empty() && members.iter().all(|&c| networks(c) == *first));
    if !sound {
        let net = &model.network(net).name;
        diags.push(Diagnostic::new(
            Code::RoleHopUnattached,
            rh.span,
            format!(
                "role `{}` is a hop of a route of `{net}`, so every member must be on the same networks as the others, and on one at least",
                role.name
            ),
        ));
    }
    sound
}

/// A component a route sends through, and one a flow starts or ends at, is on some network.
/// Each is reported once, at its first use.
fn check_attached(model: &Model, diags: &mut Vec<Diagnostic>) -> bool {
    let mut reported: HashSet<ComponentId> = HashSet::new();
    let mut sound = true;
    let mut report = |c: ComponentId, span| {
        let comp = model.component(c);
        if comp.attaches.sure().is_empty() && reported.insert(c) {
            let why = match comp.attaches.is_unwritten() {
                true => "is on no network: it has no `attaches`",
                false => "may be on no network: its `attaches` has nothing but `uncertain(...)`",
            };
            diags.push(Diagnostic::new(
                Code::NotAttached,
                span,
                format!(
                    "component `{}` {why}, so no route reaches or leaves it",
                    comp.name
                ),
            ));
            sound = false;
        }
    };
    for net in &model.networks {
        for rh in net.routes.iter().flat_map(|r| &r.hops) {
            if let Hop::Component(c) = rh.hop {
                report(c, rh.span);
            }
        }
    }
    for flow in &model.flows {
        for e in [flow.from, flow.to].into_iter().flatten() {
            if let Endpoint::Component(c) = e {
                report(c, flow.span);
            }
        }
    }
    sound
}
