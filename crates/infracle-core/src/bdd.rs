//! A small reduced ordered BDD over basic events. A variable is true when its event is up,
//! so every function built from a circuit is monotone increasing. The node count is capped:
//! a build that would pass the cap fails, and the caller reports `NotDecided`. A variable is
//! its event's id, so the variable order is the circuit's event numbering.

use crate::circuit::{Circuit, Gate, Mode};
use crate::ids::{EventId, GateId};
use crate::num::Ratio;
use crate::stop::{Stop, Stopped};
use num_bigint::BigInt;
use num_traits::{One, Zero};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ref(u32);

pub const FALSE: Ref = Ref(0);
pub const TRUE: Ref = Ref(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapExceeded {
    pub cap: usize,
}

#[derive(Clone, Copy)]
struct Node {
    var: u32,
    lo: Ref,
    hi: Ref,
}

/// A hasher for the tables of small integer keys below, the multiply-and-rotate of rustc's
/// FxHash. The keys are the diagram's own, never input an adversary picks.
#[derive(Default, Clone, Copy)]
struct Fx(u64);

impl std::hash::Hasher for Fx {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(b.into());
        }
    }
    fn write_u8(&mut self, n: u8) {
        self.write_u64(n.into());
    }
    fn write_u32(&mut self, n: u32) {
        self.write_u64(n.into());
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0.rotate_left(5) ^ n).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
    fn write_usize(&mut self, n: usize) {
        self.write_u64(n as u64);
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

type Table<K> = HashMap<K, Ref, std::hash::BuildHasherDefault<Fx>>;

pub struct Bdd {
    nodes: Vec<Node>,
    unique: Table<(u32, Ref, Ref)>,
    and_cache: Table<(Ref, Ref)>,
    or_cache: Table<(Ref, Ref)>,
    not_cache: Table<Ref>,
    ite_cache: Table<(Ref, Ref, Ref)>,
    restrict_cache: Table<(Ref, u32, bool)>,
    cap: usize,
    /// Read by the walks over a built diagram, which can take long on exact ratios.
    stop: Stop,
}

type Built = Result<Ref, CapExceeded>;

impl Bdd {
    pub fn new(cap: usize) -> Self {
        let terminal = Node {
            var: u32::MAX,
            lo: FALSE,
            hi: FALSE,
        };
        Bdd {
            nodes: vec![terminal, terminal],
            unique: Table::default(),
            and_cache: Table::default(),
            or_cache: Table::default(),
            not_cache: Table::default(),
            ite_cache: Table::default(),
            restrict_cache: Table::default(),
            cap,
            stop: Stop::never(),
        }
    }

    /// The same diagram, with the walks over it giving up when `stop` says.
    pub fn with_stop(mut self, stop: Stop) -> Self {
        self.stop = stop;
        self
    }

    /// Whether the table holds more than half the cap, when [`Bdd::keep`] is worth its cost.
    pub fn crowded(&self) -> bool {
        self.nodes.len() > self.cap / 2
    }

    /// Drops every node that `roots` do not reach, and every cache, and returns `roots` as
    /// they are in the smaller table. Every other `Ref` of this diagram is void after.
    pub fn keep(&mut self, roots: &[Ref]) -> Vec<Ref> {
        let mut reached = HashSet::new();
        let mut todo: Vec<Ref> = roots.to_vec();
        while let Some(r) = todo.pop() {
            if r == TRUE || r == FALSE || !reached.insert(r) {
                continue;
            }
            let n = self.node(r);
            todo.push(n.lo);
            todo.push(n.hi);
        }
        // A node is made after its children, so in increasing order each child is moved first.
        let mut order: Vec<Ref> = reached.into_iter().collect();
        order.sort_unstable();
        let mut fresh = Bdd::new(self.cap).with_stop(self.stop.clone());
        let mut moved: HashMap<Ref, Ref> = HashMap::from([(FALSE, FALSE), (TRUE, TRUE)]);
        for r in order {
            let n = self.node(r);
            let m = fresh
                .mk(n.var, moved[&n.lo], moved[&n.hi])
                .expect("a part of a table within the cap is within it");
            moved.insert(r, m);
        }
        *self = fresh;
        roots.iter().map(|r| moved[r]).collect()
    }

    fn node(&self, r: Ref) -> Node {
        self.nodes[r.0 as usize]
    }

    fn mk(&mut self, var: u32, lo: Ref, hi: Ref) -> Built {
        if lo == hi {
            return Ok(lo);
        }
        if let Some(&r) = self.unique.get(&(var, lo, hi)) {
            return Ok(r);
        }
        if self.nodes.len() >= self.cap {
            return Err(CapExceeded { cap: self.cap });
        }
        let r = Ref(self.nodes.len() as u32);
        self.nodes.push(Node { var, lo, hi });
        self.unique.insert((var, lo, hi), r);
        Ok(r)
    }

    pub fn var(&mut self, e: EventId) -> Built {
        self.mk(e.0, FALSE, TRUE)
    }

    pub fn and(&mut self, a: Ref, b: Ref) -> Built {
        self.apply(a, b, true)
    }

    pub fn or(&mut self, a: Ref, b: Ref) -> Built {
        self.apply(a, b, false)
    }

    pub fn not(&mut self, a: Ref) -> Built {
        if a == TRUE {
            return Ok(FALSE);
        }
        if a == FALSE {
            return Ok(TRUE);
        }
        if let Some(&r) = self.not_cache.get(&a) {
            return Ok(r);
        }
        let n = self.node(a);
        let lo = self.not(n.lo)?;
        let hi = self.not(n.hi)?;
        let r = self.mk(n.var, lo, hi)?;
        self.not_cache.insert(a, r);
        Ok(r)
    }

    fn apply(&mut self, a: Ref, b: Ref, is_and: bool) -> Built {
        let (absorbing, identity) = if is_and { (FALSE, TRUE) } else { (TRUE, FALSE) };
        if a == absorbing || b == absorbing {
            return Ok(absorbing);
        }
        if a == identity {
            return Ok(b);
        }
        if b == identity || a == b {
            return Ok(a);
        }
        let key = (a.min(b), a.max(b));
        let cache = if is_and {
            &self.and_cache
        } else {
            &self.or_cache
        };
        if let Some(&r) = cache.get(&key) {
            return Ok(r);
        }
        let (na, nb) = (self.node(a), self.node(b));
        let var = na.var.min(nb.var);
        let (alo, ahi) = if na.var == var {
            (na.lo, na.hi)
        } else {
            (a, a)
        };
        let (blo, bhi) = if nb.var == var {
            (nb.lo, nb.hi)
        } else {
            (b, b)
        };
        let lo = self.apply(alo, blo, is_and)?;
        let hi = self.apply(ahi, bhi, is_and)?;
        let r = self.mk(var, lo, hi)?;
        let cache = if is_and {
            &mut self.and_cache
        } else {
            &mut self.or_cache
        };
        cache.insert(key, r);
        Ok(r)
    }

    /// The function with event `e` fixed up (`up`) or down.
    pub fn restrict(&mut self, root: Ref, e: EventId, up: bool) -> Built {
        self.restrict_in(root, e.0, up)
    }

    fn restrict_in(&mut self, r: Ref, var: u32, up: bool) -> Built {
        let n = self.node(r);
        // Variables grow from the root down, and a terminal's var is u32::MAX.
        if n.var > var {
            return Ok(r);
        }
        if n.var == var {
            return Ok(if up { n.hi } else { n.lo });
        }
        if let Some(&out) = self.restrict_cache.get(&(r, var, up)) {
            return Ok(out);
        }
        let lo = self.restrict_in(n.lo, var, up)?;
        let hi = self.restrict_in(n.hi, var, up)?;
        let out = self.mk(n.var, lo, hi)?;
        self.restrict_cache.insert((r, var, up), out);
        Ok(out)
    }

    /// At least `k` of `members` are true. Members share events, so this is built from
    /// BDD operations, never from member probabilities.
    pub fn at_least(&mut self, k: usize, members: &[Ref]) -> Built {
        // More than there are members is never met; the table would be `k` long (audit X2).
        if k > members.len() {
            return Ok(FALSE);
        }
        // Read from the last member back, "at least `c` of the members from `i` on" is `ite(m_i,
        // at least c - 1 of those after it, at least c of them)`. With each member's events
        // above those after it, `ite` only puts the member's own nodes over ones already built.
        // The members are taken in the order of their last event; the count does not depend on
        // the order.
        let mut order: Vec<(u32, Ref)> = members
            .iter()
            .map(|&m| (self.events_under(m).last().map_or(0, |e| e.0), m))
            .collect();
        order.sort();
        let mut row = vec![FALSE; k + 1];
        row[0] = TRUE;
        for (i, &(_, m)) in order.iter().enumerate().rev() {
            // The members before `i` can make up at most `i` of the count.
            for c in (k.saturating_sub(i).max(1)..=k).rev() {
                row[c] = self.ite(m, row[c - 1], row[c])?;
            }
        }
        Ok(row[k])
    }

    /// `then` where `f` is true and `otherwise` where it is false.
    pub fn ite(&mut self, f: Ref, then: Ref, otherwise: Ref) -> Built {
        if f == TRUE || then == otherwise {
            return Ok(then);
        }
        if f == FALSE {
            return Ok(otherwise);
        }
        if then == TRUE && otherwise == FALSE {
            return Ok(f);
        }
        if let Some(&r) = self.ite_cache.get(&(f, then, otherwise)) {
            return Ok(r);
        }
        let var = [f, then, otherwise]
            .iter()
            .map(|&r| self.node(r).var)
            .min()
            .expect("three functions");
        let split = |bdd: &Bdd, r: Ref| {
            let n = bdd.node(r);
            if n.var == var {
                (n.lo, n.hi)
            } else {
                (r, r)
            }
        };
        let (flo, fhi) = split(self, f);
        let (tlo, thi) = split(self, then);
        let (olo, ohi) = split(self, otherwise);
        let lo = self.ite(flo, tlo, olo)?;
        let hi = self.ite(fhi, thi, ohi)?;
        let r = self.mk(var, lo, hi)?;
        self.ite_cache.insert((f, then, otherwise), r);
        Ok(r)
    }

    /// The function a gate computes in `mode`, read statically (a failover role is
    /// `needs`-of-members).
    pub fn from_gate(&mut self, circuit: &Circuit, mode: Mode, root: GateId) -> Built {
        let mut memo = HashMap::new();
        self.build(circuit, mode, root, &mut memo)
    }

    /// The function of `root` with the gates `off` read as false: what it is while they are
    /// down, such as a failover role during its switchover.
    pub fn from_gate_without(
        &mut self,
        circuit: &Circuit,
        mode: Mode,
        root: GateId,
        off: &[GateId],
    ) -> Built {
        let mut memo: HashMap<(Mode, GateId), Ref> =
            off.iter().map(|&g| ((mode, g), FALSE)).collect();
        self.build(circuit, mode, root, &mut memo)
    }

    fn build(
        &mut self,
        c: &Circuit,
        mode: Mode,
        g: GateId,
        memo: &mut HashMap<(Mode, GateId), Ref>,
    ) -> Built {
        if let Some(&r) = memo.get(&(mode, g)) {
            return Ok(r);
        }
        let r = match c.gate(g) {
            Gate::Event(e) => self.var(*e)?,
            Gate::And(edges) => {
                let mut acc = TRUE;
                for child in c.read(edges, mode) {
                    let r = self.build(c, mode, child, memo)?;
                    acc = self.and(acc, r)?;
                }
                acc
            }
            Gate::AtLeast {
                k,
                spare,
                of: members,
            } => self.build_at_least(c, mode, mode.need(*k, *spare), members, memo)?,
            Gate::Failover {
                k,
                spare,
                members,
                serving,
                ..
            } => {
                let mut acc = self.build_at_least(c, mode, mode.need(*k, *spare), members, memo)?;
                // A serving member that serves degraded keeps the role from `Full` (audit H1).
                if mode == Mode::Full {
                    for &i in serving {
                        let full = self.build(c, Mode::Full, members[i], memo)?;
                        let core = self.build(c, Mode::Core, members[i], memo)?;
                        let stopped = self.not(core)?;
                        let serves_fully = self.or(full, stopped)?;
                        acc = self.and(acc, serves_fully)?;
                    }
                }
                acc
            }
        };
        memo.insert((mode, g), r);
        Ok(r)
    }

    fn build_at_least(
        &mut self,
        c: &Circuit,
        mode: Mode,
        k: usize,
        of: &[GateId],
        memo: &mut HashMap<(Mode, GateId), Ref>,
    ) -> Built {
        let members = of
            .iter()
            .map(|&m| self.build(c, mode, m, memo))
            .collect::<Result<Vec<_>, _>>()?;
        self.at_least(k, &members)
    }

    /// The function's value when each event is up or down as `up` says.
    pub fn eval(&self, root: Ref, up: &dyn Fn(EventId) -> bool) -> bool {
        let mut r = root;
        while r != TRUE && r != FALSE {
            let n = self.node(r);
            r = if up(EventId(n.var)) { n.hi } else { n.lo };
        }
        r == TRUE
    }

    /// The sets of at most `max_size` candidates whose failure makes the function false, none
    /// with such a proper subset, in no particular order. A set lists candidate positions in
    /// increasing order. `position` gives an event's position among the candidates; an event
    /// with none is held up.
    ///
    /// The sets without a node's event are those of its `hi` branch. A set with it is the
    /// event added to a set of the `lo` branch, kept when no set of the `hi` branch is a subset
    /// of it. The size bound is spent going down `lo`, so no family holds a set over it.
    pub fn minimal_false_sets(
        &self,
        root: Ref,
        max_size: usize,
        position: &dyn Fn(EventId) -> Option<usize>,
    ) -> Result<Vec<Vec<usize>>, Stopped> {
        let mut memo = HashMap::new();
        let family = self.false_sets(root, max_size, position, &mut memo)?;
        Ok(Rc::unwrap_or_clone(family))
    }

    /// The first of [`Bdd::minimal_false_sets`] in the order of size and then of positions,
    /// with no bound on the size, or `None` when no failure of candidates makes the function
    /// false. A set of the fewest candidates is minimal, so it is the smallest such set whose
    /// positions come first: each position in turn is the lowest that still leaves a set of
    /// that size, the ones below it held up. A check is one pass over the diagram, where the
    /// sets of a size can be too many to list (audit X2).
    pub fn first_false_set(
        &self,
        root: Ref,
        position: &dyn Fn(EventId) -> Option<usize>,
        candidates: usize,
    ) -> Result<Option<Vec<usize>>, Stopped> {
        // Per candidate: `None` free, `Some(true)` down, `Some(false)` up.
        let mut held: Vec<Option<bool>> = vec![None; candidates];
        let Some(size) = self.fewest_down(root, position, &held)? else {
            return Ok(None);
        };
        let mut chosen = Vec::with_capacity(size);
        let mut from = 0;
        while chosen.len() < size {
            let mut next = None;
            for j in from..candidates {
                let mut trial = held.clone();
                trial[from..j].fill(Some(false));
                trial[j] = Some(true);
                if self.fewest_down(root, position, &trial)? == Some(size) {
                    next = Some(j);
                    break;
                }
            }
            // A set of `size` exists, so some position leads to one.
            let next = next.expect("a set of the fewest candidates");
            held[from..next].fill(Some(false));
            held[next] = Some(true);
            chosen.push(next);
            from = next + 1;
        }
        Ok(Some(chosen))
    }

    /// The fewest candidates down, those `held` down included, that make the function false
    /// with the rest as `held` says and every other event up.
    fn fewest_down(
        &self,
        root: Ref,
        position: &dyn Fn(EventId) -> Option<usize>,
        held: &[Option<bool>],
    ) -> Result<Option<usize>, Stopped> {
        fn go(
            bdd: &Bdd,
            r: Ref,
            state: &dyn Fn(EventId) -> Option<bool>,
            memo: &mut HashMap<Ref, Option<usize>>,
        ) -> Result<Option<usize>, Stopped> {
            if r == FALSE {
                return Ok(Some(0));
            }
            if r == TRUE {
                return Ok(None);
            }
            if let Some(&known) = memo.get(&r) {
                return Ok(known);
            }
            bdd.stop.check()?;
            let n = bdd.node(r);
            let fewest = match state(EventId(n.var)) {
                Some(false) => go(bdd, n.hi, state, memo)?,
                Some(true) => go(bdd, n.lo, state, memo)?,
                None => {
                    let up = go(bdd, n.hi, state, memo)?;
                    let down = go(bdd, n.lo, state, memo)?.map(|d| d + 1);
                    up.into_iter().chain(down).min()
                }
            };
            memo.insert(r, fewest);
            Ok(fewest)
        }
        // An event that is no candidate is held up; one held down counts once, on the path or
        // not.
        let state = |e: EventId| match position(e) {
            None => Some(false),
            Some(i) => held[i],
        };
        let down = held.iter().filter(|h| **h == Some(true)).count();
        Ok(go(self, root, &state, &mut HashMap::new())?.map(|d| d + down))
    }

    fn false_sets(
        &self,
        r: Ref,
        budget: usize,
        position: &dyn Fn(EventId) -> Option<usize>,
        memo: &mut HashMap<(Ref, usize), Rc<Family>>,
    ) -> Result<Rc<Family>, Stopped> {
        if r == TRUE {
            return Ok(Rc::new(Vec::new()));
        }
        if r == FALSE {
            return Ok(Rc::new(vec![Vec::new()]));
        }
        if let Some(family) = memo.get(&(r, budget)) {
            return Ok(Rc::clone(family));
        }
        let n = self.node(r);
        let up = self.false_sets(n.hi, budget, position, memo)?;
        let family = match position(EventId(n.var)) {
            Some(at) if budget > 0 => {
                let down = self.false_sets(n.lo, budget - 1, position, memo)?;
                self.stop.check()?;
                let mut family = (*up).clone();
                let index: HashSet<&[usize]> = up.iter().map(Vec::as_slice).collect();
                for set in down.iter() {
                    if !has_subset_in(set, &up, &index) {
                        let mut with = set.clone();
                        let i = with.partition_point(|&x| x < at);
                        with.insert(i, at);
                        family.push(with);
                    }
                }
                Rc::new(family)
            }
            _ => up,
        };
        memo.insert((r, budget), Rc::clone(&family));
        Ok(family)
    }

    /// The nodes reachable from `root` whose `lo` branch (its event down) is true somewhere
    /// its `hi` branch (the event up) is false: where failing the event would bring the
    /// function up. A function built from a circuit has none. Canonical nodes make
    /// `lo ∧ hi = lo` the test of `lo ⇒ hi`.
    #[cfg(test)]
    pub(crate) fn non_monotone_nodes(&mut self, root: Ref) -> Vec<Ref> {
        let (mut stack, mut seen, mut bad) = (vec![root], HashSet::new(), Vec::new());
        while let Some(r) = stack.pop() {
            if r == TRUE || r == FALSE || !seen.insert(r) {
                continue;
            }
            let n = self.node(r);
            if self.and(n.lo, n.hi).expect("within the cap") != n.lo {
                bad.push(r);
            }
            stack.extend([n.lo, n.hi]);
        }
        bad
    }

    /// Probability that the function is true, given each event's probability of being up.
    pub fn probability(
        &self,
        root: Ref,
        p_up: &dyn Fn(EventId) -> Ratio,
    ) -> Result<Ratio, Stopped> {
        let mut scale = Scaled::new(&self.events_under(root), p_up);
        self.probability_in(root, &mut scale)
    }

    /// [`Bdd::probability`] with the events' probabilities in `scale`, which keeps what it has
    /// read: a node never changes, so one `scale` serves every call on this diagram.
    pub fn probability_in(&self, root: Ref, scale: &mut Scaled) -> Result<Ratio, Stopped> {
        let n = self.scaled(root, scale)?;
        Ok(Ratio::new(
            n,
            scale.below[scale.position(root, self)].clone(),
        ))
    }

    /// `scale`'s integer for `r`: its probability times the denominators of the events from
    /// its own on.
    fn scaled(&self, r: Ref, scale: &mut Scaled) -> Result<BigInt, Stopped> {
        if r == TRUE {
            return Ok(BigInt::one());
        }
        if r == FALSE {
            return Ok(BigInt::zero());
        }
        if let Some(n) = scale.memo.get(&r) {
            return Ok(n.clone());
        }
        let node = self.node(r);
        let hi = self.scaled(node.hi, scale)?;
        let lo = self.scaled(node.lo, scale)?;
        // Checked after the branches: the descent is quick, the products on the way back up
        // are what take long.
        self.stop.check()?;
        let at = scale.position(r, self);
        let (up, of) = scale.events[at].clone();
        let hi = up.clone() * hi * scale.between(at, scale.position(node.hi, self));
        let lo = (of - up) * lo * scale.between(at, scale.position(node.lo, self));
        let n = hi + lo;
        scale.memo.insert(r, n.clone());
        Ok(n)
    }

    /// The Birnbaum importance of every variable the function at `root` depends on: its
    /// probability with the variable up, less that with it down. A variable it does not depend
    /// on is absent (importance 0). The same ratios as fixing each variable in turn and calling
    /// [`Bdd::probability`] twice, in two passes instead of two per variable: one up the
    /// diagram for the probability under each node, one down it for the probability of
    /// reaching each node; `I(x)` sums, over the nodes of `x`, the chance of reaching the node
    /// times the difference between its two branches.
    pub fn importances(
        &self,
        root: Ref,
        p_up: &dyn Fn(EventId) -> Ratio,
    ) -> Result<HashMap<EventId, Ratio>, Stopped> {
        let mut scale = Scaled::new(&self.events_under(root), p_up);
        self.scaled(root, &mut scale)?;
        // In `scale`'s integers: the chance of reaching a node times the `of` of every event
        // before its own, and each importance times the `of` of every event.
        let value = |r: Ref, scale: &Scaled| match r {
            TRUE => BigInt::one(),
            FALSE => BigInt::zero(),
            r => scale.memo[&r].clone(),
        };
        // A node is made after both its branches, so a higher index never lies below a lower
        // one: in descending order, every way into a node is counted before the node is read.
        let mut order: Vec<Ref> = scale.memo.keys().copied().collect();
        order.sort_by_key(|r| std::cmp::Reverse(r.0));
        let start = scale.position(root, self);
        let mut reach: HashMap<Ref, BigInt> =
            HashMap::from([(root, &scale.below[0] / &scale.below[start])]);
        let mut out: HashMap<EventId, BigInt> = HashMap::new();
        for r in order {
            let Some(chance) = reach.remove(&r) else {
                continue;
            };
            self.stop.check()?;
            let n = self.node(r);
            let at = scale.position(r, self);
            let (hi_at, lo_at) = (scale.position(n.hi, self), scale.position(n.lo, self));
            let (up, of) = scale.events[at].clone();
            let (to_hi, to_lo) = (scale.between(at, hi_at), scale.between(at, lo_at));
            let gain = value(n.hi, &scale) * &to_hi - value(n.lo, &scale) * &to_lo;
            *out.entry(EventId(n.var)).or_insert_with(BigInt::zero) += &chance * &of * gain;
            for (next, share) in [
                (n.hi, &chance * &up * to_hi),
                (n.lo, &chance * (of - up) * to_lo),
            ] {
                if next != TRUE && next != FALSE {
                    *reach.entry(next).or_insert_with(BigInt::zero) += share;
                }
            }
        }
        // To reduce such a fraction takes as long as the products of many nodes.
        out.into_iter()
            .map(|(e, i)| {
                self.stop.check()?;
                Ok((e, Ratio::new(i, scale.below[0].clone())))
            })
            .collect()
    }

    /// The events of the nodes under `root`.
    fn events_under(&self, root: Ref) -> Vec<EventId> {
        let mut seen = HashSet::new();
        let mut todo = vec![root];
        while let Some(r) = todo.pop() {
            if r == TRUE || r == FALSE || !seen.insert(r) {
                continue;
            }
            let n = self.node(r);
            todo.extend([n.hi, n.lo]);
        }
        let mut events: Vec<EventId> = seen
            .into_iter()
            .map(|r| EventId(self.node(r).var))
            .collect();
        events.sort_unstable();
        events.dedup();
        events
    }
}

/// Exact probabilities read in integers: an event's probability up is `up / of`, and a node's
/// figure is its probability times the `of` of every event from its own on, in the diagram's
/// order. Each node then takes products and a sum, with no division.
pub struct Scaled {
    /// The events in the diagram's order, each as (`up`, `of`).
    events: Vec<(BigInt, BigInt)>,
    position: HashMap<u32, usize>,
    /// `below[i]`: the product of `of` over the events from the `i`th on.
    below: Vec<BigInt>,
    /// The product of `of` over the events strictly between two positions.
    gaps: HashMap<(usize, usize), BigInt>,
    memo: HashMap<Ref, BigInt>,
}

impl Scaled {
    /// The scale of `events`, every event a diagram it reads can hold.
    pub fn new(events: &[EventId], p_up: &dyn Fn(EventId) -> Ratio) -> Self {
        let mut order: Vec<u32> = events.iter().map(|e| e.0).collect();
        order.sort_unstable();
        order.dedup();
        let events: Vec<(BigInt, BigInt)> = order
            .iter()
            .map(|&v| {
                let p = p_up(EventId(v));
                (p.numer().clone(), p.denom().clone())
            })
            .collect();
        let mut below = vec![BigInt::one(); events.len() + 1];
        for i in (0..events.len()).rev() {
            below[i] = &below[i + 1] * &events[i].1;
        }
        Scaled {
            position: order.iter().enumerate().map(|(i, &v)| (v, i)).collect(),
            events,
            below,
            gaps: HashMap::new(),
            memo: HashMap::new(),
        }
    }

    /// Forgets the figures of nodes, for a diagram whose `Ref`s [`Bdd::keep`] changed.
    pub fn forget(&mut self) {
        self.memo.clear();
    }

    /// The position of `r`'s event, past the last for a terminal.
    fn position(&self, r: Ref, bdd: &Bdd) -> usize {
        if r == TRUE || r == FALSE {
            return self.events.len();
        }
        *self
            .position
            .get(&bdd.node(r).var)
            .expect("the scale holds every event of the diagram")
    }

    /// The product of `of` over the events strictly between positions `from` and `to`.
    fn between(&mut self, from: usize, to: usize) -> BigInt {
        if to == from + 1 {
            return BigInt::one();
        }
        if let Some(g) = self.gaps.get(&(from, to)) {
            return g.clone();
        }
        let g = &self.below[from + 1] / &self.below[to];
        self.gaps.insert((from, to), g.clone());
        g
    }
}

/// Sets of candidate positions, each in increasing order.
type Family = Vec<Vec<usize>>;

/// Whether some set of `family` (hashed in `index`) is a subset of `set`. Probes the subsets
/// of `set` when there are fewer of them than sets in the family, and scans the family otherwise.
fn has_subset_in(set: &[usize], family: &Family, index: &HashSet<&[usize]>) -> bool {
    if family.is_empty() {
        return false;
    }
    if set.len() < usize::BITS as usize && 1usize << set.len() <= family.len() {
        let mut sub = Vec::with_capacity(set.len());
        return (0usize..1 << set.len()).any(|mask| {
            sub.clear();
            sub.extend(
                (0..set.len())
                    .filter(|&i| mask >> i & 1 == 1)
                    .map(|i| set[i]),
            );
            index.contains(sub.as_slice())
        });
    }
    family.iter().any(|f| is_subset(f, set))
}

/// Whether `small` is a subset of `big`, both in increasing order.
fn is_subset(small: &[usize], big: &[usize]) -> bool {
    let mut rest = big.iter();
    small.iter().all(|x| rest.any(|y| y == x))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::random::{gate_ids, random_circuit, Rng};
    use crate::num::ratio;

    fn var(b: &mut Bdd, i: u32) -> Ref {
        b.var(EventId(i)).unwrap()
    }

    #[test]
    fn every_importance_in_one_pass_is_the_difference_of_two_probabilities() {
        let mut compared = 0;
        for seed in 0..300 {
            let (c, n_events) = random_circuit(seed);
            let mut rng = Rng(seed);
            let p: Vec<Ratio> = (0..n_events)
                .map(|_| ratio(rng.between(0, 10) as u64, 10))
                .collect();
            for g in gate_ids(&c) {
                for mode in [Mode::Core, Mode::Full] {
                    let mut b = Bdd::new(100_000);
                    let root = b.from_gate(&c, mode, g).unwrap();
                    let all = b.importances(root, &|e| p[e.0 as usize].clone()).unwrap();
                    for e in (0..n_events as u32).map(EventId) {
                        let fixed = |v: Ratio| {
                            b.probability(root, &|x| {
                                if x == e {
                                    v.clone()
                                } else {
                                    p[x.0 as usize].clone()
                                }
                            })
                            .unwrap()
                        };
                        let want = fixed(Ratio::one()) - fixed(Ratio::zero());
                        let got = all.get(&e).cloned().unwrap_or_else(Ratio::zero);
                        assert_eq!(got, want, "seed {seed}, gate {g:?}, {mode:?}, event {e:?}");
                        compared += 1;
                    }
                }
            }
        }
        assert!(compared > 1000, "{compared}");
    }

    #[test]
    fn the_first_false_set_is_the_first_minimal_false_set_by_size_and_position() {
        let mut compared = 0;
        for seed in 0..400 {
            let (c, n_events) = random_circuit(seed);
            let mut rng = Rng(seed);
            for g in gate_ids(&c) {
                for mode in [Mode::Core, Mode::Full] {
                    let mut b = Bdd::new(100_000);
                    let root = b.from_gate(&c, mode, g).unwrap();
                    let candidates = random_candidates(&mut rng, n_events);
                    let position = |e: EventId| candidates.iter().position(|&x| x == e);
                    let mut all = b.minimal_false_sets(root, n_events, &position).unwrap();
                    all.sort_by(|x, y| x.len().cmp(&y.len()).then_with(|| x.cmp(y)));
                    let got = b
                        .first_false_set(root, &position, candidates.len())
                        .unwrap();
                    assert_eq!(got, all.into_iter().next(), "seed {seed}, {g:?}, {mode:?}");
                    compared += 1;
                }
            }
        }
        assert!(compared > 1000, "{compared}");
    }

    #[test]
    fn every_walk_over_the_diagram_gives_up_when_told() {
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;
        let mut b = Bdd::new(1000);
        let vs: Vec<Ref> = (0..3).map(|i| var(&mut b, i)).collect();
        let f = b.at_least(2, &vs).unwrap();
        let b = b.with_stop(Stop::new(None, Arc::new(AtomicBool::new(true))));
        let half = |_| ratio(1, 2);
        let position = |e: EventId| Some(e.0 as usize);
        assert_eq!(b.probability(f, &half), Err(Stopped));
        assert_eq!(b.importances(f, &half), Err(Stopped));
        assert_eq!(b.first_false_set(f, &position, 3), Err(Stopped));
        assert_eq!(b.minimal_false_sets(f, 3, &position), Err(Stopped));
    }

    #[test]
    fn importances_give_up_until_the_last_fraction_is_reduced() {
        let half = |_| ratio(1, 2);
        // A series has one node per event: each is walked up and down, and each event has a fraction.
        let series = |checks| {
            let mut b = Bdd::new(1000);
            let vs: Vec<Ref> = (0..5).map(|i| var(&mut b, i)).collect();
            let f = b.at_least(5, &vs).unwrap();
            let b = b.with_stop(Stop::after(checks));
            b.importances(f, &half)
        };
        assert_eq!(series(14), Err(Stopped));
        assert_eq!(series(15).unwrap().len(), 5);
    }

    #[test]
    fn two_of_three_probability_is_exact() {
        let mut b = Bdd::new(1000);
        let vs: Vec<Ref> = (0..3).map(|i| var(&mut b, i)).collect();
        let f = b.at_least(2, &vs).unwrap();
        let half = ratio(1, 2);
        assert_eq!(b.probability(f, &|_| half.clone()).unwrap(), ratio(1, 2));
        let nine_tenths = ratio(9, 10);
        // 3 * 0.81 * 0.1 + 0.729 = 0.972
        assert_eq!(
            b.probability(f, &|_| nine_tenths.clone()).unwrap(),
            ratio(972, 1000)
        );
    }

    #[test]
    fn shared_variable_is_counted_once() {
        let mut b = Bdd::new(1000);
        let (x, y) = (var(&mut b, 0), var(&mut b, 1));
        let both = b.and(x, y).unwrap();
        let either = b.or(x, both).unwrap();
        assert_eq!(either, x);
    }

    /// The truth table of `f` over events 0..6: bit `j` is its value when event `i` is up
    /// exactly when bit `i` of `j` is set.
    fn table(b: &Bdd, f: Ref) -> u64 {
        (0..64).fold(0, |t, j: u32| {
            t | u64::from(b.eval(f, &|e| j >> e.0 & 1 == 1)) << j
        })
    }

    #[test]
    fn keep_holds_the_function_and_drops_the_rest() {
        let p = |e: EventId| ratio(u64::from(e.0) + 1, 10);
        for seed in 0..200 {
            let mut rng = Rng(seed);
            let mut b = Bdd::new(100_000);
            // Functions `f` does not reach, with every cache holding their nodes' numbers,
            // which `keep` gives to `f`'s: a stale cache answers for the wrong node.
            let mut pool: Vec<Ref> = (0..6).map(|i| var(&mut b, i)).collect();
            for _ in 0..30 {
                let x = pool[rng.between(0, pool.len() - 1)];
                let y = pool[rng.between(0, pool.len() - 1)];
                let e = EventId(rng.between(0, 5) as u32);
                let made = match rng.between(0, 3) {
                    0 => b.and(x, y),
                    1 => b.or(x, y),
                    2 => b.not(x),
                    _ => b.restrict(x, e, rng.between(0, 1) == 1),
                };
                pool.push(made.unwrap());
            }
            let f = pool[rng.between(6, pool.len() - 1)];
            let (want, prob, before) = (table(&b, f), b.probability(f, &p).unwrap(), b.nodes.len());
            let kept = b.keep(&[f])[0];
            assert!(b.nodes.len() <= before, "seed {seed}");
            assert_eq!(table(&b, kept), want, "seed {seed}");
            assert_eq!(b.probability(kept, &p).unwrap(), prob, "seed {seed}");
            for i in 0..6u32 {
                let v = var(&mut b, i);
                let bit: u64 = (0..64)
                    .filter(|j| j >> i & 1 == 1)
                    .fold(0, |t, j| t | 1 << j);
                let and = b.and(kept, v).unwrap();
                assert_eq!(table(&b, and), want & bit, "seed {seed} and {i}");
                let or = b.or(kept, v).unwrap();
                assert_eq!(table(&b, or), want | bit, "seed {seed} or {i}");
                let not = b.not(kept).unwrap();
                assert_eq!(table(&b, not), !want, "seed {seed} not");
                for up in [false, true] {
                    let r = b.restrict(kept, EventId(i), up).unwrap();
                    let fixed = (0..64u32).fold(0, |t, j| {
                        let k = if up { j | 1 << i } else { j & !(1 << i) };
                        t | (want >> k & 1) << j
                    });
                    assert_eq!(table(&b, r), fixed, "seed {seed} restrict {i} {up}");
                }
            }
        }
    }

    #[test]
    fn eval_follows_the_assignment() {
        let mut b = Bdd::new(1000);
        let (x, y) = (var(&mut b, 0), var(&mut b, 1));
        let f = b.and(x, y).unwrap();
        assert!(b.eval(f, &|_| true));
        assert!(!b.eval(f, &|e| e.0 != 1));
    }

    #[test]
    fn restrict_fixes_one_variable() {
        let mut b = Bdd::new(1000);
        let vs: Vec<Ref> = (0..3).map(|i| var(&mut b, i)).collect();
        // two of three with the middle one fixed: up leaves either of the others, down both
        let f = b.at_least(2, &vs).unwrap();
        let either = b.or(vs[0], vs[2]).unwrap();
        let both = b.and(vs[0], vs[2]).unwrap();
        assert_eq!(b.restrict(f, EventId(1), true), Ok(either));
        assert_eq!(b.restrict(f, EventId(1), false), Ok(both));
        assert_eq!(b.restrict(vs[0], EventId(2), false), Ok(vs[0]));
    }

    #[test]
    fn a_tiny_cap_fails_the_build() {
        let mut b = Bdd::new(4);
        let vs: Vec<Ref> = (0..2).map(|i| var(&mut b, i)).collect();
        assert_eq!(b.and(vs[0], vs[1]), Err(CapExceeded { cap: 4 }));
    }

    /// The candidates of a random circuit: a random subset of its events in a random order, as
    /// the names put them in an order other than the event numbering.
    fn random_candidates(rng: &mut Rng, n_events: usize) -> Vec<EventId> {
        let mut candidates: Vec<EventId> = (0..n_events as u32).map(EventId).collect();
        candidates.retain(|_| rng.between(0, 3) != 0);
        for i in (1..candidates.len()).rev() {
            candidates.swap(i, rng.between(0, i));
        }
        candidates
    }

    /// The sets of at most `k` of `n` candidates for which `stops` holds and for no proper
    /// subset, by trying every set: unlike `minimal_sets`, it needs no upward closure, which
    /// `Full` lacks (audit H1). Ordered by size, then lexicographically.
    fn minimal_by_every_set(
        n: usize,
        k: usize,
        stops: impl Fn(&[usize]) -> bool,
    ) -> Vec<Vec<usize>> {
        let set = |mask: u32| -> Vec<usize> { (0..n).filter(|&i| mask >> i & 1 == 1).collect() };
        let stopping: Vec<u32> = (0u32..1 << n).filter(|&m| stops(&set(m))).collect();
        let mut out: Vec<Vec<usize>> = stopping
            .iter()
            .filter(|&&m| m.count_ones() as usize <= k)
            .filter(|&&m| !stopping.iter().any(|&o| o != m && o & m == o))
            .map(|&m| set(m))
            .collect();
        out.sort_by(|x, y| x.len().cmp(&y.len()).then_with(|| x.cmp(y)));
        out
    }

    /// `minimal_false_sets` against every set over the circuit's own `eval`, on every gate of
    /// random circuits (failover, `spare`, soft edges), in both modes, with random candidates
    /// and every bound from 0 to two past the number of events. Non-candidates are held up.
    #[test]
    fn false_sets_are_the_minimal_sets_of_the_circuit() {
        let mut checked = 0;
        // Cases where a set stops the gate and one more failure brings it back: `Full` with
        // a degraded primary that then stops (audit H1).
        let mut rises = 0;
        for seed in 0..400 {
            let (c, n_events) = random_circuit(seed);
            let mut rng = Rng(seed);
            for g in gate_ids(&c) {
                for mode in [Mode::Core, Mode::Full] {
                    let mut b = Bdd::new(100_000);
                    let root = b.from_gate(&c, mode, g).unwrap();
                    let candidates = random_candidates(&mut rng, n_events);
                    let position = |e: EventId| candidates.iter().position(|&x| x == e);
                    for k in 0..=n_events + 2 {
                        let stops = |set: &[usize]| {
                            !c.eval(g, mode, &|e| set.iter().any(|&i| candidates[i] == e), None)
                        };
                        let want = minimal_by_every_set(candidates.len(), k, stops);
                        if k == 0 {
                            let n = candidates.len();
                            rises += (0u32..1 << n)
                                .filter(|&m| {
                                    let at = |m: u32| -> Vec<usize> {
                                        (0..n).filter(|&i| m >> i & 1 == 1).collect()
                                    };
                                    stops(&at(m)) && (0..n).any(|i| !stops(&at(m | 1 << i)))
                                })
                                .count();
                        }
                        let mut got = b.minimal_false_sets(root, k, &position).unwrap();
                        got.sort_by(|x, y| x.len().cmp(&y.len()).then_with(|| x.cmp(y)));
                        let ctx = format!("seed {seed} gate {g:?} {mode:?} k {k} {candidates:?}");
                        assert_eq!(got, want, "{ctx}");
                        checked += usize::from(want.iter().any(|s| s.len() > 1));
                    }
                }
            }
        }
        assert!(
            checked > 1000,
            "{checked} cases had a cut set of two or more"
        );
        assert!(
            rises > 10,
            "{rises} sets stop a gate that one more failure brings up"
        );
    }

    /// Lean `stops_upward_closed`: on every gate of random circuits, no node's `lo` is true
    /// where its `hi` is false in `Core`, so failing one more event never brings a stopped
    /// gate up. `Full` is the same below no failover gate; above one it is not (audit H1).
    #[test]
    fn every_node_of_a_random_circuit_is_monotone_in_core() {
        let mut full_rises = 0;
        for seed in 0..400 {
            let (c, _) = random_circuit(seed);
            for g in gate_ids(&c) {
                let failover = c
                    .reach(g, Mode::Full)
                    .iter()
                    .any(|&r| matches!(c.gate(r), Gate::Failover { .. }));
                for mode in [Mode::Core, Mode::Full] {
                    let mut b = Bdd::new(100_000);
                    let root = b.from_gate(&c, mode, g).unwrap();
                    let bad = b.non_monotone_nodes(root);
                    if mode == Mode::Full && failover {
                        full_rises += usize::from(!bad.is_empty());
                    } else {
                        assert!(bad.is_empty(), "seed {seed} gate {g:?} {mode:?}: {bad:?}");
                    }
                }
            }
        }
        assert!(full_rises > 10, "{full_rises} Full gates rise on a failure");
    }

    #[test]
    fn a_function_that_rises_when_an_event_fails_is_caught() {
        let mut b = Bdd::new(1000);
        let x = var(&mut b, 0);
        let not_x = b.mk(0, TRUE, FALSE).unwrap();
        assert_eq!(b.non_monotone_nodes(not_x), vec![not_x]);
        assert!(b.non_monotone_nodes(x).is_empty());
    }
}
