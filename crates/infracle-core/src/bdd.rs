//! A small reduced ordered BDD over basic events. A variable is true when its event is up,
//! so every function built from a circuit is monotone increasing. The node count is capped:
//! a build that would pass the cap fails, and the caller reports `NotDecided`. The variable
//! order is the event order of the [`Mode`] the circuit is read in.

use crate::circuit::{Circuit, Gate, Mode};
use crate::ids::{EventId, GateId};
use crate::num::Ratio;
use num_traits::{One, Zero};
use std::collections::HashMap;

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

pub struct Bdd {
    nodes: Vec<Node>,
    unique: HashMap<(u32, Ref, Ref), Ref>,
    /// The variable of each event, and the event of each variable.
    rank: Vec<u32>,
    order: Vec<EventId>,
    and_cache: HashMap<(Ref, Ref), Ref>,
    or_cache: HashMap<(Ref, Ref), Ref>,
    cap: usize,
}

type Built = Result<Ref, CapExceeded>;

impl Bdd {
    /// A BDD whose variable `i` is the event `order[i]`.
    pub fn new(cap: usize, order: &[EventId]) -> Self {
        let mut rank = vec![u32::MAX; order.iter().map(|e| e.index() + 1).max().unwrap_or(0)];
        for (at, e) in order.iter().enumerate() {
            rank[e.index()] = at as u32;
        }
        let terminal = Node {
            var: u32::MAX,
            lo: FALSE,
            hi: FALSE,
        };
        Bdd {
            nodes: vec![terminal, terminal],
            unique: HashMap::new(),
            rank,
            order: order.to_vec(),
            and_cache: HashMap::new(),
            or_cache: HashMap::new(),
            cap,
        }
    }

    /// A BDD over the events of `circuit`, in the order of `mode`.
    pub fn for_circuit(cap: usize, circuit: &Circuit, mode: Mode) -> Self {
        Bdd::new(cap, circuit.event_order(mode))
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
        self.mk(self.rank[e.index()], FALSE, TRUE)
    }

    pub fn and(&mut self, a: Ref, b: Ref) -> Built {
        self.apply(a, b, true)
    }

    pub fn or(&mut self, a: Ref, b: Ref) -> Built {
        self.apply(a, b, false)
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
        let mut memo = HashMap::new();
        self.restrict_in(root, self.rank[e.index()], up, &mut memo)
    }

    fn restrict_in(&mut self, r: Ref, var: u32, up: bool, memo: &mut HashMap<Ref, Ref>) -> Built {
        let n = self.node(r);
        // Variables grow from the root down, and a terminal's var is u32::MAX.
        if n.var > var {
            return Ok(r);
        }
        if n.var == var {
            return Ok(if up { n.hi } else { n.lo });
        }
        if let Some(&out) = memo.get(&r) {
            return Ok(out);
        }
        let lo = self.restrict_in(n.lo, var, up, memo)?;
        let hi = self.restrict_in(n.hi, var, up, memo)?;
        let out = self.mk(n.var, lo, hi)?;
        memo.insert(r, out);
        Ok(out)
    }

    /// At least `k` of `members` are true. Members share events, so this is built from
    /// BDD operations, never from member probabilities.
    pub fn at_least(&mut self, k: usize, members: &[Ref]) -> Built {
        let mut at = vec![FALSE; k + 1];
        at[0] = TRUE;
        for &m in members {
            for j in (1..=k).rev() {
                let both = self.and(m, at[j - 1])?;
                at[j] = self.or(at[j], both)?;
            }
        }
        Ok(at[k])
    }

    /// The function a gate computes in `mode`, read statically (a failover role is
    /// `needs`-of-members).
    pub fn from_gate(&mut self, circuit: &Circuit, mode: Mode, root: GateId) -> Built {
        let mut memo = HashMap::new();
        self.build(circuit, mode, root, &mut memo)
    }

    fn build(
        &mut self,
        c: &Circuit,
        mode: Mode,
        g: GateId,
        memo: &mut HashMap<GateId, Ref>,
    ) -> Built {
        if let Some(&r) = memo.get(&g) {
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
            }
            | Gate::Failover {
                k, spare, members, ..
            } => self.build_at_least(c, mode, mode.need(*k, *spare), members, memo)?,
        };
        memo.insert(g, r);
        Ok(r)
    }

    fn build_at_least(
        &mut self,
        c: &Circuit,
        mode: Mode,
        k: usize,
        of: &[GateId],
        memo: &mut HashMap<GateId, Ref>,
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
            r = if up(self.order[n.var as usize]) {
                n.hi
            } else {
                n.lo
            };
        }
        r == TRUE
    }

    /// Probability that the function is true, given each event's probability of being up.
    pub fn probability(&self, root: Ref, p_up: &dyn Fn(EventId) -> Ratio) -> Ratio {
        let mut memo: HashMap<Ref, Ratio> = HashMap::new();
        self.prob(root, p_up, &mut memo)
    }

    fn prob(
        &self,
        r: Ref,
        p_up: &dyn Fn(EventId) -> Ratio,
        memo: &mut HashMap<Ref, Ratio>,
    ) -> Ratio {
        if r == TRUE {
            return Ratio::one();
        }
        if r == FALSE {
            return Ratio::zero();
        }
        if let Some(p) = memo.get(&r) {
            return p.clone();
        }
        let n = self.node(r);
        let p = p_up(self.order[n.var as usize]);
        let q =
            &p * self.prob(n.hi, p_up, memo) + (Ratio::one() - &p) * self.prob(n.lo, p_up, memo);
        memo.insert(r, q.clone());
        q
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::num::ratio;

    fn ids(n: u32) -> Vec<EventId> {
        (0..n).map(EventId).collect()
    }

    fn var(b: &mut Bdd, i: u32) -> Ref {
        b.var(EventId(i)).unwrap()
    }

    #[test]
    fn two_of_three_probability_is_exact() {
        let mut b = Bdd::new(1000, &ids(3));
        let vs: Vec<Ref> = (0..3).map(|i| var(&mut b, i)).collect();
        let f = b.at_least(2, &vs).unwrap();
        let half = ratio(1, 2);
        assert_eq!(b.probability(f, &|_| half.clone()), ratio(1, 2));
        let nine_tenths = ratio(9, 10);
        // 3 * 0.81 * 0.1 + 0.729 = 0.972
        assert_eq!(b.probability(f, &|_| nine_tenths.clone()), ratio(972, 1000));
    }

    #[test]
    fn shared_variable_is_counted_once() {
        let mut b = Bdd::new(1000, &ids(3));
        let (x, y) = (var(&mut b, 0), var(&mut b, 1));
        let both = b.and(x, y).unwrap();
        let either = b.or(x, both).unwrap();
        assert_eq!(either, x);
    }

    #[test]
    fn eval_follows_the_assignment() {
        let mut b = Bdd::new(1000, &ids(3));
        let (x, y) = (var(&mut b, 0), var(&mut b, 1));
        let f = b.and(x, y).unwrap();
        assert!(b.eval(f, &|_| true));
        assert!(!b.eval(f, &|e| e.0 != 1));
    }

    #[test]
    fn restrict_fixes_one_variable() {
        let mut b = Bdd::new(1000, &ids(3));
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
        let mut b = Bdd::new(4, &ids(2));
        let vs: Vec<Ref> = (0..2).map(|i| var(&mut b, i)).collect();
        assert_eq!(b.and(vs[0], vs[1]), Err(CapExceeded { cap: 4 }));
    }
}
