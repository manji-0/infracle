//! A transition system with weakly fair actions, and the reachable graph explored from it.
//!
//! Nothing here knows about infrastructure: the safety and liveness searches, the
//! counterexamples and their self-check all work on any [`Machine`], which is also what lets
//! them be tested on systems with cycles.

use crate::stop::Stop;
use std::collections::HashMap;
use std::hash::Hash;
use std::rc::Rc;

pub trait Machine {
    type State: Clone + Eq + Hash;
    /// Names one action across states: two moves with the same action are the same action
    /// enabled in two places, which is what weak fairness is about.
    type Action: Copy + Eq + Hash;

    fn initial(&self) -> Self::State;

    /// The action as a counterexample shows it.
    fn label(&self, action: Self::Action) -> String;

    /// Every action enabled at `state`, in a fixed order. A move that returns to `state`
    /// is stuttering, not a step: [`steps`] drops it.
    fn moves(&self, state: &Self::State) -> Vec<Move<Self::Action, Self::State>>;
}

pub struct Move<A, S> {
    pub action: A,
    /// Weakly fair: if it stays enabled it eventually happens.
    pub fair: bool,
    pub target: S,
}

/// The moves of `state` that change it. Exploration and the self-check both read this, so
/// they agree on what is enabled.
pub fn steps<M: Machine>(m: &M, state: &M::State) -> Vec<Move<M::Action, M::State>> {
    let mut moves = m.moves(state);
    moves.retain(|mv| mv.target != *state);
    moves
}

pub struct Edge<A> {
    pub action: A,
    pub fair: bool,
    pub to: u32,
}

/// The states reachable from the initial state in breadth-first order, with every edge.
pub struct Graph<M: Machine> {
    states: Vec<Rc<M::State>>,
    /// The first edge that found each state: its source and action.
    parent: Vec<Option<(u32, M::Action)>>,
    edges: Vec<Vec<Edge<M::Action>>>,
    /// The states before this index have every successor stored. Past it, a state may have
    /// moves the graph does not hold, so it is neither a stop nor part of a fair loop.
    complete: usize,
    /// The state cap stopped the search, so unreached states may exist.
    pub capped: bool,
    /// The search was given up (`Stop`), so unreached states may exist.
    pub stopped: bool,
}

/// Explores breadth first until no new state appears, or until a new state would be number
/// `cap + 1`, or until `stop` says to give up.
pub fn explore<M: Machine>(m: &M, cap: usize, stop: &Stop) -> Graph<M> {
    let init = Rc::new(m.initial());
    let mut index: HashMap<Rc<M::State>, u32> = HashMap::new();
    index.insert(init.clone(), 0);
    let mut g: Graph<M> = Graph {
        states: vec![init],
        parent: vec![None],
        edges: Vec::new(),
        complete: 0,
        capped: false,
        stopped: false,
    };
    while g.complete < g.states.len() {
        if stop.check().is_err() {
            g.stopped = true;
            break;
        }
        let from = g.complete as u32;
        let state = g.states[g.complete].clone();
        let mut out = Vec::new();
        for mv in steps(m, &state) {
            let to = match index.get(&mv.target) {
                Some(&i) => i,
                None if g.states.len() >= cap => {
                    g.capped = true;
                    break;
                }
                None => {
                    let i = g.states.len() as u32;
                    let target = Rc::new(mv.target);
                    index.insert(target.clone(), i);
                    g.states.push(target);
                    g.parent.push(Some((from, mv.action)));
                    i
                }
            };
            out.push(Edge {
                action: mv.action,
                fair: mv.fair,
                to,
            });
        }
        g.edges.push(out);
        if g.capped {
            break;
        }
        g.complete += 1;
    }
    g
}

impl<M: Machine> Graph<M> {
    pub fn len(&self) -> usize {
        self.states.len()
    }

    pub fn state(&self, i: u32) -> &M::State {
        &self.states[i as usize]
    }

    /// The edges recorded for the state. A state past `complete` may have more moves.
    pub fn edges(&self, i: u32) -> &[Edge<M::Action>] {
        self.edges.get(i as usize).map_or(&[], Vec::as_slice)
    }

    /// Whether every move of the state is in the graph.
    pub fn is_complete(&self, i: u32) -> bool {
        (i as usize) < self.complete
    }

    /// The first state, in breadth-first order, that satisfies `bad`: the end of a shortest
    /// path from the initial state.
    pub fn first_violation(&self, bad: impl Fn(&M::State) -> bool) -> Option<u32> {
        (0..self.len() as u32).find(|&i| bad(self.state(i)))
    }

    /// The breadth-first path from the initial state to `i`.
    pub fn path_to(&self, i: u32) -> Vec<M::Action> {
        let mut path = Vec::new();
        let mut at = i;
        while let Some((from, action)) = self.parent[at as usize] {
            path.push(action);
            at = from;
        }
        path.reverse();
        path
    }
}

#[cfg(test)]
pub(crate) mod toy {
    use super::*;

    /// A machine given as an explicit edge list `(from, name, fair, to)` over `u8` states,
    /// starting at 0. Actions are named by `&'static str`.
    pub struct Toy(pub &'static [(u8, &'static str, bool, u8)]);

    impl Machine for Toy {
        type State = u8;
        type Action = &'static str;

        fn initial(&self) -> u8 {
            0
        }

        fn label(&self, action: &'static str) -> String {
            action.to_string()
        }

        fn moves(&self, s: &u8) -> Vec<Move<&'static str, u8>> {
            self.0
                .iter()
                .filter(|e| e.0 == *s)
                .map(|&(_, action, fair, target)| Move {
                    action,
                    fair,
                    target,
                })
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::toy::Toy;
    use super::*;

    const CHAIN: Toy = Toy(&[
        (0, "a", true, 1),
        (1, "b", true, 2),
        (0, "c", false, 2),
        (2, "stay", true, 2),
    ]);

    #[test]
    fn exploration_finds_every_state_and_the_shortest_path() {
        let g = explore(&CHAIN, 100, &Stop::never());
        assert_eq!((g.len(), g.capped), (3, false));
        assert_eq!(g.path_to(2), ["c"]);
        assert_eq!(g.first_violation(|&s| s >= 1), Some(1));
    }

    #[test]
    fn a_move_back_to_the_same_state_is_not_a_step() {
        let g = explore(&CHAIN, 100, &Stop::never());
        assert!(g.edges(2).is_empty());
    }

    #[test]
    fn the_cap_allows_exactly_that_many_states() {
        let g = explore(&CHAIN, 3, &Stop::never());
        assert_eq!((g.len(), g.capped), (3, false));
        let g = explore(&CHAIN, 2, &Stop::never());
        assert_eq!((g.len(), g.capped), (2, true));
        assert!(!g.is_complete(0), "state 0 lost the edge to state 2");
        assert_eq!(g.edges(0).len(), 1);
    }
}
