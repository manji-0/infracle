//! Liveness by weakly fair ends, the way rdra-ish decides it.
//!
//! Let `N` be the states where the goal is false, with the edges between them. A behavior
//! stays in `N` forever either by stopping in a state or by cycling in a strongly connected
//! component. Stopping is fair when no weakly fair action is enabled there. Cycling in a
//! component is fair when every weakly fair action enabled somewhere in it is taken on an
//! edge inside it or is disabled at some of its states. A state of `N` that can walk to such
//! an end inside `N` can avoid the goal forever, and its prefix, the walk and the loop are the
//! counterexample.

use super::machine::{Edge, Graph, Machine};
use std::collections::{HashMap, HashSet, VecDeque};

/// A counterexample as actions from the initial state: the prefix reaches a state outside the
/// goal, the bridge walks to a fair end without reaching the goal, and the cycle repeats
/// forever. An empty cycle means the behavior stops at the end of the bridge.
#[derive(Debug, PartialEq, Eq)]
pub struct Lasso<A> {
    pub prefix: Vec<A>,
    pub bridge: Vec<A>,
    pub cycle: Vec<A>,
}

/// A strongly connected component of `N` that admits a fair cycle.
struct FairLoop<A> {
    states: HashSet<u32>,
    /// The weakly fair actions enabled in some state of the component, in the order of
    /// their first discovery.
    labels: Vec<A>,
}

enum End {
    Stop,
    Loop(usize),
}

/// The lasso of the first state, in breadth-first order, that can avoid `goal` forever.
///
/// On a capped graph only states whose moves are all stored count as ends, so a lasso found
/// there is real; none found there decides nothing.
pub fn find_lasso<M: Machine>(
    g: &Graph<M>,
    goal: &dyn Fn(&M::State) -> bool,
) -> Option<Lasso<M::Action>> {
    let n = g.len();
    let in_n: Vec<bool> = (0..n as u32).map(|i| !goal(g.state(i))).collect();
    let successors = |i: u32| {
        g.edges(i)
            .iter()
            .map(|e| e.to)
            .filter(|&t| in_n[t as usize])
            .collect::<Vec<u32>>()
    };
    let adjacency: Vec<Vec<u32>> = (0..n as u32)
        .map(|i| {
            if in_n[i as usize] {
                successors(i)
            } else {
                Vec::new()
            }
        })
        .collect();

    let mut end: Vec<Option<End>> = (0..n).map(|_| None).collect();
    for i in 0..n as u32 {
        let stops = g.is_complete(i) && g.edges(i).iter().all(|e| !e.fair);
        if in_n[i as usize] && stops {
            end[i as usize] = Some(End::Stop);
        }
    }
    let mut loops: Vec<FairLoop<M::Action>> = Vec::new();
    for component in components(&adjacency, &in_n) {
        if component.len() < 2 || component.iter().any(|&i| !g.is_complete(i)) {
            continue;
        }
        if let Some(fair) = fair_loop(g, component) {
            for &i in &fair.states {
                end[i as usize].get_or_insert(End::Loop(loops.len()));
            }
            loops.push(fair);
        }
    }

    // States of N that can walk to an end inside N.
    let mut preds: Vec<Vec<u32>> = vec![Vec::new(); n];
    for (from, targets) in adjacency.iter().enumerate() {
        for &to in targets {
            preds[to as usize].push(from as u32);
        }
    }
    let mut avoids = vec![false; n];
    let mut queue: VecDeque<u32> = (0..n as u32)
        .filter(|&i| end[i as usize].is_some())
        .collect();
    for &i in &queue {
        avoids[i as usize] = true;
    }
    while let Some(t) = queue.pop_front() {
        for &s in &preds[t as usize] {
            if !std::mem::replace(&mut avoids[s as usize], true) {
                queue.push_back(s);
            }
        }
    }
    let start = (0..n as u32).find(|&i| avoids[i as usize])?;

    let (bridge, at) = bridge_to_end(g, &in_n, &end, start);
    let cycle = match end[at as usize] {
        Some(End::Loop(c)) => cycle_of(g, &loops[c], at),
        _ => Vec::new(),
    };
    Some(Lasso {
        prefix: g.path_to(start),
        bridge,
        cycle,
    })
}

/// Strongly connected components of the subgraph on `in_n`, by iterative Tarjan.
fn components(adjacency: &[Vec<u32>], in_n: &[bool]) -> Vec<Vec<u32>> {
    const UNSEEN: u32 = u32::MAX;
    let n = adjacency.len();
    let (mut index, mut low) = (vec![UNSEEN; n], vec![0u32; n]);
    let (mut on_stack, mut stack, mut out) = (vec![false; n], Vec::new(), Vec::new());
    let mut counter = 0;
    for root in 0..n {
        if !in_n[root] || index[root] != UNSEEN {
            continue;
        }
        // Each frame is a state and how many of its successors it has handled.
        let mut work = vec![(root, 0usize)];
        index[root] = counter;
        low[root] = counter;
        counter += 1;
        stack.push(root);
        on_stack[root] = true;
        while let Some(frame) = work.last_mut() {
            let v = frame.0;
            if let Some(&w) = adjacency[v].get(frame.1) {
                frame.1 += 1;
                let w = w as usize;
                if index[w] == UNSEEN {
                    index[w] = counter;
                    low[w] = counter;
                    counter += 1;
                    stack.push(w);
                    on_stack[w] = true;
                    work.push((w, 0));
                } else if on_stack[w] {
                    low[v] = low[v].min(index[w]);
                }
                continue;
            }
            work.pop();
            if let Some(&(parent, _)) = work.last() {
                low[parent] = low[parent].min(low[v]);
            }
            if low[v] == index[v] {
                let mut component = Vec::new();
                loop {
                    let w = stack.pop().expect("the root is on the stack");
                    on_stack[w] = false;
                    component.push(w as u32);
                    if w == v {
                        break;
                    }
                }
                out.push(component);
            }
        }
    }
    out
}

/// The weakly fair actions enabled at a state.
fn fair_enabled<M: Machine>(g: &Graph<M>, i: u32) -> HashSet<M::Action> {
    g.edges(i)
        .iter()
        .filter(|e| e.fair)
        .map(|e| e.action)
        .collect()
}

/// `Some` when a behavior can cycle through the whole component and be weakly fair.
fn fair_loop<M: Machine>(g: &Graph<M>, component: Vec<u32>) -> Option<FairLoop<M::Action>> {
    let states: HashSet<u32> = component.iter().copied().collect();
    let mut labels = Vec::new();
    let mut seen = HashSet::new();
    let mut inner = HashSet::new();
    let mut enabled = Vec::new();
    let mut ordered = component;
    ordered.sort_unstable();
    for &i in &ordered {
        let here = fair_enabled(g, i);
        for e in g.edges(i).iter().filter(|e| e.fair) {
            if seen.insert(e.action) {
                labels.push(e.action);
            }
            if states.contains(&e.to) {
                inner.insert(e.action);
            }
        }
        enabled.push(here);
    }
    let fair = labels
        .iter()
        .all(|a| inner.contains(a) || enabled.iter().any(|here| !here.contains(a)));
    fair.then_some(FairLoop { states, labels })
}

/// The shortest walk inside `N` from `start` to a state that is a fair end, and that state.
fn bridge_to_end<M: Machine>(
    g: &Graph<M>,
    in_n: &[bool],
    end: &[Option<End>],
    start: u32,
) -> (Vec<M::Action>, u32) {
    let mut came: HashMap<u32, (u32, M::Action)> = HashMap::new();
    let mut queue = VecDeque::from([start]);
    let mut seen = HashSet::from([start]);
    while let Some(u) = queue.pop_front() {
        if end[u as usize].is_some() {
            return (walk_back(&came, start, u), u);
        }
        for e in g.edges(u).iter().filter(|e| in_n[e.to as usize]) {
            if seen.insert(e.to) {
                came.insert(e.to, (u, e.action));
                queue.push_back(e.to);
            }
        }
    }
    unreachable!("a state that avoids the goal reaches an end inside N")
}

fn walk_back<A: Copy>(came: &HashMap<u32, (u32, A)>, start: u32, to: u32) -> Vec<A> {
    let mut path = Vec::new();
    let mut at = to;
    while at != start {
        let (from, action) = came[&at];
        path.push(action);
        at = from;
    }
    path.reverse();
    path
}

/// A closed walk through `start` inside the component that, for every weakly fair action
/// enabled somewhere in it, takes the action or passes a state where it is disabled. Witnesses
/// are visited nearest first.
fn cycle_of<M: Machine>(g: &Graph<M>, fair: &FairLoop<M::Action>, start: u32) -> Vec<M::Action> {
    let inside = |e: &&Edge<M::Action>| fair.states.contains(&e.to);
    let mut remaining: Vec<M::Action> = fair.labels.clone();
    // A visit settles the actions disabled at the state; a step settles its own action.
    let visit = |remaining: &mut Vec<M::Action>, state: u32| {
        let here = fair_enabled(g, state);
        remaining.retain(|a| here.contains(a));
    };
    visit(&mut remaining, start);
    let mut walk = Vec::new();
    let mut at = start;
    while !remaining.is_empty() {
        let (segment, to) = nearest_witness(g, fair, &remaining, at);
        for &(action, state) in &segment {
            remaining.retain(|a| *a != action);
            visit(&mut remaining, state);
            walk.push(action);
        }
        at = to;
    }
    if walk.is_empty() {
        let first = g
            .edges(start)
            .iter()
            .find(inside)
            .expect("a component of two states has an edge out of each state");
        walk.push(first.action);
        at = first.to;
    }
    let (back, _) = shortest_inside(g, fair, at, &|s| s == start);
    walk.extend(back.iter().map(|&(a, _)| a));
    walk
}

/// The nearest state that disables one of `remaining`, or the nearest edge that takes one.
/// Returns the steps from `from` (action and state reached) and the state the walk ends in.
fn nearest_witness<M: Machine>(
    g: &Graph<M>,
    fair: &FairLoop<M::Action>,
    remaining: &[M::Action],
    from: u32,
) -> (Vec<(M::Action, u32)>, u32) {
    let witnessed_at = |s: u32| {
        let here = fair_enabled(g, s);
        remaining.iter().any(|a| !here.contains(a))
    };
    let (mut steps, to) = shortest_inside(g, fair, from, &|s| {
        witnessed_at(s)
            || g.edges(s)
                .iter()
                .any(|e| e.fair && fair.states.contains(&e.to) && remaining.contains(&e.action))
    });
    if witnessed_at(to) {
        return (steps, to);
    }
    let take = g
        .edges(to)
        .iter()
        .find(|e| e.fair && fair.states.contains(&e.to) && remaining.contains(&e.action))
        .expect("the accepted state has a witness edge");
    steps.push((take.action, take.to));
    (steps, take.to)
}

/// The shortest steps inside the component from `from` to the first state `accept` takes
/// (breadth first, `from` itself included), and that state.
fn shortest_inside<M: Machine>(
    g: &Graph<M>,
    fair: &FairLoop<M::Action>,
    from: u32,
    accept: &dyn Fn(u32) -> bool,
) -> (Vec<(M::Action, u32)>, u32) {
    let mut came: HashMap<u32, (u32, M::Action)> = HashMap::new();
    let mut queue = VecDeque::from([from]);
    let mut seen = HashSet::from([from]);
    while let Some(u) = queue.pop_front() {
        if accept(u) {
            let mut steps = Vec::new();
            let mut at = u;
            while at != from {
                let (prev, action) = came[&at];
                steps.push((action, at));
                at = prev;
            }
            steps.reverse();
            return (steps, u);
        }
        for e in g.edges(u).iter().filter(|e| fair.states.contains(&e.to)) {
            if seen.insert(e.to) {
                came.insert(e.to, (u, e.action));
                queue.push_back(e.to);
            }
        }
    }
    unreachable!("a component is strongly connected")
}

#[cfg(test)]
mod tests {
    use super::super::machine::{explore, toy::Toy};
    use super::*;

    fn lasso(m: &Toy, cap: usize, goal: u8) -> Option<Lasso<&'static str>> {
        find_lasso(&explore(m, cap), &|&s| s == goal)
    }

    /// 0 -a-> 1, a fair loop 1 -b-> 2 -c-> 1, and an unfair way out to the goal 3.
    const FAIR_LOOP: Toy = Toy(&[
        (0, "a", true, 1),
        (1, "b", true, 2),
        (2, "c", true, 1),
        (1, "out", false, 3),
    ]);

    #[test]
    fn a_fair_cycle_that_keeps_every_enabled_action_taken_is_a_counterexample() {
        let l = lasso(&FAIR_LOOP, 99, 3).expect("the loop avoids the goal");
        assert_eq!(l.prefix, Vec::<&str>::new());
        assert_eq!(l.bridge, ["a"]);
        assert_eq!(l.cycle, ["b", "c"]);
    }

    #[test]
    fn an_unfair_way_out_does_not_force_the_goal() {
        const NO_LOOP: Toy = Toy(&[(0, "a", true, 1), (1, "out", true, 3), (0, "out", true, 3)]);
        assert_eq!(lasso(&NO_LOOP, 99, 3), None);
    }

    /// 0 <-> 1 by unfair steps, and a fair action `f` to the goal 2.
    const STARVED: Toy = Toy(&[
        (0, "a", false, 1),
        (1, "b", false, 0),
        (0, "f", true, 2),
        (1, "f", true, 2),
    ]);

    #[test]
    fn a_cycle_that_starves_a_continuously_enabled_action_is_not_fair() {
        assert_eq!(lasso(&STARVED, 99, 2), None);
    }

    #[test]
    fn a_cycle_may_leave_an_action_untaken_where_it_is_disabled() {
        // `f` is disabled at 0, so 1 -b-> 0 -g-> 1 never keeps it enabled throughout.
        const GAPPED: Toy = Toy(&[(0, "g", true, 1), (1, "b", false, 0), (1, "f", true, 2)]);
        let l = lasso(&GAPPED, 99, 2).expect("the cycle is fair");
        assert_eq!((l.bridge, l.cycle), (vec![], vec!["g", "b"]));
    }

    /// 1 <-> 2 and 1 <-> 3 by unfair steps; `f` is enabled at 1 and 2 but not at 3, so a fair
    /// cycle must pass 3.
    const WITNESS: Toy = Toy(&[
        (0, "start", true, 1),
        (1, "b", false, 2),
        (2, "c", false, 1),
        (1, "d", false, 3),
        (3, "e", false, 1),
        (1, "f", true, 4),
        (2, "f", true, 4),
    ]);

    #[test]
    fn the_cycle_visits_a_state_that_disables_each_untaken_action() {
        let l = lasso(&WITNESS, 99, 4).expect("passing state 3 makes the cycle fair");
        assert_eq!(l.bridge, ["start"]);
        assert_eq!(l.cycle, ["d", "e"]);
    }

    #[test]
    fn a_state_with_no_fair_action_is_a_stop() {
        const CHAIN: Toy = Toy(&[(0, "a", true, 1), (1, "b", true, 2)]);
        let l = lasso(&CHAIN, 99, 9).expect("the chain stops in state 2");
        assert_eq!((l.bridge, l.cycle), (vec!["a", "b"], vec![]));
    }

    #[test]
    fn an_unfair_move_does_not_keep_a_state_from_stopping() {
        const UNFAIR: Toy = Toy(&[(0, "a", true, 1), (1, "slip", false, 2)]);
        let l = lasso(&UNFAIR, 99, 2).expect("state 1 may stop: its only move is unfair");
        assert_eq!((l.bridge, l.cycle), (vec!["a"], vec![]));
    }

    #[test]
    fn a_capped_graph_never_counts_an_unexpanded_state_as_a_stop() {
        const CHAIN: Toy = Toy(&[(0, "a", true, 1), (1, "b", true, 2), (2, "c", true, 3)]);
        assert_eq!(lasso(&CHAIN, 3, 9), None);
        assert!(lasso(&CHAIN, 4, 9).is_some());
    }
}
