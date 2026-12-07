//! Counterexamples check themselves. Each one is replayed from the initial state through
//! [`steps`], the same action function the search reads, and must break the property before
//! it is printed. The graph the search built plays no part here.

use super::live::Lasso;
use super::machine::{steps, Machine};
use std::collections::HashSet;

/// One replayed step: the target of `action` at `state`.
fn step<M: Machine>(m: &M, state: &M::State, action: M::Action) -> Result<M::State, String> {
    steps(m, state)
        .into_iter()
        .find(|mv| mv.action == action)
        .map(|mv| mv.target)
        .ok_or_else(|| {
            format!(
                "{} is not enabled where the trace takes it",
                m.label(action)
            )
        })
}

/// A safety trace must be enabled step by step and end in a state that satisfies `bad`.
pub fn check_path<M: Machine>(
    m: &M,
    path: &[M::Action],
    bad: &dyn Fn(&M::State) -> bool,
) -> Result<(), String> {
    let mut state = m.initial();
    for &a in path {
        state = step(m, &state, a)?;
    }
    if bad(&state) {
        Ok(())
    } else {
        Err("the trace does not end in a state that breaks the property".into())
    }
}

/// A lasso must replay, keep the goal false from the end of its prefix on, and be a weakly
/// fair behavior: a stop has no fair action enabled, and a cycle returns to where it began
/// and, for each fair action enabled at one of its states, takes it or passes a state where
/// it is disabled.
pub fn check_lasso<M: Machine>(
    m: &M,
    lasso: &Lasso<M::Action>,
    goal: &dyn Fn(&M::State) -> bool,
) -> Result<(), String> {
    let mut state = m.initial();
    for &a in &lasso.prefix {
        state = step(m, &state, a)?;
    }
    if goal(&state) {
        return Err("the prefix ends in a state where the goal holds".into());
    }
    for &a in &lasso.bridge {
        state = step(m, &state, a)?;
        if goal(&state) {
            return Err("the goal holds on the walk to the end".into());
        }
    }
    let enabled = |s: &M::State| -> HashSet<M::Action> {
        steps(m, s)
            .into_iter()
            .filter(|mv| mv.fair)
            .map(|mv| mv.action)
            .collect()
    };
    if lasso.cycle.is_empty() {
        return match enabled(&state).into_iter().next() {
            None => Ok(()),
            Some(a) => Err(format!(
                "the behavior stops, but {} is weakly fair and enabled",
                m.label(a)
            )),
        };
    }
    let begin = state.clone();
    let mut visited = vec![state.clone()];
    for &a in &lasso.cycle {
        state = step(m, &state, a)?;
        if goal(&state) {
            return Err("the goal holds in the cycle".into());
        }
        visited.push(state.clone());
    }
    if state != begin {
        return Err("the cycle does not return to the state it began in".into());
    }
    visited.pop();
    let here: Vec<HashSet<M::Action>> = visited.iter().map(enabled).collect();
    for a in here.iter().flatten() {
        let taken = lasso.cycle.contains(a);
        if !taken && here.iter().all(|set| set.contains(a)) {
            return Err(format!(
                "{} is weakly fair, enabled throughout the cycle and never taken",
                m.label(*a)
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::live::{find_lasso, Lasso};
    use super::super::machine::{explore, toy::Toy};
    use super::*;

    /// A cycle `d e` must pass state 3, the only state that disables `f`.
    const WITNESS: Toy = Toy(&[
        (0, "start", true, 1),
        (1, "b", false, 2),
        (2, "c", false, 1),
        (1, "d", false, 3),
        (3, "e", false, 1),
        (1, "f", true, 4),
        (2, "f", true, 4),
    ]);

    fn goal(s: &u8) -> bool {
        *s == 4
    }

    fn lasso(
        prefix: &[&'static str],
        bridge: &[&'static str],
        cycle: &[&'static str],
    ) -> Lasso<&'static str> {
        Lasso {
            prefix: prefix.to_vec(),
            bridge: bridge.to_vec(),
            cycle: cycle.to_vec(),
        }
    }

    #[test]
    fn the_lasso_the_search_finds_passes_its_own_check() {
        let found = find_lasso(&explore(&WITNESS, 99, &crate::stop::Stop::never()), &goal).unwrap();
        assert_eq!(check_lasso(&WITNESS, &found, &goal), Ok(()));
    }

    #[test]
    fn a_cycle_that_drops_the_fair_witness_is_rejected() {
        let wrong = lasso(&[], &["start"], &["b", "c"]);
        let err = check_lasso(&WITNESS, &wrong, &goal).unwrap_err();
        assert!(
            err.contains("f is weakly fair") && err.contains("never taken"),
            "{err}"
        );
    }

    #[test]
    fn a_stop_where_a_fair_action_is_enabled_is_rejected() {
        let wrong = lasso(&[], &["start"], &[]);
        let err = check_lasso(&WITNESS, &wrong, &goal).unwrap_err();
        assert!(err.contains("weakly fair and enabled"), "{err}");
    }

    #[test]
    fn a_walk_that_cannot_be_replayed_is_rejected() {
        let wrong = lasso(&["d"], &[], &[]);
        assert!(check_lasso(&WITNESS, &wrong, &goal)
            .unwrap_err()
            .contains("not enabled"));
    }

    #[test]
    fn a_cycle_that_does_not_close_is_rejected() {
        let wrong = lasso(&[], &["start"], &["b"]);
        assert!(check_lasso(&WITNESS, &wrong, &goal)
            .unwrap_err()
            .contains("return"));
    }

    #[test]
    fn a_walk_that_reaches_the_goal_is_rejected() {
        let wrong = lasso(&[], &["start", "f"], &[]);
        assert!(check_lasso(&WITNESS, &wrong, &goal)
            .unwrap_err()
            .contains("goal holds"));
    }

    #[test]
    fn a_path_must_end_in_a_bad_state() {
        assert_eq!(check_path(&WITNESS, &["start", "f"], &|s| *s == 4), Ok(()));
        assert!(check_path(&WITNESS, &["start"], &|s| *s == 4).is_err());
    }
}
