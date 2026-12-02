//! Counterexamples check themselves. Each one is replayed from the initial state through
//! [`steps`], the same action function the search reads, and must break the property before
//! it is printed. The graph the search built plays no part here.

use super::machine::{steps, Machine};

/// One replayed step: the target of `action` at `state`.
fn step<M: Machine>(m: &M, state: &M::State, action: M::Action) -> Result<M::State, String> {
    steps(m, state)
        .into_iter()
        .find(|mv| mv.action == action)
        .map(|mv| mv.target)
        .ok_or_else(|| format!("{action:?} is not enabled where the trace takes it"))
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
