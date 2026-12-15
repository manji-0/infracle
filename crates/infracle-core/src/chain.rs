//! The long-run share of time a continuous-time Markov chain spends in each state, in exact
//! arithmetic: which member of a role serves, for a role that does not fail back
//! (docs/failback.md).

use crate::num::Ratio;
use num_traits::{One, Zero};

/// The share of time in each state in the long run, starting from `start`, for the chain that
/// goes from `i` to `j` at `rates[i][j]` (the diagonal is not read).
///
/// A chain can end up in one of several closed classes, sets of states it never leaves: the
/// shares are each class's own, weighted by the chance of reaching that class from `start`. A
/// state with no way out is a class of its own.
pub fn long_run(rates: &[Vec<Ratio>], start: usize) -> Vec<Ratio> {
    let n = rates.len();
    let out = |i: usize| -> Ratio {
        (0..n)
            .filter(|&j| j != i)
            .fold(Ratio::zero(), |t, j| t + &rates[i][j])
    };
    let mut reach = vec![vec![false; n]; n];
    for (i, row) in reach.iter_mut().enumerate() {
        row[i] = true;
        for (j, r) in rates[i].iter().enumerate() {
            if j != i && !r.is_zero() {
                row[j] = true;
            }
        }
    }
    for k in 0..n {
        let via = reach[k].clone();
        for row in reach.iter_mut().filter(|row| row[k]) {
            for (to, &hop) in row.iter_mut().zip(&via) {
                *to |= hop;
            }
        }
    }
    // A state is in a closed class when every state it reaches reaches it back.
    let closed: Vec<bool> = (0..n)
        .map(|i| (0..n).all(|j| !reach[i][j] || reach[j][i]))
        .collect();
    let transient: Vec<usize> = (0..n).filter(|&i| !closed[i]).collect();
    let mut shares = vec![Ratio::zero(); n];
    let mut seen = vec![false; n];
    for c in 0..n {
        if !closed[c] || seen[c] {
            continue;
        }
        let class: Vec<usize> = (0..n).filter(|&j| reach[c][j]).collect();
        for &j in &class {
            seen[j] = true;
        }
        let into = if class.contains(&start) {
            Ratio::one()
        } else if closed[start] {
            continue;
        } else {
            // The chance of ending in `class`: `h_i = Σ_j rates[i][j] h_j / out(i)` on the
            // transient states, 1 in the class, 0 in the other classes.
            let a = transient
                .iter()
                .map(|&i| {
                    transient
                        .iter()
                        .map(|&j| if i == j { out(i) } else { -rates[i][j].clone() })
                        .collect()
                })
                .collect();
            let b = transient
                .iter()
                .map(|&i| class.iter().fold(Ratio::zero(), |t, &j| t + &rates[i][j]))
                .collect();
            let h = solve(a, b);
            let at = transient
                .iter()
                .position(|&i| i == start)
                .expect("transient");
            h[at].clone()
        };
        if into.is_zero() {
            continue;
        }
        // Within the class: `Σ_i π_i rates[i][j] = π_j out(j)`, one of them replaced by `Σ π = 1`.
        let m = class.len();
        let mut a: Vec<Vec<Ratio>> = class
            .iter()
            .map(|&j| {
                class
                    .iter()
                    .map(|&i| if i == j { -out(j) } else { rates[i][j].clone() })
                    .collect()
            })
            .collect();
        let mut b = vec![Ratio::zero(); m];
        a[m - 1] = vec![Ratio::one(); m];
        b[m - 1] = Ratio::one();
        for (&j, pi) in class.iter().zip(solve(a, b)) {
            shares[j] = &into * pi;
        }
    }
    shares
}

/// `x` with `a x = b`, by Gauss-Jordan elimination; `a` must be invertible.
fn solve(mut a: Vec<Vec<Ratio>>, mut b: Vec<Ratio>) -> Vec<Ratio> {
    let n = b.len();
    for c in 0..n {
        let p = (c..n)
            .find(|&r| !a[r][c].is_zero())
            .expect("the system has one solution");
        a.swap(c, p);
        b.swap(c, p);
        for r in 0..n {
            if r != c && !a[r][c].is_zero() {
                let f = &a[r][c] / &a[c][c];
                let pivot = a[c].clone();
                for (x, p) in a[r].iter_mut().zip(&pivot).skip(c) {
                    *x -= &f * p;
                }
                let d = &f * &b[c];
                b[r] -= d;
            }
        }
    }
    (0..n).map(|i| &b[i] / &a[i][i]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(n: i64, d: i64) -> Ratio {
        Ratio::new(n.into(), d.into())
    }

    fn rates(rows: &[&[i64]]) -> Vec<Vec<Ratio>> {
        rows.iter()
            .map(|row| row.iter().map(|&x| r(x, 1)).collect())
            .collect()
    }

    #[test]
    fn two_states_share_time_inversely_to_their_rates_out() {
        assert_eq!(long_run(&rates(&[&[0, 1], &[3, 0]]), 1), [r(3, 4), r(1, 4)]);
    }

    #[test]
    fn a_state_with_no_way_out_keeps_all_of_it() {
        assert_eq!(
            long_run(&rates(&[&[0, 1, 0], &[0, 0, 0], &[2, 0, 0]]), 2),
            [r(0, 1), r(1, 1), r(0, 1)]
        );
    }

    #[test]
    fn two_closed_classes_split_by_the_chance_of_reaching_each() {
        // From 0: to 1 at 1, to 2 at 3; 1 and 2 never leave.
        assert_eq!(
            long_run(&rates(&[&[0, 1, 3], &[0, 0, 0], &[0, 0, 0]]), 0),
            [r(0, 1), r(1, 4), r(3, 4)]
        );
        assert_eq!(
            long_run(&rates(&[&[0, 1, 3], &[0, 0, 0], &[0, 0, 0]]), 1),
            [r(0, 1), r(1, 1), r(0, 1)]
        );
    }

    #[test]
    fn a_three_state_cycle_matches_the_balance_equations() {
        // 0 -> 1 at 1, 1 -> 2 at 2, 2 -> 0 at 4: time in each is 1/rate out, normalised.
        assert_eq!(
            long_run(&rates(&[&[0, 1, 0], &[0, 0, 2], &[4, 0, 0]]), 0),
            [r(4, 7), r(2, 7), r(1, 7)]
        );
    }
}
