//! The long-run share of time a continuous-time Markov chain spends in each state, in exact
//! arithmetic: which members of a role serve, for a role that does not fail back
//! (docs/failback.md).

use crate::num::Ratio;
use crate::stop::{Stop, Stopped};
use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{One, Zero};

/// The share of time in each state in the long run, starting from `start`, for the chain that
/// goes from `i` to `j` at `rates[i][j]` (the diagonal is not read).
///
/// A chain can end up in one of several closed classes, sets of states it never leaves: the
/// shares are each class's own, weighted by the chance of reaching that class from `start`. A
/// state with no way out is a class of its own.
pub fn long_run(rates: &[Vec<Ratio>], start: usize, stop: &Stop) -> Result<Vec<Ratio>, Stopped> {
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
            let h = solve(a, b, stop)?;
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
        for (&j, pi) in class.iter().zip(solve(a, b, stop)?) {
            shares[j] = &into * pi;
        }
    }
    Ok(shares)
}

/// `x` with `a x = b`; `a` must be invertible. Each row is scaled to integers and eliminated
/// without fractions (Bareiss): every division is exact, so the entries grow with the
/// determinant rather than with each step, which keeps a chain of a few hundred states in reach.
fn solve(a: Vec<Vec<Ratio>>, b: Vec<Ratio>, stop: &Stop) -> Result<Vec<Ratio>, Stopped> {
    let n = b.len();
    let mut m: Vec<Vec<BigInt>> = a
        .into_iter()
        .zip(b)
        .map(|(mut row, b)| {
            row.push(b);
            let scale = row.iter().fold(BigInt::one(), |l, x| l.lcm(x.denom()));
            row.iter()
                .map(|x| x.numer() * (&scale / x.denom()))
                .collect()
        })
        .collect();
    let mut prev = BigInt::one();
    for k in 0..n {
        stop.check()?;
        let p = (k..n)
            .find(|&r| !m[r][k].is_zero())
            .expect("the system has one solution");
        m.swap(k, p);
        let (done, below) = m.split_at_mut(k + 1);
        let pivot = &done[k];
        for row in below.iter_mut() {
            for j in k + 1..=n {
                row[j] = (&row[j] * &pivot[k] - &row[k] * &pivot[j]) / &prev;
            }
            row[k] = BigInt::zero();
        }
        prev = pivot[k].clone();
    }
    let mut x = vec![Ratio::zero(); n];
    for i in (0..n).rev() {
        let mut t = Ratio::from_integer(m[i][n].clone());
        for j in i + 1..n {
            t -= &x[j] * &m[i][j];
        }
        x[i] = t / &m[i][i];
    }
    Ok(x)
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
        assert_eq!(
            long_run(&rates(&[&[0, 1], &[3, 0]]), 1, &Stop::never()).unwrap(),
            [r(3, 4), r(1, 4)]
        );
    }

    #[test]
    fn a_state_with_no_way_out_keeps_all_of_it() {
        assert_eq!(
            long_run(
                &rates(&[&[0, 1, 0], &[0, 0, 0], &[2, 0, 0]]),
                2,
                &Stop::never()
            )
            .unwrap(),
            [r(0, 1), r(1, 1), r(0, 1)]
        );
    }

    #[test]
    fn two_closed_classes_split_by_the_chance_of_reaching_each() {
        // From 0: to 1 at 1, to 2 at 3; 1 and 2 never leave.
        assert_eq!(
            long_run(
                &rates(&[&[0, 1, 3], &[0, 0, 0], &[0, 0, 0]]),
                0,
                &Stop::never()
            )
            .unwrap(),
            [r(0, 1), r(1, 4), r(3, 4)]
        );
        assert_eq!(
            long_run(
                &rates(&[&[0, 1, 3], &[0, 0, 0], &[0, 0, 0]]),
                1,
                &Stop::never()
            )
            .unwrap(),
            [r(0, 1), r(1, 1), r(0, 1)]
        );
    }

    #[test]
    fn a_three_state_cycle_matches_the_balance_equations() {
        // 0 -> 1 at 1, 1 -> 2 at 2, 2 -> 0 at 4: time in each is 1/rate out, normalised.
        assert_eq!(
            long_run(
                &rates(&[&[0, 1, 0], &[0, 0, 2], &[4, 0, 0]]),
                0,
                &Stop::never()
            )
            .unwrap(),
            [r(4, 7), r(2, 7), r(1, 7)]
        );
    }
}
