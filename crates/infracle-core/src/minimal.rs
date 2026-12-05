//! The procedure that lists minimal sets by trying combinations: used for compromise sets, and
//! as the oracle the cut set extraction (`Bdd::minimal_false_sets`) is tested against.

/// The minimal sets of candidate indices `0..n_candidates` of at most `max_size` members for
/// which `pred` holds, by increasing size, and within a size in lexicographic index order.
///
/// `pred` must be upward closed: when it holds for a set it holds for every superset. Then a
/// set that holds no smaller set that satisfies `pred` is minimal, which is what is kept.
/// Each set lists its indices in increasing order.
pub fn minimal_sets(
    n_candidates: usize,
    max_size: usize,
    mut pred: impl FnMut(&[usize]) -> bool,
) -> Vec<Vec<usize>> {
    let mut found: Vec<Vec<usize>> = Vec::new();
    for size in 0..=max_size.min(n_candidates) {
        let mut combo: Vec<usize> = (0..size).collect();
        loop {
            let covered = found.iter().any(|f| f.iter().all(|i| combo.contains(i)));
            if !covered && pred(&combo) {
                found.push(combo.clone());
            }
            let Some(at) = (0..size)
                .rev()
                .find(|&i| combo[i] < n_candidates - (size - i))
            else {
                break;
            };
            combo[at] += 1;
            for j in at + 1..size {
                combo[j] = combo[j - 1] + 1;
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small deterministic generator; the tests need no more than this.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 33
        }
    }

    fn mask(set: &[usize]) -> u32 {
        set.iter().fold(0, |m, &i| m | 1 << i)
    }

    /// Every subset (as a mask) of at most `k` of `n` candidates satisfying `pred`, none with a
    /// satisfying proper subset, ordered by size and then lexicographically by indices.
    fn brute(n: usize, k: usize, pred: &dyn Fn(u32) -> bool) -> Vec<Vec<usize>> {
        let mut sets: Vec<Vec<usize>> = (0u32..1 << n)
            .filter(|&m| m.count_ones() as usize <= k && pred(m))
            .filter(|&m| (0u32..1 << n).all(|s| s == m || s & m != s || !pred(s)))
            .map(|m| (0..n).filter(|&i| m >> i & 1 == 1).collect())
            .collect();
        sets.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        sets
    }

    #[test]
    fn matches_brute_force_on_random_upward_closed_predicates() {
        let mut rng = Lcg(7);
        for n in 0..=8usize {
            for _ in 0..40 {
                let generators: Vec<u32> = (0..rng.next() % 5)
                    .map(|_| (rng.next() as u32) & ((1 << n) - 1))
                    .collect();
                let pred = |m: u32| generators.iter().any(|&g| g & !m == 0);
                for k in 0..=n + 2 {
                    let got = minimal_sets(n, k, |s| pred(mask(s)));
                    assert_eq!(got, brute(n, k, &pred), "n={n} k={k} gens={generators:?}");
                }
            }
        }
    }

    /// The Lean theorem `Minimal.mem_minimalSets` needs no upward closure: the result is the
    /// sets that satisfy `pred` with no satisfying proper subset, for any `pred`.
    #[test]
    fn matches_brute_force_on_arbitrary_predicates() {
        let mut rng = Lcg(11);
        for n in 0..=6usize {
            for _ in 0..40 {
                let table: Vec<bool> = (0..1u32 << n)
                    .map(|_| rng.next().is_multiple_of(4))
                    .collect();
                let pred = |m: u32| table[m as usize];
                for k in 0..=n + 1 {
                    let got = minimal_sets(n, k, |s| pred(mask(s)));
                    assert_eq!(got, brute(n, k, &pred), "n={n} k={k} table={table:?}");
                }
            }
        }
    }

    #[test]
    fn a_predicate_that_holds_for_the_empty_set_gives_only_it() {
        assert_eq!(minimal_sets(4, 3, |_| true), vec![Vec::<usize>::new()]);
    }
}
