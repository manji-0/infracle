//! The one procedure that lists minimal sets: used for cut sets and compromise sets.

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
