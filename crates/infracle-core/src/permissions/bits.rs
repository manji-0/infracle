//! Sets of small numbers as bits, for the rounds of a formula: who is asked for what.

/// Rows of bits, all of one width.
pub(super) struct BitRows {
    words: usize,
    bits: Vec<u64>,
}

impl BitRows {
    pub fn new(rows: usize, width: usize) -> Self {
        let words = width.div_ceil(64);
        BitRows {
            words,
            bits: vec![0; rows * words],
        }
    }

    pub fn row(&self, row: usize) -> &[u64] {
        &self.bits[row * self.words..(row + 1) * self.words]
    }

    pub fn insert(&mut self, row: usize, i: usize) {
        self.bits[row * self.words + i / 64] |= 1 << (i % 64);
    }

    pub fn has(&self, row: usize, i: usize) -> bool {
        self.bits[row * self.words + i / 64] & (1 << (i % 64)) != 0
    }

    pub fn clear(&mut self, row: usize) {
        self.bits[row * self.words..(row + 1) * self.words].fill(0);
    }
}

/// The numbers of a word of a row, in order.
pub(super) fn ones(word: usize, mut bits: u64) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        if bits == 0 {
            return None;
        }
        let i = word * 64 + bits.trailing_zeros() as usize;
        bits &= bits - 1;
        Some(i)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_hold_their_own_numbers_in_order() {
        let mut rows = BitRows::new(3, 130);
        for i in [129, 0, 63, 64, 5] {
            rows.insert(1, i);
        }
        let all = |rows: &BitRows, r: usize| -> Vec<usize> {
            let words = rows.row(r).iter().enumerate();
            words.flat_map(|(w, &bits)| ones(w, bits)).collect()
        };
        assert_eq!(all(&rows, 1), [0, 5, 63, 64, 129]);
        assert!(all(&rows, 0).is_empty() && all(&rows, 2).is_empty());
        assert!(rows.has(1, 64) && !rows.has(1, 65) && !rows.has(2, 64));
        rows.clear(1);
        assert!(all(&rows, 1).is_empty());
    }
}
