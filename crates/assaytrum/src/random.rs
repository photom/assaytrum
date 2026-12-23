//! The random values of the property tests.

/// A xorshift generator, which gives the same values on every run.
pub(crate) struct Random(u64);

impl Random {
    /// The generator that starts from `seed`, which isn't 0.
    pub(crate) fn new(seed: u64) -> Random {
        Random(seed)
    }

    /// The next value below `end`.
    pub(crate) fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 32).unwrap() % end
    }

    /// A text of `count` parts, each drawn from `parts`.
    pub(crate) fn text(&mut self, parts: &[&str], count: usize) -> String {
        let mut text = String::new();
        for _ in 0..count {
            text.push_str(parts[self.below(parts.len())]);
        }
        text
    }
}
