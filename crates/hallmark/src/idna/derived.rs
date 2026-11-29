//! The IDNA derived property value of each code point (RFC 5892 §2 and §3), from the table that
//! `crates/hallmark-tables` writes for the Unicode version of ADR 0055.

#![cfg_attr(not(test), expect(dead_code, reason = "the lookup form comes later"))]

mod tables;

use tables::RUNS;

/// The derived property value of a code point (RFC 5892 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Derived {
    /// PVALID.
    Pvalid,
    /// CONTEXTJ.
    ContextJ,
    /// CONTEXTO.
    ContextO,
    /// DISALLOWED.
    Disallowed,
    /// UNASSIGNED.
    Unassigned,
}

/// The derived property value of `c`: the value of the last run that starts at or before it.
pub(crate) fn derived(c: char) -> Derived {
    let code = u32::from(c);
    let [(_, first), later @ ..] = &RUNS;
    // The runs are in ascending order, so a binary search finds `low`, the number of the later
    // runs that start at or before `code`. The first run starts at U+0000 and holds the rest.
    let (mut low, mut high) = (0, later.len());
    while low < high {
        let middle = low + (high - low) / 2;
        match later.get(middle) {
            Some((start, _)) if *start <= code => low = middle + 1,
            _ => high = middle,
        }
    }
    if let Some(index) = low.checked_sub(1)
        && let Some((_, value)) = later.get(index)
    {
        return *value;
    }
    *first
}

#[cfg(test)]
mod tests {
    use super::{Derived, derived, tables};

    /// RFC 5892 §3 and ADR 0055: each code point gets the value of its own run.
    #[test]
    fn dom_033_the_table_gives_each_code_points_value() {
        assert_eq!(tables::UNICODE_VERSION, "12.0.0");
        let expected = [
            ('\u{0}', Derived::Disallowed),
            ('\u{2C}', Derived::Disallowed),
            ('\u{2D}', Derived::Pvalid),
            ('\u{2E}', Derived::Disallowed),
            ('\u{DF}', Derived::Pvalid),
            ('\u{378}', Derived::Unassigned),
            ('\u{660}', Derived::ContextO),
            ('\u{200D}', Derived::ContextJ),
            ('\u{20000}', Derived::Pvalid),
            ('\u{E0000}', Derived::Unassigned),
            ('\u{10FFFF}', Derived::Disallowed),
        ];
        for (c, value) in expected {
            assert_eq!(derived(c), value, "U+{:04X}", u32::from(c));
        }
        // Every code point gets the value of the run that holds it.
        let mut run = 0;
        for c in '\0'..=char::MAX {
            let code = u32::from(c);
            if let Some((start, _)) = tables::RUNS.get(run + 1)
                && *start <= code
            {
                run += 1;
            }
            assert_eq!(derived(c), tables::RUNS[run].1, "U+{code:04X}");
        }
    }
}
