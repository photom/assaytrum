//! The derived property value of each code point (RFC 5892 §2 and §3).

use crate::Ucd;

/// The derived property value of a code point (RFC 5892 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Derived {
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

impl Ucd {
    /// The derived property value of `code`: the first rule of RFC 5892 §3 whose category of §2
    /// holds it.
    #[must_use]
    pub fn derived(&self, code: u32) -> Derived {
        let _ = code;
        Derived::Disallowed
    }
}

#[cfg(test)]
mod tests {
    use crate::{Derived, Ucd};
    use std::path::Path;

    /// RFC 5892 §2 and §3: one code point that each rule decides.
    #[test]
    fn dom_031_each_rule_decides_its_code_points() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("ucd/12.0.0");
        let ucd = Ucd::load(&dir).unwrap();
        let expected = [
            (0xDF, Derived::Pvalid),
            (0x640, Derived::Disallowed),
            (0x660, Derived::ContextO),
            (0x378, Derived::Unassigned),
            (0xFDD0, Derived::Disallowed),
            (0x2D, Derived::Pvalid),
            (0x200D, Derived::ContextJ),
            (0x41, Derived::Disallowed),
            (0x180B, Derived::Disallowed),
            (0x20D0, Derived::Disallowed),
            (0x1100, Derived::Disallowed),
            (0x61, Derived::Pvalid),
            (0xD800, Derived::Disallowed),
            (0x21, Derived::Disallowed),
        ];
        for (code, value) in expected {
            assert_eq!(ucd.derived(code), value, "U+{code:04X}");
        }
    }
}
