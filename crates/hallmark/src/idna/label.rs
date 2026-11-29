//! The checks of RFC 5891 §5.4 on a putative U-label that the generated table answers: NFC, the
//! hyphens in the third and fourth positions, a leading combining mark, and DISALLOWED and
//! UNASSIGNED code points. The checks for CONTEXTJ, CONTEXTO and the Bidi Rule need more Unicode
//! data and come later.

#![cfg_attr(not(test), expect(dead_code, reason = "the lookup form comes later"))]

use super::nfc::is_nfc;
use super::unicode::{Derived, combining_mark, derived};

/// The first rule of the domain name rules that a label breaks, with the code point that broke
/// it where the trace names one (trace codes, domain name rules).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Broken {
    /// `not_nfc`: the label isn't in Normalization Form C.
    NotNfc,
    /// `hyphens_3_4`: the third and fourth characters are both `-`.
    Hyphens34,
    /// `leading_combining_mark`: the first character is a combining mark.
    LeadingCombiningMark(char),
    /// `disallowed`: the first code point whose derived property value is DISALLOWED.
    Disallowed(char),
    /// `unassigned`: the first code point that Unicode 12.0.0 leaves unassigned (ADR 0055).
    Unassigned(char),
}

/// Checks the putative U-label `label` against the rules of RFC 5891 §5.4 that this module
/// holds, rule by rule in the order of the domain name rules, and gives the first one it breaks.
/// Each rule looks at the whole label before the next one, so the result doesn't depend on the
/// order of the code points (TRC-012).
pub(crate) fn check(label: &[char]) -> Result<(), Broken> {
    if !is_nfc(label) {
        return Err(Broken::NotNfc);
    }
    if let [_, _, '-', '-', ..] = label {
        return Err(Broken::Hyphens34);
    }
    if let [first, ..] = label
        && combining_mark(*first)
    {
        return Err(Broken::LeadingCombiningMark(*first));
    }
    for c in label {
        if derived(*c) == Derived::Disallowed {
            return Err(Broken::Disallowed(*c));
        }
    }
    for c in label {
        if derived(*c) == Derived::Unassigned {
            return Err(Broken::Unassigned(*c));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Broken, check};

    /// The code points of `text`.
    fn chars(text: &str) -> Vec<char> {
        text.chars().collect()
    }

    /// RFC 5891 §5.4, with the order of the domain name rules (TRC-012).
    #[test]
    fn dom_036_a_label_breaks_the_first_rule_in_order() {
        let cases = [
            ("bücher", Ok(())),
            ("例え", Ok(())),
            ("ab--ü", Err(Broken::Hyphens34)),
            ("\u{308}a", Err(Broken::LeadingCombiningMark('\u{308}'))),
            ("Bücher", Err(Broken::Disallowed('B'))),
            ("a\u{378}", Err(Broken::Unassigned('\u{378}'))),
            ("\u{378}B", Err(Broken::Disallowed('B'))),
            ("\u{308}b--", Err(Broken::Hyphens34)),
            ("\u{308}B", Err(Broken::LeadingCombiningMark('\u{308}'))),
        ];
        for (label, expected) in cases {
            assert_eq!(check(&chars(label)), expected, "{label:?}");
        }
    }

    /// RFC 5891 §5.4: NFC comes first among the domain name rules.
    #[test]
    fn dom_041_a_label_not_in_nfc_breaks_not_nfc_first() {
        let cases = [
            ("bu\u{308}cher", Err(Broken::NotNfc)),
            ("Bu\u{308}", Err(Broken::NotNfc)),
            ("\u{212B}b--", Err(Broken::NotNfc)),
            ("b\u{FC}cher", Ok(())),
        ];
        for (label, expected) in cases {
            assert_eq!(check(&chars(label)), expected, "{label:?}");
        }
    }
}
