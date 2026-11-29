//! The checks of RFC 5891 §5.4 on a putative U-label that the generated table answers: NFC, the
//! hyphens in the third and fourth positions, a leading combining mark, DISALLOWED and
//! UNASSIGNED code points, and the contextual rules of CONTEXTJ code points. The checks for
//! CONTEXTO and the Bidi Rule need more Unicode data and come later.

#![cfg_attr(not(test), expect(dead_code, reason = "the lookup form comes later"))]

use super::nfc::is_nfc;
use super::unicode::{Derived, Joining, combining_class, combining_mark, derived, joining_type};

/// The Canonical_Combining_Class Virama (UAX #44 §5.7.4).
const VIRAMA: u8 = 9;

/// ZERO WIDTH NON-JOINER, the code point of RFC 5892 Appendix A.1.
const ZWNJ: char = '\u{200C}';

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
    /// `contextj`: the first CONTEXTJ code point whose contextual rule fails.
    ContextJ(char),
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
    for (at, c) in label.iter().enumerate() {
        if derived(*c) == Derived::ContextJ && !contextj_holds(label, at) {
            return Err(Broken::ContextJ(*c));
        }
    }
    Ok(())
}

/// Whether the contextual rule of the CONTEXTJ code point at `at` holds (RFC 5892 Appendix A.1
/// and A.2, with erratum 3312, which applies the rule to each occurrence apart): a virama comes
/// just before it, or, for ZERO WIDTH NON-JOINER, a left- or dual-joining code point comes
/// before it and a right- or dual-joining one after it, past transparent ones. Each scan stops
/// at the first code point that isn't transparent, which a CONTEXTJ code point isn't, so a
/// transparent code point is scanned at most twice for the whole label (ADR 0064).
fn contextj_holds(label: &[char], at: usize) -> bool {
    if let Some(index) = at.checked_sub(1)
        && let Some(before) = label.get(index)
        && combining_class(*before) == VIRAMA
    {
        return true;
    }
    if label.get(at) != Some(&ZWNJ) {
        return false;
    }
    let (Some(before), Some(after)) = (label.get(..at), label.get(at + 1..)) else {
        return false;
    };
    let left = first_not_transparent(before.iter().rev());
    let right = first_not_transparent(after.iter());
    matches!(left, Some(Joining::Left | Joining::Dual))
        && matches!(right, Some(Joining::Right | Joining::Dual))
}

/// The joining type of the first code point of `chars` that isn't transparent, if one is.
fn first_not_transparent<'a>(chars: impl Iterator<Item = &'a char>) -> Option<Joining> {
    for c in chars {
        let joining = joining_type(*c);
        if joining != Joining::Transparent {
            return Some(joining);
        }
    }
    None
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

    /// RFC 5892 Appendix A.1 and A.2, with erratum 3312.
    #[test]
    fn dom_044_contextj_code_points_need_their_context() {
        let zwnj = Err(Broken::ContextJ('\u{200C}'));
        let cases = [
            ("a\u{200C}b", zwnj),
            ("\u{915}\u{94D}\u{200C}", Ok(())),
            ("\u{915}\u{94D}\u{200D}", Ok(())),
            ("a\u{200D}", Err(Broken::ContextJ('\u{200D}'))),
            ("\u{628}\u{200C}\u{628}", Ok(())),
            ("\u{628}\u{200C}\u{627}", Ok(())),
            ("\u{A872}\u{200C}\u{628}", Ok(())),
            ("\u{627}\u{200C}\u{628}", zwnj),
            ("\u{628}\u{64E}\u{200C}\u{64E}\u{628}", Ok(())),
            ("\u{200C}\u{628}", zwnj),
            ("\u{628}\u{200C}\u{200C}\u{628}", zwnj),
            ("\u{200C}B", Err(Broken::Disallowed('B'))),
        ];
        for (label, expected) in cases {
            assert_eq!(check(&chars(label)), expected, "{label:?}");
        }
    }
}
