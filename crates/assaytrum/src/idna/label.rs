//! The checks of RFC 5891 §5.4 on a putative U-label that the generated table answers: NFC, the
//! hyphens in the third and fourth positions, a leading combining mark, DISALLOWED and
//! UNASSIGNED code points, and the contextual rules of CONTEXTJ and CONTEXTO code points; and
//! the Bidi Rule of RFC 5893, which applies to each label of a domain name with an RTL label.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the address parsers come later")
)]

use super::nfc::is_nfc;
use super::unicode::{
    Bidi, Derived, Joining, Script, bidi_class, combining_class, combining_mark, derived,
    joining_type, script,
};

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
    /// `contexto`: the first CONTEXTO code point whose contextual rule fails.
    ContextO(char),
    /// `bidi`: the label breaks the Bidi Rule.
    Bidi,
}

/// Checks the putative U-label `label` against the rules of RFC 5891 §5.4 from `not_nfc` to
/// `contexto`, rule by rule in the order of the domain name rules, and gives the first one it
/// breaks. Each rule looks at the whole label before the next one, so the result doesn't depend
/// on the order of the code points (TRC-012). The Bidi Rule depends on the other labels of the
/// domain name, so the caller applies it with [`is_rtl`] and [`check_bidi`].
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
    for character in label {
        if derived(*character) == Derived::Disallowed {
            return Err(Broken::Disallowed(*character));
        }
    }
    for character in label {
        if derived(*character) == Derived::Unassigned {
            return Err(Broken::Unassigned(*character));
        }
    }
    for (at, character) in label.iter().enumerate() {
        if derived(*character) == Derived::ContextJ && !contextj_holds(label, at) {
            return Err(Broken::ContextJ(*character));
        }
    }
    check_contexto(label)
}

/// Whether `label` is an RTL label: it holds a code point of Bidi_Class R, AL or AN (RFC 5893
/// §1.4). A domain name with an RTL label is a Bidi domain name, each of whose labels the Bidi
/// Rule applies to.
pub(crate) fn is_rtl(label: &[char]) -> bool {
    for character in label {
        let class = bidi_class(*character);
        if matches!(class, Bidi::Right | Bidi::ArabicLetter | Bidi::ArabicNumber) {
            return true;
        }
    }
    false
}

/// Checks `label`, a label of a Bidi domain name, against the six conditions of the Bidi Rule
/// (RFC 5893 §2), in one pass over the label.
pub(crate) fn check_bidi(label: &[char]) -> Result<(), Broken> {
    // Condition 1: the first code point decides whether the label is RTL or LTR.
    let rtl = match label.first() {
        Some(character) => match bidi_class(*character) {
            Bidi::Left => false,
            Bidi::Right | Bidi::ArabicLetter => true,
            _ => return Err(Broken::Bidi),
        },
        None => return Err(Broken::Bidi),
    };
    let (mut european, mut arabic) = (false, false);
    // The class of the last code point that isn't NSM, for conditions 3 and 6. The first code
    // point isn't NSM, so the label always has one.
    let mut last = Bidi::Left;
    for character in label {
        let class = bidi_class(*character);
        if !allowed(class, rtl) {
            return Err(Broken::Bidi);
        }
        european |= class == Bidi::EuropeanNumber;
        arabic |= class == Bidi::ArabicNumber;
        if class != Bidi::NonspacingMark {
            last = class;
        }
    }
    let holds = if rtl {
        // Conditions 3 and 4.
        let ends_well = matches!(
            last,
            Bidi::Right | Bidi::ArabicLetter | Bidi::EuropeanNumber | Bidi::ArabicNumber
        );
        ends_well && !(european && arabic)
    } else {
        // Condition 6.
        matches!(last, Bidi::Left | Bidi::EuropeanNumber)
    };
    if holds { Ok(()) } else { Err(Broken::Bidi) }
}

/// Whether condition 2, in an RTL label, or condition 5, in an LTR label, allows a code point of
/// `class` (RFC 5893 §2).
fn allowed(class: Bidi, rtl: bool) -> bool {
    let shared = matches!(
        class,
        Bidi::EuropeanNumber
            | Bidi::EuropeanSeparator
            | Bidi::CommonSeparator
            | Bidi::EuropeanTerminator
            | Bidi::OtherNeutral
            | Bidi::BoundaryNeutral
            | Bidi::NonspacingMark
    );
    if rtl {
        shared || matches!(class, Bidi::Right | Bidi::ArabicLetter | Bidi::ArabicNumber)
    } else {
        shared || class == Bidi::Left
    }
}

/// Applies the rule of each CONTEXTO code point of `label`, and gives the first that fails. The
/// facts of the whole label that some rules read are gathered only for a label that holds a
/// CONTEXTO code point.
fn check_contexto(label: &[char]) -> Result<(), Broken> {
    let mut first = None;
    for (at, character) in label.iter().enumerate() {
        if derived(*character) == Derived::ContextO {
            first = Some(at);
            break;
        }
    }
    let Some(first) = first else {
        return Ok(());
    };
    let whole = Whole::of(label);
    for (at, character) in label.iter().enumerate().skip(first) {
        if derived(*character) == Derived::ContextO && !contexto_holds(label, at, &whole) {
            return Err(Broken::ContextO(*character));
        }
    }
    Ok(())
}

/// What the rules of KATAKANA MIDDLE DOT and the Arabic-Indic digits read from the whole label
/// (RFC 5892 Appendix A.7 to A.9), gathered in one pass, so each occurrence of those code points
/// costs constant time, not a scan of the label (ADR 0064).
#[derive(Debug, Clone, Copy)]
struct Whole {
    /// A code point of the script Hiragana, Katakana or Han.
    japanese: bool,
    /// An ARABIC-INDIC DIGIT, U+0660 to U+0669.
    arabic_indic: bool,
    /// An EXTENDED ARABIC-INDIC DIGIT, U+06F0 to U+06F9.
    extended_arabic_indic: bool,
}

impl Whole {
    /// The facts of `label`.
    fn of(label: &[char]) -> Self {
        let mut whole = Self {
            japanese: false,
            arabic_indic: false,
            extended_arabic_indic: false,
        };
        for character in label {
            whole.japanese |= matches!(
                script(*character),
                Script::Hiragana | Script::Katakana | Script::Han
            );
            whole.arabic_indic |= matches!(character, '\u{660}'..='\u{669}');
            whole.extended_arabic_indic |= matches!(character, '\u{6F0}'..='\u{6F9}');
        }
        whole
    }
}

/// Whether the contextual rule of the CONTEXTO code point at `at` holds (RFC 5892 Appendix A.3
/// to A.9, each occurrence apart as erratum 3312 says): MIDDLE DOT between two `l`, KERAIA
/// before a Greek code point, GERESH and GERSHAYIM after a Hebrew one, KATAKANA MIDDLE DOT in a
/// label with Hiragana, Katakana or Han, and each set of Arabic-Indic digits in a label without
/// the other. A code point before the first or after the last is Undefined, and the rule fails.
fn contexto_holds(label: &[char], at: usize, whole: &Whole) -> bool {
    let before = match at.checked_sub(1) {
        Some(index) => label.get(index),
        None => None,
    };
    let after = label.get(at + 1);
    match label.get(at) {
        Some('\u{B7}') => before == Some(&'l') && after == Some(&'l'),
        Some('\u{375}') => matches!(after, Some(character) if script(*character) == Script::Greek),
        Some('\u{5F3}' | '\u{5F4}') => {
            matches!(before, Some(character) if script(*character) == Script::Hebrew)
        }
        Some('\u{30FB}') => whole.japanese,
        Some('\u{660}'..='\u{669}') => !whole.extended_arabic_indic,
        Some('\u{6F0}'..='\u{6F9}') => !whole.arabic_indic,
        // A CONTEXTO code point with no rule fails (RFC 5891 §5.4). Unicode 12.0.0 has none.
        _ => false,
    }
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
    for character in chars {
        let joining = joining_type(*character);
        if joining != Joining::Transparent {
            return Some(joining);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{Broken, check, check_bidi, is_rtl};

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

    /// RFC 5892 Appendix A.3 to A.9, with erratum 3312.
    #[test]
    fn dom_046_contexto_code_points_need_their_context() {
        let cases = [
            ("l\u{B7}l", Ok(())),
            ("a\u{B7}b", Err(Broken::ContextO('\u{B7}'))),
            ("\u{B7}l", Err(Broken::ContextO('\u{B7}'))),
            ("\u{375}\u{3B1}", Ok(())),
            ("\u{375}a", Err(Broken::ContextO('\u{375}'))),
            ("\u{3B1}\u{375}", Err(Broken::ContextO('\u{375}'))),
            ("\u{5D0}\u{5F3}", Ok(())),
            ("a\u{5F4}", Err(Broken::ContextO('\u{5F4}'))),
            ("\u{5F3}\u{5D0}", Err(Broken::ContextO('\u{5F3}'))),
            ("\u{30A2}\u{30FB}\u{30A2}", Ok(())),
            ("\u{30FB}\u{4E00}", Ok(())),
            ("\u{3042}\u{30FB}", Ok(())),
            ("a\u{30FB}b", Err(Broken::ContextO('\u{30FB}'))),
            ("\u{661}\u{662}", Ok(())),
            ("\u{6F1}\u{6F2}", Ok(())),
            ("\u{661}\u{6F1}", Err(Broken::ContextO('\u{661}'))),
            ("a\u{200C}\u{B7}", Err(Broken::ContextJ('\u{200C}'))),
        ];
        for (label, expected) in cases {
            assert_eq!(check(&chars(label)), expected, "{label:?}");
        }
    }

    /// ADR 0064: the rules of the Arabic-Indic digits read facts of the whole label gathered
    /// once. A scan of the label for each of 100,000 digits would take 10^10 steps, which would
    /// stop the test run.
    #[test]
    fn dom_047_a_long_label_of_digits_is_scanned_once() {
        let mut label = vec!['\u{661}'; 100_000];
        assert_eq!(check(&label), Ok(()));
        label.push('\u{6F1}');
        assert_eq!(check(&label), Err(Broken::ContextO('\u{661}')));
    }

    /// RFC 5893 §2: the six conditions of the Bidi Rule.
    #[test]
    fn dom_049_a_label_of_a_bidi_domain_name_meets_the_bidi_rule() {
        let cases = [
            ("\u{5D0}\u{5D1}", Ok(())),
            ("a\u{5D0}", Err(Broken::Bidi)),
            ("\u{5D0}a", Err(Broken::Bidi)),
            ("1\u{5D0}", Err(Broken::Bidi)),
            ("\u{5D0}1", Ok(())),
            ("\u{5D0}\u{661}", Ok(())),
            ("\u{5D0}1\u{661}", Err(Broken::Bidi)),
            ("\u{5D0}-", Err(Broken::Bidi)),
            ("\u{5D0}\u{5B4}", Ok(())),
            ("\u{627}\u{628}", Ok(())),
            ("abc", Ok(())),
            ("ab1", Ok(())),
            ("a-", Err(Broken::Bidi)),
            ("a\u{300}", Ok(())),
            ("", Err(Broken::Bidi)),
            ("\u{300}a", Err(Broken::Bidi)),
            ("\u{5D0}\u{202E}", Err(Broken::Bidi)),
            ("a\u{202E}", Err(Broken::Bidi)),
        ];
        for (label, expected) in cases {
            assert_eq!(check_bidi(&chars(label)), expected, "{label:?}");
        }
    }

    /// RFC 5893 §1.4: an RTL label holds a code point of Bidi_Class R, AL or AN.
    #[test]
    fn dom_050_an_rtl_label_holds_r_al_or_an() {
        let cases = [
            ("abc", false),
            ("1", false),
            ("\u{5D0}", true),
            ("a\u{5D0}", true),
            ("\u{627}", true),
            ("\u{661}", true),
        ];
        for (label, expected) in cases {
            assert_eq!(is_rtl(&chars(label)), expected, "{label:?}");
        }
    }
}
