//! The Unicode data of the table that `crates/assaytrum-tables` writes for the Unicode version of
//! ADR 0055: the IDNA derived property value of each code point (RFC 5892 §2 and §3), the
//! combining marks, the combining classes, canonical decompositions and primary composites that
//! Normalization Form C needs (UAX #15), the joining types and scripts that the contextual rules
//! read (RFC 5892 Appendix A), and the Bidi classes that the Bidi Rule reads (RFC 5893 §2).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the address parsers come later")
)]

mod tables;

/// The Unicode version of the tables, which the trace names (ADR 0055).
pub(crate) use tables::UNICODE_VERSION;

use tables::{
    BIDI_STARTS, BIDI_VALUES, CLASS_STARTS, CLASSES, COMPOSITES, COMPOSITION_PAIRS, JOINING_STARTS,
    JOINING_VALUES, MARKS, PAIR_CODES, PAIRS, RUNS, SCRIPT_STARTS, SCRIPT_VALUES, SINGLE_CODES,
    SINGLES,
};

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

/// The derived property value of `character`: the value of the last run that starts at or before
/// it.
pub(crate) fn derived(character: char) -> Derived {
    let code = u32::from(character);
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

/// The Joining_Type of a code point, as the contextual rule of ZERO WIDTH NON-JOINER reads it
/// (RFC 5892 Appendix A.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Joining {
    /// L, Left_Joining.
    Left,
    /// D, Dual_Joining.
    Dual,
    /// R, Right_Joining.
    Right,
    /// T, Transparent.
    Transparent,
    /// U, Non_Joining, or C, Join_Causing, which the rule treats alike.
    Other,
}

/// The Script of a code point, as the contextual rules of RFC 5892 Appendix A.4 to A.7 read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Script {
    /// Greek.
    Greek,
    /// Hebrew.
    Hebrew,
    /// Hiragana.
    Hiragana,
    /// Katakana.
    Katakana,
    /// Han.
    Han,
    /// Any other script, which no rule names.
    Other,
}

/// The Bidi_Class of a code point, as the Bidi Rule reads it (RFC 5893 §2, UAX #44 §5.7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bidi {
    /// L, Left_To_Right.
    Left,
    /// R, Right_To_Left.
    Right,
    /// AL, Arabic_Letter.
    ArabicLetter,
    /// AN, Arabic_Number.
    ArabicNumber,
    /// EN, European_Number.
    EuropeanNumber,
    /// ES, European_Separator.
    EuropeanSeparator,
    /// CS, Common_Separator.
    CommonSeparator,
    /// ET, European_Terminator.
    EuropeanTerminator,
    /// ON, Other_Neutral.
    OtherNeutral,
    /// BN, Boundary_Neutral.
    BoundaryNeutral,
    /// NSM, Nonspacing_Mark.
    NonspacingMark,
    /// Any class that the Bidi Rule names nowhere: B, S, WS and the explicit formatting
    /// classes.
    Other,
}

/// The canonical decomposition of a code point one level deep (UAX #44 §5.7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decomposition {
    /// One other code point.
    One(char),
    /// Two code points.
    Two(char, char),
}

/// The Canonical_Combining_Class of `character` (UAX #44 §5.7.4), from the run of classes that
/// holds it.
pub(crate) fn combining_class(character: char) -> u8 {
    let index = match CLASS_STARTS.binary_search(&u32::from(character)) {
        Ok(index) => index,
        // The first run starts at U+0000, so a code point between two starts is in the run
        // before.
        Err(index) => index.saturating_sub(1),
    };
    // CLASS_STARTS and CLASSES share the length CLASS_RUNS, so the index always holds a class.
    match CLASSES.get(index) {
        Some(class) => *class,
        None => 0,
    }
}

/// The canonical decomposition of `character` one level deep, if it has one. Hangul syllables
/// decompose by arithmetic instead (Unicode §3.12). Each key array shares its length with its
/// value array, so a code point found in `PAIR_CODES` or `SINGLE_CODES` has its decomposition.
pub(crate) fn canonical_decomposition(character: char) -> Option<Decomposition> {
    let code = u32::from(character);
    if let Ok(index) = PAIR_CODES.binary_search(&code)
        && let Some((first, second)) = PAIRS.get(index)
        && let (Some(first), Some(second)) = (char::from_u32(*first), char::from_u32(*second))
    {
        return Some(Decomposition::Two(first, second));
    }
    if let Ok(index) = SINGLE_CODES.binary_search(&code)
        && let Some(single) = SINGLES.get(index)
        && let Some(single) = char::from_u32(*single)
    {
        return Some(Decomposition::One(single));
    }
    None
}

/// The primary composite of `first` and `second`, if they have one (UAX #15). Hangul syllables
/// compose by arithmetic instead (Unicode §3.12). `COMPOSITION_PAIRS` and `COMPOSITES` share
/// their length, so a pair found has its composite.
pub(crate) fn primary_composite(first: char, second: char) -> Option<char> {
    let pair = (u32::from(first), u32::from(second));
    let index = COMPOSITION_PAIRS.binary_search(&pair).ok()?;
    char::from_u32(*COMPOSITES.get(index)?)
}

/// The Joining_Type of `character`, from the run of joining types that holds it.
pub(crate) fn joining_type(character: char) -> Joining {
    let index = match JOINING_STARTS.binary_search(&u32::from(character)) {
        Ok(index) => index,
        // The first run starts at U+0000, so a code point between two starts is in the run
        // before.
        Err(index) => index.saturating_sub(1),
    };
    // JOINING_STARTS and JOINING_VALUES share the length JOINING_RUNS, so the index always holds
    // a value.
    match JOINING_VALUES.get(index) {
        Some(joining) => *joining,
        None => Joining::Other,
    }
}

/// The Script of `character`, from the run of scripts that holds it.
pub(crate) fn script(character: char) -> Script {
    let index = match SCRIPT_STARTS.binary_search(&u32::from(character)) {
        Ok(index) => index,
        // The first run starts at U+0000, so a code point between two starts is in the run
        // before.
        Err(index) => index.saturating_sub(1),
    };
    // SCRIPT_STARTS and SCRIPT_VALUES share the length SCRIPT_RUNS, so the index always holds a
    // value.
    match SCRIPT_VALUES.get(index) {
        Some(script) => *script,
        None => Script::Other,
    }
}

/// The Bidi_Class of `character`, from the run of classes that holds it.
pub(crate) fn bidi_class(character: char) -> Bidi {
    let index = match BIDI_STARTS.binary_search(&u32::from(character)) {
        Ok(index) => index,
        // The first run starts at U+0000, so a code point between two starts is in the run
        // before.
        Err(index) => index.saturating_sub(1),
    };
    // BIDI_STARTS and BIDI_VALUES share the length BIDI_RUNS, so the index always holds a value.
    match BIDI_VALUES.get(index) {
        Some(class) => *class,
        None => Bidi::Other,
    }
}

/// Whether `character` is a combining mark: its General_Category is Mn, Mc or Me (UAX #44 §5.7.1).
pub(crate) fn combining_mark(character: char) -> bool {
    let code = u32::from(character);
    // The ranges are in ascending order and don't touch, so a binary search finds the one that
    // could hold `code`.
    let (mut low, mut high) = (0, MARKS.len());
    while low < high {
        let middle = low + (high - low) / 2;
        let Some((first, last)) = MARKS.get(middle) else {
            return false;
        };
        if code < *first {
            high = middle;
        } else if code > *last {
            low = middle + 1;
        } else {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{
        Bidi, Decomposition, Derived, Joining, Script, bidi_class, canonical_decomposition,
        combining_class, combining_mark, derived, joining_type, primary_composite, script, tables,
    };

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
        for (character, value) in expected {
            assert_eq!(derived(character), value, "U+{:04X}", u32::from(character));
        }
        // Every code point gets the value of the run that holds it.
        let mut run = 0;
        for character in '\0'..=char::MAX {
            let code = u32::from(character);
            if let Some((start, _)) = tables::RUNS.get(run + 1)
                && *start <= code
            {
                run += 1;
            }
            assert_eq!(derived(character), tables::RUNS[run].1, "U+{code:04X}");
        }
    }

    /// UAX #44 §5.7.1: the combining marks are the code points of the categories Mn, Mc and Me.
    #[test]
    fn dom_035_the_table_gives_the_combining_marks() {
        let marks = [
            '\u{300}',
            '\u{36F}',
            '\u{903}',
            '\u{20DD}',
            '\u{1D165}',
            '\u{E01EF}',
        ];
        for character in marks {
            assert!(combining_mark(character), "U+{:04X}", u32::from(character));
        }
        for character in ['\u{41}', '\u{2FF}', '\u{370}', '\u{E01F0}'] {
            assert!(!combining_mark(character), "U+{:04X}", u32::from(character));
        }
        // The lookup agrees with the ranges of the table at every code point.
        let mut range = 0;
        for character in '\0'..=char::MAX {
            let code = u32::from(character);
            if let Some((_, last)) = tables::MARKS.get(range)
                && *last < code
            {
                range += 1;
            }
            let held = match tables::MARKS.get(range) {
                Some((first, last)) => *first <= code && code <= *last,
                None => false,
            };
            assert_eq!(combining_mark(character), held, "U+{code:04X}");
        }
    }

    /// UAX #44 §5.7.3 and §5.7.4, and UAX #15: the data that NFC reads.
    #[test]
    fn dom_039_the_table_gives_the_data_of_nfc() {
        let classes = [
            ('\u{41}', 0),
            ('\u{300}', 230),
            ('\u{323}', 220),
            ('\u{328}', 202),
            ('\u{5AE}', 228),
            ('\u{94D}', 9),
            ('\u{1D165}', 216),
            ('\u{10FFFF}', 0),
        ];
        for (character, class) in classes {
            assert_eq!(
                combining_class(character),
                class,
                "U+{:04X}",
                u32::from(character)
            );
        }
        let decompositions = [
            ('\u{C5}', Some(Decomposition::Two('A', '\u{30A}'))),
            ('\u{212B}', Some(Decomposition::One('\u{C5}'))),
            ('\u{344}', Some(Decomposition::Two('\u{308}', '\u{301}'))),
            ('\u{958}', Some(Decomposition::Two('\u{915}', '\u{93C}'))),
            ('\u{1E0A}', Some(Decomposition::Two('D', '\u{307}'))),
            ('\u{AC00}', None),
            ('A', None),
        ];
        for (character, decomposition) in decompositions {
            assert_eq!(
                canonical_decomposition(character),
                decomposition,
                "U+{:04X}",
                u32::from(character)
            );
        }
        assert_eq!(primary_composite('A', '\u{30A}'), Some('\u{C5}'));
        assert_eq!(primary_composite('D', '\u{307}'), Some('\u{1E0A}'));
        assert_eq!(primary_composite('\u{915}', '\u{93C}'), None);
        assert_eq!(primary_composite('\u{308}', '\u{301}'), None);
        assert_eq!(primary_composite('\u{1100}', '\u{1161}'), None);
    }

    /// RFC 5892 Appendix A.1: the joining types, with U and C as one value.
    #[test]
    fn dom_043_the_table_gives_the_joining_types() {
        let expected = [
            ('\u{628}', Joining::Dual),
            ('\u{627}', Joining::Right),
            ('\u{A872}', Joining::Left),
            ('\u{64E}', Joining::Transparent),
            ('\u{300}', Joining::Transparent),
            ('\u{200C}', Joining::Other),
            ('\u{200D}', Joining::Other),
            ('\u{640}', Joining::Other),
            ('A', Joining::Other),
        ];
        for (character, joining) in expected {
            assert_eq!(
                joining_type(character),
                joining,
                "U+{:04X}",
                u32::from(character)
            );
        }
    }

    /// RFC 5892 Appendix A.4 to A.7: the scripts that the rules name, and the others as one.
    #[test]
    fn dom_045_the_table_gives_the_scripts() {
        let expected = [
            ('\u{3B1}', Script::Greek),
            ('\u{375}', Script::Greek),
            ('\u{5D0}', Script::Hebrew),
            ('\u{5F3}', Script::Hebrew),
            ('\u{3042}', Script::Hiragana),
            ('\u{30A2}', Script::Katakana),
            ('\u{4E00}', Script::Han),
            ('\u{3005}', Script::Han),
            ('\u{30FB}', Script::Other),
            ('a', Script::Other),
        ];
        for (character, value) in expected {
            assert_eq!(script(character), value, "U+{:04X}", u32::from(character));
        }
    }

    /// RFC 5893 §2 and UAX #44 §5.7.2: the Bidi classes, with the ones the rule names nowhere as
    /// one value.
    #[test]
    fn dom_048_the_table_gives_the_bidi_classes() {
        let expected = [
            ('a', Bidi::Left),
            ('\u{5D0}', Bidi::Right),
            ('\u{5C8}', Bidi::Right),
            ('\u{627}', Bidi::ArabicLetter),
            ('\u{661}', Bidi::ArabicNumber),
            ('1', Bidi::EuropeanNumber),
            ('-', Bidi::EuropeanSeparator),
            ('.', Bidi::CommonSeparator),
            ('$', Bidi::EuropeanTerminator),
            ('!', Bidi::OtherNeutral),
            ('\u{AD}', Bidi::BoundaryNeutral),
            ('\u{300}', Bidi::NonspacingMark),
            (' ', Bidi::Other),
            ('\u{202E}', Bidi::Other),
            ('\u{E0000}', Bidi::BoundaryNeutral),
        ];
        for (character, class) in expected {
            assert_eq!(
                bidi_class(character),
                class,
                "U+{:04X}",
                u32::from(character)
            );
        }
    }
}
