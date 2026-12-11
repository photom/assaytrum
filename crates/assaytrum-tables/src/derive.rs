//! The derived property value of each code point (RFC 5892 §2 and §3).

use crate::{Ucd, UcdError, property_ranges, read, within};
use std::ops::RangeInclusive;
use std::path::Path;

const PROP_LIST: &str = "PropList.txt";
const CORE_PROPS: &str = "DerivedCoreProperties.txt";
const BLOCKS: &str = "Blocks.txt";
const HANGUL_SYLLABLE_TYPE: &str = "HangulSyllableType.txt";

/// The blocks of IgnorableBlocks (D, RFC 5892 §2.4).
const IGNORABLE_BLOCKS: [&str; 3] = [
    "Combining Diacritical Marks for Symbols",
    "Musical Symbols",
    "Ancient Greek Musical Notation",
];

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

/// The code points of the categories of RFC 5892 §2 that the property files give.
#[derive(Debug)]
pub(crate) struct Sets {
    /// Noncharacter_Code_Point, which Unassigned (J, §2.10) leaves out.
    noncharacters: Vec<RangeInclusive<u32>>,
    /// JoinControl (H, §2.8).
    join_controls: Vec<RangeInclusive<u32>>,
    /// IgnorableProperties (C, §2.3): Default_Ignorable_Code_Point, White_Space and
    /// Noncharacter_Code_Point.
    ignorable: Vec<RangeInclusive<u32>>,
    /// IgnorableBlocks (D, §2.4).
    ignorable_blocks: Vec<RangeInclusive<u32>>,
    /// OldHangulJamo (I, §2.9): the Hangul_Syllable_Type values L, V and T.
    old_hangul_jamo: Vec<RangeInclusive<u32>>,
}

impl Sets {
    /// Reads the sets from `PropList.txt`, `DerivedCoreProperties.txt`, `Blocks.txt` and
    /// `HangulSyllableType.txt` in `dir`.
    pub(crate) fn load(dir: &Path) -> Result<Self, UcdError> {
        let props = read(dir, PROP_LIST)?;
        let noncharacters = property_ranges(&props, "Noncharacter_Code_Point", PROP_LIST)?;
        let core = read(dir, CORE_PROPS)?;
        let mut ignorable = property_ranges(&core, "Default_Ignorable_Code_Point", CORE_PROPS)?;
        ignorable.extend(property_ranges(&props, "White_Space", PROP_LIST)?);
        ignorable.extend_from_slice(&noncharacters);
        let blocks = read(dir, BLOCKS)?;
        let mut ignorable_blocks = Vec::new();
        for name in IGNORABLE_BLOCKS {
            ignorable_blocks.extend(property_ranges(&blocks, name, BLOCKS)?);
        }
        let hangul = read(dir, HANGUL_SYLLABLE_TYPE)?;
        let mut old_hangul_jamo = Vec::new();
        for kind in ["L", "V", "T"] {
            old_hangul_jamo.extend(property_ranges(&hangul, kind, HANGUL_SYLLABLE_TYPE)?);
        }
        Ok(Self {
            join_controls: property_ranges(&props, "Join_Control", PROP_LIST)?,
            noncharacters,
            ignorable,
            ignorable_blocks,
            old_hangul_jamo,
        })
    }
}

impl Ucd {
    /// The derived property value of `code`: the first rule of RFC 5892 §3 whose category of §2
    /// holds it.
    #[must_use]
    pub fn derived(&self, code: u32) -> Derived {
        if let Some(value) = exception(code) {
            return value;
        }
        // BackwardCompatible (G, §2.7) is empty.
        let category = self.general_category(code);
        let sets = &self.sets;
        if category == *b"Cn" && !within(&sets.noncharacters, code) {
            return Derived::Unassigned;
        }
        if matches!(code, 0x2D | 0x30..=0x39 | 0x61..=0x7A) {
            return Derived::Pvalid;
        }
        if within(&sets.join_controls, code) {
            return Derived::ContextJ;
        }
        // toNFKC takes scalar values, so a surrogate isn't Unstable. It is in none of the later
        // categories either, and ends as DISALLOWED.
        if let Some(character) = char::from_u32(code)
            && self.unstable(character)
        {
            return Derived::Disallowed;
        }
        if within(&sets.ignorable, code)
            || within(&sets.ignorable_blocks, code)
            || within(&sets.old_hangul_jamo, code)
        {
            return Derived::Disallowed;
        }
        // LetterDigits (A, §2.1).
        match &category {
            b"Ll" | b"Lu" | b"Lo" | b"Nd" | b"Lm" | b"Mn" | b"Mc" => Derived::Pvalid,
            _ => Derived::Disallowed,
        }
    }

    /// The ranges of the combining marks, the code points whose General_Category is Mn, Mc or Me
    /// (UAX #44 §5.7.1), in ascending order and joined where they touch. RFC 5891 §5.4 rejects a
    /// label that begins with one.
    #[must_use]
    pub fn combining_marks(&self) -> Vec<RangeInclusive<u32>> {
        let mut marks: Vec<RangeInclusive<u32>> = Vec::new();
        for (first, (last, category)) in &self.general {
            if !matches!(category, [b'M', _]) {
                continue;
            }
            match marks.last_mut() {
                Some(range) if *range.end() + 1 == *first => *range = *range.start()..=*last,
                _ => marks.push(*first..=*last),
            }
        }
        marks
    }

    /// The General_Category of `code`, which is Cn for a code point that `UnicodeData.txt`
    /// doesn't list (UAX #44 §4.2.9).
    fn general_category(&self, code: u32) -> [u8; 2] {
        if let Some((_, (last, category))) = self.general.range(..=code).next_back()
            && code <= *last
        {
            return *category;
        }
        *b"Cn"
    }
}

/// The value that Exceptions (F, RFC 5892 §2.6) gives `code`, if it lists it.
fn exception(code: u32) -> Option<Derived> {
    match code {
        0xDF | 0x3C2 | 0x6FD | 0x6FE | 0xF0B | 0x3007 => Some(Derived::Pvalid),
        0xB7 | 0x375 | 0x5F3 | 0x5F4 | 0x30FB | 0x660..=0x669 | 0x6F0..=0x6F9 => {
            Some(Derived::ContextO)
        }
        0x640 | 0x7FA | 0x302E | 0x302F | 0x3031..=0x3035 | 0x303B => Some(Derived::Disallowed),
        _ => None,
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

    /// UAX #44 §5.7.1: the combining marks are the code points of the lines of `UnicodeData.txt`
    /// whose General_Category is Mn, Mc or Me. No range of first and last lines is a mark.
    #[test]
    fn dom_037_the_combining_marks_are_the_lines_of_category_m() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("ucd/12.0.0");
        let ucd = Ucd::load(&dir).unwrap();
        let text = std::fs::read_to_string(dir.join("UnicodeData.txt")).unwrap();
        let mut expected = Vec::new();
        for line in text.lines() {
            let fields: Vec<&str> = line.split(';').collect();
            if fields[2].starts_with('M') {
                expected.push(u32::from_str_radix(fields[0], 16).unwrap());
            }
        }
        let mut marks = Vec::new();
        for range in ucd.combining_marks() {
            marks.extend(range);
        }
        assert_eq!(marks, expected);
    }
}
