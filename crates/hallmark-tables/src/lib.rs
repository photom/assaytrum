//! The generator of hallmark's IDNA tables (ADR 0012, ADR 0045). It reads the Unicode
//! Character Database files of Unicode 12.0.0 (ADR 0055) in `ucd/12.0.0`, copied unchanged
//! from <https://www.unicode.org/Public/12.0.0/ucd/>, with `DerivedJoiningType.txt` and
//! `DerivedBidiClass.txt` from its `extracted/` directory. They keep their Unicode notice and come under the Unicode License v3
//! in `ucd/12.0.0/LICENSE`. The rules come from RFC 5892 §2 and §3, NFC from UAX #15, and the
//! joining types and scripts from what RFC 5892 Appendix A reads, and the Bidi classes from
//! what the Bidi Rule of RFC 5893 reads.

mod derive;
mod normalize;
mod write;

pub use derive::Derived;
pub use write::TABLE_PATH;

use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::path::Path;

/// The Unicode version of the files that the generator reads (ADR 0055).
pub const UNICODE_VERSION: &str = "12.0.0";

const UNICODE_DATA: &str = "UnicodeData.txt";
const NORMALIZATION_PROPS: &str = "DerivedNormalizationProps.txt";
const CASE_FOLDING: &str = "CaseFolding.txt";
const JOINING_TYPES: &str = "DerivedJoiningType.txt";
const SCRIPTS: &str = "Scripts.txt";
const BIDI_CLASSES: &str = "DerivedBidiClass.txt";

/// Why the files don't load, or the table can't be written.
#[derive(Debug)]
pub enum UcdError {
    /// A file can't be read.
    Read(std::io::Error),
    /// The table can't be written.
    Write(std::io::Error),
    /// A line doesn't hold the fields that the format of its file gives.
    Malformed {
        /// The name of the file.
        file: &'static str,
        /// The line number, counted from 1.
        line: usize,
    },
}

/// The data that the rules read from the files.
#[derive(Debug)]
pub struct Ucd {
    /// The Canonical_Combining_Class of each code point whose class isn't 0.
    combining: BTreeMap<char, u8>,
    /// The Decomposition_Mapping of each code point that has one, canonical or compatibility.
    decompositions: BTreeMap<char, Vec<char>>,
    /// The canonical Decomposition_Mapping of each code point that has one, one level deep.
    canonical: BTreeMap<char, Vec<char>>,
    /// The primary composites: each canonical decomposition into two code points, from the pair
    /// to the code point, apart from those of Full_Composition_Exclusion (UAX #15).
    compositions: BTreeMap<(char, char), char>,
    /// The full case folding of each code point that has one: the lines of status C and F.
    folding: BTreeMap<char, Vec<char>>,
    /// The General_Category of each line of `UnicodeData.txt`, from its code point to the last
    /// code point of its range and the category (UAX #44 §4.2.3).
    general: BTreeMap<u32, (u32, [u8; 2])>,
    /// The categories of RFC 5892 §2 that the property files give.
    sets: derive::Sets,
    /// The Joining_Type values L, D, R and T, from the first code point of each range to its last
    /// code point and the name of the value in the table. Every other code point is U or C,
    /// which RFC 5892 Appendix A.1 treats alike.
    joining: BTreeMap<u32, (u32, &'static str)>,
    /// The Script values Greek, Hebrew, Hiragana, Katakana and Han, which RFC 5892 Appendix A.4
    /// to A.7 read, in the same form.
    scripts: BTreeMap<u32, (u32, &'static str)>,
    /// The Bidi_Class values other than L, which the Bidi Rule reads (RFC 5893 §2), in the same
    /// form. The file lists every code point whose value isn't L, unassigned ones included.
    bidi: BTreeMap<u32, (u32, &'static str)>,
}

impl Ucd {
    /// Reads `UnicodeData.txt`, `DerivedNormalizationProps.txt`, `CaseFolding.txt`,
    /// `DerivedJoiningType.txt`, `Scripts.txt`, `DerivedBidiClass.txt` and the property files of
    /// the categories of RFC 5892 §2 in `dir`.
    ///
    /// # Errors
    ///
    /// [`UcdError::Read`] when a file can't be read, and [`UcdError::Malformed`] when a line
    /// breaks the format of its file.
    pub fn load(dir: &Path) -> Result<Self, UcdError> {
        let text = read(dir, NORMALIZATION_PROPS)?;
        let excluded = property_ranges(&text, "Full_Composition_Exclusion", NORMALIZATION_PROPS)?;
        let mut ucd = Self {
            combining: BTreeMap::new(),
            decompositions: BTreeMap::new(),
            canonical: BTreeMap::new(),
            compositions: BTreeMap::new(),
            folding: BTreeMap::new(),
            general: BTreeMap::new(),
            sets: derive::Sets::load(dir)?,
            joining: BTreeMap::new(),
            scripts: BTreeMap::new(),
            bidi: BTreeMap::new(),
        };
        let values = [("L", "JL"), ("D", "JD"), ("R", "JR"), ("T", "JT")];
        ucd.joining = value_ranges(&read(dir, JOINING_TYPES)?, &values, JOINING_TYPES)?;
        let values = [
            ("Greek", "GR"),
            ("Hebrew", "HE"),
            ("Hiragana", "HI"),
            ("Katakana", "KA"),
            ("Han", "HA"),
        ];
        ucd.scripts = value_ranges(&read(dir, SCRIPTS)?, &values, SCRIPTS)?;
        ucd.bidi = value_ranges(&read(dir, BIDI_CLASSES)?, &BIDI_VALUES, BIDI_CLASSES)?;
        let text = read(dir, UNICODE_DATA)?;
        let mut previous = "";
        for (index, line) in text.lines().enumerate() {
            if ucd.unicode_data_line(line, previous, &excluded).is_none() {
                return Err(malformed(UNICODE_DATA, index));
            }
            previous = line;
        }
        let text = read(dir, CASE_FOLDING)?;
        for (index, line) in text.lines().enumerate() {
            if ucd.case_folding_line(line).is_none() {
                return Err(malformed(CASE_FOLDING, index));
            }
        }
        Ok(ucd)
    }

    /// Reads one line of `UnicodeData.txt`: field 0 is the code point, field 1 the name, field 2
    /// the General_Category, field 3 the combining class, and field 5 the decomposition, whose
    /// `<tag>` marks a compatibility one, of the 15 fields (UAX #44 §5.3). The first and last
    /// lines of a range, such as those of the surrogates, carry neither a class nor a
    /// decomposition, so their code points needn't be scalar values.
    fn unicode_data_line(
        &mut self,
        line: &str,
        previous: &str,
        excluded: &[RangeInclusive<u32>],
    ) -> Option<()> {
        if line.split(';').count() != 15 {
            return None;
        }
        let mut fields = line.split(';');
        let code = hex(fields.next()?)?;
        let name = fields.next()?;
        let category: [u8; 2] = fields.next()?.as_bytes().try_into().ok()?;
        if let Some(range) = name.strip_suffix(", Last>") {
            // The line before opens the range, with the same name and `First` (UAX #44 §4.2.3).
            let opening = previous.split(';').nth(1)?;
            let mut first = self.general.last_entry()?;
            if opening.strip_suffix(", First>") != Some(range) || code <= *first.key() {
                return None;
            }
            first.get_mut().0 = code;
        } else {
            self.general.insert(code, (code, category));
        }
        let class: u8 = fields.next()?.parse().ok()?;
        let mapping = fields.nth(1)?;
        if class == 0 && mapping.is_empty() {
            return Some(());
        }
        let code_point = char::from_u32(code)?;
        if class != 0 {
            self.combining.insert(code_point, class);
        }
        if mapping.is_empty() {
            return Some(());
        }
        let (canonical, parts) = match mapping.strip_prefix('<') {
            Some(tagged) => (false, chars(tagged.split_once('>')?.1)?),
            None => (true, chars(mapping)?),
        };
        if canonical {
            self.canonical.insert(code_point, parts.clone());
        }
        if let (true, [first, second]) = (canonical, parts.as_slice())
            && !within(excluded, u32::from(code_point))
        {
            self.compositions.insert((*first, *second), code_point);
        }
        self.decompositions.insert(code_point, parts);
        Some(())
    }

    /// Reads one line of `CaseFolding.txt`, `code; status; mapping; # name`, and keeps the full
    /// foldings, of status C and F. Comment lines and empty lines are skipped.
    fn case_folding_line(&mut self, line: &str) -> Option<()> {
        let data = line.split('#').next()?;
        if data.trim().is_empty() {
            return Some(());
        }
        let mut fields = data.split(';');
        let code = hex_char(fields.next()?.trim())?;
        let status = fields.next()?.trim();
        let mapping = chars(fields.next()?)?;
        if status == "C" || status == "F" {
            self.folding.insert(code, mapping);
        }
        Some(())
    }
}

/// The ranges of the lines of the property file `text` whose property is `property`. Each line
/// holds a code point or a range, `;`, and the property name, then perhaps more fields and a
/// comment (UAX #44 §4.2).
fn property_ranges(
    text: &str,
    property: &str,
    file: &'static str,
) -> Result<Vec<RangeInclusive<u32>>, UcdError> {
    let mut ranges = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let Some(data) = line.split('#').next() else {
            continue;
        };
        if data.trim().is_empty() {
            continue;
        }
        let Some((range, name)) = property_line(data) else {
            return Err(malformed(file, index));
        };
        if name == property {
            ranges.push(range);
        }
    }
    Ok(ranges)
}

/// The names in the table of the Bidi_Class values other than L: those that the Bidi Rule names
/// (RFC 5893 §2), and `BX` for the others, which it allows nowhere.
const BIDI_VALUES: [(&str, &str); 22] = [
    ("R", "BR"),
    ("AL", "BAL"),
    ("AN", "BAN"),
    ("EN", "BEN"),
    ("ES", "BES"),
    ("CS", "BCS"),
    ("ET", "BET"),
    ("ON", "BON"),
    ("BN", "BBN"),
    ("NSM", "BNSM"),
    ("B", "BX"),
    ("S", "BX"),
    ("WS", "BX"),
    ("LRE", "BX"),
    ("LRO", "BX"),
    ("RLE", "BX"),
    ("RLO", "BX"),
    ("PDF", "BX"),
    ("LRI", "BX"),
    ("RLI", "BX"),
    ("FSI", "BX"),
    ("PDI", "BX"),
];

/// The ranges of the property values `values` in the property file `text`, from the first code
/// point of each range to its last code point and the name that `values` gives the value.
fn value_ranges(
    text: &str,
    values: &[(&str, &'static str)],
    file: &'static str,
) -> Result<BTreeMap<u32, (u32, &'static str)>, UcdError> {
    let mut ranges = BTreeMap::new();
    for (property, name) in values {
        for range in property_ranges(text, property, file)? {
            ranges.insert(*range.start(), (*range.end(), *name));
        }
    }
    Ok(ranges)
}

/// The range and the property name of a data line of a property file.
fn property_line(data: &str) -> Option<(RangeInclusive<u32>, &str)> {
    let (range, rest) = data.split_once(';')?;
    let name = rest.split(';').next()?;
    let range = range.trim();
    let (first, last) = match range.split_once("..") {
        Some(pair) => pair,
        None => (range, range),
    };
    let (first, last) = (hex(first)?, hex(last)?);
    if first > last || last > 0x10_FFFF {
        return None;
    }
    Some((first..=last, name.trim()))
}

/// Whether `code` lies in one of `ranges`.
fn within(ranges: &[RangeInclusive<u32>], code: u32) -> bool {
    for range in ranges {
        if range.contains(&code) {
            return true;
        }
    }
    false
}

/// The code points of a list of hexadecimal numbers separated by spaces.
fn chars(text: &str) -> Option<Vec<char>> {
    let mut parts = Vec::new();
    for hex in text.split_ascii_whitespace() {
        parts.push(hex_char(hex)?);
    }
    Some(parts)
}

/// The code point of a hexadecimal number, if it is a Unicode scalar value.
fn hex_char(text: &str) -> Option<char> {
    char::from_u32(hex(text)?)
}

/// The value of a hexadecimal number, which `from_str_radix` would also take with a `+` sign.
fn hex(text: &str) -> Option<u32> {
    if text.starts_with('+') {
        return None;
    }
    u32::from_str_radix(text, 16).ok()
}

/// The text of the file `name` in `dir`.
fn read(dir: &Path, name: &'static str) -> Result<String, UcdError> {
    match std::fs::read_to_string(dir.join(name)) {
        Ok(text) => Ok(text),
        Err(error) => Err(UcdError::Read(error)),
    }
}

/// The error for line `index` of `file`, counted from 0.
fn malformed(file: &'static str, index: usize) -> UcdError {
    UcdError::Malformed {
        file,
        line: index + 1,
    }
}

#[cfg(test)]
mod tests {
    use super::{UcdError, property_ranges};

    /// UAX #44 §4.2. A line with no `;` is malformed, and the error names its line.
    #[test]
    fn dom_028_a_line_without_fields_is_malformed() {
        let text = "# comment\n0041..0042 ; Wanted # A..B\n0043 ; Other\nbad\n";
        match property_ranges(text, "Wanted", "test.txt") {
            Err(UcdError::Malformed { file, line }) => assert_eq!((file, line), ("test.txt", 4)),
            other => panic!("{other:?}"),
        }
        let text = "0041..0042 ; Wanted # A..B\n0043 ; Other\n0044 ; Wanted ; extra\n";
        let ranges = property_ranges(text, "Wanted", "test.txt").unwrap();
        assert_eq!(ranges, [0x41..=0x42, 0x44..=0x44]);
        for text in ["0344..0340 ; W", "+41 ; W", "110000 ; W"] {
            assert!(property_ranges(text, "W", "t").is_err(), "{text}");
        }
    }
}
