//! The generator of hallmark's IDNA tables (ADR 0012, ADR 0045). It reads the Unicode
//! Character Database files of Unicode 12.0.0 (ADR 0055) in `ucd/12.0.0`, copied unchanged
//! from <https://www.unicode.org/Public/12.0.0/ucd/>. They keep their Unicode notice and come
//! under the Unicode License v3 in `ucd/12.0.0/LICENSE`. The rules come from RFC 5892 §2 and §3.

mod normalize;

use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::path::Path;

/// The Unicode version of the files that the generator reads (ADR 0055).
pub const UNICODE_VERSION: &str = "12.0.0";

const UNICODE_DATA: &str = "UnicodeData.txt";
const NORMALIZATION_PROPS: &str = "DerivedNormalizationProps.txt";

/// Why the files don't load.
#[derive(Debug)]
pub enum UcdError {
    /// A file can't be read.
    Read(std::io::Error),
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
    /// The primary composites: each canonical decomposition into two code points, from the pair
    /// to the code point, apart from those of Full_Composition_Exclusion (UAX #15).
    compositions: BTreeMap<(char, char), char>,
}

impl Ucd {
    /// Reads `UnicodeData.txt` and `DerivedNormalizationProps.txt` in `dir`.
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
            compositions: BTreeMap::new(),
        };
        let text = read(dir, UNICODE_DATA)?;
        for (index, line) in text.lines().enumerate() {
            if ucd.unicode_data_line(line, &excluded).is_none() {
                return Err(malformed(UNICODE_DATA, index));
            }
        }
        Ok(ucd)
    }

    /// Reads one line of `UnicodeData.txt`: field 0 is the code point, field 3 the combining
    /// class, and field 5 the decomposition, whose `<tag>` marks a compatibility one (UAX #44
    /// §5.7.1). The first and last lines of a range carry neither, so their code points aren't
    /// parsed.
    fn unicode_data_line(&mut self, line: &str, excluded: &[RangeInclusive<u32>]) -> Option<()> {
        let mut fields = line.split(';');
        let code = fields.next()?;
        let class: u8 = fields.nth(2)?.parse().ok()?;
        let mapping = fields.nth(1)?;
        if class == 0 && mapping.is_empty() {
            return Some(());
        }
        let code_point = hex_char(code)?;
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
        if let (true, [first, second]) = (canonical, parts.as_slice())
            && !within(excluded, u32::from(code_point))
        {
            self.compositions.insert((*first, *second), code_point);
        }
        self.decompositions.insert(code_point, parts);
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
        let data = data_part(line);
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

/// The range and the property name of a data line of a property file.
fn property_line(data: &str) -> Option<(RangeInclusive<u32>, &str)> {
    let (range, rest) = data.split_once(';')?;
    let name = match rest.split_once(';') {
        Some((name, _)) => name,
        None => rest,
    };
    let range = range.trim();
    let (first, last) = match range.split_once("..") {
        Some(pair) => pair,
        None => (range, range),
    };
    let first = u32::from_str_radix(first, 16).ok()?;
    let last = u32::from_str_radix(last, 16).ok()?;
    Some((first..=last, name.trim()))
}

/// The part of a line before its comment.
fn data_part(line: &str) -> &str {
    match line.split_once('#') {
        Some((data, _)) => data,
        None => line,
    }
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
fn hex_char(hex: &str) -> Option<char> {
    char::from_u32(u32::from_str_radix(hex, 16).ok()?)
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
    }
}
