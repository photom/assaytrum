//! The generator of hallmark's IDNA tables (ADR 0012, ADR 0045). It reads the Unicode
//! Character Database files of Unicode 12.0.0 (ADR 0055) in `ucd/12.0.0`, copied unchanged
//! from <https://www.unicode.org/Public/12.0.0/ucd/>. They keep their Unicode notice and come
//! under the Unicode License v3 in `ucd/12.0.0/LICENSE`. The rules come from RFC 5892 §2 and §3.

mod normalize;

use std::ops::RangeInclusive;
use std::path::Path;

/// The Unicode version of the files that the generator reads (ADR 0055).
pub const UNICODE_VERSION: &str = "12.0.0";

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
pub struct Ucd {}

impl Ucd {
    /// Reads `UnicodeData.txt` and `DerivedNormalizationProps.txt` in `dir`.
    ///
    /// # Errors
    ///
    /// [`UcdError::Read`] when a file can't be read, and [`UcdError::Malformed`] when a line
    /// breaks the format of its file.
    pub fn load(dir: &Path) -> Result<Self, UcdError> {
        let _ = dir;
        Ok(Self {})
    }
}

/// The ranges of the lines of the property file `text` whose property is `property`.
#[cfg_attr(not(test), expect(dead_code, reason = "the stub has no caller"))]
fn property_ranges(
    text: &str,
    property: &str,
    file: &'static str,
) -> Result<Vec<RangeInclusive<u32>>, UcdError> {
    let _ = (text, property, file);
    Ok(Vec::new())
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
