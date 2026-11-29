//! toNFKC (UAX #15), one of the operations of the category Unstable (RFC 5892 §2.2).

use crate::Ucd;

impl Ucd {
    /// toNFKC (UAX #15): the full compatibility decomposition, the canonical ordering, then the
    /// canonical composition.
    #[must_use]
    pub fn nfkc(&self, input: &[char]) -> Vec<char> {
        input.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use crate::Ucd;
    use std::collections::BTreeSet;
    use std::path::Path;

    /// The directory of the Unicode 12.0.0 files.
    fn dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("ucd/12.0.0")
    }

    /// The code points of a column of `NormalizationTest.txt`.
    fn column(text: &str) -> Vec<char> {
        let mut chars = Vec::new();
        for hex in text.split_ascii_whitespace() {
            let code = u32::from_str_radix(hex, 16).unwrap();
            chars.push(char::from_u32(code).unwrap());
        }
        chars
    }

    /// UAX #15 and RFC 5892 §2.2, by the conformance rules of `NormalizationTest.txt`.
    #[test]
    fn dom_027_nfkc_passes_the_normalization_tests() {
        let ucd = Ucd::load(&dir()).unwrap();
        let text = std::fs::read_to_string(dir().join("NormalizationTest.txt")).unwrap();
        let mut part = "";
        let mut listed = BTreeSet::new();
        for line in text.lines() {
            let data = line.split('#').next().unwrap().trim();
            if data.starts_with('@') {
                part = data;
                continue;
            }
            if data.is_empty() {
                continue;
            }
            let mut columns = Vec::new();
            for text in data.split(';').take(5) {
                columns.push(column(text));
            }
            if part == "@Part1" {
                listed.insert(columns[0][0]);
            }
            for source in &columns {
                assert_eq!(ucd.nfkc(source), columns[3], "{line}");
            }
        }
        assert!(listed.len() > 10_000, "{}", listed.len());
        for c in '\0'..=char::MAX {
            if !listed.contains(&c) {
                assert_eq!(ucd.nfkc(&[c]), [c], "U+{:04X}", u32::from(c));
            }
        }
    }
}
