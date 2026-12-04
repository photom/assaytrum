//! toNFKC (UAX #15) and toCaseFold (Unicode §3.13), the operations of the category Unstable
//! (RFC 5892 §2.2), and toNFC (UAX #15), which RFC 5891 §5.4 asks of a label.

use crate::Ucd;

/// The constants of Hangul syllable composition (Unicode §3.12).
const S_BASE: u32 = 0xAC00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11A7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const N_COUNT: u32 = V_COUNT * T_COUNT;
const S_COUNT: u32 = L_COUNT * N_COUNT;

impl Ucd {
    /// Whether `character` is in the category Unstable (B) of RFC 5892 §2.2:
    /// toNFKC(toCaseFold(toNFKC(cp))) != cp.
    #[must_use]
    pub fn unstable(&self, character: char) -> bool {
        let once = self.nfkc(&[character]);
        let folded = self.case_fold(&once);
        self.nfkc(&folded) != [character]
    }

    /// toCaseFold (Unicode §3.13), with the full foldings of `CaseFolding.txt`.
    #[must_use]
    pub fn case_fold(&self, input: &[char]) -> Vec<char> {
        let mut output = Vec::with_capacity(input.len());
        for character in input {
            match self.folding.get(character) {
                Some(folded) => output.extend_from_slice(folded),
                None => output.push(*character),
            }
        }
        output
    }

    /// toNFKC (UAX #15): the full compatibility decomposition, the canonical ordering, then the
    /// canonical composition.
    #[must_use]
    pub fn nfkc(&self, input: &[char]) -> Vec<char> {
        self.normalize(input, true)
    }

    /// toNFC (UAX #15): the full canonical decomposition, the canonical ordering, then the
    /// canonical composition.
    #[must_use]
    pub fn nfc(&self, input: &[char]) -> Vec<char> {
        self.normalize(input, false)
    }

    /// toNFKC when `compatibility` holds, and toNFC otherwise.
    fn normalize(&self, input: &[char], compatibility: bool) -> Vec<char> {
        let mut decomposed = Vec::with_capacity(input.len());
        for character in input {
            self.decompose(*character, compatibility, &mut decomposed);
        }
        self.reorder(&mut decomposed);
        self.compose(&decomposed)
    }

    /// Appends the full decomposition of `character`, compatibility or canonical, which applies
    /// every such mapping again to its result, and decomposes Hangul syllables (Unicode §3.12).
    fn decompose(&self, character: char, compatibility: bool, output: &mut Vec<char>) {
        if let Some(index) = u32::from(character).checked_sub(S_BASE)
            && index < S_COUNT
        {
            push_code(output, L_BASE + index / N_COUNT);
            push_code(output, V_BASE + index % N_COUNT / T_COUNT);
            if !index.is_multiple_of(T_COUNT) {
                push_code(output, T_BASE + index % T_COUNT);
            }
            return;
        }
        let mappings = if compatibility {
            &self.decompositions
        } else {
            &self.canonical
        };
        match mappings.get(&character) {
            Some(parts) => {
                for part in parts {
                    self.decompose(*part, compatibility, output);
                }
            }
            None => output.push(character),
        }
    }

    /// Sorts each run of code points whose combining class isn't 0 by class, keeping the order
    /// of equal classes (the canonical ordering algorithm, Unicode §3.11).
    fn reorder(&self, chars: &mut [char]) {
        let mut at = 1;
        while let (Some(before), Some(here)) = (chars.get(at - 1), chars.get(at)) {
            let class = self.class(*here);
            if class != 0 && self.class(*before) > class {
                chars.swap(at - 1, at);
                at = at.saturating_sub(1).max(1);
            } else {
                at += 1;
            }
        }
    }

    /// The canonical composition algorithm (Unicode §3.11): each code point that isn't blocked
    /// from the last starter and forms a primary composite with it replaces the starter.
    fn compose(&self, chars: &[char]) -> Vec<char> {
        let mut output: Vec<char> = Vec::with_capacity(chars.len());
        // The index in `output` of the last starter, none before the first one.
        let mut starter = None;
        // The combining class of the last code point in `output`.
        let mut last_class = 0;
        for character in chars {
            let class = self.class(*character);
            // Not blocked: next to the starter, or after code points of lower classes only,
            // which the canonical ordering puts in ascending order.
            if let Some(at) = starter
                && (at + 1 == output.len() || (last_class != 0 && last_class < class))
                && let Some(base) = output.get_mut(at)
                && let Some(composite) = self.composite(*base, *character)
            {
                *base = composite;
                continue;
            }
            if class == 0 {
                starter = Some(output.len());
            }
            output.push(*character);
            last_class = class;
        }
        output
    }

    /// The primary composite of `base` and `character`: a Hangul syllable (Unicode §3.12) or a
    /// pair of `compositions`.
    fn composite(&self, base: char, character: char) -> Option<char> {
        let (base_code, code) = (u32::from(base), u32::from(character));
        if let (Some(l_index), Some(v_index)) =
            (base_code.checked_sub(L_BASE), code.checked_sub(V_BASE))
            && l_index < L_COUNT
            && v_index < V_COUNT
        {
            return char::from_u32(S_BASE + (l_index * V_COUNT + v_index) * T_COUNT);
        }
        if let (Some(s_index), Some(t_index)) =
            (base_code.checked_sub(S_BASE), code.checked_sub(T_BASE))
            && s_index < S_COUNT
            && s_index.is_multiple_of(T_COUNT)
            && t_index > 0
            && t_index < T_COUNT
        {
            return char::from_u32(base_code + t_index);
        }
        self.compositions.get(&(base, character)).copied()
    }

    /// The Canonical_Combining_Class of `character`, 0 unless `UnicodeData.txt` gives another.
    pub(crate) fn class(&self, character: char) -> u8 {
        match self.combining.get(&character) {
            Some(class) => *class,
            None => 0,
        }
    }
}

/// Appends the code point `code`, which the Hangul arithmetic keeps within U+1100..U+11FF.
fn push_code(output: &mut Vec<char>, code: u32) {
    if let Some(character) = char::from_u32(code) {
        output.push(character);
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
        for character in '\0'..=char::MAX {
            if !listed.contains(&character) {
                assert_eq!(
                    ucd.nfkc(&[character]),
                    [character],
                    "U+{:04X}",
                    u32::from(character)
                );
            }
        }
    }

    /// UAX #44 and RFC 5891 §5.4, by the NFC rules of `NormalizationTest.txt`.
    #[test]
    fn dom_038_nfc_passes_the_normalization_tests() {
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
            for source in &columns[..3] {
                assert_eq!(ucd.nfc(source), columns[1], "{line}");
            }
            for source in &columns[3..] {
                assert_eq!(ucd.nfc(source), columns[3], "{line}");
            }
        }
        for character in '\0'..=char::MAX {
            if !listed.contains(&character) {
                assert_eq!(
                    ucd.nfc(&[character]),
                    [character],
                    "U+{:04X}",
                    u32::from(character)
                );
            }
        }
    }

    /// RFC 5892 §2.2.
    #[test]
    fn dom_029_the_unstable_category() {
        let ucd = Ucd::load(&dir()).unwrap();
        for character in ['\u{61}', '\u{E5}'] {
            assert!(!ucd.unstable(character), "U+{:04X}", u32::from(character));
        }
        for character in ['\u{41}', '\u{C5}', '\u{DF}', '\u{2126}', '\u{FB01}'] {
            assert!(ucd.unstable(character), "U+{:04X}", u32::from(character));
        }
    }

    /// RFC 5892 §2.2, with Unicode §3.13: toCaseFold uses the full foldings.
    #[test]
    fn dom_030_case_folding_takes_the_full_foldings() {
        let ucd = Ucd::load(&dir()).unwrap();
        assert_eq!(ucd.case_fold(&['\u{1E9E}']), ['s', 's']);
        assert_eq!(ucd.case_fold(&['\u{130}']), ['i', '\u{307}']);
    }
}
