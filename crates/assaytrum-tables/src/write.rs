//! The source of the table in the `assaytrum` crate (ADR 0012, ADR 0045).

use crate::{Derived, UNICODE_VERSION, Ucd};
use std::collections::BTreeMap;

/// The path of the table, from the directory of this crate.
pub const TABLE_PATH: &str = "../assaytrum/src/idna/unicode/tables.rs";

/// The lines of the table before its arrays, where `{VERSION}` stands for the Unicode version.
const HEADER: [&str; 45] = [
    "//! The Unicode data of IDNA for Unicode {VERSION}: the derived property value of each code",
    "//! point (RFC 5892 §2 and §3), the combining marks, the data that Normalization Form C needs",
    "//! (UAX #15), the joining types and scripts that the contextual rules read (RFC 5892",
    "//! Appendix A), and the Bidi classes that the Bidi Rule reads (RFC 5893 §2).",
    "//! `crates/assaytrum-tables` writes it from the Unicode Character Database.",
    "//! Don't edit it: `cargo run -p assaytrum-tables` writes it again, and a test of that crate",
    "//! fails when the two differ. The data is © Unicode, Inc. and comes under the Unicode",
    "//! License v3 in `UNICODE-LICENSE`, beside this file.",
    "",
    "use super::{Bidi, Derived, Joining, Script};",
    "",
    "/// The Unicode version of the table (ADR 0055).",
    "pub(crate) const UNICODE_VERSION: &str = \"{VERSION}\";",
    "",
    "const DP: Derived = Derived::Pvalid;",
    "const DJ: Derived = Derived::ContextJ;",
    "const DO: Derived = Derived::ContextO;",
    "const DD: Derived = Derived::Disallowed;",
    "const DU: Derived = Derived::Unassigned;",
    "",
    "const JL: Joining = Joining::Left;",
    "const JD: Joining = Joining::Dual;",
    "const JR: Joining = Joining::Right;",
    "const JT: Joining = Joining::Transparent;",
    "const JN: Joining = Joining::Other;",
    "",
    "const GR: Script = Script::Greek;",
    "const HE: Script = Script::Hebrew;",
    "const HI: Script = Script::Hiragana;",
    "const KA: Script = Script::Katakana;",
    "const HA: Script = Script::Han;",
    "const OT: Script = Script::Other;",
    "",
    "const BL: Bidi = Bidi::Left;",
    "const BR: Bidi = Bidi::Right;",
    "const BAL: Bidi = Bidi::ArabicLetter;",
    "const BAN: Bidi = Bidi::ArabicNumber;",
    "const BEN: Bidi = Bidi::EuropeanNumber;",
    "const BES: Bidi = Bidi::EuropeanSeparator;",
    "const BCS: Bidi = Bidi::CommonSeparator;",
    "const BET: Bidi = Bidi::EuropeanTerminator;",
    "const BON: Bidi = Bidi::OtherNeutral;",
    "const BBN: Bidi = Bidi::BoundaryNeutral;",
    "const BNSM: Bidi = Bidi::NonspacingMark;",
    "const BX: Bidi = Bidi::Other;",
];

impl Ucd {
    /// The Rust source of the table: the runs of derived property values (RFC 5892 §3), the
    /// ranges of the combining marks, the runs of combining classes, the canonical
    /// decompositions and the primary composites that NFC needs (UAX #15), then the runs of
    /// joining types and scripts (RFC 5892 Appendix A) and of Bidi classes (RFC 5893 §2).
    #[must_use]
    pub fn table(&self) -> String {
        let mut source = String::new();
        for line in HEADER {
            source.push_str(&line.replace("{VERSION}", UNICODE_VERSION));
            source.push('\n');
        }
        let doc = [
            "The first code point of each run of code points that share a derived property value,",
            "with that value, in ascending order. The first run starts at U+0000.",
        ];
        let runs = self.run_entries();
        let declaration = format!("RUNS: [(u32, Derived); {}]", runs.len());
        push_array(&mut source, &doc, &declaration, &runs, 6);
        let doc = [
            "The ranges of the combining marks, the code points whose General_Category is Mn, Mc or",
            "Me (UAX #44 §5.7.1), in ascending order.",
        ];
        let marks = self.mark_entries();
        let declaration = format!("MARKS: [(u32, u32); {}]", marks.len());
        push_array(&mut source, &doc, &declaration, &marks, 4);
        self.push_nfc_arrays(&mut source);
        let what = "Joining_Type values, with U and C as `JN` (RFC 5892 Appendix A.1)";
        push_value_runs(
            &mut source,
            &self.joining,
            "JN",
            ["JOINING", "Joining"],
            what,
        );
        let what = "Script values, with others as `OT` (RFC 5892 Appendix A.4 to A.7)";
        push_value_runs(&mut source, &self.scripts, "OT", ["SCRIPT", "Script"], what);
        let what = "Bidi_Class values, with all but eleven as `BX` (RFC 5893 §2)";
        push_value_runs(&mut source, &self.bidi, "BL", ["BIDI", "Bidi"], what);
        source
    }

    /// Appends the arrays that NFC reads (UAX #15): the runs of combining classes, the canonical
    /// decompositions one level deep and the primary composites. The arrays of each kind share a
    /// length constant, so an index found in a key array holds in its value array.
    fn push_nfc_arrays(&self, source: &mut String) {
        let (starts, classes) = self.class_entries();
        let doc = "The number of runs of Canonical_Combining_Class values (UAX #44 §5.7.4).";
        push_length(source, doc, "CLASS_RUNS", starts.len());
        let doc = [
            "The first code point of each run of code points that share a Canonical_Combining_Class,",
            "in ascending order. The first run starts at U+0000.",
        ];
        push_array(source, &doc, "CLASS_STARTS: [u32; CLASS_RUNS]", &starts, 9);
        let doc = ["The Canonical_Combining_Class of each run of `CLASS_STARTS`."];
        push_array(source, &doc, "CLASSES: [u8; CLASS_RUNS]", &classes, 16);
        let [pair_codes, pairs, single_codes, singles] = self.decomposition_entries();
        let doc = "The number of canonical decompositions into two code points (UAX #44 §5.7.3).";
        push_length(source, doc, "PAIR_COUNT", pair_codes.len());
        let doc = [
            "The code points whose canonical decomposition, one level deep, is two code points, in",
            "ascending order.",
        ];
        push_array(
            source,
            &doc,
            "PAIR_CODES: [u32; PAIR_COUNT]",
            &pair_codes,
            9,
        );
        let doc = ["The two code points of the decomposition of each code point of `PAIR_CODES`."];
        push_array(source, &doc, "PAIRS: [(u32, u32); PAIR_COUNT]", &pairs, 4);
        let doc = "The number of canonical decompositions into one other code point.";
        push_length(source, doc, "SINGLE_COUNT", single_codes.len());
        let doc = [
            "The code points whose canonical decomposition is one other code point, in ascending order.",
        ];
        push_array(
            source,
            &doc,
            "SINGLE_CODES: [u32; SINGLE_COUNT]",
            &single_codes,
            9,
        );
        let doc = ["The code point of the decomposition of each code point of `SINGLE_CODES`."];
        push_array(source, &doc, "SINGLES: [u32; SINGLE_COUNT]", &singles, 9);
        let (pairs, composites) = self.composition_entries();
        let doc = "The number of primary composites (UAX #15).";
        push_length(source, doc, "COMPOSITE_COUNT", pairs.len());
        let doc = [
            "The pairs that compose to a primary composite: the canonical decompositions into two",
            "code points, apart from those of Full_Composition_Exclusion, in ascending order.",
        ];
        let declaration = "COMPOSITION_PAIRS: [(u32, u32); COMPOSITE_COUNT]";
        push_array(source, &doc, declaration, &pairs, 4);
        let doc = ["The primary composite of each pair of `COMPOSITION_PAIRS`."];
        push_array(
            source,
            &doc,
            "COMPOSITES: [u32; COMPOSITE_COUNT]",
            &composites,
            9,
        );
    }

    /// The runs of derived property values, as entries of the table.
    fn run_entries(&self) -> Vec<String> {
        let mut runs = Vec::new();
        // The value of the current run, none before U+0000.
        let mut last = None;
        for code in 0..=0x10_FFFF {
            let value = self.derived(code);
            if last != Some(value) {
                runs.push(format!("(0x{code:06X}, {}),", name(value)));
                last = Some(value);
            }
        }
        runs
    }

    /// The ranges of the combining marks, as entries of the table.
    fn mark_entries(&self) -> Vec<String> {
        let mut marks = Vec::new();
        for range in self.combining_marks() {
            let (first, last) = (range.start(), range.end());
            marks.push(format!("(0x{first:06X}, 0x{last:06X}),"));
        }
        marks
    }

    /// The first code point and the class of each run of Canonical_Combining_Class values, as
    /// entries of the table. A code point that `UnicodeData.txt` gives no class has class 0
    /// (UAX #44 §4.2.9).
    fn class_entries(&self) -> (Vec<String>, Vec<String>) {
        let (mut starts, mut classes) = (Vec::new(), Vec::new());
        // The class of the current run, none before U+0000.
        let mut last = None;
        for code in 0..=0x10_FFFF {
            let class = match char::from_u32(code) {
                Some(character) => self.class(character),
                None => 0,
            };
            if last != Some(class) {
                starts.push(format!("0x{code:06X},"));
                classes.push(format!("{class},"));
                last = Some(class);
            }
        }
        (starts, classes)
    }

    /// The code points whose canonical decomposition, one level deep, is two code points, those
    /// code points, the code points whose decomposition is one other code point, and that code
    /// point, as entries of the table.
    fn decomposition_entries(&self) -> [Vec<String>; 4] {
        let [mut pair_codes, mut pairs, mut single_codes, mut singles] = [const { Vec::new() }; 4];
        for (character, mapping) in &self.canonical {
            let code = u32::from(*character);
            match mapping.as_slice() {
                [first, second] => {
                    let (first, second) = (u32::from(*first), u32::from(*second));
                    pair_codes.push(format!("0x{code:06X},"));
                    pairs.push(format!("(0x{first:06X}, 0x{second:06X}),"));
                }
                [only] => {
                    single_codes.push(format!("0x{code:06X},"));
                    singles.push(format!("0x{:06X},", u32::from(*only)));
                }
                _ => {}
            }
        }
        [pair_codes, pairs, single_codes, singles]
    }

    /// The pairs that compose to a primary composite, and the composites, as entries of the
    /// table.
    fn composition_entries(&self) -> (Vec<String>, Vec<String>) {
        let (mut pairs, mut composites) = (Vec::new(), Vec::new());
        for ((first, second), composite) in &self.compositions {
            let (first, second) = (u32::from(*first), u32::from(*second));
            pairs.push(format!("(0x{first:06X}, 0x{second:06X}),"));
            composites.push(format!("0x{:06X},", u32::from(*composite)));
        }
        (pairs, composites)
    }
}

/// Appends the runs of the values in `ranges`, `default` for the code points they don't hold:
/// the constant `{PREFIX}_RUNS` and the arrays `{PREFIX}_STARTS` and `{PREFIX}_VALUES` of the
/// type `names`, where `names` is the prefix and the type, and `what` names the values.
fn push_value_runs(
    source: &mut String,
    ranges: &BTreeMap<u32, (u32, &str)>,
    default: &str,
    names: [&str; 2],
    what: &str,
) {
    let [prefix, kind] = names;
    let (mut starts, mut values) = (Vec::new(), Vec::new());
    // The value of the current run, none before U+0000.
    let mut last = None;
    for code in 0..=0x10_FFFF {
        let value = match ranges.range(..=code).next_back() {
            Some((_, (end, value))) if code <= *end => *value,
            _ => default,
        };
        if last != Some(value) {
            starts.push(format!("0x{code:06X},"));
            values.push(format!("{value},"));
            last = Some(value);
        }
    }
    let doc = format!("The number of runs of {what}.");
    push_length(source, &doc, &format!("{prefix}_RUNS"), starts.len());
    let doc = [
        "The first code point of each run of code points that share a value of the next array,",
        "in ascending order. The first run starts at U+0000.",
    ];
    let declaration = format!("{prefix}_STARTS: [u32; {prefix}_RUNS]");
    push_array(source, &doc, &declaration, &starts, 9);
    let doc = format!("The value of each run of `{prefix}_STARTS`.");
    let declaration = format!("{prefix}_VALUES: [{kind}; {prefix}_RUNS]");
    push_array(source, &[doc.as_str()], &declaration, &values, 16);
}

/// Appends a blank line and the doc line `doc`, then the constant `name` with the value `count`,
/// the length of the arrays that follow.
fn push_length(source: &mut String, doc: &str, name: &str, count: usize) {
    let constant = format!("\n/// {doc}\npub(super) const {name}: usize = {count};\n");
    source.push_str(&constant);
}

/// Appends a blank line, the doc lines `doc`, the array `declaration`, a name and a type, and its
/// `entries`, `per_line` to a line.
fn push_array(
    source: &mut String,
    doc: &[&str],
    declaration: &str,
    entries: &[String],
    per_line: usize,
) {
    source.push('\n');
    for line in doc {
        source.push_str("/// ");
        source.push_str(line);
        source.push('\n');
    }
    source.push_str("#[rustfmt::skip]\n");
    let count = entries.len();
    let opening = format!("pub(super) static {declaration} = [\n");
    source.push_str(&opening);
    for (index, entry) in entries.iter().enumerate() {
        if index.is_multiple_of(per_line) {
            source.push_str("   ");
        }
        source.push(' ');
        source.push_str(entry);
        if (index + 1).is_multiple_of(per_line) || index + 1 == count {
            source.push('\n');
        }
    }
    source.push_str("];\n");
}

/// The name of `value` in the table.
fn name(value: Derived) -> &'static str {
    match value {
        Derived::Pvalid => "DP",
        Derived::ContextJ => "DJ",
        Derived::ContextO => "DO",
        Derived::Disallowed => "DD",
        Derived::Unassigned => "DU",
    }
}

#[cfg(test)]
mod tests {
    use super::TABLE_PATH;
    use crate::Ucd;
    use std::path::Path;

    /// ADR 0012 and ADR 0055: the committed table is what the generator writes.
    #[test]
    fn dom_034_the_committed_table_is_the_generators_output() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let ucd = Ucd::load(&root.join("ucd/12.0.0")).unwrap();
        let committed = std::fs::read_to_string(root.join(TABLE_PATH)).unwrap();
        let written = ucd.table();
        for (number, (left, right)) in written.lines().zip(committed.lines()).enumerate() {
            assert_eq!(left, right, "line {}", number + 1);
        }
        assert_eq!(written, committed);
    }
}
