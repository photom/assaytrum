//! The source of the table in the `hallmark` crate (ADR 0012, ADR 0045).

use crate::{Derived, UNICODE_VERSION, Ucd};

/// The path of the table, from the directory of this crate.
pub const TABLE_PATH: &str = "../hallmark/src/idna/unicode/tables.rs";

/// The runs on each line of the table.
const RUNS_PER_LINE: usize = 6;

/// The ranges of combining marks on each line of the table.
const MARKS_PER_LINE: usize = 4;

/// The lines of the table before its runs, where `{VERSION}` stands for the Unicode version.
const HEADER: [&str; 20] = [
    "//! The IDNA derived property value of each code point (RFC 5892 §2 and §3) and the",
    "//! combining marks, written by `crates/hallmark-tables` from the Unicode Character Database",
    "//! files of Unicode {VERSION}. Don't edit it: `cargo run -p hallmark-tables` writes it again,",
    "//! and a test of that crate fails when the two differ. The data is © Unicode, Inc. and comes",
    "//! under the Unicode License v3 in `UNICODE-LICENSE`, beside this file.",
    "",
    "use super::Derived;",
    "",
    "/// The Unicode version of the table (ADR 0055).",
    "pub(crate) const UNICODE_VERSION: &str = \"{VERSION}\";",
    "",
    "const P: Derived = Derived::Pvalid;",
    "const J: Derived = Derived::ContextJ;",
    "const O: Derived = Derived::ContextO;",
    "const D: Derived = Derived::Disallowed;",
    "const U: Derived = Derived::Unassigned;",
    "",
    "/// The first code point of each run of code points that share a derived property value,",
    "/// with that value, in ascending order. The first run starts at U+0000.",
    "#[rustfmt::skip]",
];

/// The lines before the combining marks.
const MARKS_HEADER: [&str; 4] = [
    "",
    "/// The ranges of the combining marks, the code points whose General_Category is Mn, Mc or",
    "/// Me (UAX #44 §5.7.1), in ascending order.",
    "#[rustfmt::skip]",
];

impl Ucd {
    /// The Rust source of the table: the first code point of each run of code points that share
    /// a derived property value, with that value, in ascending order (RFC 5892 §3), then the
    /// ranges of the combining marks.
    #[must_use]
    pub fn table(&self) -> String {
        let mut runs = Vec::new();
        // The value of the current run, none before U+0000.
        let mut last = None;
        for code in 0..=0x10_FFFF {
            let value = self.derived(code);
            if last != Some(value) {
                runs.push(format!("(0x{code:06X}, {}),", letter(value)));
                last = Some(value);
            }
        }
        let mut source = String::new();
        for line in HEADER {
            source.push_str(&line.replace("{VERSION}", UNICODE_VERSION));
            source.push('\n');
        }
        let count = runs.len();
        let opening = format!("pub(super) static RUNS: [(u32, Derived); {count}] = [\n");
        source.push_str(&opening);
        push_entries(&mut source, &runs, RUNS_PER_LINE);
        let mut marks = Vec::new();
        for range in self.combining_marks() {
            let (first, last) = (range.start(), range.end());
            marks.push(format!("(0x{first:06X}, 0x{last:06X}),"));
        }
        for line in MARKS_HEADER {
            source.push_str(line);
            source.push('\n');
        }
        let count = marks.len();
        let opening = format!("pub(super) static MARKS: [(u32, u32); {count}] = [\n");
        source.push_str(&opening);
        push_entries(&mut source, &marks, MARKS_PER_LINE);
        source
    }
}

/// Appends `entries`, `per_line` to a line, then the closing bracket of the array.
fn push_entries(source: &mut String, entries: &[String], per_line: usize) {
    for (index, entry) in entries.iter().enumerate() {
        if index.is_multiple_of(per_line) {
            source.push_str("   ");
        }
        source.push(' ');
        source.push_str(entry);
        if (index + 1).is_multiple_of(per_line) || index + 1 == entries.len() {
            source.push('\n');
        }
    }
    source.push_str("];\n");
}

/// The name of `value` in the table.
fn letter(value: Derived) -> char {
    match value {
        Derived::Pvalid => 'P',
        Derived::ContextJ => 'J',
        Derived::ContextO => 'O',
        Derived::Disallowed => 'D',
        Derived::Unassigned => 'U',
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
