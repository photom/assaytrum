//! The derived property values of the table generator and of the table in the `assaytrum` crate
//! against the IANA registry for Unicode 12.0.0 (RFC 5892 §5.1, ADR 0055).

use assaytrum_tables::{Derived, TABLE_PATH, Ucd};
use std::path::Path;

/// The registry, from the directory of this crate.
const REGISTRY: &str = "idna-tables-12.0.0/idna-tables-properties.csv";

/// The value of each code point in the registry, in order, or `None` when a line breaks its
/// format. Each line gives a code point or a range, its value, a status and a description, and
/// the lines cover the code points in ascending order.
fn registry(root: &Path) -> Option<Vec<Derived>> {
    let text = std::fs::read_to_string(root.join(REGISTRY)).ok()?;
    let mut values = Vec::with_capacity(0x11_0000);
    for line in text.lines().skip(1) {
        let mut fields = line.split(',');
        let range = fields.next()?;
        let value = match fields.next()? {
            "PVALID" => Derived::Pvalid,
            "CONTEXTJ" => Derived::ContextJ,
            "CONTEXTO" => Derived::ContextO,
            "DISALLOWED" => Derived::Disallowed,
            "UNASSIGNED" => Derived::Unassigned,
            _ => return None,
        };
        let (first, last) = match range.split_once('-') {
            Some(pair) => pair,
            None => (range, range),
        };
        let first = u32::from_str_radix(first, 16).ok()?;
        let last = u32::from_str_radix(last, 16).ok()?;
        if usize::try_from(first).ok()? != values.len() {
            return None;
        }
        for _ in first..=last {
            values.push(value);
        }
    }
    Some(values)
}

/// RFC 5892 §5.1: the generator's value of every code point.
#[test]
fn dom_032_the_derived_values_match_the_iana_registry() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ucd = Ucd::load(&root.join("../assaytrum-tables/ucd/12.0.0")).unwrap();
    let expected = registry(root).unwrap();
    assert_eq!(expected.len(), 0x11_0000);
    for (code, value) in (0..).zip(&expected) {
        assert_eq!(ucd.derived(code), *value, "U+{code:04X}");
    }
}

/// RFC 5892 §5.1 and ADR 0012: the value of every code point in the table of the `assaytrum`
/// crate, read from its text, whose runs each give a first code point and a two-letter name.
#[test]
fn dom_014_the_generated_table_matches_the_iana_registry() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let expected = registry(root).unwrap();
    let table = root.join("../assaytrum-tables").join(TABLE_PATH);
    let text = std::fs::read_to_string(table).unwrap();
    let (_, after) = text.split_once("Derived); ").unwrap();
    let (body, _) = after.split_once("\n];\n").unwrap();
    let mut runs: Vec<(u32, Derived)> = Vec::new();
    for entry in body.split(" (0x").skip(1) {
        let (start, rest) = entry.split_once(", ").unwrap();
        let value = match rest.get(..2) {
            Some("DP") => Derived::Pvalid,
            Some("DJ") => Derived::ContextJ,
            Some("DO") => Derived::ContextO,
            Some("DD") => Derived::Disallowed,
            Some("DU") => Derived::Unassigned,
            other => panic!("{other:?}"),
        };
        let start = u32::from_str_radix(start, 16).unwrap();
        if let Some((previous, _)) = runs.last() {
            assert!(*previous < start, "{start:X}");
        }
        runs.push((start, value));
    }
    assert_eq!(runs[0].0, 0);
    let mut run = 0;
    for (code, value) in (0..).zip(&expected) {
        if let Some((start, _)) = runs.get(run + 1)
            && *start <= code
        {
            run += 1;
        }
        assert_eq!(runs[run].1, *value, "U+{code:04X}");
    }
    assert_eq!(run + 1, runs.len());
}
