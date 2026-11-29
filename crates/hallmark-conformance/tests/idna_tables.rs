//! The derived property values of the table generator against the IANA registry for Unicode
//! 12.0.0 (RFC 5892 §5.1, ADR 0055).

use hallmark_tables::{Derived, Ucd};
use std::path::Path;

/// RFC 5892 §5.1. Each line of the registry gives a code point or a range, its value, a status
/// and a description, and the lines cover every code point in ascending order.
#[test]
fn dom_032_the_derived_values_match_the_iana_registry() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ucd = Ucd::load(&root.join("../hallmark-tables/ucd/12.0.0")).unwrap();
    let registry = root.join("idna-tables-12.0.0/idna-tables-properties.csv");
    let text = std::fs::read_to_string(registry).unwrap();
    let mut next = 0;
    for line in text.lines().skip(1) {
        let mut fields = line.split(',');
        let range = fields.next().unwrap();
        let expected = match fields.next().unwrap() {
            "PVALID" => Derived::Pvalid,
            "CONTEXTJ" => Derived::ContextJ,
            "CONTEXTO" => Derived::ContextO,
            "DISALLOWED" => Derived::Disallowed,
            "UNASSIGNED" => Derived::Unassigned,
            other => panic!("{other}"),
        };
        let (first, last) = match range.split_once('-') {
            Some(pair) => pair,
            None => (range, range),
        };
        let first = u32::from_str_radix(first, 16).unwrap();
        let last = u32::from_str_radix(last, 16).unwrap();
        assert_eq!(first, next, "the registry skips to {range}");
        for code in first..=last {
            assert_eq!(ucd.derived(code), expected, "U+{code:04X}");
        }
        next = last + 1;
    }
    assert_eq!(next, 0x11_0000);
}
