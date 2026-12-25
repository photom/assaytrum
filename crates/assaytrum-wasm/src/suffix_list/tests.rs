//! Tests of the reader of the Public Suffix List. The scenarios are in docs/testing/demo.md.

use assaytrum::{SuffixAnswer, lookup_form};
use std::path::Path;

use super::SuffixList;

/// The last `count` labels of `domain`.
fn tail(domain: &str, count: usize) -> String {
    let labels = Vec::from_iter(domain.split('.'));
    labels[labels.len() - count..].join(".")
}

/// The public suffix of `domain` by `list`.
fn suffix(list: &SuffixList, domain: &str) -> String {
    let SuffixAnswer::Suffix { labels, list: name } = list.answer(domain.as_bytes()) else {
        panic!("no suffix for {domain}");
    };
    assert_eq!(
        name.unwrap(),
        format!("Public Suffix List {}", list.version)
    );
    tail(domain, labels.into())
}

/// DEMO-073, DEM-009, TST-002: the test data of the list, whose second value is the public suffix
/// and one more label, in any case. A question never has an empty label, as the lines with a leading
/// dot do.
#[test]
fn demo_073_the_test_data_of_the_list() {
    let files = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../demo/public-suffix-list");
    let list = std::fs::read(files.join("public_suffix_list.dat")).unwrap();
    let list = SuffixList::parse(&list).unwrap();
    let mut checked = 0;
    for line in std::fs::read_to_string(files.join("test_psl.txt"))
        .unwrap()
        .lines()
    {
        let Some(values) = line.strip_prefix("checkPublicSuffix('") else {
            continue;
        };
        let values = Vec::from_iter(values.split('\''));
        if values[0].starts_with('.') {
            continue;
        }
        let domain = lookup_form(values[0]).unwrap();
        let suffix = suffix(&list, &domain);
        let expected = match values.get(2) {
            Some(registrable) => lookup_form(registrable.split_once('.').unwrap().1).unwrap(),
            None => domain,
        };
        assert!(suffix.eq_ignore_ascii_case(&expected), "{line} {suffix}");
        checked += 1;
    }
    assert_eq!(checked, 73);
}

/// DEMO-074, DEM-009, ADR 0136: the rule with the most labels counts, unless an exception matches.
#[test]
fn demo_074_the_rule_that_counts() {
    let text = "// VERSION: 7\n//skip.test\n\ntest\nlong.co.test\nco.test and more\n*.wild.test\t\n\
        !not.wild.test\nshop.not.wild.test\n名.test\n";
    let list = SuffixList::parse(text.as_bytes()).unwrap();
    assert_eq!(list.version, "7");
    for (domain, expected) in [
        ("void.test", "test"),
        ("test", "test"),
        ("a.void.co.test", "co.test"),
        ("a.long.co.test", "long.co.test"),
        ("a.b.skip.test", "test"),
        ("wild.test", "test"),
        ("a.b.wild.test", "b.wild.test"),
        ("a.shop.not.wild.test", "wild.test"),
        ("a.xn--eqr.test", "xn--eqr.test"),
        ("a.Void.CO.Test", "CO.Test"),
        ("a.b.other", "other"),
    ] {
        assert_eq!(suffix(&list, domain), expected, "{domain}");
    }
}

/// DEMO-075, DEM-009: a file without a version, or in another encoding, is no list.
#[test]
fn demo_075_files_that_are_no_list() {
    for file in [
        &b"// VERSION:\ntest\n"[..],
        b"",
        b"// VERSION: 7\n\xff.test\n",
    ] {
        assert_eq!(
            SuffixList::parse(file).unwrap_err().code,
            "demo.suffix_list"
        );
    }
}

/// DEMO-101, DEM-009, ADR 0136: a rule with no lookup form is an error that names its line.
#[test]
fn demo_101_a_rule_with_no_lookup_form() {
    let text = "// VERSION: 7\ntest\n!Ü.test\n";
    let error = SuffixList::parse(text.as_bytes()).unwrap_err();
    assert_eq!(error.code, "demo.suffix_list");
    let expected = "demo.suffix_list: the rule in line 3: domain.label_invalid: label 1 of the \
        domain breaks the rule disallowed with U+00DC";
    assert_eq!(error.text, expected);
}

/// DEMO-104, DMC-011: an exception of one label is an error that names its line, because it would
/// leave a suffix without a label.
#[test]
fn demo_104_an_exception_of_one_label() {
    let error = SuffixList::parse(b"// VERSION: 7\n*.test\n!test\n").unwrap_err();
    assert_eq!(error.code, "demo.suffix_list");
    let expected = "demo.suffix_list: the rule in line 3: an exception needs two labels or more";
    assert_eq!(error.text, expected);
}
