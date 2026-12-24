//! Tests of the reader of the Public Suffix List. The scenarios are in docs/testing/demo.md.

use assaytrum::SuffixAnswer;
use std::path::Path;

use super::{SuffixList, unicode};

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
/// and one more label. A question never has an empty label, as the lines with a leading dot do.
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
        let domain = values[0].to_ascii_lowercase();
        if domain.starts_with('.') {
            continue;
        }
        let suffix = suffix(&list, &domain);
        let expected = match values.get(2) {
            Some(registrable) => registrable.split_once('.').unwrap().1,
            None => &domain,
        };
        assert_eq!(suffix, expected, "{line}");
        checked += 1;
    }
    assert_eq!(checked, 73);
}

/// DEMO-074, DEM-009, ADR 0132: the rule with the most labels counts, unless an exception matches.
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

/// DEMO-076, RFC 3492 §6.2 and §7.1: the samples (A), (B), (O) and (Q), and labels that don't
/// decode: a number that breaks off, a digit that is none, and code points out of range.
#[test]
fn demo_076_a_labels_in_unicode() {
    for (label, expected) in [
        (
            "xn--egbpdaj6bu4bxfgehfvwxn",
            "\u{644}\u{64a}\u{647}\u{645}\u{627}\u{628}\u{62a}\u{643}\u{644}\u{645}\u{648}\u{634}\
             \u{639}\u{631}\u{628}\u{64a}\u{61f}",
        ),
        (
            "xn--ihqwcrb4cv8a8dqg056pqjye",
            "\u{4ed6}\u{4eec}\u{4e3a}\u{4ec0}\u{4e48}\u{4e0d}\u{8bf4}\u{4e2d}\u{6587}",
        ),
        (
            "xn--2-u9tlzr9756bt3uc0v",
            "\u{3072}\u{3068}\u{3064}\u{5c4b}\u{6839}\u{306e}\u{4e0b}2",
        ),
        (
            "xn--de-jg4avhby1noc0d",
            "\u{30d1}\u{30d5}\u{30a3}\u{30fc}de\u{30eb}\u{30f3}\u{30d0}",
        ),
        ("xn--de-jg4avhby1noc0", "xn--de-jg4avhby1noc0"),
        ("xn--de-jg4avhby1no_0d", "xn--de-jg4avhby1no_0d"),
        ("xn--99999a", "xn--99999a"),
        ("xn--99999999999999999999", "xn--99999999999999999999"),
        ("void", "void"),
    ] {
        assert_eq!(unicode(label), expected, "{label}");
    }
}
