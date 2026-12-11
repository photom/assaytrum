//! DKIM key records (RFC 6376 §3.6.1, REC-050, REC-051). A record whose first tag is `v=` with
//! another value than `DKIM1` is dropped before its other values are read, also when the rest of
//! it doesn't parse as a DKIM1 tag list. Otherwise each tag decodes under its rule, in the order
//! of the record, and only then does `s=` decide whether the record is for email, so a broken
//! record is malformed even when it isn't for email.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM evaluation comes later")
)]

use core::ops::Range;

use super::values::{fws, hyphenated_word};
use crate::base64;
use crate::tags::{Grammar, Rule, TagList, TagListError};

/// What reading one key record gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyRead {
    /// A record for email, with its values.
    Key(KeyRecord),
    /// A record that doesn't apply, which assaytrum drops.
    Dropped(Dropped),
    /// A malformed record: PERMFAIL (key syntax error) (RFC 6376 §6.1.2).
    Malformed(KeyFault),
}

/// Why assaytrum dropped a key record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dropped {
    /// Its first tag is `v=` with another value than `DKIM1`, as written.
    Version,
    /// Its `s=` lists neither `*` nor `email`.
    Service,
}

/// The rule that a malformed record broke, and the offset in the record where it did (PAR-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyFault {
    /// The rule.
    pub(crate) rule: KeyRule,
    /// The offset in the record, its strings joined.
    pub(crate) offset: usize,
}

/// A rule of a key record, by its name in RFC 6376 §3.2 and §3.6.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyRule {
    /// A rule of the tag list.
    List(Rule),
    /// A tag named twice.
    Duplicate,
    /// `key-v-tag`: `v=` that isn't the first tag.
    VersionPlace,
    /// `key-h-tag`.
    HashList,
    /// `key-k-tag`.
    KeyType,
    /// `key-n-tag`: a `qp-section`.
    Notes,
    /// `key-p-tag`: a `base64string`, or no `p=` at all.
    KeyData,
    /// `key-s-tag`.
    ServiceList,
    /// `key-t-tag`.
    FlagList,
}

/// The key type of `k=`, compared as written (ADR 0067).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyType {
    /// `rsa`, also when the record has no `k=`.
    Rsa,
    /// `ed25519` (RFC 8463 §4).
    Ed25519,
    /// Another key type, which fits no signature algorithm assaytrum verifies.
    Other,
}

/// A key record for email, with the values the key checks read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyRecord {
    /// `t=` lists `y`: the domain is testing DKIM.
    pub(crate) testing: bool,
    /// `t=` lists `s`: the domain of `i=` must equal `d=`.
    pub(crate) strict: bool,
    /// `h=` is absent or lists `sha256`, the hash of every algorithm assaytrum verifies.
    pub(crate) allows_sha256: bool,
    /// `k=`.
    pub(crate) key_type: KeyType,
    /// `p=`.
    pub(crate) data: KeyData,
}

/// The key data of `p=`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyData {
    /// `p=` is empty: the key is revoked (RFC 6376 §3.6.1).
    Revoked,
    /// The decoded octets, which aren't empty.
    Data(Vec<u8>),
}

/// Reads `record`, the strings of one TXT record joined (DNS-006).
pub(crate) fn read_key(record: &[u8]) -> KeyRead {
    let list = match TagList::parse(record, Grammar::Dkim) {
        Ok(list) => list,
        Err(_) if other_version(record) => return KeyRead::Dropped(Dropped::Version),
        Err(TagListError::Syntax(rule, offset)) => return malformed(KeyRule::List(rule), offset),
        Err(TagListError::Duplicate(name)) => return malformed(KeyRule::Duplicate, name.start),
    };
    // RFC 6376 §3.6.1: v= "MUST be the first tag", and a record "beginning with a v= tag with
    // any other value MUST be discarded", whatever rules its other values follow.
    for (index, tag) in list.tags().iter().enumerate() {
        if record.get(tag.name.clone()) != Some(b"v") {
            continue;
        }
        if index > 0 {
            return malformed(KeyRule::VersionPlace, tag.name.start);
        }
        if record.get(tag.value.clone()) != Some(b"DKIM1") {
            return KeyRead::Dropped(Dropped::Version);
        }
    }
    // RFC 6376 §3.6.1 gives the defaults of absent tags: no flags, every hash, k=rsa and s=*.
    let mut read = Read {
        testing: false,
        strict: false,
        allows_sha256: true,
        key_type: KeyType::Rsa,
        data: None,
        for_email: true,
    };
    for tag in list.tags() {
        let (Some(name), Some(value)) =
            (record.get(tag.name.clone()), record.get(tag.value.clone()))
        else {
            continue;
        };
        if let Err(at) = read_tag(&mut read, name, value) {
            return malformed(at.0, tag.value.start + at.1);
        }
    }
    let Some(data) = read.data else {
        // RFC 6376 §3.6.1: p= is REQUIRED.
        return malformed(KeyRule::KeyData, record.len());
    };
    if !read.for_email {
        return KeyRead::Dropped(Dropped::Service);
    }
    KeyRead::Key(KeyRecord {
        testing: read.testing,
        strict: read.strict,
        allows_sha256: read.allows_sha256,
        key_type: read.key_type,
        data,
    })
}

/// A key record as its tags are read, with the defaults of absent tags.
struct Read {
    /// `t=` lists `y`.
    testing: bool,
    /// `t=` lists `s`.
    strict: bool,
    /// `h=` is absent or lists `sha256`.
    allows_sha256: bool,
    /// `k=`.
    key_type: KeyType,
    /// `p=`, which a well-formed record has.
    data: Option<KeyData>,
    /// `s=` is absent, or lists `*` or `email`.
    for_email: bool,
}

/// Whether `record`, which doesn't parse as a DKIM1 tag list, begins with a `v=` whose value
/// isn't `DKIM1`, so RFC 6376 §3.6.1 discards it whatever grammar the rest follows.
fn other_version(record: &[u8]) -> bool {
    let name = fws(record, 0);
    if record.get(name) != Some(&b'v') {
        return false;
    }
    let equals = fws(record, name + 1);
    if record.get(equals) != Some(&b'=') {
        return false;
    }
    let start = fws(record, equals + 1);
    let mut end = start;
    while let Some(octet) = record.get(end) {
        if *octet == b';' {
            break;
        }
        end += 1;
    }
    let mut last = end;
    while last > start && matches!(record.get(last - 1), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        last -= 1;
    }
    record.get(start..last) != Some(b"DKIM1")
}

/// A malformed record that broke `rule` at `offset`.
fn malformed(rule: KeyRule, offset: usize) -> KeyRead {
    KeyRead::Malformed(KeyFault { rule, offset })
}

/// Reads `value`, the value of the tag `name`, into `read`. A fault gives the rule and the
/// offset in the value. Tags that RFC 6376 §3.6.1 doesn't define are ignored, and `v=` was read
/// before.
fn read_tag(read: &mut Read, name: &[u8], value: &[u8]) -> Result<(), (KeyRule, usize)> {
    match name {
        b"h" => {
            let names = words(value, false, KeyRule::HashList)?;
            read.allows_sha256 = lists(value, &names, &[b"sha256"]);
        }
        b"k" => {
            let end = word(value, 0, false, KeyRule::KeyType)?;
            if end != value.len() {
                return Err((KeyRule::KeyType, end));
            }
            // ADR 0067: key types match as written.
            read.key_type = match value {
                b"rsa" => KeyType::Rsa,
                b"ed25519" => KeyType::Ed25519,
                _ => KeyType::Other,
            };
        }
        b"n" => qp_section(value)?,
        b"p" => {
            read.data = match value {
                [] => Some(KeyData::Revoked),
                _ => Some(KeyData::Data(key_data(value)?)),
            };
        }
        b"s" => {
            let names = words(value, true, KeyRule::ServiceList)?;
            read.for_email = lists(value, &names, &[b"*", b"email"]);
        }
        b"t" => {
            let names = words(value, false, KeyRule::FlagList)?;
            read.testing = lists(value, &names, &[b"y"]);
            read.strict = lists(value, &names, &[b"s"]);
        }
        _ => {}
    }
    Ok(())
}

/// Decodes the base64string of `p=` (HDR-007, ADR 0066).
fn key_data(value: &[u8]) -> Result<Vec<u8>, (KeyRule, usize)> {
    match base64::decode(value) {
        Ok(data) => Ok(data),
        Err(
            base64::Base64Error::Syntax(at)
            | base64::Base64Error::Padding(at)
            | base64::Base64Error::PadBits(at),
        ) => Err((KeyRule::KeyData, at)),
    }
}

/// Whether one of `names`, ranges of `value`, is one of `wanted`, as written.
fn lists(value: &[u8], names: &[Range<usize>], wanted: &[&[u8]]) -> bool {
    for name in names {
        let Some(written) = value.get(name.clone()) else {
            continue;
        };
        for one in wanted {
            if written == *one {
                return true;
            }
        }
    }
    false
}

/// Reads a list of names joined by `[FWS] ":" [FWS]`: hyphenated-words, and `*` too when
/// `star` is set (RFC 6376 §3.6.1). A fault names `rule`.
fn words(value: &[u8], star: bool, rule: KeyRule) -> Result<Vec<Range<usize>>, (KeyRule, usize)> {
    let mut names = Vec::new();
    let mut at = 0;
    loop {
        let end = word(value, at, star, rule)?;
        names.push(at..end);
        at = fws(value, end);
        if at == value.len() {
            return Ok(names);
        }
        if value.get(at) != Some(&b':') {
            return Err((rule, at));
        }
        at = fws(value, at + 1);
    }
}

/// Reads a hyphenated-word at `at`, or `*` when `star` is set, and gives the offset after it.
fn word(value: &[u8], at: usize, star: bool, rule: KeyRule) -> Result<usize, (KeyRule, usize)> {
    if star && value.get(at) == Some(&b'*') {
        return Ok(at + 1);
    }
    match hyphenated_word(value, at) {
        Ok(end) => Ok(end),
        Err(broken) => Err((rule, broken)),
    }
}

/// Checks `qp-section = [*(ptext / SPACE / TAB) ptext]`, where ptext is a hex-octet with
/// uppercase digits or a printable octet other than `=` (RFC 2045 §6.7).
fn qp_section(value: &[u8]) -> Result<(), (KeyRule, usize)> {
    let mut at = 0;
    while let Some(octet) = value.get(at) {
        match octet {
            b'=' => at = hex_octet(value, at)?,
            b' ' | b'\t' if at + 1 < value.len() => at += 1,
            33..=126 => at += 1,
            _ => return Err((KeyRule::Notes, at)),
        }
    }
    Ok(())
}

/// Reads the hex-octet whose `=` is at `at`, two uppercase hex digits after it, and gives the
/// offset after it.
fn hex_octet(value: &[u8], at: usize) -> Result<usize, (KeyRule, usize)> {
    for digit in [at + 1, at + 2] {
        match value.get(digit) {
            Some(b'0'..=b'9' | b'A'..=b'F') => {}
            _ => return Err((KeyRule::Notes, digit)),
        }
    }
    Ok(at + 3)
}

#[cfg(test)]
mod tests {
    use super::{Dropped, KeyData, KeyFault, KeyRead, KeyRecord, KeyRule, KeyType, read_key};

    /// The record `text` as a key, which must be one.
    fn key(text: &str) -> KeyRecord {
        match read_key(text.as_bytes()) {
            KeyRead::Key(key) => key,
            other => panic!("{text}: {other:?}"),
        }
    }

    /// The fault of the malformed record `text`.
    fn fault(text: &str) -> KeyFault {
        match read_key(text.as_bytes()) {
            KeyRead::Malformed(fault) => fault,
            other => panic!("{text}: {other:?}"),
        }
    }

    /// RFC 6376 §3.6.1, REC-050, REC-051: the values of a record for email, with the defaults of
    /// absent tags, ignored entries in `h=`, `s=` and `t=`, and an empty `p=` for a revoked key
    /// (KEY-001, KEY-006, KEY-007, KEY-009 to KEY-013, KEY-028, KEY-029).
    #[test]
    fn key_001_006_007_009_to_013_028_029_values() {
        let plain = key("v=DKIM1; p=YWJj");
        assert_eq!(plain.data, KeyData::Data(b"abc".to_vec()));
        assert_eq!(plain.key_type, KeyType::Rsa);
        assert!(plain.allows_sha256 && !plain.testing && !plain.strict);
        assert!(!key("v=DKIM1; h=sha1; p=YWJj").allows_sha256);
        assert!(key("v=DKIM1; h=sha256:future-hash; p=YWJj").allows_sha256);
        assert_eq!(key("v=DKIM1; s=email:other; p=YWJj").key_type, KeyType::Rsa);
        let flags = key("v=DKIM1; t=y:future-flag:s; p=YWJj");
        assert!(flags.testing && flags.strict);
        assert!(!key("v=DKIM1; n=caf=C3=A9 x; p=YWJj").testing);
        assert_eq!(key("v=DKIM1; p=").data, KeyData::Revoked);
        assert_eq!(key("v=DKIM1; k=ed25519; p=YWJj").key_type, KeyType::Ed25519);
        assert_eq!(key("k=x-new; p=YWJj").key_type, KeyType::Other);
        assert!(key("p=YWJj; s=*").allows_sha256);
    }

    /// RFC 6376 §3.6.1, REC-050: a first `v=` with another value than `DKIM1` drops the record
    /// before its other values are read, also when the rest breaks the DKIM1 tag list, and an
    /// `s=` without `*` or `email` drops it after them (KEY-002, KEY-008, KEY-016).
    #[test]
    fn key_002_008_016_dropped() {
        for text in [
            "v=DKIM2; p=YWJj",
            "v=dkim1; p=YWJj",
            "v=DKIM1.0; p=YWJj",
            "v=DKIM2; p=!!!",
            "v=DKIM2; f=\r\n \r\n ; p=YWJj",
        ] {
            assert_eq!(
                read_key(text.as_bytes()),
                KeyRead::Dropped(Dropped::Version),
                "{text}"
            );
        }
        let other = read_key(b"v=DKIM1; s=other; p=YWJj");
        assert_eq!(other, KeyRead::Dropped(Dropped::Service));
    }

    /// RFC 6376 §3.2, §3.6.1, §6.1.2, HDR-006: a tag list that breaks its grammar, a `v=` that
    /// isn't first, a value that breaks its rule and a record without `p=` are malformed, with
    /// the rule and the offset in the record, and syntax comes before the service check
    /// (KEY-003, KEY-004, KEY-014, KEY-015).
    #[test]
    fn key_003_004_014_015_malformed() {
        let cases = [
            ("k=rsa; v=DKIM1; p=YWJj", KeyRule::VersionPlace, 7),
            ("v=DKIM1; p=YWJj; p=YWJj", KeyRule::Duplicate, 17),
            ("v=DKIM1; h=sha256:; p=YWJj", KeyRule::HashList, 18),
            ("v=DKIM1; k=rsa-; p=YWJj", KeyRule::KeyType, 14),
            ("v=DKIM1; n=a=3d; p=YWJj", KeyRule::Notes, 14),
            ("v=DKIM1; n=a =; p=YWJj", KeyRule::Notes, 14),
            ("v=DKIM1; p=!!!", KeyRule::KeyData, 11),
            ("v=DKIM1; s=email:; p=YWJj", KeyRule::ServiceList, 17),
            ("v=DKIM1; t=y:; p=YWJj", KeyRule::FlagList, 13),
            ("v=DKIM1", KeyRule::KeyData, 7),
            ("v=DKIM1; s=chat; p=!!!", KeyRule::KeyData, 19),
        ];
        for (text, rule, offset) in cases {
            assert_eq!(fault(text), KeyFault { rule, offset }, "{text}");
        }
        assert!(matches!(fault("v=DKIM1; 1p=x").rule, KeyRule::List(_)));
    }
}
