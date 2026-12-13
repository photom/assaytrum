//! DKIM2 key records (dns-03 §3, §4, REC-053): the TXT records at a selector, the one record
//! that applies, and its tags. Each problem names the string of draft-09 §14.5 for it. The key
//! data of `p=` decodes in the key check.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use crate::base64::{self, Base64Error};
use crate::tags::{Grammar, Rule, TagList, TagListError};

/// What the TXT records at a selector gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyRead {
    /// The one record that applies, with its values.
    Key(KeyRecord),
    /// A problem with the records.
    Problem(Problem),
}

/// A key record that passed its checks, with the values the key check reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyRecord {
    /// `k=`.
    pub(crate) key_type: KeyType,
    /// `p=`, decoded, which isn't empty.
    pub(crate) data: Vec<u8>,
}

/// The key type of `k=`, compared as written (dns-03 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyType {
    /// `rsa`, also when the record has no `k=`.
    Rsa,
    /// `ed25519`.
    Ed25519,
    /// `mldsa44`.
    MlDsa44,
    /// Another type, which fits no signature algorithm.
    Other,
}

/// A problem with the records at a selector, with the string of draft-09 §14.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Problem {
    /// No record is left once those whose first tag is `v=` with another value than `DKIM1`
    /// are dropped: `does not exist`.
    Missing,
    /// More than one record is left: `has multiple records`.
    Multiple,
    /// The record breaks a rule, at this offset of the record: `has a syntax error`.
    Syntax(KeyRule, usize),
    /// `p=` is empty: `has been revoked`.
    Revoked,
}

/// A rule of a DKIM2 key record (draft-09 §8, dns-03 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyRule {
    /// A rule of the tag list.
    List(Rule),
    /// A tag named twice.
    Duplicate,
    /// `key-v-tag`: a `v=` that isn't the first tag.
    VersionPlace,
    /// `key-k-tag`: a `k=` that isn't a hyphenated-word.
    KeyType,
    /// `key-p-tag`: a `p=` that isn't a base64string, or no `p=` at all.
    KeyData,
}

/// Reads `records`, the TXT records at a selector, each with its strings joined (dns-03 §3).
pub(crate) fn read(records: &[&[u8]]) -> KeyRead {
    let mut left = None;
    for record in records {
        // dns-03 §3, §4.1: a record that begins with `v=` and another value than `DKIM1` is
        // ignored, whatever the rest of it holds.
        if other_version(record) {
            continue;
        }
        if left.is_some() {
            return KeyRead::Problem(Problem::Multiple);
        }
        left = Some(*record);
    }
    let Some(record) = left else {
        return KeyRead::Problem(Problem::Missing);
    };
    match read_record(record) {
        Ok(key) => KeyRead::Key(key),
        Err(problem) => KeyRead::Problem(problem),
    }
}

/// Reads the tags of `record`, the one record that applies, in the order of the record.
fn read_record(record: &[u8]) -> Result<KeyRecord, Problem> {
    let list = match TagList::parse(record, Grammar::Dkim2) {
        Ok(list) => list,
        Err(TagListError::Syntax(rule, offset)) => {
            return Err(Problem::Syntax(KeyRule::List(rule), offset));
        }
        Err(TagListError::Duplicate(name)) => {
            return Err(Problem::Syntax(KeyRule::Duplicate, name.start));
        }
    };
    // dns-03 §4.2: with no `k=`, the key type is `rsa`.
    let mut key_type = KeyType::Rsa;
    let mut data = None;
    for (index, tag) in list.tags().iter().enumerate() {
        let (Some(name), Some(value)) =
            (record.get(tag.name.clone()), record.get(tag.value.clone()))
        else {
            continue;
        };
        match name {
            // dns-03 §4.1: v= "MUST be the first tag in the record".
            b"v" if index > 0 => {
                return Err(Problem::Syntax(KeyRule::VersionPlace, tag.name.start));
            }
            b"k" => key_type = read_key_type(value, tag.value.start)?,
            b"p" => data = Some(read_data(value, tag.value.start)?),
            // dns-03 §4: DKIM2 ignores `h=`, `n=`, `s=` and `t=`, and draft-09 §8 a tag it
            // doesn't know.
            _ => {}
        }
    }
    // dns-03 §4: the p= tag MUST be present.
    let Some(data) = data else {
        return Err(Problem::Syntax(KeyRule::KeyData, record.len()));
    };
    // dns-03 §4.3: an empty value means that the key has been revoked.
    if data.is_empty() {
        return Err(Problem::Revoked);
    }
    Ok(KeyRecord { key_type, data })
}

/// Reads `k=`, a hyphenated-word (dns-03 §2.3, §4.2), whose value starts at `start` in the
/// record, and compares it as written.
fn read_key_type(value: &[u8], start: usize) -> Result<KeyType, Problem> {
    for (index, octet) in value.iter().enumerate() {
        let fits = match index {
            0 => octet.is_ascii_alphabetic(),
            _ => octet.is_ascii_alphanumeric() || *octet == b'-',
        };
        if !fits {
            return Err(Problem::Syntax(KeyRule::KeyType, start + index));
        }
    }
    // A hyphenated-word ends with a letter or a digit, and has one at least.
    match value.last() {
        Some(last) if last.is_ascii_alphanumeric() => {}
        _ => {
            let at = start + value.len().saturating_sub(1);
            return Err(Problem::Syntax(KeyRule::KeyType, at));
        }
    }
    Ok(match value {
        b"rsa" => KeyType::Rsa,
        b"ed25519" => KeyType::Ed25519,
        b"mldsa44" => KeyType::MlDsa44,
        _ => KeyType::Other,
    })
}

/// Reads `p=`, a base64string or nothing (dns-03 §4.3), whose value starts at `start` in the
/// record. An empty value gives no octets.
fn read_data(value: &[u8], start: usize) -> Result<Vec<u8>, Problem> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    match base64::decode(value) {
        Ok(octets) => Ok(octets),
        Err(Base64Error::Syntax(at) | Base64Error::Padding(at) | Base64Error::PadBits(at)) => {
            Err(Problem::Syntax(KeyRule::KeyData, start + at))
        }
    }
}

/// Whether `record` begins with a `v=` whose value isn't `DKIM1`, read without the tag-list
/// grammar, so a record that breaks it is still dropped (dns-03 §3, §4.1).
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
    while end > start && matches!(record.get(end - 1), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        end -= 1;
    }
    record.get(start..end) != Some(b"DKIM1")
}

/// The offset after the FWS at `at` in `record`: WSP, and a CRLF only before WSP
/// (draft-09 §2.12).
fn fws(record: &[u8], mut at: usize) -> usize {
    loop {
        match record.get(at..) {
            Some([b' ' | b'\t', ..]) => at += 1,
            Some([b'\r', b'\n', b' ' | b'\t', ..]) => at += 3,
            _ => return at,
        }
    }
}

impl Problem {
    /// The string of draft-09 §14.5 that follows `public key <s1>`.
    pub(crate) fn text(self) -> &'static str {
        match self {
            Problem::Missing => "does not exist",
            Problem::Multiple => "has multiple records",
            Problem::Syntax(..) => "has a syntax error",
            Problem::Revoked => "has been revoked",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{KeyRead, KeyRecord, KeyRule, KeyType, Problem, read};

    /// The string for `records`, which must give a problem.
    fn text(records: &[&str]) -> &'static str {
        let mut bytes = Vec::new();
        for record in records {
            bytes.push(record.as_bytes());
        }
        match read(&bytes) {
            KeyRead::Problem(problem) => problem.text(),
            KeyRead::Key(key) => panic!("a key: {key:?}"),
        }
    }

    /// The key record of `records`, which must give one.
    fn key(records: &[&str]) -> KeyRecord {
        let mut bytes = Vec::new();
        for record in records {
            bytes.push(record.as_bytes());
        }
        match read(&bytes) {
            KeyRead::Key(key) => key,
            KeyRead::Problem(problem) => panic!("a problem: {problem:?}"),
        }
    }

    /// The octets of `AAAA`.
    const ZEROS: [u8; 3] = [0, 0, 0];

    /// REC-053, dns-03 §3, §4.1, draft-09 §14.5: the record that applies.
    #[test]
    fn key_062_the_record_that_applies() {
        assert_eq!(text(&[]), "does not exist");
        assert_eq!(text(&["v=DKIM2; p=AAAA"]), "does not exist");
        assert_eq!(text(&["v=DKIM1; p=AAAA", "p=BBBB"]), "has multiple records");
        let other = key(&["v=DKIM2; p=AAAA", "v=DKIM1; k=ed25519; p=BBBB"]);
        assert_eq!(other.key_type, KeyType::Ed25519);
        let broken = key(&["v=DKIM2 ;; broken", "p=AAAA"]);
        assert_eq!(
            (broken.key_type, broken.data),
            (KeyType::Rsa, ZEROS.to_vec())
        );
        let bare = text(&["\nv=DKIM2; p=AAAA", "v=DKIM1; p=BBBB"]);
        assert_eq!(bare, "has multiple records");
    }

    /// REC-053, dns-03 §2.4, §4, §4.1 to §4.3: records that break a rule.
    #[test]
    fn key_063_syntax_errors() {
        let cases = [
            ("k=ed25519; v=DKIM1; p=AAAA", KeyRule::VersionPlace, 11),
            ("v=DKIM1; k=-x; p=AAAA", KeyRule::KeyType, 11),
            ("v=DKIM1; p=QQ", KeyRule::KeyData, 13),
            ("v=DKIM1; k=ed25519", KeyRule::KeyData, 18),
            ("v=DKIM1; p=AAAA; p=BBBB", KeyRule::Duplicate, 17),
        ];
        for (record, rule, offset) in cases {
            assert_eq!(text(&[record]), "has a syntax error", "{record}");
            let problem = KeyRead::Problem(Problem::Syntax(rule, offset));
            assert_eq!(read(&[record.as_bytes()]), problem, "{record}");
        }
    }

    /// REC-053, DK2-011, dns-03 §4, §4.2, §4.3: a revoked key, the key types, and the tags
    /// DKIM2 ignores.
    #[test]
    fn key_064_revoked_keys_and_key_types() {
        assert_eq!(text(&["v=DKIM1; k=ed25519; p="]), "has been revoked");
        assert_eq!(
            key(&["p=AAAA"]),
            KeyRecord {
                key_type: KeyType::Rsa,
                data: ZEROS.to_vec()
            }
        );
        assert_eq!(
            key(&["v=DKIM1; k=mldsa44; p=AAAA"]).key_type,
            KeyType::MlDsa44
        );
        assert_eq!(
            key(&["v=DKIM1; k=future-type; p=AAAA"]).key_type,
            KeyType::Other
        );
        let ignored = key(&["v=DKIM1; k=ed25519; h=:; n==; s=@; t=*; p=AAAA"]);
        assert_eq!(ignored.key_type, KeyType::Ed25519);
    }
}
