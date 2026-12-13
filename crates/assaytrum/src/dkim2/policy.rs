//! DKIM2 Domain Policy Records (dns-03 §5, REC-054): the TXT records at `_domainkey` under a
//! From domain, the one record that applies, and whether its `f=` holds `strict`.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::key::{fws, hyphenated_word, version};
use crate::tags::{Grammar, Rule, TagList, TagListError};

/// What the TXT records at `_domainkey.<domain>` gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyRead {
    /// No record is left once those whose first tag isn't `v=DKIM1` are dropped, so the domain
    /// has no policy and its subdomains are authorized (dns-03 §5).
    Absent,
    /// The one record that applies.
    Policy(Policy),
    /// More than one record is left: PERMERROR `multiple records for <value> policy`
    /// (draft-09 §14.8).
    Multiple,
    /// The record breaks a rule, at this offset of the record: PERMERROR with no draft text
    /// (ADR 0027).
    Malformed(PolicyRule, usize),
}

/// A Domain Policy Record that passed its checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Policy {
    /// Whether `f=` holds `strict`, so the domain's subdomains aren't authorized
    /// (dns-03 §5.2).
    pub(crate) strict: bool,
}

/// A rule of a Domain Policy Record (draft-09 §8, dns-03 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyRule {
    /// A rule of the tag list.
    List(Rule),
    /// A tag named twice.
    Duplicate,
    /// `dpr-f-tag`: an `f=` that isn't a list of hyphenated-words joined by `:`.
    Flags,
}

/// Reads `records`, the TXT records at `_domainkey.<domain>`, each with its strings joined.
pub(crate) fn read(records: &[&[u8]]) -> PolicyRead {
    let mut left = None;
    for record in records {
        // dns-03 §5, ADR 0083: records "that do not begin with v=DKIM1 are ignored", whatever
        // the rest of them holds, and a record begins with its first tag.
        if !matches!(version(record), Some(b"DKIM1")) {
            continue;
        }
        if left.is_some() {
            return PolicyRead::Multiple;
        }
        left = Some(*record);
    }
    let Some(record) = left else {
        return PolicyRead::Absent;
    };
    match read_record(record) {
        Ok(policy) => PolicyRead::Policy(policy),
        Err((rule, offset)) => PolicyRead::Malformed(rule, offset),
    }
}

/// Reads the tags of `record`, the one record that applies, in the order of the record. Its
/// first tag is `v=DKIM1`, since [`read`] dropped every other record.
fn read_record(record: &[u8]) -> Result<Policy, (PolicyRule, usize)> {
    let list = match TagList::parse(record, Grammar::Dkim2) {
        Ok(list) => list,
        Err(TagListError::Syntax(rule, offset)) => return Err((PolicyRule::List(rule), offset)),
        Err(TagListError::Duplicate(name)) => return Err((PolicyRule::Duplicate, name.start)),
    };
    let mut strict = false;
    for tag in list.tags() {
        let (Some(name), Some(value)) =
            (record.get(tag.name.clone()), record.get(tag.value.clone()))
        else {
            continue;
        };
        // draft-09 §8: DKIM2 ignores a tag it doesn't know, and tag names match as written.
        if name == b"f" {
            strict = read_flags(value, tag.value.start)?;
        }
    }
    Ok(Policy { strict })
}

/// Whether the `f=` value `value`, which starts at `start` in the record, holds `strict`. The
/// value is empty, or hyphenated-words joined by `[FWS] ":" [FWS]`, and a flag the reader
/// doesn't know is ignored (dns-03 §5.2).
fn read_flags(value: &[u8], start: usize) -> Result<bool, (PolicyRule, usize)> {
    if value.is_empty() {
        return Ok(false);
    }
    let mut strict = false;
    let mut at = 0;
    loop {
        let end = match hyphenated_word(value, at) {
            Ok(end) => end,
            Err(broke) => return Err((PolicyRule::Flags, start + broke)),
        };
        if value.get(at..end) == Some(b"strict".as_slice()) {
            strict = true;
        }
        let after = fws(value, end);
        match value.get(after) {
            // The tag list leaves the FWS at the end of a value out of it.
            None => return Ok(strict),
            Some(b':') => at = fws(value, after + 1),
            Some(_) => return Err((PolicyRule::Flags, start + after)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Policy, PolicyRead, PolicyRule, read};
    use crate::tags::Rule;

    /// What the records `records` give.
    fn policy(records: &[&str]) -> PolicyRead {
        let mut octets = Vec::new();
        for record in records {
            octets.push(record.as_bytes());
        }
        read(&octets)
    }

    /// Whether the one record `record` sets `strict`.
    fn strict(record: &str) -> bool {
        match policy(&[record]) {
            PolicyRead::Policy(Policy { strict }) => strict,
            other => panic!("{record}: {other:?}"),
        }
    }

    /// REC-054, ADR 0083, dns-03 §5, §5.1, draft-09 §14.8: the records that apply.
    #[test]
    fn key_080_records_that_apply() {
        let absent: [&[&str]; 7] = [
            &[],
            &["f=strict"],
            &["v=DKIM2; f=strict"],
            &["v=DKIM1x; f=strict"],
            &["v=DKIM10; f=strict"],
            &["x=y; v=DKIM1; f=strict"],
            &["V=DKIM1; f=strict"],
        ];
        for records in absent {
            assert_eq!(policy(records), PolicyRead::Absent, "{records:?}");
        }
        let broken = policy(&["v=DKIM2 ;; broken", "v=DKIM1"]);
        assert_eq!(broken, PolicyRead::Policy(Policy { strict: false }));
        assert!(strict(" v = DKIM1 ; f = strict"));
        let two = policy(&["v=DKIM1", "v=DKIM1; f=strict"]);
        assert_eq!(two, PolicyRead::Multiple);
    }

    /// REC-054, dns-03 §5.2, draft-09 §8: `f=`, and the flags and tags the reader ignores.
    #[test]
    fn key_081_flags() {
        let cases = [
            ("v=DKIM1", false),
            ("v=DKIM1; f=", false),
            ("v=DKIM1; f=strict", true),
            ("v=DKIM1; f=future-flag : strict", true),
            ("v=DKIM1; f=STRICT", false),
            ("v=DKIM1; F=strict", false),
            ("v=DKIM1; x=1; f=strict", true),
        ];
        for (record, expected) in cases {
            assert_eq!(strict(record), expected, "{record}");
        }
    }

    /// REC-054, ADR 0027, dns-03 §5.2, draft-09 §8: malformed records, each with the rule and
    /// the offset of the first octet that broke it.
    #[test]
    fn key_082_malformed_records() {
        let cases = [
            ("v=DKIM1; f=strict; f=strict", PolicyRule::Duplicate, 19),
            ("v=DKIM1; v=DKIM1", PolicyRule::Duplicate, 9),
            ("v=DKIM1; f=1x", PolicyRule::Flags, 11),
            ("v=DKIM1; f=:strict", PolicyRule::Flags, 11),
            ("v=DKIM1; f=strict:", PolicyRule::Flags, 18),
            ("v=DKIM1; f=strict x", PolicyRule::Flags, 18),
            ("v=DKIM1; f=strict-", PolicyRule::Flags, 17),
        ];
        for (record, rule, offset) in cases {
            let read = policy(&[record]);
            assert_eq!(read, PolicyRead::Malformed(rule, offset), "{record}");
        }
        let list = policy(&["v=DKIM1;; f=strict"]);
        assert_eq!(list, PolicyRead::Malformed(PolicyRule::List(Rule::Name), 8));
    }
}
