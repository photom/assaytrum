//! The key lookup of one signature (RFC 6376 §6.1.2, REC-050 to REC-052): the answer at the key
//! name, the limit `key_record_count` on every record in it, and each record read and checked in
//! ascending order of its octets, so the order of the answer changes nothing.

use super::field::Field;
use super::key::{Dropped, KeyFault, KeyRead, KeyRecord, read_key};
use super::key_check::{KeyFailure, VerifyingKey, check_key};
use crate::dns::codes::Lookup;
use crate::dns::{Answer, Record};
use crate::trace::wide;
use crate::{DkimKeyCheck, Limit, Limits};

/// One record of the answer, with what reading and checking it gave. A dropped record is part of
/// the answer, but isn't tried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answered {
    /// The record, its strings joined (DNS-006).
    pub(crate) text: Vec<u8>,
    /// What reading and checking it gave.
    pub(crate) checked: Checked,
}

/// What reading and checking one record gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Checked {
    /// assaytrum dropped the record, for its version or its service.
    Dropped(Dropped),
    /// The record is malformed: PERMFAIL (key syntax error).
    Malformed(KeyFault),
    /// The record was read, and a key check failed.
    Failed(KeyRecord, KeyFailure),
    /// The record passed its key checks, and its key is ready to verify.
    Passed(KeyRecord, VerifyingKey),
}

/// What the key lookup of one signature gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeyLookup {
    /// The key question failed: TEMPFAIL (key unavailable) (RFC 6376 §6.1.2 step 2).
    Unavailable(Unavailable),
    /// The answer has more records than `key_record_count`: PERMFAIL before any is read
    /// (REC-052, SAF-002).
    TooMany,
    /// The check refused the key question, past `dns_question_count`: PERMFAIL (SAF-002).
    Refused,
    /// The records of the answer, each read and checked, in ascending order of their octets. No
    /// records when the name doesn't exist or has none (RFC 6376 §6.1.2 step 3).
    Records(Vec<Answered>),
}

/// Why the key question failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unavailable {
    /// The resolver gave a temporary failure, with its description, if any (DNS-009).
    Failed(Option<Vec<u8>>),
    /// The answer went over a limit, such as `answer_size`, which the check takes as a
    /// temporary failure that names the limit (GEN-005, SAF-004).
    Limited(Limit),
}

/// The outcome of the key lookup, as `dkim.key` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LookupOutcome {
    /// At least one record passed its key checks.
    Found,
    /// No record is left: the name has none, or every record was dropped.
    NoKey,
    /// The key question failed.
    Tempfail,
    /// Too many records, or every record left failed its key checks.
    Permfail,
}

/// Why the key lookup gave the signature no key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LookupFailure<'a> {
    /// The key question failed.
    Unavailable(&'a Unavailable),
    /// No record is left: "no key for signature".
    NoKey,
    /// The answer has more records than `key_record_count`.
    TooMany,
    /// The check refused the key question, past `dns_question_count`.
    Refused,
    /// Every record left failed its key checks, and the signature takes the reason of the first
    /// record tried (ADR 0056).
    Record {
        /// The place of that record among all the records of the answer, dropped ones included,
        /// in ascending order of their octets: the order of the `dkim.key_record` steps.
        index: usize,
        /// The check that failed for it.
        check: DkimKeyCheck,
    },
}

/// Looks up the key of `field` in `lookup`, the answer at its key name, under `limits`.
pub(crate) fn look_up_key(lookup: &Lookup<'_>, field: &Field, limits: &Limits) -> KeyLookup {
    let records = match lookup {
        Lookup::Answer(Answer::Records(records)) => records,
        Lookup::Answer(Answer::NameNotFound | Answer::NoRecords) => {
            return KeyLookup::Records(Vec::new());
        }
        Lookup::Answer(Answer::TemporaryFailure(description)) => {
            return KeyLookup::Unavailable(Unavailable::Failed(description.clone()));
        }
        Lookup::Limited(Limit::DnsQuestionCount) => return KeyLookup::Refused,
        Lookup::Limited(limit) => return KeyLookup::Unavailable(Unavailable::Limited(*limit)),
    };
    // REC-052, SAF-002: every record of the answer counts, before any is read.
    if wide(records.len()) > u64::from(limits.key_record_count) {
        return KeyLookup::TooMany;
    }
    let mut texts = Vec::with_capacity(records.len());
    for record in records {
        // VAL-120 to VAL-125: the answer to a TXT question holds TXT records only.
        if let Record::Txt(strings) = record {
            texts.push(strings.concat());
        }
    }
    // REC-052: the order of the records in the answer changes nothing.
    texts.sort();
    let mut tried = Vec::with_capacity(texts.len());
    for text in texts {
        let checked = match read_key(&text) {
            KeyRead::Dropped(why) => Checked::Dropped(why),
            KeyRead::Malformed(fault) => Checked::Malformed(fault),
            KeyRead::Key(key) => match check_key(&key, field, limits) {
                Ok(verifying) => Checked::Passed(key, verifying),
                Err(failure) => Checked::Failed(key, failure),
            },
        };
        tried.push(Answered { text, checked });
    }
    KeyLookup::Records(tried)
}

impl KeyLookup {
    /// The outcome of the lookup.
    pub(crate) fn outcome(&self) -> LookupOutcome {
        match self.failure() {
            None => LookupOutcome::Found,
            Some(LookupFailure::NoKey) => LookupOutcome::NoKey,
            Some(LookupFailure::Unavailable(_)) => LookupOutcome::Tempfail,
            Some(
                LookupFailure::TooMany | LookupFailure::Refused | LookupFailure::Record { .. },
            ) => LookupOutcome::Permfail,
        }
    }

    /// The records left after assaytrum dropped those that don't apply.
    pub(crate) fn selected(&self) -> usize {
        let KeyLookup::Records(records) = self else {
            return 0;
        };
        let mut selected = 0;
        for tried in records {
            if !matches!(tried.checked, Checked::Dropped(_)) {
                selected += 1;
            }
        }
        selected
    }

    /// Why the lookup gave no key, when it found none.
    pub(crate) fn failure(&self) -> Option<LookupFailure<'_>> {
        let records = match self {
            KeyLookup::Unavailable(why) => return Some(LookupFailure::Unavailable(why)),
            KeyLookup::TooMany => return Some(LookupFailure::TooMany),
            KeyLookup::Refused => return Some(LookupFailure::Refused),
            KeyLookup::Records(records) => records,
        };
        // ADR 0056: with no key, the signature takes the reason of the first record tried. A
        // dropped record isn't tried.
        let mut first = None;
        for (index, tried) in records.iter().enumerate() {
            let check = match &tried.checked {
                Checked::Passed(..) => return None,
                Checked::Dropped(_) => continue,
                Checked::Malformed(_) => DkimKeyCheck::Syntax,
                Checked::Failed(_, failure) => failure.check(),
            };
            if first.is_none() {
                first = Some(LookupFailure::Record { index, check });
            }
        }
        match first {
            Some(failure) => Some(failure),
            None => Some(LookupFailure::NoKey),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Checked, KeyLookup, LookupFailure, LookupOutcome, Unavailable, look_up_key};
    use crate::crypto::rsa::tests::key;
    use crate::dkim::field::{Field, check_field};
    use crate::dkim::values::decode_values;
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::tags::{Grammar, TagList};
    use crate::{DkimKeyCheck, Limit, Limits, base64};

    /// The tags of an `rsa-sha256` signature that passes every field check.
    const RSA: &str = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The signature `RSA`, checked.
    fn field() -> Field {
        let list = TagList::parse(RSA.as_bytes(), Grammar::Dkim).unwrap();
        let values = decode_values(RSA.as_bytes(), &list, Grammar::Dkim).unwrap();
        check_field(RSA.as_bytes(), values).unwrap()
    }

    /// A key record with `tags` and a 2048-bit RSA key whose modulus starts with `first`.
    fn rsa_record(tags: &str, first: u8) -> String {
        let mut modulus = vec![0xff_u8; 256];
        modulus[0] = first;
        modulus[255] |= 1;
        let mut encoded = Vec::new();
        base64::encode(&key(&modulus, &[1, 0, 1]), &mut encoded);
        format!("v=DKIM1; {tags}p={}", String::from_utf8(encoded).unwrap())
    }

    /// The lookup of `RSA`'s key in an answer of the TXT records `texts`, each one string,
    /// under `limits`.
    fn lookup(texts: &[&str], limits: &Limits) -> KeyLookup {
        let mut records = Vec::new();
        for text in texts {
            records.push(Record::Txt(vec![text.as_bytes().to_vec()]));
        }
        let answer = Answer::Records(records);
        look_up_key(&Lookup::Answer(&answer), &field(), limits)
    }

    /// RFC 6376 §6.1.2 steps 2 and 3, REC-050, GEN-005: a name that doesn't exist or has no
    /// records gives no key, a failed question gives TEMPFAIL with the resolver's description,
    /// and an answer over `answer_size` gives TEMPFAIL that names the limit (KEY-005).
    #[test]
    fn key_005_no_key_and_tempfail() {
        let limits = Limits::default();
        for answer in [Answer::NameNotFound, Answer::NoRecords] {
            let found = look_up_key(&Lookup::Answer(&answer), &field(), &limits);
            assert_eq!(found.outcome(), LookupOutcome::NoKey, "{answer:?}");
            assert_eq!(found.failure(), Some(LookupFailure::NoKey));
            assert_eq!(found.selected(), 0);
        }
        let failed = Answer::TemporaryFailure(Some(b"SERVFAIL".to_vec()));
        let found = look_up_key(&Lookup::Answer(&failed), &field(), &limits);
        assert_eq!(found.outcome(), LookupOutcome::Tempfail);
        let why = Unavailable::Failed(Some(b"SERVFAIL".to_vec()));
        assert_eq!(found.failure(), Some(LookupFailure::Unavailable(&why)));
        let limited = look_up_key(&Lookup::Limited(Limit::AnswerSize), &field(), &limits);
        assert_eq!(limited.outcome(), LookupOutcome::Tempfail);
        let why = Unavailable::Limited(Limit::AnswerSize);
        assert_eq!(limited.failure(), Some(LookupFailure::Unavailable(&why)));
    }

    /// REC-052, ADR 0025, DNS-006: several records are each read and checked in ascending order
    /// of their octets, whatever the order of the answer, and a record's strings are joined (the
    /// lookup parts of KEY-030, KEY-033 and KEY-035).
    #[test]
    fn key_030_033_035_several_records() {
        let limits = Limits::default();
        let (older, newer) = (rsa_record("", 0xc0), rsa_record("t=y; ", 0xd0));
        let forward = lookup(&[&older, &newer], &limits);
        let backward = lookup(&[&newer, &older], &limits);
        assert_eq!(forward, backward);
        assert_eq!(forward.outcome(), LookupOutcome::Found);
        assert_eq!(forward.selected(), 2);
        assert_eq!(forward.failure(), None);
        let KeyLookup::Records(records) = &forward else {
            panic!("{forward:?}");
        };
        assert_eq!(records[0].text, older.as_bytes());
        assert!(matches!(records[1].checked, Checked::Passed(ref key, _) if key.testing));
        let (head, tail) = older.split_at(20);
        let split = Answer::Records(vec![Record::Txt(vec![
            head.as_bytes().to_vec(),
            tail.as_bytes().to_vec(),
        ])]);
        let joined = look_up_key(&Lookup::Answer(&split), &field(), &limits);
        assert_eq!(joined.outcome(), LookupOutcome::Found);
    }

    /// REC-052, SAF-002: every record of the answer counts toward `key_record_count`, before any
    /// is read, and too many give PERMFAIL (KEY-032).
    #[test]
    fn key_032_too_many_records() {
        let limits = Limits {
            key_record_count: 2,
            ..Limits::default()
        };
        let records = [
            rsa_record("", 0xc0),
            rsa_record("", 0xd0),
            "v=DKIM2; p=YWJj".to_owned(),
        ];
        let found = lookup(&[&records[0], &records[1], &records[2]], &limits);
        assert_eq!(found, KeyLookup::TooMany);
        assert_eq!(found.outcome(), LookupOutcome::Permfail);
        assert_eq!(found.failure(), Some(LookupFailure::TooMany));
    }

    /// REC-050, REC-052, ADR 0056: a dropped record doesn't count as selected, every record
    /// dropped gives no key, and records left that all fail their key checks give PERMFAIL with
    /// the reason of the first one tried (the lookup parts of KEY-002, KEY-008 and KEY-034, and
    /// KEY-018).
    #[test]
    fn key_002_008_018_034_drops_and_failures() {
        let limits = Limits::default();
        let one = lookup(&["v=DKIM2; p=YWJj", &rsa_record("", 0xc0)], &limits);
        assert_eq!(one.outcome(), LookupOutcome::Found);
        assert_eq!(one.selected(), 1);
        let none = lookup(&["v=DKIM2; p=YWJj", "v=DKIM1; s=other; p=YWJj"], &limits);
        assert_eq!(none.outcome(), LookupOutcome::NoKey);
        assert_eq!(none.failure(), Some(LookupFailure::NoKey));
        let hashed = rsa_record("h=sha1; ", 0xc0);
        let failing = lookup(&["v=DKIM1; p=", &hashed, "v=DKIM2; p=YWJj"], &limits);
        assert_eq!(failing.outcome(), LookupOutcome::Permfail);
        assert_eq!(failing.selected(), 2);
        let expected = LookupFailure::Record {
            index: 0,
            check: DkimKeyCheck::HashAlgorithm,
        };
        assert_eq!(failing.failure(), Some(expected));
        let malformed = lookup(&["v=DKIM1; p=!!!"], &limits);
        let check = DkimKeyCheck::Syntax;
        assert_eq!(
            malformed.failure(),
            Some(LookupFailure::Record { index: 0, check })
        );
    }
}
