//! The trace steps of the key lookup of one signature (TRC-008, REC-050 to REC-052): `dkim.key`
//! at child 5 of the signature, the `dns.txt` lookup under it, a `dkim.key_record` for each
//! record that didn't pass its key checks, and, when more than one record is left, the caution
//! `dkim.caution.several_key_records`.
//! A record that passed gets its step when the signature is verified, since only then is its
//! outcome known.

use super::codes::{DkimCode, sender};
use super::field::Field;
use super::key_lookup::{Answered, Checked, KeyLookup, LookupFailure, LookupOutcome};
use super::key_steps::{RecordOutcome, record_key_record};
use super::result::KEY;
use super::steps::{count, keyword, step};
use crate::EventKind;
use crate::dns::QuestionType;
use crate::dns::codes::{Lookup, record_lookup};
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::trace::writer::Step;

/// The cites of `dkim.key`.
const KEY_CITES: &[&str] = &["RFC 6376 §3.6.2.2", "RFC 6376 §6.1.2"];

/// The cites of `dkim.caution.several_key_records`.
const SEVERAL_CITES: &[&str] = &["RFC 6376 §3.6.2.2", "draft-ietf-dkim-dkim2-dns-03 §3"];

/// `dns.txt`, the key lookup, child 1 of `dkim.key` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const KEY_LOOKUP: u64 = 1;

/// The base of `dkim.key_record`, child 1 + j of `dkim.key` for the j-th record, counted from 1
/// in ascending order of the record's octets ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const KEY_RECORD_BASE: u64 = 1;

/// The base of `dkim.caution.several_key_records`, child 2 + r of `dkim.key`, where the answer
/// has r records ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const SEVERAL_KEY_RECORDS_BASE: u64 = 2;

/// The child of `dkim.key` that holds the `dkim.key_record` of the record at `index`, counted
/// from 0 among all the records of the answer: 1 + j, with j = index + 1.
pub(super) fn key_record_child(index: usize) -> u64 {
    let j = wide(index) + 1;
    KEY_RECORD_BASE + j
}

/// Records the steps of `found`, the key lookup of `field` in `lookup`, for the signature at
/// `signature`.
pub(crate) fn record_key_lookup(
    recorder: &mut Recorder,
    signature: &[u64],
    (field, lookup): (&Field, &Lookup<'_>),
    found: &KeyLookup,
) {
    if !recorder.records() {
        return;
    }
    let key = [signature, &[KEY]].concat();
    let outcome = found.outcome();
    // The key name is built from d= and s=, which the sender controls (DNS-008).
    let name = sender(field.key_name.as_bytes());
    let txt = [key.as_slice(), &[KEY_LOOKUP]].concat();
    // The answer decides the lookup when the question failed, the name has no records, or the
    // records are too many, so the summary keeps it. The check refused no question that has an
    // answer, and a refused one has no lookup step (SAF-002).
    let answer_decides = match found {
        KeyLookup::Unavailable(_) | KeyLookup::TooMany => Some(true),
        KeyLookup::Records(records) => Some(records.is_empty()),
        KeyLookup::Refused => None,
    };
    if let Some(decides) = answer_decides {
        record_lookup(recorder, &txt, QuestionType::Txt, &name, lookup, decides);
    }
    let mut params = Vec::new();
    match found {
        KeyLookup::Unavailable(_) => {}
        KeyLookup::TooMany => params.push(("limit", keyword("key_record_count"))),
        KeyLookup::Refused => params.push(("limit", keyword("dns_question_count"))),
        KeyLookup::Records(records) => {
            let selected = found.selected();
            params.push(("selected", count(selected)));
            record_records(recorder, (&key, field), records, found.failure());
            if selected > 1 {
                let child = SEVERAL_KEY_RECORDS_BASE + wide(records.len());
                let caution = [key.as_slice(), &[child]].concat();
                let records = [("records", count(selected))];
                recorder.record(&Step {
                    position: &caution,
                    kind: EventKind::Caution,
                    code: &DkimCode::SeveralKeyRecords,
                    outcome: None,
                    params: &records,
                    cite: SEVERAL_CITES,
                    decided: false,
                });
            }
        }
    }
    let keyword = match outcome {
        LookupOutcome::Found => "found",
        LookupOutcome::NoKey => "no_key",
        LookupOutcome::Tempfail => "tempfail",
        LookupOutcome::Permfail => "permfail",
    };
    // With no key, the lookup decides the signature's outcome.
    let decided = outcome != LookupOutcome::Found;
    recorder.record(&step(
        &key,
        &DkimCode::Key,
        Some(keyword),
        &params,
        KEY_CITES,
        decided,
    ));
}

/// Records a `dkim.key_record` at child 1 + j of `key` for the j-th of `records` that didn't
/// pass its key checks. When no record passed, the record whose reason the signature takes
/// decided (ADR 0056), and when every record was dropped, each one did.
fn record_records(
    recorder: &mut Recorder,
    (key, field): (&[u64], &Field),
    records: &[Answered],
    failure: Option<LookupFailure<'_>>,
) {
    let mut position = key.to_vec();
    for (index, answered) in records.iter().enumerate() {
        let outcome = match &answered.checked {
            Checked::Dropped(why) => RecordOutcome::Dropped(*why),
            Checked::Malformed(fault) => RecordOutcome::Malformed(*fault),
            Checked::Failed(record, failure) => RecordOutcome::Permfail(record, *failure),
            Checked::Passed(..) => continue,
        };
        // With no key, the record whose reason the signature takes decides, and when every
        // record was dropped, each drop explains why none is left.
        let decided = match failure {
            Some(LookupFailure::Record { index: decider, .. }) => decider == index,
            Some(LookupFailure::NoKey) => true,
            _ => false,
        };
        position.truncate(key.len());
        position.push(key_record_child(index));
        let raw = (answered.text.as_slice(), field);
        record_key_record(recorder, &position, raw, outcome, decided);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::record_key_lookup;
    use crate::Limit;
    use crate::crypto::rsa::tests::key;
    use crate::dkim::codes::DkimCode;
    use crate::dkim::field::{Field, check_field};
    use crate::dkim::key_lookup::look_up_key;
    use crate::dkim::steps::step;
    use crate::dkim::values::decode_values;
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::tags::{Grammar, TagList};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{Level, Limits, base64};

    /// The events of a trace, with their positions.
    pub(crate) type Events = Vec<(Vec<u64>, String)>;

    /// The tags of an `rsa-sha256` signature that passes every field check.
    const RSA: &str = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The signature `RSA`, checked.
    fn field() -> Field {
        let list = TagList::parse(RSA.as_bytes(), Grammar::Dkim).unwrap();
        let values = decode_values(RSA.as_bytes(), &list, Grammar::Dkim).unwrap();
        check_field(RSA.as_bytes(), values).unwrap()
    }

    /// A key record with a 2048-bit RSA key whose modulus starts with `first`.
    pub(crate) fn rsa_record(first: u8) -> String {
        let mut modulus = vec![0xff_u8; 256];
        modulus[0] = first;
        modulus[255] |= 1;
        let mut encoded = Vec::new();
        base64::encode(&key(&modulus, &[1, 0, 1]), &mut encoded);
        format!("v=DKIM1; p={}", String::from_utf8(encoded).unwrap())
    }

    /// The events of the key lookup of `RSA` at the signature `[3,1]`, for `answer`, under
    /// `limits`.
    fn steps(answer: &Answer, limits: &Limits) -> Events {
        steps_at(Level::Full, &Lookup::Answer(answer), limits)
    }

    /// The events of the key lookup of `RSA` at the signature `[3,1]`, for `lookup`, at `level`.
    /// Stand-ins for `dkim.verify` and `dkim.signature` give the summary a decided path to the
    /// lookup.
    fn steps_at(level: Level, lookup: &Lookup<'_>, limits: &Limits) -> Events {
        let checked = field();
        let found = look_up_key(lookup, &checked, limits);
        let mut recorder = Recorder::new(level, None, 1 << 20);
        for parent in [&[3_u64][..], &[3, 1]] {
            recorder.record(&step(parent, &DkimCode::Key, None, &[], &[], true));
        }
        record_key_lookup(&mut recorder, &[3, 1], (&checked, lookup), &found);
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        events
    }

    /// The answer of the TXT records `texts`, each one string.
    pub(crate) fn records(texts: &[&str]) -> Answer {
        let mut records = Vec::new();
        for text in texts {
            records.push(Record::Txt(vec![text.as_bytes().to_vec()]));
        }
        Answer::Records(records)
    }

    /// The event at `position`, if there is one.
    pub(crate) fn at<'a>(events: &'a Events, position: &[u64]) -> Option<&'a str> {
        for (found, text) in events {
            if found == position {
                return Some(text);
            }
        }
        None
    }

    /// Checks that the event at `position` holds each of `parts`.
    pub(crate) fn holds(events: &Events, position: &[u64], parts: &[&str]) {
        let Some(event) = at(events, position) else {
            panic!("no event at {position:?}: {events:?}");
        };
        for part in parts {
            assert!(event.contains(part), "{position:?} lacks {part}: {event}");
        }
    }

    /// TRC-008, REC-050, GEN-005, RFC 6376 §6.1.2: the lookup at child 1 names the key name. A
    /// name that doesn't exist or has no records gives `no_key` with no record selected, and a
    /// failed question or an answer over `answer_size` gives `tempfail` (KEY-005, STEP-100).
    #[test]
    fn key_005_lookup_and_outcomes() {
        let limits = Limits::default();
        let events = steps(&Answer::NameNotFound, &limits);
        let name = r#""code":"dns.txt","outcome":"nxdomain","params":{"name":{"text":"sel._domainkey.void.test","from":["sender"]}}"#;
        holds(&events, &[3, 1, 5, 1], &[name]);
        let key = r#""code":"dkim.key","outcome":"no_key","params":{"selected":0},"cite":["RFC 6376 §3.6.2.2","RFC 6376 §6.1.2"]"#;
        holds(&events, &[3, 1, 5], &[key]);
        let events = steps(&Answer::NoRecords, &limits);
        holds(&events, &[3, 1, 5, 1], &[r#""outcome":"nodata""#]);
        holds(&events, &[3, 1, 5], &[r#""outcome":"no_key""#]);
        let events = steps(&Answer::TemporaryFailure(None), &limits);
        holds(&events, &[3, 1, 5], &[r#""outcome":"tempfail","cite""#]);
        holds(&events, &[3, 1, 5, 1], &[r#""outcome":"tempfail""#]);
        let limited = Lookup::Limited(Limit::AnswerSize);
        let events = steps_at(Level::Full, &limited, &limits);
        holds(&events, &[3, 1, 5], &[r#""outcome":"tempfail","cite""#]);
        holds(
            &events,
            &[3, 1, 5, 1],
            &[
                r#""outcome":"tempfail","params":{"name":"#,
                r#""limit":"answer_size""#,
            ],
        );
    }

    /// REC-052, ADR 0025, RFC 6376 §3.6.2.2: with two records left, `dkim.key` is `found` with 2
    /// selected, and the caution at child 2 + r gives the count. A record that passed its key
    /// checks gets no step yet (KEY-030).
    #[test]
    fn key_030_several_records() {
        let limits = Limits::default();
        let (older, newer) = (rsa_record(0xc0), rsa_record(0xd0));
        let events = steps(&records(&[&newer, &older]), &limits);
        holds(
            &events,
            &[3, 1, 5],
            &[r#""outcome":"found","params":{"selected":2}"#],
        );
        let caution = r#""kind":"caution","code":"dkim.caution.several_key_records","params":{"records":2},"cite":["RFC 6376 §3.6.2.2","draft-ietf-dkim-dkim2-dns-03 §3"]"#;
        holds(&events, &[3, 1, 5, 4], &[caution]);
        assert!(at(&events, &[3, 1, 5, 2]).is_none(), "{events:?}");
        assert!(at(&events, &[3, 1, 5, 3]).is_none(), "{events:?}");
    }

    /// REC-052, SAF-002: too many records give `permfail` with the limit, and no record step
    /// (KEY-032).
    #[test]
    fn key_032_too_many() {
        let limits = Limits {
            key_record_count: 2,
            ..Limits::default()
        };
        let three = [rsa_record(0xc0), rsa_record(0xd0), rsa_record(0xe0)];
        let events = steps(&records(&[&three[0], &three[1], &three[2]]), &limits);
        let key = r#""code":"dkim.key","outcome":"permfail","params":{"limit":"key_record_count"}"#;
        holds(&events, &[3, 1, 5], &[key]);
        assert!(at(&events, &[3, 1, 5, 2]).is_none(), "{events:?}");
        holds(&events, &[3, 1, 5, 1], &[r#""outcome":"records""#]);
    }

    /// REC-050, REC-052, ADR 0056: a dropped record and records that failed their key checks
    /// get their steps in the order of their octets, the caution comes only with more than one
    /// record left, and with no key the first record tried decides (KEY-018, KEY-034).
    #[test]
    fn key_018_034_dropped_and_failed() {
        let limits = Limits::default();
        let events = steps(&records(&["v=DKIM2; p=YWJj", &rsa_record(0xc0)]), &limits);
        holds(
            &events,
            &[3, 1, 5],
            &[r#""outcome":"found","params":{"selected":1}"#],
        );
        holds(
            &events,
            &[3, 1, 5, 3],
            &[r#""outcome":"dropped""#, r#""reason":"version""#],
        );
        assert!(at(&events, &[3, 1, 5, 4]).is_none(), "{events:?}");
        let hashed = rsa_record(0xc0).replace("v=DKIM1; ", "v=DKIM1; h=sha1; ");
        let events = steps(&records(&["v=DKIM1; p=", &hashed]), &limits);
        holds(
            &events,
            &[3, 1, 5],
            &[r#""outcome":"permfail","params":{"selected":2}"#],
        );
        holds(&events, &[3, 1, 5, 2], &[r#""reason":"hash_algorithm""#]);
        holds(&events, &[3, 1, 5, 3], &[r#""reason":"revoked""#]);
        holds(
            &events,
            &[3, 1, 5, 4],
            &[r#""code":"dkim.caution.several_key_records""#],
        );
    }

    /// TRC-004, ADR 0056: the summary keeps the steps that decided. With no key it keeps the
    /// record whose reason the signature takes, the answer when it decided, and each drop when
    /// every record was dropped, and every caution (KEY-005, KEY-002, KEY-018).
    #[test]
    fn key_002_005_018_summary() {
        let limits = Limits::default();
        let hashed = rsa_record(0xc0).replace("v=DKIM1; ", "v=DKIM1; h=sha1; ");
        let answer = records(&["v=DKIM1; p=", &hashed]);
        let events = steps_at(Level::Summary, &Lookup::Answer(&answer), &limits);
        for kept in [&[3_u64, 1, 5][..], &[3, 1, 5, 2], &[3, 1, 5, 4]] {
            assert!(at(&events, kept).is_some(), "{kept:?}: {events:?}");
        }
        for left in [&[3_u64, 1, 5, 1][..], &[3, 1, 5, 3]] {
            assert!(at(&events, left).is_none(), "{left:?}: {events:?}");
        }
        let missing = steps_at(
            Level::Summary,
            &Lookup::Answer(&Answer::NameNotFound),
            &limits,
        );
        assert!(at(&missing, &[3, 1, 5, 1]).is_some(), "{missing:?}");
        let dropped = records(&["v=DKIM2; p=YWJj"]);
        let events = steps_at(Level::Summary, &Lookup::Answer(&dropped), &limits);
        assert!(at(&events, &[3, 1, 5, 2]).is_some(), "{events:?}");
    }
}
