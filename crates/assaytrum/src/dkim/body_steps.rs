//! The trace steps of the body hash of one signature (TRC-008, TRC-010, DKV-001, DKV-006,
//! DKV-008, DKV-013): `dkim.body_hash` at child 7 of the signature, the body steps under it,
//! `dkim.l_exceeds` when `l=` exceeds the canonical body, and the hint `dkim.hint.body_changed`
//! when the hash didn't match `bh=`. A signature that passed with `l=` gets the caution
//! `dkim.caution.l_tag` (DKV-010).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM evaluation comes later")
)]

use core::ops::Range;

use super::codes::{DkimCode, sender_data};
use super::field::Field;
use super::result::BODY_HASH;
use super::steps::{keyword, record_at, step, written};
use super::verify::BodyHash;
use crate::canonical::codes::record_body_facts;
use crate::canonical::places::BodyFacts;
use crate::tags::canon::Algorithm;
use crate::tags::number::Number;
use crate::trace::recorder::Recorder;
use crate::{EventKind, Value};

/// The cites of `dkim.body_hash`.
const BODY_HASH_CITES: &[&str] = &["RFC 6376 §3.4.3", "RFC 6376 §3.4.4", "RFC 6376 §6.1.3"];

/// The cites of `dkim.l_exceeds`.
const L_EXCEEDS_CITES: &[&str] = &["RFC 6376 §3.5"];

/// The cites of `dkim.caution.l_tag`.
const L_TAG_CITES: &[&str] = &["RFC 6376 §8.2"];

/// The cites of `dkim.hint.body_changed`.
const BODY_CHANGED_CITES: &[&str] = &["RFC 6377 §3.3", "RFC 7960 §3.1.2.1", "RFC 7960 §3.2.3"];

/// `dkim.l_exceeds`, child 7 of `dkim.body_hash`, after the six `body.*` steps
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const L_EXCEEDS: u64 = 7;

/// `dkim.caution.l_tag`, child 8 of `dkim.body_hash` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const L_TAG: u64 = 8;

/// `dkim.hint.body_changed`, child 9 of `dkim.body_hash` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const BODY_CHANGED: u64 = 9;

/// Records the steps of the body hash of the signature `field`, written as `text`, at
/// `signature`. `facts` and `canonical_len` describe its canonical body, `computed` is the
/// hash of the part that `l=` leaves, and `body` says whether it equals `bh=`.
pub(crate) fn record_body_hash(
    recorder: &mut Recorder,
    signature: &[u64],
    (text, field): (&[u8], &Field),
    (facts, canonical_len): (&BodyFacts, u64),
    (computed, body): (&[u8; 32], BodyHash),
) {
    if !recorder.records() {
        return;
    }
    let body_hash = [signature, &[BODY_HASH]].concat();
    record_body_facts(recorder, &body_hash, facts);
    let canonicalization = match field.canonicalization.body {
        Algorithm::Simple => "simple",
        Algorithm::Relaxed => "relaxed",
    };
    let hashed = hashed_octets(field, canonical_len);
    let mut params = vec![
        ("canonicalization", keyword(canonicalization)),
        ("computed", Value::Hash(computed.to_vec())),
        (
            "stated",
            sender_data(written(text, &field.body_hash.written)),
        ),
        ("octets", Value::Count(hashed)),
    ];
    if let Some(length) = &field.length {
        params.push(("l", Value::Number(digits(text, &length.written))));
        params.push(("unsigned", Value::Count(canonical_len - hashed)));
        // RFC 6376 §3.5 forbids signers an `l=` larger than the body (DKV-008). A value too
        // large to hold exceeds any body, and no count holds its excess (HDR-013).
        let exceeds = match length.value {
            Number::Finite(value) => value > canonical_len,
            Number::Infinite => true,
        };
        if exceeds {
            let mut exceeds = vec![
                ("l", Value::Number(digits(text, &length.written))),
                ("octets", Value::Count(canonical_len)),
            ];
            if let Number::Finite(value) = length.value {
                exceeds.push(("excess", Value::Count(value - canonical_len)));
            }
            let position = [body_hash.as_slice(), &[L_EXCEEDS]].concat();
            let step = (EventKind::Fact, &DkimCode::LExceeds);
            record_at(recorder, &position, step, (&exceeds, L_EXCEEDS_CITES));
        }
    }
    let mismatched = body == BodyHash::Mismatched;
    if mismatched {
        let position = [body_hash.as_slice(), &[BODY_CHANGED]].concat();
        let step = (EventKind::Hint, &DkimCode::BodyChanged);
        record_at(recorder, &position, step, (&[], BODY_CHANGED_CITES));
    }
    // A body hash that didn't match decides the signature (RFC 6376 §6.1.3).
    let outcome = match mismatched {
        true => "mismatch",
        false => "match",
    };
    let code = &DkimCode::BodyHash;
    let cite = BODY_HASH_CITES;
    recorder.record(&step(
        &body_hash,
        code,
        Some(outcome),
        &params,
        cite,
        mismatched,
    ));
}

/// Records `dkim.caution.l_tag` for the signature `field` at `signature`, which passed, when it
/// has `l=`, with the canonical octets past the cut of a body of `canonical_len` octets.
pub(crate) fn record_l_tag(
    recorder: &mut Recorder,
    signature: &[u64],
    (field, canonical_len): (&Field, u64),
) {
    if !recorder.records() || field.length.is_none() {
        return;
    }
    let unsigned = canonical_len - hashed_octets(field, canonical_len);
    let params = [("unsigned", Value::Count(unsigned))];
    let position = [signature, &[BODY_HASH, L_TAG]].concat();
    let step = (EventKind::Caution, &DkimCode::LTag);
    record_at(recorder, &position, step, (&params, L_TAG_CITES));
}

/// The canonical octets that the body hash took from a body of `canonical_len` octets: the
/// first `l=` of them, or all (RFC 6376 §3.5).
fn hashed_octets(field: &Field, canonical_len: u64) -> u64 {
    match &field.length {
        Some(length) => match length.value {
            Number::Finite(value) => value.min(canonical_len),
            Number::Infinite => canonical_len,
        },
        None => canonical_len,
    }
}

/// The digits of `text` at `range`, as written (HDR-013).
fn digits(text: &[u8], range: &Range<usize>) -> String {
    String::from_utf8_lossy(written(text, range)).into_owned()
}

#[cfg(test)]
mod tests {
    use super::{record_body_hash, record_l_tag};
    use crate::canonical::body::BodyCanonicalizer;
    use crate::canonical::body::BodyMode;
    use crate::crypto::{HashAlgorithm, HashState};
    use crate::dkim::codes::DkimCode;
    use crate::dkim::field::check_field;
    use crate::dkim::lookup_steps::tests::{Events, at, holds};
    use crate::dkim::steps::step;
    use crate::dkim::values::decode_values;
    use crate::dkim::verify::BodyHash;
    use crate::tags::canon::Algorithm;
    use crate::tags::{Grammar, TagList};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{Level, base64};

    /// The tags of a signature that passes every field check, before `l=` and `bh=`.
    const HEAD: &str = "v=1; a=ed25519-sha256; c=simple/simple; d=void.test; s=sel; h=from; b=YWJj";

    /// The body hash steps of the signature `HEAD` with `tags`, over `body`, at `[3,1]` and
    /// `level`, when the hash gave `outcome` and the signature `passed`. Stand-ins for
    /// `dkim.verify` and `dkim.signature` give the summary a decided path.
    fn steps(
        level: Level,
        (tags, body): (&str, &[u8]),
        (outcome, passed): (BodyHash, bool),
    ) -> Events {
        let text = format!("{HEAD}; {tags}");
        let list = TagList::parse(text.as_bytes(), Grammar::Dkim).unwrap();
        let values = decode_values(text.as_bytes(), &list, Grammar::Dkim).unwrap();
        let field = check_field(text.as_bytes(), values).unwrap();
        let length = match &field.length {
            Some(decimal) => match decimal.value {
                crate::tags::number::Number::Finite(value) => Some(value),
                crate::tags::number::Number::Infinite => None,
            },
            None => None,
        };
        let mode = match field.canonicalization.body {
            Algorithm::Simple => BodyMode::Simple,
            Algorithm::Relaxed => BodyMode::Relaxed,
        };
        let mut canonicalizer = BodyCanonicalizer::with_place_count(mode, length, 16);
        let mut output = [0_u8; 4096];
        let moved = canonicalizer.update(body, &mut output);
        assert_eq!(moved.read, body.len());
        // The canonicalizer writes only the octets within `l=`, which the hash takes.
        let mut state = HashState::new(HashAlgorithm::Sha256);
        state.update(&output[..moved.written]);
        let mut tail = canonicalizer.finish();
        loop {
            let drained = tail.drain(&mut output);
            state.update(&output[..drained.written]);
            if drained.complete {
                break;
            }
        }
        let computed: [u8; 32] = state.finish().as_bytes().try_into().unwrap();
        let facts = (tail.facts().unwrap(), tail.canonical_len());
        let mut recorder = Recorder::new(level, None, 1 << 20);
        for parent in [&[3_u64][..], &[3, 1]] {
            recorder.record(&step(parent, &DkimCode::Key, None, &[], &[], true));
        }
        let signed = (text.as_bytes(), &field);
        record_body_hash(&mut recorder, &[3, 1], signed, facts, (&computed, outcome));
        if passed {
            record_l_tag(&mut recorder, &[3, 1], (&field, facts.1));
        }
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let read = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..read]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        events
    }

    /// TRC-010, DKV-006, DKV-013, RFC 6376 §6.1.3: `dkim.body_hash` gives the canonicalization,
    /// the computed hash, `bh=` as written, the octets hashed, `l=` and the octets past it, and
    /// decides a mismatch. The body steps and the hint go under it (STEP-112).
    #[test]
    fn step_112_the_body_hash() {
        let tags = ("l=3; bh=YW Jj", &b"A\r\nB\r\n"[..]);
        let events = steps(Level::Full, tags, (BodyHash::Mismatched, false));
        let mut state = HashState::new(HashAlgorithm::Sha256);
        state.update(b"A\r\n");
        let mut computed = Vec::new();
        base64::encode(state.finish().as_bytes(), &mut computed);
        let hash = format!(
            r#""code":"dkim.body_hash","outcome":"mismatch","params":{{"canonicalization":"simple","computed":"{}","stated":{{"text":"YW Jj","from":["sender"]}},"octets":3,"l":"3","unsigned":3}},"cite":["RFC 6376 §3.4.3","RFC 6376 §3.4.4","RFC 6376 §6.1.3"]"#,
            String::from_utf8(computed).unwrap()
        );
        holds(&events, &[3, 1, 7], &[&hash]);
        holds(&events, &[3, 1, 7, 1], &[r#""code":"body.cut""#]);
        let hint = r#""kind":"hint","code":"dkim.hint.body_changed","cite":["RFC 6377 §3.3","RFC 7960 §3.1.2.1","RFC 7960 §3.2.3"]"#;
        holds(&events, &[3, 1, 7, 9], &[hint]);
        let summary = steps(Level::Summary, tags, (BodyHash::Mismatched, false));
        assert!(at(&summary, &[3, 1, 7]).is_some(), "{summary:?}");
    }

    /// DKV-001, DKV-013: a body hash that matched has the outcome `match`, decides nothing,
    /// and gets no hint (the body hash part of STEP-100, and STEP-070).
    #[test]
    fn step_070_100_a_body_hash_that_matched() {
        let tags = ("bh=YWJj", &b"A\r\n"[..]);
        let events = steps(Level::Full, tags, (BodyHash::Matched, false));
        holds(
            &events,
            &[3, 1, 7],
            &[r#""outcome":"match","params":{"canonicalization":"simple""#],
        );
        assert!(!at(&events, &[3, 1, 7]).unwrap().contains(r#""l":"#));
        assert!(at(&events, &[3, 1, 7, 9]).is_none(), "{events:?}");
        let summary = steps(Level::Summary, tags, (BodyHash::Matched, false));
        assert!(at(&summary, &[3, 1, 7]).is_none(), "{summary:?}");
    }

    /// DKV-008, RFC 6376 §3.5: an `l=` larger than the canonical body gets `dkim.l_exceeds` at
    /// child 7 with `l=` as written, the canonical length and the excess, and the whole body is
    /// hashed. An `l=` too large for 64 bits has no excess (the trace parts of CAN-121 and
    /// CAN-122, and STEP-113).
    #[test]
    fn can_121_122_step_113_l_exceeds_the_body() {
        let events = steps(
            Level::Full,
            ("l=10; bh=YWJj", b"A\r\n"),
            (BodyHash::Matched, false),
        );
        let exceeds = r#""code":"dkim.l_exceeds","params":{"l":"10","octets":3,"excess":7},"cite":["RFC 6376 §3.5"]"#;
        holds(&events, &[3, 1, 7, 7], &[exceeds]);
        holds(
            &events,
            &[3, 1, 7],
            &[r#""octets":3,"l":"10","unsigned":0"#],
        );
        let events = steps(
            Level::Full,
            ("l=6; bh=YWJj", b"A\r\n"),
            (BodyHash::Mismatched, false),
        );
        holds(&events, &[3, 1, 7, 7], &[r#""excess":3"#]);
        let huge = ("l=99999999999999999999; bh=YWJj", &b"A\r\n"[..]);
        let events = steps(Level::Full, huge, (BodyHash::Matched, false));
        let exceeds = r#""params":{"l":"99999999999999999999","octets":3},"cite""#;
        holds(&events, &[3, 1, 7, 7], &[exceeds]);
        let events = steps(
            Level::Full,
            ("l=3; bh=YWJj", b"A\r\n"),
            (BodyHash::Matched, false),
        );
        assert!(at(&events, &[3, 1, 7, 7]).is_none(), "{events:?}");
    }

    /// DKV-006, DKV-010, RFC 6376 §8.2: a signature that passed with `l=` gets the caution at
    /// child 8 with the octets past the cut, 0 when `l=` covers the body, and the summary keeps
    /// it. One without `l=` gets none (the trace parts of STEP-033 and STEP-004).
    #[test]
    fn step_004_033_a_pass_with_l() {
        let tags = ("l=3; bh=YWJj", &b"A\r\n"[..]);
        let events = steps(Level::Full, tags, (BodyHash::Matched, true));
        let caution = r#""kind":"caution","code":"dkim.caution.l_tag","params":{"unsigned":0},"cite":["RFC 6376 §8.2"]"#;
        holds(&events, &[3, 1, 7, 8], &[caution]);
        let summary = steps(Level::Summary, tags, (BodyHash::Matched, true));
        assert!(at(&summary, &[3, 1, 7, 8]).is_some(), "{summary:?}");
        let cut = steps(
            Level::Full,
            ("l=1; bh=YWJj", b"A\r\n"),
            (BodyHash::Matched, true),
        );
        holds(&cut, &[3, 1, 7, 8], &[r#""params":{"unsigned":2}"#]);
        let unsigned = steps(
            Level::Full,
            ("bh=YWJj", b"A\r\n"),
            (BodyHash::Matched, true),
        );
        assert!(at(&unsigned, &[3, 1, 7, 8]).is_none(), "{unsigned:?}");
    }
}
