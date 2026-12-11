//! The trace steps of verifying one signature with its keys (TRC-008, REC-052, DKV-010,
//! DKV-012): the `dkim.key_record` of each record that passed its key checks, and, when the
//! body hash matched, `dkim.verification` at child 8 of the signature. Under it come, when the
//! signature failed, `dkim.header_changed` and the hints of DKV-012 and DKV-014, and, when it
//! passed with an RSA key under 2048 bits, `dkim.caution.short_key`.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM evaluation comes later")
)]

use super::codes::DkimCode;
use super::field::Field;
use super::key_check::VerifyingKey;
use super::key_lookup::{Answered, Checked, KeyLookup};
use super::key_steps::{RecordOutcome, Unverified, record_key_record};
use super::lookup_steps::key_record_child;
use super::result::{KEY, VERIFICATION};
use super::steps::{keyword, record_at, step, written};
use super::verify::{SignatureOutcome, Verdict, Verification};
use crate::tags::canon::Algorithm;
use crate::trace::recorder::Recorder;
use crate::{EventKind, Position, Value};

/// The cites of `dkim.verification` and `dkim.header_changed`.
const VERIFICATION_CITES: &[&str] = &["RFC 6376 §6.1.3"];

/// The cites of `dkim.hint.list_header_change`.
const LIST_CITES: &[&str] = &["RFC 6377 §3.3", "RFC 7960 §3.2.3"];

/// The cites of `dkim.hint.simple_header_change`.
const SIMPLE_CITES: &[&str] = &["RFC 6376 §3.4", "RFC 7960 §2.3", "RFC 7960 §3.1.2.2"];

/// The cites of `dkim.caution.short_key`.
const SHORT_KEY_CITES: &[&str] = &["RFC 8301 §3.2"];

/// `dkim.header_changed`, child 1 of `dkim.verification` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const HEADER_CHANGED: u64 = 1;

/// `dkim.hint.list_header_change`, child 2 of `dkim.verification` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const LIST_HEADER_CHANGE: u64 = 2;

/// `dkim.hint.simple_header_change`, child 3 of `dkim.verification`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const SIMPLE_HEADER_CHANGE: u64 = 3;

/// `dkim.caution.short_key`, child 4 of `dkim.verification` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const SHORT_KEY: u64 = 4;

/// The header fields that mailing lists commonly change, in the order that `fields` of
/// `dkim.hint.list_header_change` lists them (RFC 6377 §3.3, RFC 7960 §3.2.3).
const LIST_FIELDS: [&str; 3] = ["subject", "reply-to", "sender"];

/// The bits of an RSA modulus from which a passing signature gets no caution (RFC 8301 §3.2,
/// DKV-010).
const RSA_ENOUGH_BITS: u64 = 2048;

/// Records the verification steps of `checked`, which verified the signature `field` at
/// `signature` with the keys of `found`. `text` is the field that `decode_values` read, so
/// the names of `h=` fall in it.
pub(crate) fn record_verification(
    recorder: &mut Recorder,
    signature: &[u64],
    (text, field): (&[u8], &Field),
    found: &KeyLookup,
    checked: &Verification,
) {
    if !recorder.records() {
        return;
    }
    let records = match found {
        KeyLookup::Records(records) => records.as_slice(),
        KeyLookup::Unavailable(_) | KeyLookup::TooMany => &[],
    };
    let key = [signature, &[KEY]].concat();
    let (decider, why) = match checked.outcome {
        SignatureOutcome::Verified { index, .. } => (index, None),
        SignatureOutcome::Failed { index, why } => (index, Some(why)),
    };
    let mut position = key.clone();
    for (index, verdict) in &checked.verdicts {
        let Some(answered) = records.get(*index) else {
            continue;
        };
        let Checked::Passed(record, verifying) = &answered.checked else {
            continue;
        };
        let outcome = match verdict {
            Verdict::Verified => RecordOutcome::Verified(record, verifying),
            Verdict::Failed(why) => RecordOutcome::Failed(record, verifying, *why),
        };
        position.truncate(key.len());
        position.push(key_record_child(*index));
        let raw = (answered.text.as_slice(), field);
        record_key_record(recorder, &position, raw, outcome, *index == decider);
    }
    let verification = [signature, &[VERIFICATION]].concat();
    let outcome = match why {
        // With a body hash that didn't match, no key checked the signature (RFC 6376 §6.1.3).
        Some(Unverified::BodyHash) => return,
        None => {
            if let Some(Answered {
                checked: Checked::Passed(_, verifying),
                ..
            }) = records.get(decider)
            {
                record_short_key(recorder, &verification, verifying);
            }
            "verified"
        }
        Some(Unverified::Signature) => {
            let changed = [verification.as_slice(), &[HEADER_CHANGED]].concat();
            let code = &DkimCode::HeaderChanged;
            recorder.record(&step(&changed, code, None, &[], VERIFICATION_CITES, true));
            record_header_hints(recorder, &verification, (text, field));
            "failed"
        }
    };
    let path = [key.as_slice(), &[key_record_child(decider)]].concat();
    let params = [("key", Value::Position(Position { path }))];
    recorder.record(&step(
        &verification,
        &DkimCode::Verification,
        Some(outcome),
        &params,
        VERIFICATION_CITES,
        true,
    ));
}

/// Records the hints under `verification` of the signature `field`, read from `text`, which
/// failed over a body hash that matched: `dkim.hint.list_header_change` at child 2 when `h=`
/// names Subject, Reply-To or Sender, compared without regard to case (RFC 6376 §3.5,
/// DKV-012), and `dkim.hint.simple_header_change` at child 3 when the header canonicalization
/// is `simple` (DKV-014).
fn record_header_hints(
    recorder: &mut Recorder,
    verification: &[u64],
    (text, field): (&[u8], &Field),
) {
    let mut named = [false; LIST_FIELDS.len()];
    for range in &field.headers {
        let name = written(text, range);
        for (seen, list_field) in named.iter_mut().zip(LIST_FIELDS) {
            if name.eq_ignore_ascii_case(list_field.as_bytes()) {
                *seen = true;
            }
        }
    }
    let mut fields = Vec::new();
    for (seen, list_field) in named.iter().zip(LIST_FIELDS) {
        if *seen {
            fields.push(keyword(list_field));
        }
    }
    if !fields.is_empty() {
        let hint = [verification, &[LIST_HEADER_CHANGE]].concat();
        let params = [("fields", Value::List(fields))];
        let code = (EventKind::Hint, &DkimCode::ListHeaderChange);
        record_at(recorder, &hint, code, (&params, LIST_CITES));
    }
    if field.canonicalization.header == Algorithm::Simple {
        let hint = [verification, &[SIMPLE_HEADER_CHANGE]].concat();
        let code = (EventKind::Hint, &DkimCode::SimpleHeaderChange);
        record_at(recorder, &hint, code, (&[], SIMPLE_CITES));
    }
}

/// Records `dkim.caution.short_key` at child 4 of `verification` when `verifying`, the key
/// that verified the signature, is an RSA key under 2048 bits (DKV-010).
fn record_short_key(recorder: &mut Recorder, verification: &[u64], verifying: &VerifyingKey) {
    let VerifyingKey::Rsa(_, facts) = verifying else {
        return;
    };
    if facts.bits >= RSA_ENOUGH_BITS {
        return;
    }
    let caution = [verification, &[SHORT_KEY]].concat();
    let params = [("bits", Value::Count(facts.bits))];
    let code = (EventKind::Caution, &DkimCode::ShortKey);
    record_at(recorder, &caution, code, (&params, SHORT_KEY_CITES));
}

#[cfg(test)]
mod tests {
    use super::record_verification;
    use crate::crypto::rsa::tests::key;
    use crate::dkim::codes::DkimCode;
    use crate::dkim::field::check_field;
    use crate::dkim::key_lookup::look_up_key;
    use crate::dkim::key_steps::Unverified;
    use crate::dkim::lookup_steps::tests::{Events, at, holds, records, rsa_record};
    use crate::dkim::steps::step;
    use crate::dkim::values::decode_values;
    use crate::dkim::verify::{SignatureOutcome, Verdict, Verification};
    use crate::dns::codes::Lookup;
    use crate::tags::{Grammar, TagList};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{Level, Limits, base64};

    /// The tags of an `rsa-sha256` signature that passes every field check.
    const RSA: &str = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The tags of an `ed25519-sha256` signature that passes every field check.
    const ED25519: &str = "v=1; a=ed25519-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The key record of the Ed25519 public key of RFC 8463 Appendix A.2.
    const ED25519_RECORD: &str =
        "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

    /// A signature that fails over a body hash that matched, as the record at 0 decides.
    const SIGNATURE_FAILED: SignatureOutcome = SignatureOutcome::Failed {
        index: 0,
        why: Unverified::Signature,
    };

    /// The verification steps of the signature `tags` at `[3,1]`, at `level`, with the key
    /// records `texts` and the verification `checked`. Stand-ins for `dkim.verify` and
    /// `dkim.signature` give the summary a decided path.
    fn steps(level: Level, (tags, texts): (&str, &[&str]), checked: &Verification) -> Events {
        let list = TagList::parse(tags.as_bytes(), Grammar::Dkim).unwrap();
        let values = decode_values(tags.as_bytes(), &list, Grammar::Dkim).unwrap();
        let field = check_field(tags.as_bytes(), values).unwrap();
        let answer = records(texts);
        let found = look_up_key(&Lookup::Answer(&answer), &field, &Limits::default());
        let mut recorder = Recorder::new(level, None, 1 << 20);
        for parent in [&[3_u64][..], &[3, 1]] {
            recorder.record(&step(parent, &DkimCode::Key, None, &[], &[], true));
        }
        let signed = (tags.as_bytes(), &field);
        record_verification(&mut recorder, &[3, 1], signed, &found, checked);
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

    /// A verification with `verdicts` for the records at 0, 1, and so on, and `outcome`.
    fn checked(verdicts: &[Verdict], outcome: SignatureOutcome) -> Verification {
        let mut listed = Vec::new();
        for (index, verdict) in verdicts.iter().enumerate() {
            listed.push((index, *verdict));
        }
        Verification {
            verdicts: listed,
            outcome,
        }
    }

    /// A signature that the record at `index` verified, with no `t=y` key.
    fn verified(index: usize) -> SignatureOutcome {
        SignatureOutcome::Verified {
            index,
            testing: false,
        }
    }

    /// A key record with a 1024-bit RSA key.
    fn short_record() -> String {
        let mut modulus = vec![0xff_u8; 128];
        modulus[0] = 0xc0;
        let mut encoded = Vec::new();
        base64::encode(&key(&modulus, &[1, 0, 1]), &mut encoded);
        format!("v=DKIM1; p={}", String::from_utf8(encoded).unwrap())
    }

    /// TRC-012, RFC 6376 §6.1.3: the record of the key that verified the signature has the
    /// outcome `verified` and its form, and `dkim.verification` at child 8 names it in `key`
    /// (the verification part of STEP-100).
    #[test]
    fn step_100_a_key_verifies_the_signature() {
        let verification = checked(&[Verdict::Verified], verified(0));
        let events = steps(Level::Full, (ED25519, &[ED25519_RECORD]), &verification);
        let record = r#""code":"dkim.key_record","outcome":"verified""#;
        holds(&events, &[3, 1, 5, 2], &[record, r#""form":"ed25519""#]);
        let verification = r#""code":"dkim.verification","outcome":"verified","params":{"key":[3,1,5,2]},"cite":["RFC 6376 §6.1.3"]"#;
        holds(&events, &[3, 1, 8], &[verification]);
        for left in [[3_u64, 1, 8, 1], [3, 1, 8, 4]] {
            assert!(at(&events, &left).is_none(), "{left:?}: {events:?}");
        }
        // The step comes from the outcome, even for a record the lookup dropped.
        let dropped = checked(&[Verdict::Verified], verified(0));
        let events = steps(Level::Full, (ED25519, &["v=DKIM2; p=YWJj"]), &dropped);
        holds(&events, &[3, 1, 8], &[r#""params":{"key":[3,1,5,2]}"#]);
    }

    /// REC-052, ADR 0025: the records of keys that passed their key checks take their places
    /// in ascending order of their octets, whatever the order of the answer, each with its own
    /// outcome (the verification part of STEP-109 and KEY-030).
    #[test]
    fn step_109_key_030_records_in_the_order_of_their_octets() {
        let (older, newer) = (rsa_record(0xc0), rsa_record(0xd0));
        let failed = Verdict::Failed(Unverified::Signature);
        let verification = checked(&[failed, Verdict::Verified], verified(1));
        let first = steps(Level::Full, (RSA, &[&older, &newer]), &verification);
        let second = steps(Level::Full, (RSA, &[&newer, &older]), &verification);
        let reason = r#""form":"rsa_public_key","bits":2048,"reason":"signature""#;
        holds(&first, &[3, 1, 5, 2], &[r#""outcome":"failed""#, reason]);
        holds(&first, &[3, 1, 5, 3], &[r#""outcome":"verified""#]);
        holds(&first, &[3, 1, 8], &[r#""params":{"key":[3,1,5,3]}"#]);
        assert_eq!(first, second);
    }

    /// REC-052, DKV-009: when both keys verify the signature, both records are `verified`, and
    /// the one with `t=y` carries the flag (the trace part of KEY-033).
    #[test]
    fn key_033_both_records_verify_with_their_flags() {
        let plain = rsa_record(0xc0);
        let testing = plain.replace("v=DKIM1; ", "v=DKIM1; t=y; ");
        let outcome = SignatureOutcome::Verified {
            index: 0,
            testing: true,
        };
        let verification = checked(&[Verdict::Verified, Verdict::Verified], outcome);
        let events = steps(Level::Full, (RSA, &[&testing, &plain]), &verification);
        let plain_step = r#""outcome":"verified","params":{"record""#;
        holds(&events, &[3, 1, 5, 2], &[plain_step]);
        assert!(!at(&events, &[3, 1, 5, 2]).unwrap().contains("flags"));
        let flagged = [r#""outcome":"verified""#, r#""flags":["y"]"#];
        holds(&events, &[3, 1, 5, 3], &flagged);
        holds(&events, &[3, 1, 8], &[r#""params":{"key":[3,1,5,2]}"#]);
    }

    /// DKV-012, RFC 6376 §6.1.3: when the body hash matched and the signature failed,
    /// `dkim.verification` is `failed` and names the record whose reason the signature takes,
    /// and `dkim.header_changed` at its child 1 records what that shows (the facts of
    /// STEP-035).
    #[test]
    fn step_035_a_signature_that_fails_over_a_body_that_matched() {
        let failed = checked(&[Verdict::Failed(Unverified::Signature)], SIGNATURE_FAILED);
        let events = steps(Level::Full, (RSA, &[&rsa_record(0xc0)]), &failed);
        let record = [r#""outcome":"failed""#, r#""reason":"signature""#];
        holds(&events, &[3, 1, 5, 2], &record);
        let verification = r#""outcome":"failed","params":{"key":[3,1,5,2]}"#;
        holds(&events, &[3, 1, 8], &[verification]);
        let changed = r#""code":"dkim.header_changed","cite":["RFC 6376 §6.1.3"]"#;
        holds(&events, &[3, 1, 8, 1], &[changed]);
    }

    /// DKV-012, RFC 6377 §3.3: a `relaxed` signature over `subject` that failed over a body
    /// that matched gets the hint that a mailing list may have changed Subject, and none about
    /// `simple` (the hint of STEP-035).
    #[test]
    fn step_035_a_list_may_have_changed_the_subject() {
        let tags = RSA.replace("h=from", "c=relaxed/relaxed; h=from:subject");
        let failed = checked(&[Verdict::Failed(Unverified::Signature)], SIGNATURE_FAILED);
        let events = steps(Level::Full, (&tags, &[&rsa_record(0xc0)]), &failed);
        let hint = r#""kind":"hint","code":"dkim.hint.list_header_change","params":{"fields":["subject"]},"cite":["RFC 6377 §3.3","RFC 7960 §3.2.3"]"#;
        holds(&events, &[3, 1, 8, 2], &[hint]);
        assert!(at(&events, &[3, 1, 8, 3]).is_none(), "{events:?}");
    }

    /// DKV-014, RFC 6376 §3.4: a `simple` signature over `subject` that failed over a body that
    /// matched gets both hints (the trace part of STEP-072).
    #[test]
    fn step_072_a_simple_signature_gets_both_hints() {
        let tags = RSA.replace("h=from", "c=simple/simple; h=from:subject");
        let failed = checked(&[Verdict::Failed(Unverified::Signature)], SIGNATURE_FAILED);
        let events = steps(Level::Full, (&tags, &[&rsa_record(0xc0)]), &failed);
        let hint = r#""kind":"hint","code":"dkim.hint.simple_header_change","cite":["RFC 6376 §3.4","RFC 7960 §2.3","RFC 7960 §3.1.2.2"]"#;
        holds(&events, &[3, 1, 8, 3], &[hint]);
        holds(
            &events,
            &[3, 1, 8, 2],
            &[r#""params":{"fields":["subject"]}"#],
        );
    }

    /// DKV-012, DKV-014, RFC 6376 §3.5: `fields` lists each keyword once and in its order,
    /// whatever the case and order of the names in `h=`; the two hints fire apart, and the
    /// summary keeps neither (STEP-114).
    #[test]
    fn step_114_the_list_fields_in_their_order() {
        let failed = checked(&[Verdict::Failed(Unverified::Signature)], SIGNATURE_FAILED);
        let record = rsa_record(0xc0);
        let names = "c=relaxed/simple; h=Sender:from:subject:SUBJECT:reply-to";
        let named = RSA.replace("h=from", names);
        let events = steps(Level::Full, (&named, &[&record]), &failed);
        let fields = r#""params":{"fields":["subject","reply-to","sender"]}"#;
        holds(&events, &[3, 1, 8, 2], &[fields]);
        assert!(at(&events, &[3, 1, 8, 3]).is_none(), "{events:?}");
        let unnamed = RSA.replace("h=from", "c=simple/relaxed; h=from:to");
        let events = steps(Level::Full, (&unnamed, &[&record]), &failed);
        assert!(at(&events, &[3, 1, 8, 3]).is_some(), "{events:?}");
        assert!(at(&events, &[3, 1, 8, 2]).is_none(), "{events:?}");
        for tags in [&named, &unnamed] {
            let events = steps(Level::Summary, (tags, &[&record]), &failed);
            for hint in [[3_u64, 1, 8, 2], [3, 1, 8, 3]] {
                assert!(at(&events, &hint).is_none(), "{hint:?}: {events:?}");
            }
        }
    }

    /// TRC-003, DKV-014: a signature that passed gets no hint, even with `simple` and `subject`
    /// in `h=` (the trace part of STEP-071).
    #[test]
    fn step_071_a_pass_gets_no_hint() {
        let tags = RSA.replace("h=from", "h=from:subject");
        let verification = checked(&[Verdict::Verified], verified(0));
        let events = steps(Level::Full, (&tags, &[&rsa_record(0xc0)]), &verification);
        for (position, event) in &events {
            assert!(!event.contains(r#""kind":"hint""#), "{position:?}: {event}");
        }
    }

    /// RFC 6376 §6.1.3 step 3, DKV-001: with a body hash that didn't match, each record that
    /// passed its key checks fails for the body hash, and no `dkim.verification` follows (the
    /// trace part of VER-018).
    #[test]
    fn ver_018_no_verification_after_a_body_hash_mismatch() {
        let failed = Verdict::Failed(Unverified::BodyHash);
        let outcome = SignatureOutcome::Failed {
            index: 0,
            why: Unverified::BodyHash,
        };
        let verification = checked(&[failed, failed], outcome);
        let texts = [rsa_record(0xc0), rsa_record(0xd0)];
        let events = steps(Level::Full, (RSA, &[&texts[0], &texts[1]]), &verification);
        for position in [[3_u64, 1, 5, 2], [3, 1, 5, 3]] {
            let record = [r#""outcome":"failed""#, r#""reason":"body_hash""#];
            holds(&events, &position, &record);
        }
        assert!(at(&events, &[3, 1, 8]).is_none(), "{events:?}");
    }

    /// DKV-010, RFC 8301 §3.2: a signature that passed with a 1024-bit RSA key gets the caution
    /// at child 4 of `dkim.verification`. A 2048-bit key, or a signature that failed, gets none
    /// (the trace part of KEY-044 and STEP-032).
    #[test]
    fn key_044_a_pass_with_a_1024_bit_key_gets_a_caution() {
        let verification = checked(&[Verdict::Verified], verified(0));
        let events = steps(Level::Full, (RSA, &[&short_record()]), &verification);
        let caution = r#""kind":"caution","code":"dkim.caution.short_key","params":{"bits":1024},"cite":["RFC 8301 §3.2"]"#;
        holds(&events, &[3, 1, 8, 4], &[caution]);
        let events = steps(Level::Full, (RSA, &[&rsa_record(0xc0)]), &verification);
        assert!(at(&events, &[3, 1, 8, 4]).is_none(), "{events:?}");
        let failed = checked(&[Verdict::Failed(Unverified::Signature)], SIGNATURE_FAILED);
        let events = steps(Level::Full, (RSA, &[&short_record()]), &failed);
        assert!(at(&events, &[3, 1, 8, 4]).is_none(), "{events:?}");
    }

    /// TRC-004: the summary keeps `dkim.verification`, and `dkim.header_changed` when the
    /// signature failed, and no record of a key that passed its key checks (STEP-111).
    #[test]
    fn step_111_the_summary_keeps_the_verification() {
        let record = rsa_record(0xc0);
        let verification = checked(&[Verdict::Verified], verified(0));
        let events = steps(Level::Summary, (RSA, &[&record]), &verification);
        assert!(at(&events, &[3, 1, 8]).is_some(), "{events:?}");
        assert!(at(&events, &[3, 1, 5, 2]).is_none(), "{events:?}");
        let failed = checked(&[Verdict::Failed(Unverified::Signature)], SIGNATURE_FAILED);
        let events = steps(Level::Summary, (RSA, &[&record]), &failed);
        for kept in [&[3_u64, 1, 8][..], &[3, 1, 8, 1]] {
            assert!(at(&events, kept).is_some(), "{kept:?}: {events:?}");
        }
        assert!(at(&events, &[3, 1, 5, 2]).is_none(), "{events:?}");
    }
}
