//! The result of one DKIM-Signature field (DKV-004, GEN-004): the tags that every result
//! shows, whatever its outcome, so a reader can tell the signatures apart (RFC 8601 §2.7.1),
//! the results of signatures that fail before their key question, and the step
//! `dkim.signature`, which records a result at child k of `dkim.verify`.

use super::codes::{DkimCode, FROM_SENDER, sender};
use super::key_lookup::{Checked, KeyLookup, LookupFailure, Unavailable};
use super::key_steps::Unverified;
use super::lookup_steps::key_record_child;
use super::steps::{keyword, step};
use super::values::{decode_domain, decode_identity};
use super::verify::{SignatureOutcome, Verdict, Verification};
use crate::dns::codes::dns;
use crate::tags::{Grammar, TagList};
use crate::trace::recorder::Recorder;
use crate::{
    Data, DkimFieldCheck, DkimKeyCheck, DkimKeyRecord, DkimOutcome, DkimReason, DkimResult, Domain,
    Limit, Position, Value,
};

/// The cites of `dkim.signature`.
const SIGNATURE_CITES: &[&str] = &["RFC 6376 §6.1"];

/// `dkim.tags`, child 1 of `dkim.signature` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
pub(super) const TAGS: u64 = 1;

/// `dkim.fields`, child 2 of `dkim.signature` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
pub(super) const FIELDS: u64 = 2;

/// `dkim.expiration`, child 3 of `dkim.signature` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
pub(super) const EXPIRATION: u64 = 3;

/// `dkim.timestamp`, child 4 of `dkim.signature` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
pub(super) const TIMESTAMP: u64 = 4;

/// `dkim.key`, child 5 of `dkim.signature` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
pub(super) const KEY: u64 = 5;

/// `dkim.header_hash`, child 6 of `dkim.signature`; signing puts it at child 3 of
/// `dkim.sign.signature` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
pub(super) const HEADER_HASH: u64 = 6;

/// `dkim.body_hash`, child 7 of `dkim.signature` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
pub(super) const BODY_HASH: u64 = 7;

/// `dkim.verification`, child 8 of `dkim.signature` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
pub(super) const VERIFICATION: u64 = 8;

/// The tags of a DKIM-Signature field that its result shows, whatever its outcome (RFC 8601
/// §2.7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Properties {
    /// `d=`, when its value keeps its rule.
    pub(crate) domain: Option<Domain>,
    /// `i=` after dkim-quoted-printable decoding, when its value keeps its rule.
    pub(crate) identity: Option<Data>,
    /// `s=` as written.
    pub(crate) selector: Option<Data>,
    /// `a=` as written.
    pub(crate) algorithm: Option<Data>,
}

/// The tags of a field that assaytrum didn't read: one whose tag list doesn't parse, or one
/// after the limit `dkim_signature_count`.
pub(crate) const UNREAD: Properties = Properties {
    domain: None,
    identity: None,
    selector: None,
    algorithm: None,
};

/// The tags that the result of `field`, whose tag list is `list`, shows under `grammar`. Each
/// value is read on its own, so one that breaks its rule hides no other, and tag names compare
/// as written (RFC 6376 §3.2). `TagList::parse` refuses a tag that appears twice, so each tag
/// has one value.
pub(crate) fn properties(field: &[u8], list: &TagList, grammar: Grammar) -> Properties {
    let mut shown = UNREAD;
    for tag in list.tags() {
        let (Some(name), Some(value)) = (field.get(tag.name.clone()), field.get(tag.value.clone()))
        else {
            continue;
        };
        match name {
            b"a" => shown.algorithm = Some(sender(value)),
            b"d" => shown.domain = domain(value, grammar),
            b"i" => shown.identity = identity(value, grammar),
            b"s" => shown.selector = Some(sender(value)),
            _ => {}
        }
    }
    shown
}

/// The domain of `value`, the value of `d=`, when it keeps its rule, with no lookup form when
/// its labels have none (ADS-002 to ADS-004).
fn domain(value: &[u8], grammar: Grammar) -> Option<Domain> {
    let name = decode_domain(value, grammar)?;
    let written = value.get(name.written.clone())?;
    let labels = core::str::from_utf8(&name.value).ok()?;
    match Domain::new(written, labels, FROM_SENDER) {
        Ok(domain) => Some(domain),
        Err((domain, _)) => Some(domain),
    }
}

/// `value`, the value of `i=`, after dkim-quoted-printable decoding, when it keeps its rule.
fn identity(value: &[u8], grammar: Grammar) -> Option<Data> {
    let decoded = decode_identity(value, grammar)?;
    Some(sender(&decoded))
}

/// The result of the signature at `signature`, with the tags `shown`, that failed `check`
/// before its key question. The step is `dkim.tags` for a syntax error, `dkim.expiration` or
/// `dkim.timestamp` for a time check, and `dkim.fields` for the others (RFC 6376 §6.1.1,
/// TIM-002).
pub(crate) fn field_failed(
    shown: Properties,
    signature: &[u64],
    check: DkimFieldCheck,
) -> DkimResult {
    let child = match check {
        DkimFieldCheck::Syntax => TAGS,
        DkimFieldCheck::MissingTag
        | DkimFieldCheck::Version
        | DkimFieldCheck::Algorithm
        | DkimFieldCheck::Canonicalization
        | DkimFieldCheck::DomainMismatch
        | DkimFieldCheck::FromNotSigned
        | DkimFieldCheck::TimeOrder
        | DkimFieldCheck::Name => FIELDS,
        DkimFieldCheck::Expired => EXPIRATION,
        DkimFieldCheck::FutureTimestamp => TIMESTAMP,
    };
    let step = child_of(signature, child);
    let reason = DkimReason::Field { check, step };
    result_without_key(shown, signature, (DkimOutcome::Permfail, reason))
}

/// The result of the signature at `signature`, which comes after the first
/// `dkim_signature_count` and which assaytrum doesn't read (DKV-004, SAF-002).
pub(crate) fn over_limit(signature: &[u64]) -> DkimResult {
    let reason = DkimReason::Limit(Limit::DkimSignatureCount);
    result_without_key(UNREAD, signature, (DkimOutcome::Permfail, reason))
}

/// The result of the signature at `signature`, with the tags `shown`, when its key lookup
/// `found` gave no key (RFC 6376 §6.1.2): TEMPFAIL when the key question failed, and PERMFAIL
/// for more records than `key_record_count`, for no record left, or with the reason of the
/// first record tried, at its `dkim.key_record` (ADR 0056). `None` when the lookup found a key,
/// so the signature goes on to its check.
pub(crate) fn key_failed(
    shown: &Properties,
    signature: &[u64],
    found: &KeyLookup,
) -> Option<DkimResult> {
    let failure = found.failure()?;
    let key = [signature, &[KEY]].concat();
    let (outcome, reason) = match failure {
        LookupFailure::Unavailable(Unavailable::Failed(description)) => {
            let reason = DkimReason::KeyTemporaryFailure {
                description: description.clone(),
                limit: None,
            };
            (DkimOutcome::Tempfail, reason)
        }
        LookupFailure::Unavailable(Unavailable::Limited(limit)) => {
            let reason = DkimReason::KeyTemporaryFailure {
                description: None,
                limit: Some(*limit),
            };
            (DkimOutcome::Tempfail, reason)
        }
        LookupFailure::TooMany => {
            let reason = DkimReason::Limit(Limit::KeyRecordCount);
            (DkimOutcome::Permfail, reason)
        }
        LookupFailure::Refused => {
            let reason = DkimReason::Limit(Limit::DnsQuestionCount);
            (DkimOutcome::Permfail, reason)
        }
        LookupFailure::NoKey => {
            let check = DkimKeyCheck::NoKey;
            let step = Position { path: key };
            (DkimOutcome::Permfail, DkimReason::Key { check, step })
        }
        LookupFailure::Record { index, check } => {
            let step = record_step(&key, index);
            (DkimOutcome::Permfail, DkimReason::Key { check, step })
        }
    };
    let mut result = result_without_key(shown.clone(), signature, (outcome, reason));
    result.key_records = key_records(signature, found, &[]);
    result.testing = lists_testing(&result.key_records);
    Some(result)
}

/// The result of the signature at `signature`, with the tags `shown`, whose key lookup `found`
/// found a key and whose verification `checked` gave the outcome. `unsigned_body` counts the
/// canonical octets after the `l=` cut, when the signature has `l=` (DKV-006). A signature that
/// failed names the step of the whole signature, which summary traces keep: `dkim.body_hash` or
/// `dkim.verification` (RFC 6376 §6.1.3, REC-052).
pub(crate) fn signature_checked(
    shown: Properties,
    signature: &[u64],
    (found, checked): (&KeyLookup, &Verification),
    unsigned_body: Option<u64>,
) -> DkimResult {
    let key_records = key_records(signature, found, &checked.verdicts);
    let (outcome, reason, testing) = match checked.outcome {
        SignatureOutcome::Verified { testing, .. } => {
            (DkimOutcome::Success, DkimReason::Verified, testing)
        }
        SignatureOutcome::Failed { why, .. } => {
            let reason = unverified(signature, why);
            (DkimOutcome::Permfail, reason, lists_testing(&key_records))
        }
    };
    let mut result = result_without_key(shown, signature, (outcome, reason));
    result.testing = testing;
    result.key_records = key_records;
    result.unsigned_body = unsigned_body;
    result
}

/// Whether a record of `tried` has `t=y`, which marks a signature that no record verified as
/// testing (DKV-009, REC-052).
fn lists_testing(tried: &[DkimKeyRecord]) -> bool {
    let mut testing = false;
    for record in tried {
        testing = testing || record.testing;
    }
    testing
}

/// The reason of the signature at `signature` that `why` failed: the body hash at
/// `dkim.body_hash`, or the signature at `dkim.verification`.
fn unverified(signature: &[u64], why: Unverified) -> DkimReason {
    match why {
        Unverified::BodyHash => DkimReason::BodyHash {
            step: child_of(signature, BODY_HASH),
        },
        Unverified::Signature => DkimReason::Signature {
            step: child_of(signature, VERIFICATION),
        },
    }
}

/// The key records that the signature at `signature` tried, from its key lookup `found`: each
/// record but those assaytrum dropped, at its `dkim.key_record`, with its own reason (REC-052).
/// `verdicts` gives the verdict of each record that passed its key checks. `verify_signature`
/// gives one to each such record of the same lookup, so none is left out; a record with no
/// verdict wasn't tried, and the result doesn't list it.
fn key_records(
    signature: &[u64],
    found: &KeyLookup,
    verdicts: &[(usize, Verdict)],
) -> Vec<DkimKeyRecord> {
    let KeyLookup::Records(records) = found else {
        return Vec::new();
    };
    let key = [signature, &[KEY]].concat();
    let mut tried = Vec::new();
    for (index, answered) in records.iter().enumerate() {
        let position = record_step(&key, index);
        let (testing, reason) = match &answered.checked {
            Checked::Dropped(_) => continue,
            Checked::Malformed(_) => {
                let check = DkimKeyCheck::Syntax;
                let step = position.clone();
                (false, DkimReason::Key { check, step })
            }
            Checked::Failed(record, failure) => {
                let check = failure.check();
                let step = position.clone();
                (record.testing, DkimReason::Key { check, step })
            }
            Checked::Passed(record, _) => {
                match verdict_reason(signature, &position, verdicts, index) {
                    Some(reason) => (record.testing, reason),
                    None => continue,
                }
            }
        };
        tried.push(DkimKeyRecord {
            record: dns(&answered.text),
            testing,
            reason,
            position,
        });
    }
    tried
}

/// The reason of the record at `index`, at `position`, which passed its key checks, from its
/// verdict in `verdicts`: a signature failure names the record's own step, and a body hash
/// mismatch names `dkim.body_hash`. `None` when no verdict names the record.
fn verdict_reason(
    signature: &[u64],
    position: &Position,
    verdicts: &[(usize, Verdict)],
    index: usize,
) -> Option<DkimReason> {
    for (tried, verdict) in verdicts {
        if *tried != index {
            continue;
        }
        let reason = match verdict {
            Verdict::Verified => DkimReason::Verified,
            Verdict::Failed(Unverified::BodyHash) => unverified(signature, Unverified::BodyHash),
            Verdict::Failed(Unverified::Signature) => DkimReason::Signature {
                step: position.clone(),
            },
        };
        return Some(reason);
    }
    None
}

/// The position of the `dkim.key_record` of the record at `index` under `key`, the position
/// of `dkim.key` (REC-052).
fn record_step(key: &[u64], index: usize) -> Position {
    child_of(key, key_record_child(index))
}

/// The position of child `child` of the step at `parent`.
fn child_of(parent: &[u64], child: u64) -> Position {
    let path = [parent, &[child]].concat();
    Position { path }
}

/// The result for `outcome` and `reason` of the signature at `signature`, with the tags
/// `shown`, before any key record is listed: not testing, and with no unsigned octets.
fn result_without_key(
    shown: Properties,
    signature: &[u64],
    (outcome, reason): (DkimOutcome, DkimReason),
) -> DkimResult {
    DkimResult {
        domain: shown.domain,
        identity: shown.identity,
        selector: shown.selector,
        algorithm: shown.algorithm,
        outcome,
        reason,
        testing: false,
        key_records: Vec::new(),
        unsigned_body: None,
        position: Position {
            path: signature.to_vec(),
        },
    }
}

/// Records `dkim.signature` for `result` at its position. The step decides its parent, so the
/// summary keeps the result of each signature (TRC-004).
pub(crate) fn record_signature(recorder: &mut Recorder, result: &DkimResult) {
    if !recorder.records() {
        return;
    }
    let mut params = Vec::new();
    if let Some(domain) = &result.domain {
        params.push(("domain", Value::Data(domain.written.clone())));
    }
    if let Some(selector) = &result.selector {
        params.push(("selector", Value::Data(selector.clone())));
    }
    if let Some(algorithm) = &result.algorithm {
        params.push(("algorithm", Value::Data(algorithm.clone())));
    }
    let limit = Limit::DkimSignatureCount;
    if result.reason == DkimReason::Limit(limit) {
        params.push(("limit", keyword(limit.name())));
    }
    let outcome = match result.outcome {
        DkimOutcome::Success => "success",
        DkimOutcome::Permfail => "permfail",
        DkimOutcome::Tempfail => "tempfail",
    };
    let path = &result.position.path;
    let code = &DkimCode::Signature;
    recorder.record(&step(
        path,
        code,
        Some(outcome),
        &params,
        SIGNATURE_CITES,
        true,
    ));
}

#[cfg(test)]
mod tests {
    use super::{
        Properties, UNREAD, field_failed, key_failed, over_limit, properties, record_signature,
        signature_checked,
    };
    use crate::dkim::codes::DkimCode;
    use crate::dkim::field::check_field;
    use crate::dkim::key_lookup::{KeyLookup, look_up_key};
    use crate::dkim::key_steps::Unverified;
    use crate::dkim::lookup_steps::tests::{Events, at, holds, records, rsa_record};
    use crate::dkim::steps::step;
    use crate::dkim::values::decode_values;
    use crate::dkim::verify::{
        BodyHash, SignatureOutcome, Verdict, Verification, verify_signature,
    };
    use crate::dns::codes::Lookup;
    use crate::tags::{Grammar, TagList};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{
        Answer, DkimFieldCheck, DkimKeyCheck, DkimOutcome, DkimReason, DkimResult, Level, Limit,
        Limits, Position,
    };

    /// A field whose `a=` breaks its rule, and whose other values keep theirs.
    const BROKEN_A: &str =
        "v=1; a=rsa sha256; d=void.test; s=sel; i=user@void.test; h=from; bh=YWJj; b=YWJj";

    /// The result of the field `text` that failed `check`, at `[3,1]`.
    fn failed(text: &str, check: DkimFieldCheck) -> DkimResult {
        let list = TagList::parse(text.as_bytes(), Grammar::Dkim).unwrap();
        let shown = properties(text.as_bytes(), &list, Grammar::Dkim);
        field_failed(shown, &[3, 1], check)
    }

    /// The position `path`.
    fn at_path(path: &[u64]) -> Position {
        Position {
            path: path.to_vec(),
        }
    }

    /// RFC 8601 §2.7.1, RFC 6376 §6.1.1: a value that breaks its rule fails the signature at
    /// `dkim.tags` and hides no other tag; a `d=` that breaks its rule gives no domain, one whose
    /// labels don't fit gives a domain with no lookup form, and an unread field gives none of
    /// the four (VER-019).
    #[test]
    fn ver_019_the_tags_a_result_shows() {
        let result = failed(BROKEN_A, DkimFieldCheck::Syntax);
        assert_eq!(result.outcome, DkimOutcome::Permfail);
        let step = at_path(&[3, 1, 1]);
        let reason = DkimReason::Field {
            check: DkimFieldCheck::Syntax,
            step,
        };
        assert_eq!(result.reason, reason);
        let domain = result.domain.unwrap();
        assert_eq!(domain.written.bytes, b"void.test");
        assert_eq!(domain.lookup.as_deref(), Some("void.test"));
        assert_eq!(result.identity.unwrap().bytes, b"user@void.test");
        assert_eq!(result.selector.unwrap().bytes, b"sel");
        assert_eq!(result.algorithm.unwrap().bytes, b"rsa sha256");
        let text = BROKEN_A
            .replace("rsa sha256", "rsa-sha256")
            .replace("void.test; s=", "foo_bar.test; s=");
        let result = failed(&text, DkimFieldCheck::Syntax);
        assert_eq!(result.domain, None);
        assert_eq!(result.selector.unwrap().bytes, b"sel");
        assert_eq!(result.algorithm.unwrap().bytes, b"rsa-sha256");
        assert_eq!(result.identity.unwrap().bytes, b"user@void.test");
        let label = "a".repeat(64);
        let long = BROKEN_A.replace("d=void.test", &format!("d={label}.void.test"));
        let domain = failed(&long, DkimFieldCheck::Syntax).domain.unwrap();
        assert_eq!(
            domain.written.bytes,
            format!("{label}.void.test").as_bytes()
        );
        assert_eq!(domain.lookup, None);
        let twice = "v=1; d=void.test; d=void.test; s=sel; a=rsa-sha256";
        assert!(TagList::parse(twice.as_bytes(), Grammar::Dkim).is_err());
        let unread = field_failed(UNREAD, &[3, 1], DkimFieldCheck::Syntax);
        let shown = (unread.domain, unread.identity, unread.selector);
        assert_eq!(shown, (None, None, None));
        assert_eq!(unread.algorithm, None);
    }

    /// GEN-004, TIM-002: each field check names the step that ran it, and a signature that
    /// failed before its key lists no key record (VER-020).
    #[test]
    fn ver_020_the_step_of_each_field_check() {
        let text = BROKEN_A.replace("rsa sha256", "rsa-sha256");
        let checks = [
            (DkimFieldCheck::Version, 2),
            (DkimFieldCheck::Expired, 3),
            (DkimFieldCheck::FutureTimestamp, 4),
        ];
        for (check, child) in checks {
            let result = failed(&text, check);
            let step = at_path(&[3, 1, child]);
            assert_eq!(result.reason, DkimReason::Field { check, step });
            assert_eq!(result.outcome, DkimOutcome::Permfail);
            assert_eq!(result.position, at_path(&[3, 1]));
            assert!(result.key_records.is_empty());
            assert!(!result.testing);
            assert_eq!(result.unsigned_body, None);
        }
    }

    /// The events of recording `results` at `level`, under a stand-in for `dkim.verify` with no
    /// parameters.
    fn recorded(level: Level, results: &[DkimResult]) -> Events {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        recorder.record(&step(&[3], &DkimCode::Verify, None, &[], &[], true));
        for result in results {
            record_signature(&mut recorder, result);
        }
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

    /// DKV-004, SAF-002, TRC-004: `dkim.signature` shows the tags of the field, or the limit
    /// for the field after `dkim_signature_count`, and the summary keeps each (STEP-115, and
    /// the trace part of STEP-106).
    #[test]
    fn step_115_the_signature_step() {
        let text = BROKEN_A.replace("rsa sha256", "rsa-sha256");
        let results = [failed(&text, DkimFieldCheck::Version), over_limit(&[3, 2])];
        let events = recorded(Level::Full, &results);
        let first = r#""code":"dkim.signature","outcome":"permfail","params":{"domain":{"text":"void.test","from":["sender"]},"selector":{"text":"sel","from":["sender"]},"algorithm":{"text":"rsa-sha256","from":["sender"]}},"cite":["RFC 6376 §6.1"]"#;
        holds(&events, &[3, 1], &[first]);
        let second = r#""code":"dkim.signature","outcome":"permfail","params":{"limit":"dkim_signature_count"},"cite":["RFC 6376 §6.1"]"#;
        holds(&events, &[3, 2], &[second]);
        assert_eq!(
            results[1].reason,
            DkimReason::Limit(Limit::DkimSignatureCount)
        );
        let summary = recorded(Level::Summary, &results);
        for kept in [[3_u64, 1], [3, 2]] {
            assert!(at(&summary, &kept).is_some(), "{kept:?}: {summary:?}");
        }
    }

    /// The tags of an `rsa-sha256` signature that passes every field check.
    const RSA: &str = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The tags that the result of the signature `RSA` shows.
    fn shown() -> Properties {
        let list = TagList::parse(RSA.as_bytes(), Grammar::Dkim).unwrap();
        properties(RSA.as_bytes(), &list, Grammar::Dkim)
    }

    /// The key lookup of the signature `RSA` that `lookup` answers under `limits`.
    fn found(lookup: &Lookup<'_>, limits: &Limits) -> KeyLookup {
        let list = TagList::parse(RSA.as_bytes(), Grammar::Dkim).unwrap();
        let values = decode_values(RSA.as_bytes(), &list, Grammar::Dkim).unwrap();
        let field = check_field(RSA.as_bytes(), values).unwrap();
        look_up_key(lookup, &field, limits)
    }

    /// The result at `[3,1]` of the key lookup `found`, which found no key.
    fn no_key(found: &KeyLookup) -> DkimResult {
        key_failed(&shown(), &[3, 1], found).unwrap()
    }

    /// GEN-005, SAF-004, REC-050: a failed key question gives TEMPFAIL with the resolver's
    /// description or the limit, too many records the limit, no record "no key for signature"
    /// at `dkim.key`, and a record that fails its key check that check at its own step (VER-021,
    /// and the result parts of KEY-005 and KEY-032).
    #[test]
    fn ver_021_key_lookup_failures() {
        let limits = Limits::default();
        let failed = Answer::TemporaryFailure(Some(b"timeout".to_vec()));
        let result = no_key(&found(&Lookup::Answer(&failed), &limits));
        assert_eq!(result.outcome, DkimOutcome::Tempfail);
        let reason = DkimReason::KeyTemporaryFailure {
            description: Some(b"timeout".to_vec()),
            limit: None,
        };
        assert_eq!(result.reason, reason);
        assert!(result.key_records.is_empty());
        let limited = no_key(&found(&Lookup::Limited(Limit::AnswerSize), &limits));
        let reason = DkimReason::KeyTemporaryFailure {
            description: None,
            limit: Some(Limit::AnswerSize),
        };
        assert_eq!(
            (limited.outcome, limited.reason),
            (DkimOutcome::Tempfail, reason)
        );
        assert!(limited.key_records.is_empty());
        let low = Limits {
            key_record_count: 2,
            ..Limits::default()
        };
        let three = records(&["v=DKIM1; p=", "v=DKIM1; p=", "v=DKIM1; p="]);
        let result = no_key(&found(&Lookup::Answer(&three), &low));
        assert_eq!(result.outcome, DkimOutcome::Permfail);
        assert_eq!(result.reason, DkimReason::Limit(Limit::KeyRecordCount));
        assert!(result.key_records.is_empty());
        let result = no_key(&found(&Lookup::Answer(&Answer::NameNotFound), &limits));
        let step = at_path(&[3, 1, 5]);
        let reason = DkimReason::Key {
            check: DkimKeyCheck::NoKey,
            step,
        };
        assert_eq!(result.reason, reason);
        assert!(result.key_records.is_empty());
        let revoked = records(&["v=DKIM1; p="]);
        let result = no_key(&found(&Lookup::Answer(&revoked), &limits));
        let step = at_path(&[3, 1, 5, 2]);
        let reason = DkimReason::Key {
            check: DkimKeyCheck::Revoked,
            step,
        };
        assert_eq!(result.reason, reason);
        let record = &result.key_records[0];
        assert_eq!(record.reason, reason);
        assert_eq!(record.record.bytes, b"v=DKIM1; p=");
        assert!(record.record.from.dns && !record.record.from.sender);
        assert_eq!(
            (record.position.clone(), record.testing),
            (at_path(&[3, 1, 5, 2]), false)
        );
        assert_eq!(result.key_records.len(), 1);
    }

    /// A verification with `verdict` for the record at 1, whose reason `why` the signature
    /// takes.
    fn second_decides(verdict: Verdict, why: Unverified) -> Verification {
        Verification {
            verdicts: vec![(1, verdict)],
            outcome: SignatureOutcome::Failed { index: 1, why },
        }
    }

    /// REC-052, TRC-004: the signature takes the reason of the first record that passed its
    /// key checks, with the step that summary traces keep: `dkim.verification` for a signature
    /// that failed, `dkim.body_hash` for a body hash that didn't match. Each record keeps its
    /// own reason (VER-022, and the result parts of KEY-031, VER-018 and STEP-035).
    #[test]
    fn ver_022_the_steps_of_the_reasons() {
        let answer = records(&["v=DKIM1; p=", &rsa_record(0xc0)]);
        let lookup = found(&Lookup::Answer(&answer), &Limits::default());
        let failed = Verdict::Failed(Unverified::Signature);
        let checked = second_decides(failed, Unverified::Signature);
        let result = signature_checked(shown(), &[3, 1], (&lookup, &checked), None);
        assert_eq!(result.outcome, DkimOutcome::Permfail);
        let step = at_path(&[3, 1, 8]);
        assert_eq!(result.reason, DkimReason::Signature { step });
        let revoked = DkimReason::Key {
            check: DkimKeyCheck::Revoked,
            step: at_path(&[3, 1, 5, 2]),
        };
        let mut reasons = Vec::new();
        for record in &result.key_records {
            reasons.push(record.reason.clone());
        }
        let signature = DkimReason::Signature {
            step: at_path(&[3, 1, 5, 3]),
        };
        assert_eq!(reasons, [revoked.clone(), signature]);
        let failed = Verdict::Failed(Unverified::BodyHash);
        let checked = second_decides(failed, Unverified::BodyHash);
        let result = signature_checked(shown(), &[3, 1], (&lookup, &checked), None);
        let body_hash = DkimReason::BodyHash {
            step: at_path(&[3, 1, 7]),
        };
        assert_eq!(result.reason, body_hash);
        assert_eq!(result.key_records[0].reason, revoked);
        assert_eq!(result.key_records[1].reason, body_hash);
    }

    /// REC-052, DKV-009, DKV-006: when both records verify, the result lists both with their
    /// flags and counts as testing, and it carries the octets after the `l=` cut (the result
    /// part of KEY-033).
    #[test]
    fn key_033_both_records_verify() {
        let plain = rsa_record(0xc0);
        let testing = plain.replace("v=DKIM1; ", "v=DKIM1; t=y; ");
        let answer = records(&[&testing, &plain]);
        let lookup = found(&Lookup::Answer(&answer), &Limits::default());
        let checked = Verification {
            verdicts: vec![(0, Verdict::Verified), (1, Verdict::Verified)],
            outcome: SignatureOutcome::Verified {
                index: 0,
                testing: true,
            },
        };
        let result = signature_checked(shown(), &[3, 1], (&lookup, &checked), Some(5));
        assert_eq!(result.outcome, DkimOutcome::Success);
        assert_eq!(result.reason, DkimReason::Verified);
        assert!(result.testing);
        assert_eq!(result.unsigned_body, Some(5));
        let mut flags = Vec::new();
        for record in &result.key_records {
            flags.push((record.testing, record.reason.clone()));
        }
        let verified = DkimReason::Verified;
        assert_eq!(flags, [(false, verified.clone()), (true, verified)]);
    }

    /// DKV-009, REC-052, RFC 6376 §3.6.1: a signature that no record verifies counts as testing
    /// when a record that was tried has `t=y`, whether that record failed the signature check or
    /// a key check, and whichever record gives the reason (POL-021, KEY-039).
    #[test]
    fn pol_021_key_039_a_failed_signature_counts_as_testing() {
        let plain = rsa_record(0xc0);
        let testing = plain.replace("v=DKIM1; ", "v=DKIM1; t=y; ");
        // `k` sorts before `p`, and `t` after it.
        let first = plain.replace("v=DKIM1; ", "v=DKIM1; k=rsa; t=y; ");
        let limits = Limits::default();
        for (texts, expected) in [
            ([&testing, "v=DKIM1; p="], true),
            ([&plain, &testing], true),
            ([&first, &plain], true),
            ([&plain, "v=DKIM1; t=y; p="], true),
            ([&plain, "v=DKIM1; p="], false),
        ] {
            let lookup = found(&Lookup::Answer(&records(&texts)), &limits);
            for body in [BodyHash::Matched, BodyHash::Mismatched] {
                let checked = verify_signature(&lookup, body, &[7; 32], b"AAAA").unwrap();
                let result = signature_checked(shown(), &[3, 1], (&lookup, &checked), None);
                assert_eq!(result.outcome, DkimOutcome::Permfail);
                assert_eq!(result.testing, expected, "{texts:?}");
            }
        }
        for (text, expected) in [("v=DKIM1; t=y; p=", true), ("v=DKIM1; p=", false)] {
            let result = no_key(&found(&Lookup::Answer(&records(&[text])), &limits));
            assert_eq!(result.testing, expected, "{text}");
        }
    }

    /// A verification in which the record at `index` verifies the signature, with no `t=y`.
    fn verified_by(index: usize) -> Verification {
        Verification {
            verdicts: vec![(index, Verdict::Verified)],
            outcome: SignatureOutcome::Verified {
                index,
                testing: false,
            },
        }
    }

    /// REC-050, REC-052: a record that assaytrum drops isn't tried, so the result doesn't list
    /// it, and the record left keeps its place among all the records: a dropped record that
    /// sorts first moves it to child 3 (the result parts of KEY-034 and KEY-008).
    #[test]
    fn key_034_a_dropped_record_isnt_listed() {
        let key = rsa_record(0xc0);
        let answer = records(&["v=DKIM2; p=YWJj", &key]);
        let lookup = found(&Lookup::Answer(&answer), &Limits::default());
        let checked = verified_by(0);
        let result = signature_checked(shown(), &[3, 1], (&lookup, &checked), None);
        assert_eq!(result.key_records.len(), 1);
        assert_eq!(result.key_records[0].position, at_path(&[3, 1, 5, 2]));
        assert!(!result.testing);
        assert_eq!(result.unsigned_body, None);
        // `k` sorts before `p`, so the record dropped for its service comes first.
        let other = key.replace("v=DKIM1; ", "v=DKIM1; k=rsa; s=other; ");
        let answer = records(&[&key, &other]);
        let lookup = found(&Lookup::Answer(&answer), &Limits::default());
        let checked = verified_by(1);
        let result = signature_checked(shown(), &[3, 1], (&lookup, &checked), None);
        assert_eq!(result.key_records.len(), 1);
        assert_eq!(result.key_records[0].position, at_path(&[3, 1, 5, 3]));
        assert_eq!(result.key_records[0].record.bytes, key.as_bytes());
    }
}
