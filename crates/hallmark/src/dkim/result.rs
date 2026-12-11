//! The result of one DKIM-Signature field (DKV-004, GEN-004): the tags that every result
//! shows, whatever its outcome, so a reader can tell the signatures apart (RFC 8601 §2.7.1),
//! the results of signatures that fail before their key question, and the step
//! `dkim.signature`, which records a result at child k of `dkim.verify`.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM evaluation comes later")
)]

use super::codes::{DkimCode, FROM_SENDER, sender};
use super::steps::{keyword, step};
use super::values::{decode_domain, decode_identity};
use crate::tags::{Grammar, TagList};
use crate::trace::recorder::Recorder;
use crate::{
    Data, DkimFieldCheck, DkimOutcome, DkimReason, DkimResult, Domain, Limit, Position, Value,
};

/// The cites of `dkim.signature`.
const SIGNATURE_CITES: &[&str] = &["RFC 6376 §6.1"];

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

/// The tags of a field that hallmark didn't read: one whose tag list doesn't parse, or one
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
        DkimFieldCheck::Syntax => 1,
        DkimFieldCheck::MissingTag
        | DkimFieldCheck::Version
        | DkimFieldCheck::Algorithm
        | DkimFieldCheck::Canonicalization
        | DkimFieldCheck::DomainMismatch
        | DkimFieldCheck::FromNotSigned
        | DkimFieldCheck::TimeOrder
        | DkimFieldCheck::Name => 2,
        DkimFieldCheck::Expired => 3,
        DkimFieldCheck::FutureTimestamp => 4,
    };
    let path = [signature, &[child]].concat();
    let step = Position { path };
    permfail(shown, signature, DkimReason::Field { check, step })
}

/// The result of the signature at `signature`, which comes after the first
/// `dkim_signature_count` and which hallmark doesn't read (DKV-004, SAF-002).
pub(crate) fn over_limit(signature: &[u64]) -> DkimResult {
    let reason = DkimReason::Limit(Limit::DkimSignatureCount);
    permfail(UNREAD, signature, reason)
}

/// The `Permfail` result for `reason` of the signature at `signature`, which tried no key
/// record.
fn permfail(shown: Properties, signature: &[u64], reason: DkimReason) -> DkimResult {
    DkimResult {
        domain: shown.domain,
        identity: shown.identity,
        selector: shown.selector,
        algorithm: shown.algorithm,
        outcome: DkimOutcome::Permfail,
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
    use super::{UNREAD, field_failed, over_limit, properties, record_signature};
    use crate::dkim::codes::DkimCode;
    use crate::dkim::lookup_steps::tests::{Events, at, holds};
    use crate::dkim::steps::step;
    use crate::tags::{Grammar, TagList};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{DkimFieldCheck, DkimOutcome, DkimReason, DkimResult, Level, Limit, Position};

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
}
