//! The DKIM evaluation of one message (DKV-001, DKV-004). It reads each DKIM-Signature field of
//! the header section, up to `dkim_signature_count`, runs its tag, field and time checks, and
//! gives the result of each signature that fails them. The others wait for their key, with one
//! question for each key name (DNS-007), and for the body. The steps go under the `dkim` slot.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the check drives the evaluation later")
)]

use super::codes::DkimCode;
use super::field::{Field, check_field};
use super::result::{Properties, UNREAD, field_failed, over_limit, properties, record_signature};
use super::steps::{Read, count, keyword, record_fields, record_tags, record_times, step};
use super::time::check_times;
use super::values::decode_values;
use crate::header::section::{HeaderLine, HeaderSection, LineKind};
use crate::tags::{Grammar, TagList};
use crate::trace::recorder::Recorder;
use crate::{DkimFieldCheck, DkimResult, DkimResults, HeaderLimit, Limits, VerificationTime};

/// The position of the `dkim` slot under the root.
const SLOT: u64 = 3;

/// The name of the field that holds a DKIM signature (RFC 6376 §3.5), which compares without
/// regard to case.
const FIELD_NAME: &[u8] = b"DKIM-Signature";

/// The cites of `dkim.verify`.
const VERIFY_CITES: &[&str] = &["RFC 6376 §6"];

/// The grammar of every DKIM-Signature field. A field that holds UTF-8 is itself an
/// internationalized header field (RFC 6532 §3), so its values may hold UTF-8 as RFC 8616 §5
/// allows; a field that holds none reads the same under either grammar.
const GRAMMAR: Grammar = Grammar::DkimUtf8;

/// A signature that passed its field and time checks, which waits for its key and the body.
#[cfg_attr(
    test,
    expect(dead_code, reason = "the key answers and the body read the rest later")
)]
struct Pending {
    /// Its position, `[3,k]`.
    position: Vec<u64>,
    /// Its line among the lines of the header section.
    line: usize,
    /// The field value, which the ranges of `field` index.
    text: Vec<u8>,
    /// The checked field.
    field: Field,
    /// The tags its result shows.
    shown: Properties,
    /// Its key question, by its place in the questions of the evaluation.
    question: usize,
}

/// Where one signature stands.
enum Signature {
    /// Decided before its key question.
    Done(Box<DkimResult>),
    /// Waits for its key and the body.
    Waiting(Box<Pending>),
}

/// The DKIM evaluation of one message.
pub(crate) struct Evaluation {
    /// Each DKIM-Signature field, in header order.
    signatures: Vec<Signature>,
    /// The distinct key names, in lookup form, in the order the signatures first need them.
    questions: Vec<String>,
    /// The header limit that stopped DKIM before any signature (SAF-002).
    stopped: Option<HeaderLimit>,
}

impl Evaluation {
    /// Starts the evaluation of `input`, the header section that `section` splits, with
    /// `header_limit`, the header limit that stopped the splitter, if one did (SAF-002), under
    /// `limits`, at `time`, with time checks on or off. It records `dkim.verify`, and the steps
    /// of each field up to its key question.
    pub(crate) fn start(
        (input, section): (&[u8], &HeaderSection),
        header_limit: Option<HeaderLimit>,
        (limits, time, time_checks): (&Limits, VerificationTime, bool),
        recorder: &mut Recorder,
    ) -> Evaluation {
        let mut evaluation = Evaluation {
            signatures: Vec::new(),
            questions: Vec::new(),
            stopped: header_limit,
        };
        if let Some(limit) = header_limit {
            let params = [("limit", keyword(limit.name()))];
            let verify = step(
                &[SLOT],
                &DkimCode::Verify,
                Some("permerror"),
                &params,
                VERIFY_CITES,
                true,
            );
            recorder.record(&verify);
            return evaluation;
        }
        let mut fields = 0;
        for (index, line) in section.lines.iter().enumerate() {
            let Some(value) = signature_value(input, line) else {
                continue;
            };
            fields += 1;
            let position = vec![SLOT, fields];
            let signature = if fields > u64::from(limits.dkim_signature_count) {
                let result = over_limit(&position);
                record_signature(recorder, &result);
                Signature::Done(Box::new(result))
            } else {
                evaluation.read((value, index), position, (time, time_checks), recorder)
            };
            evaluation.signatures.push(signature);
        }
        let params = [("signatures", count(evaluation.signatures.len()))];
        let verify = step(
            &[SLOT],
            &DkimCode::Verify,
            Some("checked"),
            &params,
            VERIFY_CITES,
            true,
        );
        recorder.record(&verify);
        evaluation
    }

    /// The key names that the signatures ask about, each once, in lookup form (DNS-007).
    pub(crate) fn questions(&self) -> &[String] {
        &self.questions
    }

    /// The results, once no signature waits.
    pub(crate) fn results(&self) -> Option<DkimResults> {
        let mut signatures = Vec::with_capacity(self.signatures.len());
        for signature in &self.signatures {
            match signature {
                Signature::Done(result) => signatures.push(DkimResult::clone(result)),
                Signature::Waiting(_) => return None,
            }
        }
        Some(DkimResults {
            signatures,
            stopped: self.stopped,
        })
    }

    /// Reads the field at `position`, on the line at `index`, whose value `text` starts at
    /// `base` in the raw field. It records the steps up to the key question, and gives where the
    /// signature stands. The time checks run at `time`, when `time_checks` is on (TIM-002,
    /// TIM-005).
    fn read(
        &mut self,
        ((text, base), index): ((&[u8], usize), usize),
        position: Vec<u64>,
        (time, time_checks): (VerificationTime, bool),
        recorder: &mut Recorder,
    ) -> Signature {
        let list = match TagList::parse(text, GRAMMAR) {
            Ok(list) => list,
            Err(error) => {
                record_tags(recorder, &position, (text, base), Read::List(&error));
                return failed(recorder, (UNREAD, &position), DkimFieldCheck::Syntax);
            }
        };
        let shown = properties(text, &list, GRAMMAR);
        let values = match decode_values(text, &list, GRAMMAR) {
            Ok(values) => values,
            Err(error) => {
                record_tags(
                    recorder,
                    &position,
                    (text, base),
                    Read::Tags(&list, Some(&error)),
                );
                return failed(recorder, (shown, &position), DkimFieldCheck::Syntax);
            }
        };
        record_tags(recorder, &position, (text, base), Read::Tags(&list, None));
        let field = match check_field(text, values) {
            Ok(field) => field,
            Err(failure) => {
                record_fields(recorder, &position, (text, base), Some(&failure));
                return failed(recorder, (shown, &position), failure.check());
            }
        };
        record_fields(recorder, &position, (text, base), None);
        let times = check_times(&field, time, time_checks);
        record_times(recorder, &position, text, &times);
        if let Some(check) = times.failure() {
            return failed(recorder, (shown, &position), check);
        }
        let question = self.question(&field.key_name);
        Signature::Waiting(Box::new(Pending {
            position,
            line: index,
            text: text.to_vec(),
            field,
            shown,
            question,
        }))
    }

    /// The place of the key question for `key_name`, which it adds the first time (DNS-007).
    fn question(&mut self, key_name: &str) -> usize {
        for (place, asked) in self.questions.iter().enumerate() {
            if asked == key_name {
                return place;
            }
        }
        self.questions.push(key_name.to_owned());
        self.questions.len() - 1
    }
}

/// The value of the field on `line` of `input`, and where it starts in the raw field, when the
/// line is a DKIM-Signature field.
fn signature_value<'a>(input: &'a [u8], line: &HeaderLine) -> Option<(&'a [u8], usize)> {
    let LineKind::Field { name, value } = &line.kind else {
        return None;
    };
    let name = input.get(name.clone())?;
    if !name.eq_ignore_ascii_case(FIELD_NAME) {
        return None;
    }
    let text = input.get(value.clone())?;
    Some((text, value.start.saturating_sub(line.raw.start)))
}

/// The result of the signature at `position`, with the tags `shown`, that failed `check` before
/// its key question, which it records.
fn failed(
    recorder: &mut Recorder,
    (shown, position): (Properties, &[u64]),
    check: DkimFieldCheck,
) -> Signature {
    let result = field_failed(shown, position, check);
    record_signature(recorder, &result);
    Signature::Done(Box::new(result))
}

#[cfg(test)]
mod tests {
    use super::{Evaluation, Signature};
    use crate::dkim::lookup_steps::tests::{Events, at, holds};
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{
        DkimFieldCheck, DkimOutcome, DkimReason, HeaderLimit, Level, Limits, Position,
        VerificationTime,
    };

    /// The tags of an `rsa-sha256` signature that passes every field check.
    const RSA: &str = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The verification time of the tests.
    const NOW: u64 = 1_700_000_000;

    /// A header section with one From field and a DKIM-Signature field for each of `tags`.
    fn header(tags: &[&str]) -> String {
        let mut text = String::from("From: a@void.test\r\n");
        for each in tags {
            text.push_str(&format!("DKIM-Signature: {each}\r\n"));
        }
        text.push_str("\r\n");
        text
    }

    /// Starts the evaluation of `text` at `level` under `limits`, with time checks on and the
    /// header limit `stopped`, and gives it with the events it recorded.
    fn start(
        text: &str,
        (level, limits): (Level, &Limits),
        stopped: Option<HeaderLimit>,
    ) -> (Evaluation, Events) {
        let section = split(text.as_bytes());
        let time = VerificationTime::from_unix_seconds(NOW).unwrap();
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let evaluation = Evaluation::start(
            (text.as_bytes(), &section),
            stopped,
            (limits, time, true),
            &mut recorder,
        );
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        (evaluation, events)
    }

    /// Starts the evaluation of `tags` at the full level with the default limits.
    fn full(tags: &[&str]) -> (Evaluation, Events) {
        start(&header(tags), (Level::Full, &Limits::default()), None)
    }

    /// TRC-012, RFC 6376 §6.1: a field that passes its checks gets `dkim.verify`, `dkim.tags`
    /// and `dkim.fields`, no time step without `t=` or `x=`, and waits for its key question,
    /// which names the key in lookup form (the start of STEP-100).
    #[test]
    fn step_100_a_field_that_waits_for_its_key() {
        let (evaluation, events) = full(&[RSA]);
        let verify = r#""code":"dkim.verify","outcome":"checked","params":{"signatures":1},"cite":["RFC 6376 §6"]"#;
        holds(&events, &[3], &[verify]);
        holds(
            &events,
            &[3, 1, 1],
            &[r#""code":"dkim.tags","outcome":"parsed""#],
        );
        holds(
            &events,
            &[3, 1, 2],
            &[r#""code":"dkim.fields","outcome":"passed""#],
        );
        for left in [[3_u64, 1, 3], [3, 1, 4]] {
            assert!(at(&events, &left).is_none(), "{left:?}: {events:?}");
        }
        assert!(at(&events, &[3, 1]).is_none(), "{events:?}");
        assert_eq!(evaluation.questions(), ["sel._domainkey.void.test"]);
        assert_eq!(evaluation.results(), None);
    }

    /// TIM-002, RFC 6376 §6.1.1: a field whose tags, field checks or time checks fail gets its
    /// result and `dkim.signature` at once, asks no key question, and its step names the check
    /// (STEP-102, STEP-104 and STEP-105).
    #[test]
    fn step_102_104_105_fields_that_fail_before_the_key() {
        let expired = format!("{RSA}; x={}", NOW - 86_400);
        let twice = RSA.replace("d=void.test", "d=void.test; d=void.test");
        let no_bh = RSA.replace(" bh=YWJj;", "");
        // The second `d=` of `twice` starts at octet 48 of the raw field, which the name and
        // the colon start.
        let duplicate = r#""outcome":"permfail","params":{"rule":"duplicate","tag":{"text":"d","from":["sender"]},"offset":48}"#;
        let failed = r#""outcome":"permfail""#;
        let cases = [
            (expired.as_str(), DkimFieldCheck::Expired, 3, failed),
            (twice.as_str(), DkimFieldCheck::Syntax, 1, duplicate),
            (no_bh.as_str(), DkimFieldCheck::MissingTag, 2, failed),
        ];
        for (tags, check, child, expected) in cases {
            let (evaluation, events) = full(&[tags]);
            let step = [3, 1, child];
            holds(&events, &step, &[expected]);
            let signature = r#""code":"dkim.signature","outcome":"permfail""#;
            holds(&events, &[3, 1], &[signature]);
            assert!(at(&events, &[3, 1, 5]).is_none(), "{events:?}");
            assert!(evaluation.questions().is_empty());
            let results = evaluation.results().unwrap();
            let result = &results.signatures[0];
            assert_eq!(result.outcome, DkimOutcome::Permfail);
            let step = Position {
                path: step.to_vec(),
            };
            assert_eq!(result.reason, DkimReason::Field { check, step });
        }
    }

    /// DKV-004, SAF-002: the fields after `dkim_signature_count` get PERMFAIL that names the
    /// limit, with nothing under their step, while the first waits for its key (STEP-106).
    #[test]
    fn step_106_a_field_after_the_limit() {
        let limits = Limits {
            dkim_signature_count: 1,
            ..Limits::default()
        };
        let other = RSA.replace("s=sel", "s=other");
        let text = header(&[RSA, &other]);
        let (evaluation, events) = start(&text, (Level::Full, &limits), None);
        holds(&events, &[3], &[r#""params":{"signatures":2}"#]);
        let limited = r#""code":"dkim.signature","outcome":"permfail","params":{"limit":"dkim_signature_count"}"#;
        holds(&events, &[3, 2], &[limited]);
        assert!(at(&events, &[3, 2, 1]).is_none(), "{events:?}");
        assert_eq!(evaluation.questions(), ["sel._domainkey.void.test"]);
        assert_eq!(evaluation.results(), None);
    }

    /// SAF-002: a header limit that stopped the splitter gives `dkim.verify` the outcome
    /// `permerror` with the limit, no signature step, and results with no signature (STEP-107).
    #[test]
    fn step_107_a_header_limit_stops_dkim() {
        let stopped = Some(HeaderLimit::HeaderFieldCount);
        let text = header(&[RSA]);
        let (evaluation, events) = start(&text, (Level::Full, &Limits::default()), stopped);
        let verify =
            r#""code":"dkim.verify","outcome":"permerror","params":{"limit":"header_field_count"}"#;
        holds(&events, &[3], &[verify]);
        assert!(at(&events, &[3, 1]).is_none(), "{events:?}");
        assert!(evaluation.questions().is_empty());
        let results = evaluation.results().unwrap();
        assert!(results.signatures.is_empty());
        assert_eq!(results.stopped, stopped);
    }

    /// DNS-007: two signatures with the same `s=` and `d=` share one key question, and another
    /// selector asks its own; field names compare without regard to case (the evaluation part of
    /// RUN-009).
    #[test]
    fn run_009_signatures_share_a_key_question() {
        let again = RSA.replace("h=from", "h=from:to");
        let other = RSA.replace("s=sel", "s=other");
        let mut text = header(&[RSA, &again]);
        // The empty line that ends the header section goes after the third field.
        text.truncate(text.len() - 2);
        text.push_str(&format!("dkim-signature: {other}\r\n\r\n"));
        let (evaluation, events) = start(&text, (Level::Full, &Limits::default()), None);
        holds(&events, &[3], &[r#""params":{"signatures":3}"#]);
        let names = ["sel._domainkey.void.test", "other._domainkey.void.test"];
        assert_eq!(evaluation.questions(), names);
        let mut places = Vec::new();
        for signature in &evaluation.signatures {
            if let Signature::Waiting(pending) = signature {
                places.push(pending.question);
            }
        }
        assert_eq!(places, [0, 0, 1]);
    }

    /// RFC 6532 §3, RFC 8616 §5: a field that holds UTF-8 is read with the grammar of
    /// internationalized header fields, with no input that says so (VER-023).
    #[test]
    fn ver_023_a_field_with_utf_8() {
        let tags = RSA.replace("d=void.test", "d=例え.test; i=@例え.test");
        let (evaluation, events) = full(&[&tags]);
        holds(&events, &[3, 1, 1], &[r#""outcome":"parsed""#]);
        holds(&events, &[3, 1, 2], &[r#""outcome":"passed""#]);
        assert_eq!(evaluation.questions(), ["sel._domainkey.xn--r8jz45g.test"]);
    }

    /// TRC-004: the summary keeps `dkim.verify` and the result of a signature that failed, and
    /// none of the steps of one that waits.
    #[test]
    fn the_summary_keeps_the_results() {
        let no_bh = RSA.replace(" bh=YWJj;", "");
        let text = header(&[RSA, &no_bh]);
        let (_, events) = start(&text, (Level::Summary, &Limits::default()), None);
        for kept in [&[3_u64][..], &[3, 2], &[3, 2, 2]] {
            assert!(at(&events, kept).is_some(), "{kept:?}: {events:?}");
        }
        for left in [&[3_u64, 1][..], &[3, 1, 1], &[3, 1, 2]] {
            assert!(at(&events, left).is_none(), "{left:?}: {events:?}");
        }
    }
}
