//! The trace steps of a DKIM-Signature field before its key is looked up: `dkim.tags` with a
//! `dkim.tag` for each tag, `dkim.fields`, and the time steps `dkim.expiration` and
//! `dkim.timestamp` (TRC-002, TIM-004, PAR-001, PAR-002). Offsets count in the raw field: the
//! caller gives where the field value starts in it.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM evaluation comes later")
)]

use super::codes::{DkimCode, sender_data};
use super::field::FieldFailure;
use super::result::{EXPIRATION, FIELDS, TAGS, TIMESTAMP};
use super::time::{TimeCheck, TimeChecks, TimeOutcome, Would};
use super::values::{ValueError, ValueRule};
use crate::DkimFieldCheck;
use crate::address::envelope::Rule as AddressRule;
use crate::tags::{Rule, TagList, TagListError};
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::trace::writer::Step;
use crate::{EventKind, Value, VerificationTime};

/// The first `dkim.tag` under `dkim.tags`, one for each tag in the order of the field: the tag
/// at index i, counted from 0, is at this child plus i ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const FIRST_TAG: u64 = 1;

/// What reading the tags of a field gave.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Read<'a> {
    /// The tag list doesn't parse.
    List(&'a TagListError),
    /// The tag list parses, and the value that broke its rule, if one did.
    Tags(&'a TagList, Option<&'a ValueError>),
}

/// Records `dkim.tags` at child 1 of `signature`, and a `dkim.tag` below it for each tag when
/// the list parses. `field` is the field value, which starts at `base` in the raw field.
pub(crate) fn record_tags(
    recorder: &mut Recorder,
    signature: &[u64],
    (field, base): (&[u8], usize),
    read: Read<'_>,
) {
    if !recorder.records() {
        return;
    }
    let position = [signature, &[TAGS]].concat();
    let mut params = Vec::new();
    let mut cite = vec!["RFC 6376 §3.2", "RFC 6376 §6.1.1"];
    match read {
        Read::List(TagListError::Syntax(rule, offset)) => {
            params.push(("rule", keyword(list_rule(*rule))));
            params.push(("offset", count(base + offset)));
        }
        Read::List(TagListError::Duplicate(name)) => {
            params.push(("rule", keyword("duplicate")));
            params.push(("tag", sender_data(written(field, name))));
            params.push(("offset", count(base + name.start)));
        }
        Read::Tags(list, failure) => {
            record_tag_steps(recorder, &position, (field, base), list);
            let Some(error) = failure else {
                let parsed = step(
                    &position,
                    &DkimCode::Tags,
                    Some("parsed"),
                    &[],
                    &cite,
                    false,
                );
                recorder.record(&parsed);
                return;
            };
            params.push(("rule", keyword(value_rule(error.tag, error.rule))));
            params.push(("tag", sender_data(error.tag.as_bytes())));
            params.push(("offset", count(base + error.offset)));
            cite.push("RFC 6376 §3.5");
        }
    }
    let failed = step(
        &position,
        &DkimCode::Tags,
        Some("permfail"),
        &params,
        &cite,
        true,
    );
    recorder.record(&failed);
}

/// Records a `dkim.tag` below `tags`, the position of `dkim.tags`, for each tag of `list`, in
/// the order of the field (PAR-002).
fn record_tag_steps(
    recorder: &mut Recorder,
    tags: &[u64],
    (field, base): (&[u8], usize),
    list: &TagList,
) {
    let mut position = tags.to_vec();
    for (index, tag) in list.tags().iter().enumerate() {
        let (Some(name), Some(value)) = (field.get(tag.name.clone()), field.get(tag.value.clone()))
        else {
            continue;
        };
        let params = [
            ("name", sender_data(name)),
            ("value", sender_data(value)),
            ("start", count(base + tag.value.start)),
            ("end", count(base + tag.value.end)),
        ];
        position.truncate(tags.len());
        position.push(FIRST_TAG + wide(index));
        recorder.record(&step(&position, &DkimCode::Tag, None, &params, &[], false));
    }
}

/// Records `dkim.fields` at child 2 of `signature`: passed, or the check that failed.
pub(crate) fn record_fields(
    recorder: &mut Recorder,
    signature: &[u64],
    (field, base): (&[u8], usize),
    failure: Option<&FieldFailure>,
) {
    if !recorder.records() {
        return;
    }
    let position = [signature, &[FIELDS]].concat();
    let mut cite = vec!["RFC 6376 §6.1.1"];
    let Some(failure) = failure else {
        recorder.record(&step(
            &position,
            &DkimCode::Fields,
            Some("passed"),
            &[],
            &cite,
            false,
        ));
        return;
    };
    let mut params = vec![("check", keyword(check_keyword(failure.check())))];
    match failure {
        FieldFailure::Algorithm => cite.push("RFC 8301 §3.1"),
        FieldFailure::Canonicalization(name) => {
            params.push(("unrecognized", sender_data(written(field, name))));
            params.push(("start", count(base + name.start)));
            params.push(("end", count(base + name.end)));
            cite.push("RFC 6376 §3.4");
        }
        FieldFailure::TimeOrder => cite.push("RFC 6376 §3.5"),
        FieldFailure::MissingTag
        | FieldFailure::Version
        | FieldFailure::DomainMismatch
        | FieldFailure::FromNotSigned
        | FieldFailure::Name => {}
    }
    recorder.record(&step(
        &position,
        &DkimCode::Fields,
        Some("permfail"),
        &params,
        &cite,
        true,
    ));
}

/// The parameters of a step.
type Params = Vec<(&'static str, Value)>;

/// One of the two time steps.
struct TimeStep {
    /// Its child number under `dkim.signature`.
    child: u64,
    /// Its code.
    code: &'static DkimCode,
    /// The tag it reads, which names its parameter.
    name: &'static str,
    /// Its cites.
    cite: &'static [&'static str],
}

/// Records `dkim.expiration` at child 3 of `signature` when the field has `x=`, and
/// `dkim.timestamp` at child 4 when it has `t=`, with the outcome of each time check against the
/// time of `checks` (TIM-001, TIM-004). `field` is the field value that `checks` read.
pub(crate) fn record_times(
    recorder: &mut Recorder,
    signature: &[u64],
    field: &[u8],
    checks: &TimeChecks,
) {
    if !recorder.records() {
        return;
    }
    let expiration = TimeStep {
        child: EXPIRATION,
        code: &DkimCode::Expiration,
        name: "x",
        cite: &["RFC 6376 §3.5", "RFC 6376 §6.1.1"],
    };
    let timestamp = TimeStep {
        child: TIMESTAMP,
        code: &DkimCode::Timestamp,
        name: "t",
        cite: &["RFC 6376 §3.5"],
    };
    let steps = [
        (expiration, &checks.expiration),
        (timestamp, &checks.timestamp),
    ];
    for (
        TimeStep {
            child,
            code,
            name,
            cite,
        },
        check,
    ) in steps
    {
        let Some(check) = check else {
            continue;
        };
        let Some((outcome, params, decided)) = time_params(field, name, check, checks.time) else {
            continue;
        };
        let position = [signature, &[child]].concat();
        recorder.record(&step(
            &position,
            code,
            Some(outcome),
            &params,
            cite,
            decided,
        ));
    }
}

/// The outcome keyword, the parameters and whether the step decided, of the time step `check`
/// of the tag `name` in `field`. `None` when the digits that `check` read aren't in `field`, so
/// the step can't show them as written.
fn time_params(
    field: &[u8],
    name: &'static str,
    check: &TimeCheck,
    time: VerificationTime,
) -> Option<(&'static str, Params, bool)> {
    // HDR-013: the parameter keeps the digits as written, also past twelve.
    let digits = std::str::from_utf8(field.get(check.written.clone())?).ok()?;
    if digits.is_empty() {
        return None;
    }
    let mut params = vec![
        (name, Value::Number(digits.to_owned())),
        ("time", Value::Count(time.unix_seconds())),
    ];
    Some(match check.outcome {
        TimeOutcome::Passed => ("passed", params, false),
        TimeOutcome::Permfail => ("permfail", params, true),
        TimeOutcome::Skipped(would) => {
            let would = match would {
                Would::Passed => "passed",
                Would::Permfail => "permfail",
            };
            params.push(("would", keyword(would)));
            ("skipped", params, false)
        }
    })
}

/// A fact step of the `dkim` area.
pub(super) fn step<'a>(
    position: &'a [u64],
    code: &'static DkimCode,
    outcome: Option<&'static str>,
    params: &'a [(&'static str, Value)],
    cite: &'a [&'static str],
    decided: bool,
) -> Step<'a> {
    Step {
        position,
        kind: EventKind::Fact,
        code,
        outcome,
        params,
        cite,
        decided,
    }
}

/// Records the step `code` of `kind` at `position`, with no outcome, which decides nothing:
/// a caution, a hint, or a fact under the step that decides.
pub(super) fn record_at(
    recorder: &mut Recorder,
    position: &[u64],
    (kind, code): (EventKind, &'static DkimCode),
    (params, cite): (&[(&'static str, Value)], &'static [&'static str]),
) {
    recorder.record(&Step {
        position,
        kind,
        code,
        outcome: None,
        params,
        cite,
        decided: false,
    });
}

/// The bytes of `field` at `range`, which the parser took from it.
pub(super) fn written<'a>(field: &'a [u8], range: &core::ops::Range<usize>) -> &'a [u8] {
    match field.get(range.clone()) {
        Some(bytes) => bytes,
        None => &[],
    }
}

/// A keyword value.
pub(super) fn keyword(text: &str) -> Value {
    Value::Keyword(text.to_owned())
}

/// A count value.
pub(super) fn count(value: usize) -> Value {
    Value::Count(wide(value))
}

/// The keyword of a rule of the tag-list grammar (RFC 6376 §3.2).
pub(super) fn list_rule(rule: Rule) -> &'static str {
    match rule {
        Rule::List => "tag-list",
        Rule::Spec => "tag-spec",
        Rule::Name => "tag-name",
        Rule::Value => "tag-value",
    }
}

/// The keyword of the rule that the value of `tag` broke, by the ABNF of RFC 6376 §3.5 and of
/// RFC 5321 §4.1.2 for the parts of an address.
fn value_rule(tag: &str, rule: ValueRule) -> &'static str {
    match (tag, rule) {
        ("v", ValueRule::Digits) => "sig-v-tag",
        ("l", ValueRule::Digits) => "sig-l-tag",
        ("t", ValueRule::Digits) => "sig-t-tag",
        ("x", ValueRule::Digits) => "sig-x-tag",
        ("d", ValueRule::Address(_)) => "domain-name",
        ("s", ValueRule::Address(_)) => "selector",
        ("i", ValueRule::Address(AddressRule::DotString)) => "Dot-string",
        ("i", ValueRule::Address(AddressRule::QuotedString)) => "Quoted-string",
        ("i", ValueRule::Address(AddressRule::Domain)) => "domain-name",
        ("i", ValueRule::Address(_)) => "sig-i-tag",
        // `decode_values` gives these rules for no other tag.
        (_, ValueRule::Digits | ValueRule::Address(_)) => "tag-value",
        (_, ValueRule::AlgorithmName) => "sig-a-tag-alg",
        (_, ValueRule::Base64String) => "base64string",
        (_, ValueRule::CanonicalizationName) => "sig-c-tag",
        (_, ValueRule::HeaderName) => "hdr-name",
        (_, ValueRule::HeaderSeparator) => "sig-h-tag",
        (_, ValueRule::CopyColon) => "sig-z-tag-copy",
        (_, ValueRule::HexOctet) => "hex-octet",
        (_, ValueRule::QuotedPrintable) => "dkim-quoted-printable",
        (_, ValueRule::QueryMethod) => "sig-q-tag-method",
    }
}

/// The keyword of a field check, as `dkim.fields` and `DkimFieldCheck` name it.
fn check_keyword(check: DkimFieldCheck) -> &'static str {
    match check {
        DkimFieldCheck::Syntax => "syntax",
        DkimFieldCheck::MissingTag => "missing_tag",
        DkimFieldCheck::Version => "version",
        DkimFieldCheck::Algorithm => "algorithm",
        DkimFieldCheck::Canonicalization => "canonicalization",
        DkimFieldCheck::DomainMismatch => "domain_mismatch",
        DkimFieldCheck::FromNotSigned => "from_not_signed",
        DkimFieldCheck::TimeOrder => "time_order",
        DkimFieldCheck::Name => "name",
        DkimFieldCheck::Expired => "expired",
        DkimFieldCheck::FutureTimestamp => "future_timestamp",
    }
}

#[cfg(test)]
mod tests {
    use super::{Read, record_fields, record_tags, record_times};
    use crate::dkim::field::check_field;
    use crate::dkim::time::check_times;
    use crate::dkim::values::decode_values;
    use crate::tags::{Grammar, TagList};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{Level, VerificationTime};

    /// The events of a trace, with their positions.
    type Events = Vec<(Vec<u64>, String)>;

    /// Where the field value starts in the raw field, after `DKIM-Signature:`.
    const BASE: usize = 15;

    /// The tags of a field that passes every check.
    const PASSES: &str = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The steps of `field` at the signature `[3,1]`, as the evaluation will record them.
    fn steps(field: &str) -> Events {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let signature = [3, 1];
        let raw = (field.as_bytes(), BASE);
        match TagList::parse(field.as_bytes(), Grammar::Dkim) {
            Err(error) => record_tags(&mut recorder, &signature, raw, Read::List(&error)),
            Ok(list) => match decode_values(field.as_bytes(), &list, Grammar::Dkim) {
                Err(error) => {
                    let read = Read::Tags(&list, Some(&error));
                    record_tags(&mut recorder, &signature, raw, read);
                }
                Ok(values) => {
                    record_tags(&mut recorder, &signature, raw, Read::Tags(&list, None));
                    let failure = check_field(field.as_bytes(), values).err();
                    record_fields(&mut recorder, &signature, raw, failure.as_ref());
                }
            },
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

    /// `PASSES` with `tag` in place of the tag of its name, or before the others when `PASSES`
    /// has none, so its value starts at offset 2 or 3 of the field.
    fn replaced(tag: &str) -> String {
        let Some((name, _)) = tag.split_once('=') else {
            panic!("{tag}");
        };
        let mut specs = vec![tag];
        for spec in PASSES.split("; ") {
            if !spec.starts_with(&format!("{name}=")) {
                specs.push(spec);
            }
        }
        specs.join("; ")
    }

    /// The event at `position`, if there is one.
    fn at<'a>(events: &'a Events, position: &[u64]) -> Option<&'a str> {
        for (found, text) in events {
            if found == position {
                return Some(text);
            }
        }
        None
    }

    /// Checks that the event at `position` holds each of `parts`.
    fn holds(events: &Events, position: &[u64], parts: &[&str]) {
        let Some(event) = at(events, position) else {
            panic!("no event at {position:?}: {events:?}");
        };
        for part in parts {
            assert!(event.contains(part), "{position:?} lacks {part}: {event}");
        }
    }

    /// TRC-002, PAR-002, RFC 6376 §6.1: a field whose values decode gives `dkim.tags` parsed with
    /// a `dkim.tag` for each tag and its range in the raw field (STEP-167).
    #[test]
    fn step_167_tags_pass() {
        let events = steps(PASSES);
        holds(
            &events,
            &[3, 1, 1],
            &[r#""code":"dkim.tags","outcome":"parsed""#],
        );
        let tag = r#""params":{"name":{"text":"d","from":["sender"]},"value":{"text":"void.test","from":["sender"]},"start":36,"end":45}"#;
        holds(&events, &[3, 1, 1, 3], &[r#""code":"dkim.tag""#, tag]);
        assert!(at(&events, &[3, 1, 1, 7]).is_some());
        assert!(at(&events, &[3, 1, 1, 8]).is_none());
    }

    /// HDR-006, PAR-001, RFC 6376 §3.2: a tag named twice fails the tag list at the second name,
    /// and nothing follows (STEP-104). A tag list that breaks its grammar gives the rule.
    #[test]
    fn step_104_the_tag_list_fails() {
        let events = steps("v=1; d=void.test; d=void.test");
        let parts = [
            r#""code":"dkim.tags","outcome":"permfail""#,
            r#""rule":"duplicate","tag":{"text":"d","from":["sender"]},"offset":33"#,
            r#""cite":["RFC 6376 §3.2","RFC 6376 §6.1.1"]"#,
        ];
        holds(&events, &[3, 1, 1], &parts);
        assert_eq!(events.len(), 2, "{events:?}");
        let events = steps("v=1; 1a=x");
        holds(&events, &[3, 1, 1], &[r#""rule":"tag-name","offset":20"#]);
    }

    /// HDR-007, PAR-001, RFC 6376 §3.5: a value that breaks its rule fails `dkim.tags` with the
    /// tag, the rule and the offset in the raw field, after the `dkim.tag` steps (VER-008,
    /// VER-011).
    #[test]
    fn ver_008_011_a_value_fails() {
        let cases = [
            (
                "v=abc",
                r#""rule":"sig-v-tag","tag":{"text":"v","from":["sender"]},"offset":17"#,
            ),
            (
                "d=foo_bar.test",
                r#""rule":"domain-name","tag":{"text":"d","#,
            ),
            ("s=sel.", r#""rule":"selector","tag":{"text":"s","#),
            (
                "i=a(c)@void.test",
                r#""rule":"sig-i-tag","tag":{"text":"i","from":["sender"]},"offset":17"#,
            ),
            ("bh=YQ", r#""rule":"base64string""#),
        ];
        for (tag, part) in cases {
            let field = replaced(tag);
            let events = steps(&field);
            let cite = r#""cite":["RFC 6376 §3.2","RFC 6376 §6.1.1","RFC 6376 §3.5"]"#;
            holds(
                &events,
                &[3, 1, 1],
                &[r#""outcome":"permfail""#, part, cite],
            );
            assert!(at(&events, &[3, 1, 1, 1]).is_some(), "{field}");
        }
    }

    /// RFC 6376 §6.1.1, RFC 8301 §3.1, §3.4, §3.5: a failed field check gives `dkim.fields`
    /// permfail with the check and its cites, and an unrecognized `c=` name with its range in
    /// the raw field (STEP-105, VER-001 to VER-003, VER-005 to VER-007, VER-013, ADDR-042). A
    /// field that passes gives `dkim.fields` passed, as `[3,1,2]` of STEP-100 and VER-004, and a
    /// field whose values don't decode gives none (VER-009).
    #[test]
    fn step_105_ver_001_to_007_a_field_check_fails() {
        let cases = [
            (
                "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; b=YWJj",
                r#""check":"missing_tag"},"cite":["RFC 6376 §6.1.1"]"#,
            ),
            (
                "v=1; a=rsa-sha1; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj",
                r#""check":"algorithm"},"cite":["RFC 6376 §6.1.1","RFC 8301 §3.1"]"#,
            ),
            (
                "v=2; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj",
                r#""check":"version""#,
            ),
            (
                "v=1; a=rsa-sha256; d=void.test; s=sel; h=subject:date; bh=YWJj; b=YWJj",
                r#""check":"from_not_signed""#,
            ),
            (
                &format!("{PASSES}; t=1700000000; x=1699999999"),
                r#""check":"time_order"},"cite":["RFC 6376 §6.1.1","RFC 6376 §3.5"]"#,
            ),
            (
                &format!("{PASSES}; t=1700000000; x=1700000000"),
                r#""check":"time_order""#,
            ),
            (
                &format!("{PASSES}; i=user@other.test"),
                r#""check":"domain_mismatch"},"cite":["RFC 6376 §6.1.1"]"#,
            ),
            (
                &PASSES.replace("s=sel", &format!("s={}", "a".repeat(64))),
                r#""check":"name"},"cite":["RFC 6376 §6.1.1"]"#,
            ),
            (
                &format!("{PASSES}; c=simple/x-new"),
                r#""check":"canonicalization","unrecognized":{"text":"x-new","from":["sender"]},"start":88,"end":93}"#,
            ),
            (
                &format!("{PASSES}; c=Relaxed/simple"),
                r#""check":"canonicalization","unrecognized":{"text":"Relaxed","from":["sender"]},"start":81,"end":88},"cite":["RFC 6376 §6.1.1","RFC 6376 §3.4"]"#,
            ),
        ];
        for (field, part) in cases {
            let events = steps(field);
            let parts = [r#""code":"dkim.fields","outcome":"permfail""#, part];
            holds(&events, &[3, 1, 2], &parts);
        }
        let passed = r#""code":"dkim.fields","outcome":"passed""#;
        holds(&steps(PASSES), &[3, 1, 2], &[passed]);
        let passes = PASSES.replace("h=from", "h=FROM:subject");
        holds(&steps(&passes), &[3, 1, 2], &[passed]);
        let failed = steps("v=1; a=rsa-sha256; d=void.test; s=sel; h=from; t=1a; b=YWJj");
        assert!(at(&failed, &[3, 1, 2]).is_none(), "{failed:?}");
    }

    /// The verification time of the time rows.
    const NOW: u64 = 1_700_000_000;

    /// The time steps of `PASSES` with `times`, at `NOW`, with time checks `on` or off.
    fn time_steps(times: &str, on: bool) -> Events {
        let field = format!("{PASSES}; {times}");
        let list = TagList::parse(field.as_bytes(), Grammar::Dkim).unwrap();
        let values = decode_values(field.as_bytes(), &list, Grammar::Dkim).unwrap();
        let checked = check_field(field.as_bytes(), values).unwrap();
        let time = VerificationTime::from_unix_seconds(NOW).unwrap();
        let checks = check_times(&checked, time, on);
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        record_times(&mut recorder, &[3, 1], field.as_bytes(), &checks);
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

    /// TIM-001, TIM-002, TIM-004, RFC 6376 §3.5: `x=` a day before the verification time gives
    /// `dkim.expiration` skipped with `would` permfail with time checks off, and permfail with
    /// them on, and `t=` a day after gives `dkim.timestamp` skipped with `would` permfail
    /// (STEP-101, STEP-102, STEP-103). A field without `x=` or `t=` gives neither step.
    #[test]
    fn step_101_to_103_time_steps() {
        let skipped = r#""code":"dkim.expiration","outcome":"skipped","params":{"x":"1699913600","time":1700000000,"would":"permfail"},"cite":["RFC 6376 §3.5","RFC 6376 §6.1.1"]"#;
        holds(&time_steps("x=1699913600", false), &[3, 1, 3], &[skipped]);
        let failed = r#""code":"dkim.expiration","outcome":"permfail","params":{"x":"1699913600","time":1700000000}"#;
        holds(&time_steps("x=1699913600", true), &[3, 1, 3], &[failed]);
        let future = r#""code":"dkim.timestamp","outcome":"skipped","params":{"t":"1700086400","time":1700000000,"would":"permfail"},"cite":["RFC 6376 §3.5"]"#;
        holds(&time_steps("t=1700086400", false), &[3, 1, 4], &[future]);
        let events = time_steps("l=1", true);
        assert_eq!(events.len(), 1, "{events:?}");
    }

    /// HDR-013, TIM-004: a `t=` of more than twelve digits keeps its digits as written (VER-016).
    /// Both time steps run, so a failed expiration comes with a timestamp that passed (VER-017).
    #[test]
    fn ver_016_017_digits_and_both_steps() {
        let digits = r#""outcome":"permfail","params":{"t":"17000000000000","time":1700000000}"#;
        holds(&time_steps("t=17000000000000", true), &[3, 1, 4], &[digits]);
        let never = r#""outcome":"passed","params":{"x":"17000000000000","time":1700000000}"#;
        holds(&time_steps("x=17000000000000", true), &[3, 1, 3], &[never]);
        let would = r#""outcome":"skipped","params":{"x":"17000000000000","time":1700000000,"would":"passed"}"#;
        holds(&time_steps("x=17000000000000", false), &[3, 1, 3], &[would]);
        let events = time_steps("t=1699999998; x=1699999999", true);
        holds(&events, &[3, 1, 3], &[r#""outcome":"permfail""#]);
        holds(&events, &[3, 1, 4], &[r#""outcome":"passed""#]);
    }
}
