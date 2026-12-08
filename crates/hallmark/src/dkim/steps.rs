//! The trace steps of the tags of a DKIM-Signature field: `dkim.tags` with a `dkim.tag` for
//! each tag (TRC-002, PAR-001, PAR-002). Offsets count in the raw field: the caller gives where
//! the field value starts in it.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM evaluation comes later")
)]

use super::codes::{DkimCode, sender_data};
use super::values::{ValueError, ValueRule};
use crate::address::envelope::Rule as AddressRule;
use crate::tags::{Rule, TagList, TagListError};
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::trace::writer::Step;
use crate::{EventKind, Value};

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
    let position = [signature, &[1]].concat();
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
        position.push(1 + wide(index));
        recorder.record(&step(&position, &DkimCode::Tag, None, &params, &[], false));
    }
}

/// A fact step of the `dkim` area.
fn step<'a>(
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

/// The bytes of `field` at `range`, which the parser took from it.
fn written<'a>(field: &'a [u8], range: &core::ops::Range<usize>) -> &'a [u8] {
    match field.get(range.clone()) {
        Some(bytes) => bytes,
        None => &[],
    }
}

/// A keyword value.
fn keyword(text: &str) -> Value {
    Value::Keyword(text.to_owned())
}

/// A count value.
fn count(value: usize) -> Value {
    Value::Count(wide(value))
}

/// The keyword of a rule of the tag-list grammar (RFC 6376 §3.2).
fn list_rule(rule: Rule) -> &'static str {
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

#[cfg(test)]
mod tests {
    use super::{Read, record_tags};
    use crate::Level;
    use crate::dkim::values::decode_values;
    use crate::tags::{Grammar, TagList};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};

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
                Ok(_) => record_tags(&mut recorder, &signature, raw, Read::Tags(&list, None)),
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
}
