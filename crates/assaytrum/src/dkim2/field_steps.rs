//! The trace steps of draft-09 §14.2: `dkim2.fields`, a `dkim2.field` for each DKIM2 field,
//! and a `dkim2.tag` for each tag of a field whose tag list parses (TRC-002, PAR-002). Offsets
//! count in the raw field, name included.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use core::ops::Range;

use super::codes::{Dkim2Code, SLOT, keyword, sender_data, step};
use super::fields::set::{Fields, INSTANCE, Invalid, SIGNATURE};
use super::fields::{instance, signature};
use crate::header::section::{HeaderSection, LineKind};
use crate::tags::{Grammar, TagList};
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::{Limits, Value};

/// `dkim2.fields`, child 1 of `dkim2.verify`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-tree)).
pub(crate) const FIELDS: u64 = 1;

/// The first `dkim2.tag` under `dkim2.field`: the tag at index i, counted from 0, is at this
/// child plus i ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-tree)).
const FIRST_TAG: u64 = 1;

/// The cite of `dkim2.fields`.
const FIELDS_CITE: &str = "draft-ietf-dkim-dkim2-spec-09 §14.2";

/// The cites of a numbering rule that the fields break together.
const NUMBERING_CITES: [&str; 3] = [
    "draft-ietf-dkim-dkim2-spec-09 §9.1",
    "draft-ietf-dkim-dkim2-spec-09 §10.1",
    "draft-ietf-dkim-dkim2-spec-09 §10.2",
];

/// The kind of a DKIM2 field, which picks its reader.
#[derive(Debug, Clone, Copy)]
enum Kind {
    /// A Message-Instance field (draft-09 §9).
    Instance,
    /// A DKIM2-Signature field (draft-09 §10).
    Signature,
}

/// Records `dkim2.fields` for the DKIM2 fields of `section`, which splits `raw`, from `read`,
/// what reading them with `limits` gave, and a `dkim2.field` for each of them, counted from the
/// top of the header section. A message with no DKIM2 field gets no step. Within the limits,
/// each field is read on its own, so its step says whether it passed, whichever field decided.
pub(crate) fn record_fields(
    recorder: &mut Recorder,
    (raw, section): (&[u8], &HeaderSection),
    limits: &Limits,
    read: &Result<Option<Fields>, Invalid>,
) {
    if !recorder.records() || matches!(read, Ok(None)) {
        return;
    }
    let position = [SLOT, FIELDS];
    let mut params = Vec::new();
    let mut cite = vec![FIELDS_CITE];
    let failed = match read {
        // SAF-002: the counts are checked before any field is read.
        Err(Invalid::Limit(limit)) => {
            params.push(("limit", keyword(limit.name())));
            let outcome = Some("permerror");
            let limited = step(&position, &Dkim2Code::Fields, outcome, &params, &cite, true);
            recorder.record(&limited);
            return;
        }
        Err(Invalid::Instance { value, .. } | Invalid::Signature { value, .. }) => Some(value),
        Ok(_) | Err(_) => None,
    };
    let mut child = 0;
    for line in &section.lines {
        // As `fields::set::read` picks the fields, so the numbers name the same ones.
        let LineKind::Field { value, .. } = &line.kind else {
            continue;
        };
        let Some(field) = raw.get(value.clone()) else {
            continue;
        };
        let kind = if line.has_name(raw, INSTANCE) {
            Kind::Instance
        } else if line.has_name(raw, SIGNATURE) {
            Kind::Signature
        } else {
            continue;
        };
        child += 1;
        let decided = failed == Some(value);
        if decided {
            params.push(("field", Value::Count(child)));
        }
        let Some(base) = value.start.checked_sub(line.raw.start) else {
            continue;
        };
        let at = [SLOT, FIELDS, child];
        record_field(recorder, &at, (field, base, kind), limits, decided);
    }
    let outcome = match read {
        Ok(_) => "valid",
        Err(invalid) => {
            if let Some((rule, number)) = together(invalid) {
                params.push(("rule", keyword(rule)));
                params.push(("number", Value::Number(number.to_string())));
                cite.extend(NUMBERING_CITES);
                if rule == "null_recipe" {
                    cite.push("draft-ietf-dkim-dkim2-spec-09 §13");
                }
            }
            if let Some(text) = together(invalid).and(invalid.draft_text(raw)) {
                params.push(("draft_text", sender_data(text.as_bytes())));
            }
            "permerror"
        }
    };
    let decided = read.is_err();
    let fields = step(
        &position,
        &Dkim2Code::Fields,
        Some(outcome),
        &params,
        &cite,
        decided,
    );
    recorder.record(&fields);
}

/// The keyword and the number of a rule that fields which passed their own checks break
/// together, as `dkim2.fields` names them.
fn together(invalid: &Invalid) -> Option<(&'static str, u64)> {
    match invalid {
        Invalid::InstanceMissing(number) => Some(("instance_missing", *number)),
        Invalid::InstanceDuplicated(number) => Some(("instance_duplicated", *number)),
        Invalid::SignatureMissing(number) => Some(("signature_missing", *number)),
        Invalid::SignatureDuplicated(number) => Some(("signature_duplicated", *number)),
        Invalid::NotSigned(number) => Some(("not_signed", *number)),
        Invalid::NullRecipe(number) => Some(("null_recipe", *number)),
        Invalid::Limit(_) | Invalid::Instance { .. } | Invalid::Signature { .. } => None,
    }
}

/// Records `dkim2.field` at `position` for `field`, of `kind`, whose value starts at `base` in
/// the raw field, read on its own with `limits`, and its `dkim2.tag` steps.
fn record_field(
    recorder: &mut Recorder,
    position: &[u64],
    (field, base, kind): (&[u8], usize, Kind),
    limits: &Limits,
    decided: bool,
) {
    // The range of the `m=` or `i=` digits, and the string of draft-09 §14.2 for a field that
    // fails, both only when the field has digits to name it by (ADR 0080).
    let (name, section, read): (_, _, Result<Range<usize>, _>) = match kind {
        Kind::Instance => (
            "message_instance",
            "draft-ietf-dkim-dkim2-spec-09 §9",
            match instance::read(field, limits) {
                Ok(read) => Ok(read.number.written),
                Err(invalid) => Err((invalid.number.clone(), invalid.draft_text(field))),
            },
        ),
        Kind::Signature => (
            "signature",
            "draft-ietf-dkim-dkim2-spec-09 §10",
            match signature::read(field, limits) {
                Ok(read) => Ok(read.sequence.written),
                Err(invalid) => Err((invalid.number.clone(), invalid.draft_text(field))),
            },
        ),
    };
    let (outcome, number, text) = match read {
        Ok(number) => ("valid", Some(number), None),
        Err((number, text)) => ("permerror", number, text),
    };
    let mut params = vec![("kind", keyword(name))];
    // The range holds `1*DIGIT`, which is ASCII.
    if let Some(range) = number
        && let Some(digits) = field.get(range)
        && let Ok(digits) = core::str::from_utf8(digits)
    {
        params.push(("number", Value::Number(digits.to_owned())));
    }
    if let Some(text) = text {
        params.push(("draft_text", sender_data(text.as_bytes())));
    }
    if let Ok(list) = TagList::parse(field, Grammar::Dkim2) {
        record_tags(recorder, position, (field, base), &list);
    }
    let cite = ["draft-ietf-dkim-dkim2-spec-09 §8", FIELDS_CITE, section];
    let checked = step(
        position,
        &Dkim2Code::Field,
        Some(outcome),
        &params,
        &cite,
        decided,
    );
    recorder.record(&checked);
}

/// Records a `dkim2.tag` below `field_position`, the position of `dkim2.field`, for each tag of
/// `list`, in the order of the field (PAR-002).
fn record_tags(
    recorder: &mut Recorder,
    field_position: &[u64],
    (field, base): (&[u8], usize),
    list: &TagList,
) {
    let mut position = field_position.to_vec();
    for (index, tag) in list.tags().iter().enumerate() {
        let (Some(name), Some(value)) = (field.get(tag.name.clone()), field.get(tag.value.clone()))
        else {
            continue;
        };
        let params = [
            ("name", sender_data(name)),
            ("value", sender_data(value)),
            ("start", Value::Count(wide(base + tag.value.start))),
            ("end", Value::Count(wide(base + tag.value.end))),
        ];
        position.truncate(field_position.len());
        position.push(FIRST_TAG + wide(index));
        recorder.record(&step(&position, &Dkim2Code::Tag, None, &params, &[], false));
    }
}

#[cfg(test)]
mod tests {
    use super::record_fields;
    use crate::dkim2::fields::set::read;
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{Level, Limits};

    /// The events of a trace, with their positions.
    type Events = Vec<(Vec<u64>, String)>;

    /// A DKIM2-Signature field with `i=1` and `m=<instance>`, valid otherwise.
    fn signature(instance: &str) -> String {
        let tags = "t=1700000000; d=void.test; s=one:rsa-sha256:AAAA; mf=PD4=";
        format!("DKIM2-Signature: i=1; m={instance}; {tags}; rt=PGJAdm9pZC50ZXN0Pg==\r\n")
    }

    /// The Message-Instance field `Message-Instance:<value>`.
    fn instance(value: &str) -> String {
        format!("Message-Instance:{value}\r\n")
    }

    /// The steps that reading `fields` under a From field records.
    fn steps(fields: &[String]) -> Events {
        steps_within(fields, &Limits::default())
    }

    /// The steps that reading `fields` under a From field with `limits` records.
    fn steps_within(fields: &[String], limits: &Limits) -> Events {
        let raw = format!("From: a@void.test\r\n{}", fields.concat());
        let section = split(raw.as_bytes());
        let fields = read(raw.as_bytes(), &section, limits);
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        record_fields(&mut recorder, (raw.as_bytes(), &section), limits, &fields);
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

    /// The event at `position`, if there is one.
    fn at<'e>(events: &'e Events, position: &[u64]) -> Option<&'e str> {
        for (at, event) in events {
            if at == position {
                return Some(event);
            }
        }
        None
    }

    /// The event at `position`, which must hold each of `parts` and lack each of `absent`.
    fn holds(events: &Events, position: &[u64], parts: &[&str], absent: &[&str]) {
        let Some(event) = at(events, position) else {
            panic!("no event at {position:?}: {events:?}");
        };
        for part in parts {
            assert!(event.contains(part), "{position:?} lacks {part}: {event}");
        }
        for part in absent {
            assert!(!event.contains(part), "{position:?} holds {part}: {event}");
        }
    }

    /// TRC-002, PAR-002, DK2-004, draft-09 §8, §14.2: each field gets its kind, its number and
    /// a tag step for each tag in the raw field, counted from the top over both kinds
    /// (STEP-186).
    #[test]
    fn step_186_valid_fields() {
        let fields = [signature("1"), instance(" m=1; h=sha256:AAAA:BBBB")];
        let events = steps(&fields);
        let valid = r#""code":"dkim2.fields","outcome":"valid""#;
        holds(&events, &[4, 1], &[valid], &["params"]);
        let signed = r#""outcome":"valid","params":{"kind":"signature","number":"1"}"#;
        let cite = r#""draft-ietf-dkim-dkim2-spec-09 §10"]"#;
        holds(&events, &[4, 1, 1], &[signed, cite], &[]);
        let field = r#""outcome":"valid","params":{"kind":"message_instance","number":"1"}"#;
        holds(&events, &[4, 1, 2], &[field], &[]);
        let tag_m = r#""name":{"text":"m","from":["sender"]},"value":{"text":"1","from":["sender"]},"start":20,"end":21"#;
        holds(&events, &[4, 1, 2, 1], &[tag_m], &[]);
        let tag_h = r#""text":"sha256:AAAA:BBBB","from":["sender"]},"start":25,"end":41"#;
        holds(&events, &[4, 1, 2, 2], &[tag_h], &[]);
        assert!(at(&events, &[4, 1, 2, 3]).is_none());
    }

    /// DK2-013, draft-09 §9.3, §14.2: a field that fails its own checks carries its string,
    /// and `dkim2.fields` names it by its place among the fields of both kinds. A field that
    /// `fields::set::read` never reached still gets its own outcome (STEP-187).
    #[test]
    fn step_187_a_field_fails() {
        let failing = instance(" m=1; h=sha256:AAAA:BBBB,sha256:CCCC:DDDD");
        let events = steps(core::slice::from_ref(&failing));
        let text = r#""outcome":"permerror","params":{"kind":"message_instance","number":"1","draft_text":{"text":"PERMERROR: Message-Instance m=1 has a duplicate hash algorithm""#;
        holds(&events, &[4, 1, 1], &[text], &[]);
        assert!(at(&events, &[4, 1, 1, 2]).is_some());
        let fields = r#""outcome":"permerror","params":{"field":1}"#;
        holds(&events, &[4, 1], &[fields], &["draft_text"]);
        let events = steps(&[signature("1"), failing]);
        holds(&events, &[4, 1], &[r#""params":{"field":2}"#], &[]);
        holds(&events, &[4, 1, 1], &[r#""outcome":"valid""#], &[]);
    }

    /// PAR-001, DK2-013, ADR 0080, draft-09 §8: a field whose tag list doesn't parse has no
    /// number, no string and no tag step (STEP-188).
    #[test]
    fn step_188_the_tag_list_fails() {
        let events = steps(&[instance(" m=1; h")]);
        let field = r#""outcome":"permerror","params":{"kind":"message_instance"}"#;
        holds(&events, &[4, 1, 1], &[field], &[]);
        // The root event, `dkim2.fields` and `dkim2.field`.
        assert_eq!(events.len(), 3, "{events:?}");
    }

    /// DK2-013, draft-09 §9.1, §14.2: fields that each pass and break the numbering together
    /// give the rule, the number and the string on `dkim2.fields` (STEP-189).
    #[test]
    fn step_189_the_numbering_fails() {
        let fields = [instance(" m=2; h=sha256:AAAA:BBBB"), signature("2")];
        let events = steps(&fields);
        holds(&events, &[4, 1, 1], &[r#""outcome":"valid""#], &[]);
        holds(&events, &[4, 1, 2], &[r#""outcome":"valid""#], &[]);
        let rule = r#""rule":"instance_missing","number":"1","draft_text":{"text":"PERMERROR: Message-Instance m=1 missing""#;
        let cite =
            r#""cite":["draft-ietf-dkim-dkim2-spec-09 §14.2","draft-ietf-dkim-dkim2-spec-09 §9.1""#;
        let parts = [r#""outcome":"permerror""#, rule, cite];
        holds(&events, &[4, 1], &parts, &[r#""field":"#]);
    }

    /// SAF-002, DK2-013, draft-09 §14.2: a count over its limit leaves every field unread, and a
    /// message with no DKIM2 field gets no step (STEP-190).
    #[test]
    fn step_190_a_count_limit() {
        let limits = Limits {
            message_instance_count: 1,
            ..Limits::default()
        };
        let one = instance(" m=1; h=sha256:AAAA:BBBB");
        let events = steps_within(&[one.clone(), one], &limits);
        let limit = r#""outcome":"permerror","params":{"limit":"message_instance_count"}"#;
        holds(&events, &[4, 1], &[limit], &["draft_text"]);
        // The root event and `dkim2.fields`.
        assert_eq!(events.len(), 2, "{events:?}");
        let none = steps(&["DKIM-Signature: v=1\r\n".to_owned()]);
        assert_eq!(none.len(), 1, "{none:?}");
    }
}
