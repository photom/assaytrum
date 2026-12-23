//! The fuzz entry point of the readers of traces.

use std::collections::BTreeMap;

use super::snapshots::{contained, reads_back};
use crate::json::{self, Json};
use crate::trace::{LF, RS, member, position, wide};
use crate::{DocumentError, DocumentLimits, Event, Position, Snapshot, TraceError, sort_trace};

/// Reads `input` as a trace: sorts it, reads each of its events, and takes a snapshot from it
/// (STEP-264). Returns whether the sorted trace holds the same records in the order of their
/// positions, whether [`Event::parse`] agrees with the sorting about each record, whether each
/// error names a record that breaks its rule, and whether a snapshot is the one that the sorted
/// trace gives and reads back from its bytes.
pub fn trace(input: &[u8]) -> bool {
    let limits = DocumentLimits::default();
    let sorted = sort_trace(input, &limits);
    let mut kept = match &sorted {
        Ok(sorted) => in_order(input, sorted, &limits),
        Err(error) => at_fault(input, error, &limits),
    };
    for (_, record) in records(input) {
        kept &= agrees(record, &limits);
    }
    kept &= match (Snapshot::from_trace(input, &limits), &sorted) {
        (Ok(snapshot), Ok(sorted)) => {
            reads_back(&snapshot, &limits)
                && recorded(&snapshot, input, &limits)
                && Snapshot::from_trace(sorted, &limits) == Ok(snapshot)
        }
        (Err(DocumentError::TraceInvalid(error)), Err(unsorted)) => error == *unsorted,
        (Err(DocumentError::TraceInvalid(TraceError::EventMalformed { offset })), Ok(_)) => {
            record_at(input, offset).is_some()
        }
        (Err(DocumentError::TraceIncomplete | DocumentError::TraceInconsistent), Ok(_)) => true,
        _ => false,
    };
    kept
}

/// The pieces of `trace` that end after each LF, with their offsets.
fn records(trace: &[u8]) -> Vec<(u64, &[u8])> {
    let mut records = Vec::new();
    let mut start = 0;
    for (at, octet) in trace.iter().enumerate() {
        if *octet == LF || at + 1 == trace.len() {
            if let Some(record) = trace.get(start..=at) {
                records.push((wide(start), record));
            }
            start = at + 1;
        }
    }
    records
}

/// The record at `offset` of `trace`, or `None` when none starts there.
fn record_at(trace: &[u8], offset: u64) -> Option<&[u8]> {
    for (start, record) in records(trace) {
        if start == offset {
            return Some(record);
        }
    }
    None
}

/// Whether `record` is an RS, octets that are neither RS nor LF, and an LF (RFC 7464 §2.2).
fn framed(record: &[u8]) -> bool {
    match record {
        [RS, text @ .., LF] => !text.contains(&RS),
        _ => false,
    }
}

/// The members of the event in `record`.
fn members_of(record: &[u8], limits: &DocumentLimits) -> Option<Vec<(String, Json)>> {
    let [RS, text @ .., LF] = record else {
        return None;
    };
    match json::read(text, limits.document_depth) {
        Ok(Json::Object(members)) => Some(members),
        _ => None,
    }
}

/// The position of the event in `record`, whose child numbers start at 1 (TRC-012).
fn position_of(record: &[u8], limits: &DocumentLimits) -> Option<Position> {
    let members = members_of(record, limits)?;
    let position = position(member(&members, "pos")?)?;
    (!position.path.contains(&0)).then_some(position)
}

/// Whether `sorted` holds the records of `trace`, in the order of their positions (TRC-012).
fn in_order(trace: &[u8], sorted: &[u8], limits: &DocumentLimits) -> bool {
    let mut given = BTreeMap::new();
    for (_, record) in records(trace) {
        let Some(position) = position_of(record, limits) else {
            return false;
        };
        if !framed(record) || given.insert(position, record).is_some() {
            return false;
        }
    }
    let mut expected = Vec::new();
    for record in given.values() {
        expected.extend_from_slice(record);
    }
    expected == sorted
}

/// Whether `trace` breaks the rule of `error` where the error says.
fn at_fault(trace: &[u8], error: &TraceError, limits: &DocumentLimits) -> bool {
    match error {
        TraceError::RecordMalformed { offset } => match record_at(trace, *offset) {
            Some(record) => !framed(record),
            None => false,
        },
        TraceError::EventMalformed { offset }
        | TraceError::TooDeep { offset }
        | TraceError::VersionUnknown { offset, .. } => {
            let Some(record) = record_at(trace, *offset) else {
                return false;
            };
            // `agrees` compares the error for the record alone with that of the event reader.
            let alone = match sort_trace(record, limits) {
                Err(alone) => alone.code() == error.code(),
                Ok(_) => false,
            };
            match error {
                TraceError::VersionUnknown { major, .. } => {
                    alone && *major != 1 && names_major(record, *major, limits)
                }
                _ => alone,
            }
        }
        TraceError::PositionRepeated { position } => {
            let mut holders = 0;
            for (_, record) in records(trace) {
                holders += u32::from(position_of(record, limits).as_ref() == Some(position));
            }
            holders > 1
        }
        TraceError::TooLarge => true,
        TraceError::LimitsInvalid(_) => false,
    }
}

/// Whether the event in `record` has the major version `major`.
fn names_major(record: &[u8], major: u64, limits: &DocumentLimits) -> bool {
    let Some(members) = members_of(record, limits) else {
        return false;
    };
    match member(&members, "v") {
        Some(Json::Array(version)) => version.first() == Some(&Json::Number(major.to_string())),
        _ => false,
    }
}

/// Whether [`Event::parse`] and [`sort_trace`] agree about `record` alone. Sorting reads only the
/// version and the position, so the event reader alone may refuse the other members (VAL-512),
/// and it reads a record the same without its RS or its LF (VAL-510).
fn agrees(record: &[u8], limits: &DocumentLimits) -> bool {
    let text = match record {
        [RS, text @ .., LF] | [RS, text @ ..] | [text @ .., LF] | text => text,
    };
    let event = Event::parse(record, limits);
    if text.contains(&RS) {
        return event == Err(TraceError::RecordMalformed { offset: 0 });
    }
    let whole = [&[RS], text, &[LF]].concat();
    if Event::parse(&whole, limits) != event {
        return false;
    }
    match (event, sort_trace(&whole, limits)) {
        (Ok(event), Ok(sorted)) => {
            sorted == whole && position_of(&whole, limits) == Some(event.position)
        }
        (Err(TraceError::EventMalformed { offset: 0 }), Ok(sorted)) => sorted == whole,
        (Err(event), Err(sorted)) => event == sorted,
        _ => false,
    }
}

/// Whether a step of `trace` records each answer of `snapshot` (TRC-008).
fn recorded(snapshot: &Snapshot, trace: &[u8], limits: &DocumentLimits) -> bool {
    let Ok(Json::Object(document)) = json::read(&snapshot.to_bytes(), limits.document_depth) else {
        return false;
    };
    let mut kept = true;
    for (list, name) in [("answers", "name"), ("suffixes", "domain")] {
        let Some(Json::Array(answers)) = member(&document, list) else {
            continue;
        };
        for answer in answers {
            let mut found = false;
            for (_, record) in records(trace) {
                found |= records_answer(record, answer, name, limits);
            }
            kept &= found;
        }
    }
    kept
}

/// Whether the step in `record`, whose parameter `name` holds the name it asked for, records
/// `answer`. A `dns.mx` step has its records in two lists, which this leaves out.
fn records_answer(record: &[u8], answer: &Json, name: &str, limits: &DocumentLimits) -> bool {
    let Json::Object(answer) = answer else {
        return false;
    };
    let Some(members) = members_of(record, limits) else {
        return false;
    };
    let Some(Json::Object(params)) = member(&members, "params") else {
        return false;
    };
    let mut kept = member(answer, "result") == member(&members, "outcome");
    let mx = member(&members, "code") == Some(&Json::String("dns.mx".to_owned()));
    for (written, given) in [
        ("name", name),
        ("labels", "labels"),
        ("description", "description"),
        ("records", "records"),
    ] {
        kept &= match (member(answer, written), member(params, given)) {
            (Some(written), Some(given)) => contained(written, given),
            (Some(_), None) => written == "records" && mx,
            (None, None) => true,
            (None, Some(_)) => false,
        };
    }
    kept
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::trace;
    use crate::fuzz::snapshots::tests::changed;
    use crate::random::Random;
    use crate::snapshot::tests::{answer_events, root};
    use crate::{DocumentLimits, Snapshot, sort_trace};

    /// TRC-007, TRC-008, TRC-012, PAR-001.
    #[test]
    fn step_264_any_trace() {
        let mut random = Random::new(0x1f83_d9ab_fb41_bd6b);
        let limits = DocumentLimits::default();
        let mut outcomes = BTreeSet::new();
        for _ in 0..600 {
            let mut events = answer_events();
            if random.below(2) == 0 {
                let one = events[9].replace("\"labels\":2", "\"labels\":1");
                events[9] = one.replace("\"b.void.test\"", "\"void.test\"");
            }
            // A later step that reads the suffix answer of step 10 under another spelling.
            let again = events[9].replace("[10]", "[12]");
            events.push(again.replace("a.b.void", "A.b.void"));
            for _ in 0..random.below(3) {
                events.remove(random.below(events.len()));
            }
            events.push(root("full", random.below(8) == 0, events.len()));
            let mut text = String::new();
            while !events.is_empty() {
                text.push_str(&events.remove(random.below(events.len())));
            }
            let input = changed(&mut random, text);
            assert!(trace(&input), "{}", input.escape_ascii());
            outcomes.insert(match sort_trace(&input, &limits) {
                Ok(_) => "sorted",
                Err(error) => error.code(),
            });
            outcomes.insert(match Snapshot::from_trace(&input, &limits) {
                Ok(_) => "taken",
                Err(error) => error.code(),
            });
        }
        assert_eq!(outcomes.len(), 10, "{outcomes:?}");
    }
}
