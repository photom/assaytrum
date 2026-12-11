//! The writer of trace events: one record for each step, in the fixed form of
//! [Trace format](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-format.md#bytes)
//! (TRC-007).

use super::recorder::Code;
use super::{EventKind, LF, MAX_COUNT, Place, Position, RS, Value};
use crate::{base64, json};

/// One step as the deciding code gives it: everything an event holds but the
/// format version and the message ID, which the recorder adds (TRC-002).
pub(crate) struct Step<'a> {
    /// The step's place in the tree (TRC-012).
    pub(crate) position: &'a [u64],
    /// Fact, caution or hint (TRC-003).
    pub(crate) kind: EventKind,
    /// The code, from [Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md).
    pub(crate) code: &'a dyn Code,
    /// The outcome, for a code that has outcomes.
    pub(crate) outcome: Option<&'static str>,
    /// The parameters, in the order the code's entry lists them. Each count
    /// is at most 2^53−1.
    pub(crate) params: &'a [(&'static str, Value)],
    /// The sections the step applies, such as `RFC 7208 §4.6.4`.
    pub(crate) cite: &'a [&'static str],
    /// Whether the step decided its parent's outcome. The summary level sends
    /// the steps on the decided path from each top step (TRC-004), and the
    /// event doesn't hold this.
    pub(crate) decided: bool,
}

/// Appends `step` to `out` as one record: RS, the event, LF (RFC 7464 §2.2).
/// The members come in the order of Trace format, Events, and a member
/// without a value is left out.
pub(crate) fn write_event(step: &Step<'_>, message_id: Option<&str>, out: &mut Vec<u8>) {
    out.push(RS);
    out.extend_from_slice(b"{\"v\":[1,0]");
    if let Some(id) = message_id {
        out.extend_from_slice(b",\"msg\":");
        json::write_string(id, out);
    }
    out.extend_from_slice(b",\"pos\":");
    write_path(step.position, out);
    out.extend_from_slice(b",\"kind\":");
    let kind = match step.kind {
        EventKind::Fact => "fact",
        EventKind::Caution => "caution",
        EventKind::Hint => "hint",
    };
    json::write_string(kind, out);
    out.extend_from_slice(b",\"code\":");
    json::write_string(step.code.text(), out);
    if let Some(outcome) = step.outcome {
        out.extend_from_slice(b",\"outcome\":");
        json::write_string(outcome, out);
    }
    if !step.params.is_empty() {
        out.extend_from_slice(b",\"params\":{");
        for (index, (name, value)) in step.params.iter().enumerate() {
            separate(index, out);
            json::write_string(name, out);
            out.push(b':');
            value.write_json(out);
        }
        out.push(b'}');
    }
    if !step.cite.is_empty() {
        out.extend_from_slice(b",\"cite\":[");
        for (index, section) in step.cite.iter().enumerate() {
            separate(index, out);
            json::write_string(section, out);
        }
        out.push(b']');
    }
    out.push(b'}');
    out.push(LF);
}

/// Appends a position as a list of counts (Trace format, Positions).
fn write_path(path: &[u64], out: &mut Vec<u8>) {
    out.push(b'[');
    for (index, number) in path.iter().enumerate() {
        separate(index, out);
        write_count(*number, out);
    }
    out.push(b']');
}

/// Appends the comma before every item of a list or an object but the
/// first.
fn separate(index: usize, out: &mut Vec<u8>) {
    if index > 0 {
        out.push(b',');
    }
}

/// Appends a count in decimal digits, with no sign or leading zero. A count
/// over 2^53−1, the largest that I-JSON keeps exact (RFC 7493 §2.2), goes out
/// as 2^53−1, so the trace stays readable. No limit lets a check or a signing
/// count that far.
fn write_count(count: u64, out: &mut Vec<u8>) {
    // u64::MAX has 20 digits.
    let mut digits = [0_u8; 20];
    let mut rest = count.min(MAX_COUNT);
    let mut length = 0;
    for slot in digits.iter_mut().rev() {
        *slot = b'0' + (rest % 10) as u8;
        rest /= 10;
        length += 1;
        if rest == 0 {
            break;
        }
    }
    if let Some(text) = digits.get(digits.len() - length..) {
        out.extend_from_slice(text);
    }
}

impl Value {
    /// Appends the value to `out` in the JSON form of its type (Trace format,
    /// Values). [`Value::Unknown`] goes out as the JSON text it holds. Only
    /// `Event::parse` makes one, and the recorder never writes
    /// a parsed event, so its text never reaches a trace that assaytrum writes.
    pub(crate) fn write_json(&self, out: &mut Vec<u8>) {
        match self {
            Value::Count(count) => write_count(*count, out),
            Value::Number(text) | Value::Keyword(text) => json::write_string(text, out),
            Value::Boolean(true) => out.extend_from_slice(b"true"),
            Value::Boolean(false) => out.extend_from_slice(b"false"),
            Value::Position(Position { path }) => write_path(path, out),
            Value::Hash(bytes) => {
                out.push(b'"');
                base64::encode(bytes, out);
                out.push(b'"');
            }
            // Display writes an IPv4 address as a dotted quad and an IPv6
            // address in the text form of RFC 5952 §4, or in the mixed
            // notation of §5 for an IPv4-mapped address.
            Value::Address(address) => json::write_string(&address.to_string(), out),
            Value::Place(place) => place.write_json(out),
            Value::Data(data) => data.write_json(out),
            Value::List(values) => {
                out.push(b'[');
                for (index, value) in values.iter().enumerate() {
                    separate(index, out);
                    value.write_json(out);
                }
                out.push(b']');
            }
            Value::Unknown(text) => out.extend_from_slice(text),
        }
    }
}

impl Place {
    /// Appends the place as an object: `offset`, `line`, and `canonical` when
    /// the hash depends on the place (Trace format, The body).
    fn write_json(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"{\"offset\":");
        write_count(self.offset, out);
        out.extend_from_slice(b",\"line\":");
        write_count(self.line, out);
        if let Some(canonical) = self.canonical {
            out.extend_from_slice(b",\"canonical\":");
            write_count(canonical, out);
        }
        out.push(b'}');
    }
}

#[cfg(test)]
mod tests {
    use super::{Step, write_event};
    use crate::trace::recorder::{Code, TraceCode};
    use crate::trace::{Data, EventKind, Parties, Place, Position, Value};
    use std::net::IpAddr;

    /// The code `spf.term`, for the tests.
    struct Term;

    impl Code for Term {
        fn text(&self) -> &'static str {
            "spf.term"
        }
    }

    /// The record that `step` makes, as text.
    fn written(step: &Step<'_>, message_id: Option<&str>) -> String {
        let mut out = Vec::new();
        write_event(step, message_id, &mut out);
        String::from_utf8(out).unwrap()
    }

    /// The JSON form of `value`.
    fn value(value: &Value) -> String {
        let mut out = Vec::new();
        value.write_json(&mut out);
        String::from_utf8(out).unwrap()
    }

    /// TRC-007, TRC-014, RFC 4648 §4 and RFC 5952 §4: the members in their
    /// order, and one parameter of each value type (STEP-055, STEP-160).
    #[test]
    fn step_055_and_160_an_event_with_every_member() {
        let address: IpAddr = "2001:db8::1".parse().unwrap();
        let place = Place {
            offset: 1,
            line: 1,
            canonical: Some(0),
        };
        let sender = Parties {
            caller: false,
            dns: false,
            sender: true,
        };
        let data = Data {
            bytes: b"a.void.test".to_vec(),
            from: sender,
        };
        let params = [
            ("count", Value::Count(7)),
            (
                "number",
                Value::Number("123456789012345678901234567890".into()),
            ),
            ("keyword", Value::Keyword("pass".into())),
            ("flag", Value::Boolean(true)),
            ("step", Value::Position(Position { path: vec![3, 1] })),
            ("hash", Value::Hash(b"foob".to_vec())),
            ("client", Value::Address(address)),
            ("place", Value::Place(place)),
            ("domain", Value::Data(data)),
            (
                "counts",
                Value::List(vec![Value::Count(1), Value::Count(2)]),
            ),
        ];
        let step = Step {
            position: &[2, 1],
            kind: EventKind::Caution,
            code: &Term,
            outcome: Some("match"),
            params: &params,
            cite: &["RFC 7208 §5", "RFC 7208 §4.6.2"],
            decided: false,
        };
        let expected = concat!(
            "\u{1e}{\"v\":[1,0],\"msg\":\"4XyZ12\",\"pos\":[2,1],\"kind\":\"caution\",",
            "\"code\":\"spf.term\",\"outcome\":\"match\",\"params\":{\"count\":7,",
            "\"number\":\"123456789012345678901234567890\",\"keyword\":\"pass\",",
            "\"flag\":true,\"step\":[3,1],\"hash\":\"Zm9vYg==\",\"client\":\"2001:db8::1\",",
            "\"place\":{\"offset\":1,\"line\":1,\"canonical\":0},",
            "\"domain\":{\"text\":\"a.void.test\",\"from\":[\"sender\"]},\"counts\":[1,2]},",
            "\"cite\":[\"RFC 7208 §5\",\"RFC 7208 §4.6.2\"]}\n",
        );
        assert_eq!(written(&step, Some("4XyZ12")), expected);
    }

    /// TRC-007 and RFC 7493 §2.2: a member without a value is left out, `null`
    /// never appears, and a count stays within 2^53−1 (STEP-161).
    #[test]
    fn step_161_members_without_a_value_are_left_out() {
        let step = Step {
            position: &[],
            kind: EventKind::Fact,
            code: &TraceCode::Root,
            outcome: None,
            params: &[],
            cite: &[],
            decided: false,
        };
        let expected = "\u{1e}{\"v\":[1,0],\"pos\":[],\"kind\":\"fact\",\"code\":\"trace\"}\n";
        assert_eq!(written(&step, None), expected);
        let place = Place {
            offset: 4,
            line: 2,
            canonical: None,
        };
        assert_eq!(value(&Value::Place(place)), r#"{"offset":4,"line":2}"#);
        assert_eq!(value(&Value::Count(0)), "0");
        assert_eq!(value(&Value::Count(u64::MAX)), "9007199254740991");
    }

    /// RFC 4648 §4 and §10: hashes in base64 with padding, the test vectors of
    /// §10, and the symbols `+` and `/` (STEP-160).
    #[test]
    fn step_160_hashes_are_base64_with_padding() {
        let vectors: [(&[u8], &str); 8] = [
            (b"", r#""""#),
            (b"f", r#""Zg==""#),
            (b"fo", r#""Zm8=""#),
            (b"foo", r#""Zm9v""#),
            (b"foob", r#""Zm9vYg==""#),
            (b"fooba", r#""Zm9vYmE=""#),
            (b"foobar", r#""Zm9vYmFy""#),
            (b"\xfb\xff", r#""+/8=""#),
        ];
        for (bytes, expected) in vectors {
            assert_eq!(value(&Value::Hash(bytes.to_vec())), expected, "{bytes:?}");
        }
    }
}
