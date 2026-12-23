//! The parameters of trace codes and their types (TRC-011,
//! [ADR 0111](https://github.com/photom/assaytrum/blob/main/docs/adr/0111-each-area-lists-the-parameter-types-of-its-trace-codes-and-event-parse-sits-in-the-application-layer.md)).

use super::{Data, Place, Value, count, member, position};
use crate::base64;
use crate::json::Json;

/// What the event of one code holds, as its entry in
/// [Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md)
/// gives it.
pub(crate) struct CodeEntry {
    /// The code, such as `spf.term`.
    pub(crate) code: &'static str,
    /// The parameters and their types, in the order the event holds them.
    pub(crate) params: &'static [(&'static str, ParamType)],
}

/// One English text of a code: the code, the conditions, and the text
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#english-texts)).
///
/// A condition is a name and a word. The name is `outcome` or a parameter, a keyword or a boolean.
/// In the text, each name in braces is `outcome` or a parameter.
pub(crate) struct Text(
    pub(crate) &'static str,
    pub(crate) &'static [(&'static str, &'static str)],
    pub(crate) &'static str,
);

/// The type of a parameter
/// ([Trace format](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-format.md#values)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParamType {
    Count,
    Number,
    Keyword,
    Boolean,
    Position,
    Hash,
    Address,
    Place,
    Data,
    List(&'static ParamType),
}

impl ParamType {
    /// The value that `value` holds in the JSON form of this type, or `None` when it has another
    /// form.
    pub(crate) fn read(self, value: &Json) -> Option<Value> {
        let read = match (self, value) {
            (ParamType::Count, value) => Value::Count(count(value)?),
            (ParamType::Number, Json::String(text)) if is_number(text) => {
                Value::Number(text.clone())
            }
            (ParamType::Keyword, Json::String(text)) if is_keyword(text) => {
                Value::Keyword(text.clone())
            }
            (ParamType::Boolean, Json::Bool(value)) => Value::Boolean(*value),
            (ParamType::Position, value) => Value::Position(position(value)?),
            // The decoder of the DKIM tags skips folds, which a hash of the trace never holds.
            (ParamType::Hash, Json::String(text)) if is_keyword(text) => {
                Value::Hash(base64::decode(text.as_bytes()).ok()?)
            }
            (ParamType::Address, Json::String(text)) => Value::Address(text.parse().ok()?),
            (ParamType::Place, value) => Value::Place(Place::from_json(value)?),
            (ParamType::Data, value) => Value::Data(Data::from_json(value)?),
            (ParamType::List(of), Json::Array(items)) => {
                let mut values = Vec::with_capacity(items.len());
                for item in items {
                    values.push(of.read(item)?);
                }
                Value::List(values)
            }
            _ => return None,
        };
        Some(read)
    }
}

impl Place {
    /// Reads a place of the trace format: `offset`, `line` from 1, and `canonical` when the event
    /// has it (Trace format, The body). `None` for any other shape.
    pub(crate) fn from_json(value: &Json) -> Option<Place> {
        let Json::Object(members) = value else {
            return None;
        };
        let line = count(member(members, "line")?)?;
        if line == 0 {
            return None;
        }
        let canonical = match member(members, "canonical") {
            None => None,
            Some(canonical) => Some(count(canonical)?),
        };
        Some(Place {
            offset: count(member(members, "offset")?)?,
            line,
            canonical,
        })
    }
}

/// Whether `text` is a number: decimal digits.
fn is_number(text: &str) -> bool {
    for octet in text.bytes() {
        if !octet.is_ascii_digit() {
            return false;
        }
    }
    !text.is_empty()
}

/// Whether `text` can be a keyword: visible US-ASCII characters, such as `permerror`,
/// `rsa-sha256` and `US-ASCII`.
fn is_keyword(text: &str) -> bool {
    for octet in text.bytes() {
        if !octet.is_ascii_graphic() {
            return false;
        }
    }
    !text.is_empty()
}

#[cfg(test)]
mod tests {
    use super::ParamType;
    use crate::{Data, Parties, Place, Position, Value, json};

    /// Lists of lists of data, the deepest type of Trace codes.
    const RECORDS: ParamType = ParamType::List(&ParamType::List(&ParamType::Data));

    /// A place with the offset 0 and the line 1.
    fn place(canonical: Option<u64>) -> Value {
        Value::Place(Place {
            offset: 0,
            line: 1,
            canonical,
        })
    }

    /// TRC-007 and the types of Trace format: each value reads back as it was written.
    #[test]
    fn step_259_each_type_reads_back() {
        let from = Parties {
            caller: false,
            dns: true,
            sender: false,
        };
        let bytes = b"\xFFv=spf1".to_vec();
        let data = Value::Data(Data { bytes, from });
        let records = Value::List(vec![
            Value::List(vec![data.clone(), data.clone()]),
            Value::List(vec![]),
        ]);
        let path = vec![3, 1];
        for (param_type, value) in [
            (ParamType::Count, Value::Count((1 << 53) - 1)),
            (ParamType::Number, Value::Number("0".repeat(76))),
            (ParamType::Keyword, Value::Keyword("US-ASCII".to_owned())),
            (ParamType::Boolean, Value::Boolean(true)),
            (ParamType::Position, Value::Position(Position { path })),
            (ParamType::Hash, Value::Hash(vec![0xFB; 32])),
            (ParamType::Address, Value::Address([192, 0, 2, 1].into())),
            (
                ParamType::Address,
                Value::Address("2001:db8::1".parse().unwrap()),
            ),
            (
                ParamType::Address,
                Value::Address("::ffff:192.0.2.1".parse().unwrap()),
            ),
            (ParamType::Place, place(None)),
            (ParamType::Place, place(Some(7))),
            (ParamType::Data, data),
            (RECORDS, records),
        ] {
            let mut text = Vec::new();
            value.write_json(&mut text);
            let read = param_type.read(&json::read(&text, 16).unwrap());
            assert_eq!(read, Some(value));
        }
    }

    /// TRC-007, RFC 4648 §3.3 and RFC 7493 §2.2: a value of another form isn't of the type.
    #[test]
    fn step_260_values_of_another_form() {
        for (param_type, texts) in [
            (
                ParamType::Count,
                &["-1", "1.5", "9007199254740992", r#""1""#][..],
            ),
            (ParamType::Number, &["1", r#""""#, r#""-1""#]),
            (ParamType::Keyword, &["1", r#""""#, r#""a b""#]),
            (ParamType::Boolean, &[r#""true""#, "1", "null"]),
            (ParamType::Position, &["[3,0]", "3", r#"["3"]"#]),
            (
                ParamType::Hash,
                &[r#""+/8""#, r#""+ /8=""#, r#""-_8=""#, "1"],
            ),
            (
                ParamType::Address,
                &[r#""192.0.2.0/24""#, r#""void.test""#, "1"],
            ),
            (
                ParamType::Place,
                &[
                    r#"{"offset":0}"#,
                    r#"{"line":1}"#,
                    r#"{"offset":0,"line":0}"#,
                    r#"{"offset":0,"line":1,"canonical":"7"}"#,
                    "[0,1]",
                ],
            ),
            (ParamType::Data, &[r#"{"text":"x"}"#, r#""x""#]),
            (RECORDS, &[r#"[[],{"text":"x"}]"#, "[[1]]", "1"]),
        ] {
            for text in texts {
                let value = json::read(text.as_bytes(), 16).unwrap();
                assert_eq!(param_type.read(&value), None, "{param_type:?} {text}");
            }
        }
    }
}
