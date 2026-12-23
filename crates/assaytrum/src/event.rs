//! Reads trace events back (TRC-007). Every code owner lists the types of its parameters, so the
//! reader sits in the application layer
//! ([ADR 0111](https://github.com/photom/assaytrum/blob/main/docs/adr/0111-each-area-lists-the-parameter-types-of-its-trace-codes-and-event-parse-sits-in-the-application-layer.md)).

use crate::canonical::codes::BODY_CODES;
use crate::dkim::codes::DKIM_CODES;
#[cfg(feature = "unstable-dkim2")]
use crate::dkim2::codes::DKIM2_CODES;
use crate::dmarc::codes::DMARC_CODES;
use crate::dns::codes::DNS_CODES;
use crate::header::steps::HEADER_CODES;
use crate::json::Json;
use crate::spf::SPF_CODES;
use crate::trace::codes::{CodeEntry, ParamType};
use crate::trace::recorder::TRACE_CODES;
use crate::trace::{LF, RS, event_members, member, version_and_position};
use crate::{DocumentLimits, Event, EventKind, Param, Position, TraceError, Value, Version};

impl Event {
    /// Reads one event from one record of a trace.
    ///
    /// # Parameters
    ///
    /// - `record`: one record: one JSON text, with or without the RS before it
    ///   and the LF after it.
    /// - `limits`: the size and depth limits of
    ///   [Limits](https://github.com/photom/assaytrum/blob/main/docs/reference/design/limits.md#limits-outside-a-check-or-a-signing).
    ///
    /// # Validation
    ///
    /// | ID | Input | Rule | Error code | Requirement | Scenario |
    /// |---|---|---|---|---|---|
    /// | VAL-509 | `limits` | Each limit within its range, as [`DocumentLimits::validate`](crate::DocumentLimits::validate) checks them | [`trace.limits_invalid`](TraceError::LimitsInvalid), which carries the [`LimitsError`](crate::LimitsError) | PAR-004 | API-509 |
    /// | VAL-510 | `record` | One JSON text, which may have an RS before it and an LF after it, and no other RS or LF | [`trace.record_malformed`](TraceError::RecordMalformed) | TRC-007 | API-510 |
    /// | VAL-511 | `record` | The rules of VAL-503 to VAL-505 of [`sort_trace`](crate::sort_trace) | As VAL-503 to VAL-505 | TRC-007 | API-511 |
    /// | VAL-512 | `record` | `kind` is `fact`, `caution` or `hint`. `code` is one or more words joined by `.`, each of lowercase letters, digits and `_`. Where the event has them, `msg` is a string, `outcome` is such a word, `params` is an object and `cite` is a list of strings. Each parameter that this version of the library lists has the JSON form of its type ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md)) | [`trace.event_malformed`](TraceError::EventMalformed) | TRC-003, TRC-011 | API-512 |
    ///
    /// Requirements: TRC-007.
    pub fn parse(record: &[u8], limits: &DocumentLimits) -> Result<Event, TraceError> {
        if let Err(error) = limits.validate() {
            return Err(TraceError::LimitsInvalid(error));
        }
        let offset = 0;
        // A reader that splits a trace at each RS or at each LF leaves the other one (RFC 7464 §2).
        let text = match record {
            [RS, text @ .., LF] | [RS, text @ ..] | [text @ .., LF] | text => text,
        };
        if text.contains(&RS) || text.contains(&LF) {
            return Err(TraceError::RecordMalformed { offset });
        }
        let members = event_members(text, offset, limits.document_depth)?;
        let (version, position) = version_and_position(&members, offset)?;
        match event(version, position, &members) {
            Some(event) => Ok(event),
            None => Err(TraceError::EventMalformed { offset }),
        }
    }
}

/// The event of `members`, or `None` when one of them breaks VAL-512.
fn event(version: Version, position: Position, members: &[(String, Json)]) -> Option<Event> {
    let kind = match word(member(members, "kind")?)? {
        "fact" => EventKind::Fact,
        "caution" => EventKind::Caution,
        "hint" => EventKind::Hint,
        _ => return None,
    };
    let Json::String(code) = member(members, "code")? else {
        return None;
    };
    for part in code.split('.') {
        if !is_word(part) {
            return None;
        }
    }
    let message_id = match member(members, "msg") {
        None => None,
        Some(Json::String(id)) => Some(id.clone()),
        Some(_) => return None,
    };
    let outcome = match member(members, "outcome") {
        None => None,
        Some(outcome) => Some(word(outcome)?.to_owned()),
    };
    let params = match member(members, "params") {
        None => Vec::new(),
        Some(Json::Object(params)) => read_params(code, params)?,
        Some(_) => return None,
    };
    let mut cite = Vec::new();
    match member(members, "cite") {
        None => {}
        Some(Json::Array(sections)) => {
            for section in sections {
                let Json::String(section) = section else {
                    return None;
                };
                cite.push(section.clone());
            }
        }
        Some(_) => return None,
    }
    Some(Event {
        version,
        message_id,
        position,
        kind,
        code: code.clone(),
        outcome,
        params,
        cite,
    })
}

/// The word that `value` holds, or `None` for any other value.
fn word(value: &Json) -> Option<&str> {
    match value {
        Json::String(text) if is_word(text) => Some(text),
        _ => None,
    }
}

/// Whether `text` has the form of an outcome or of a part of a code: lowercase letters, digits
/// and `_`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#rules)).
fn is_word(text: &str) -> bool {
    for octet in text.bytes() {
        if !matches!(octet, b'a'..=b'z' | b'0'..=b'9' | b'_') {
            return false;
        }
    }
    !text.is_empty()
}

/// The parameters of an event with `code`: each listed one with its type, and each other one with
/// its JSON text. `None` when a listed one has another form than its type.
fn read_params(code: &str, params: &[(String, Json)]) -> Option<Vec<Param>> {
    let entry = entry(code);
    let mut read = Vec::with_capacity(params.len());
    for (name, value) in params {
        let value = match param_type(entry, name) {
            Some(listed) => listed.read(value)?,
            None => {
                let mut text = Vec::new();
                value.write(&mut text);
                Value::Unknown(text)
            }
        };
        let name = name.clone();
        read.push(Param { name, value });
    }
    Some(read)
}

/// The type of the parameter `name` in `entry`, if the entry lists it.
fn param_type(entry: Option<&CodeEntry>, name: &str) -> Option<ParamType> {
    for (listed, param_type) in entry?.params {
        if *listed == name {
            return Some(*param_type);
        }
    }
    None
}

/// The entry of `code` in the table of the area that its first part names
/// ([Modules](https://github.com/photom/assaytrum/blob/main/docs/reference/design/modules.md#trace-codes)).
fn entry(code: &str) -> Option<&'static CodeEntry> {
    let area = match code.split_once('.') {
        Some((area, _)) => area,
        None => code,
    };
    for entry in table(area) {
        if entry.code == code {
            return Some(entry);
        }
    }
    None
}

/// The entries of the codes of `area`, which its owner lists.
fn table(area: &str) -> &'static [CodeEntry] {
    match area {
        "trace" => TRACE_CODES,
        "spf" => SPF_CODES,
        "dkim" => DKIM_CODES,
        #[cfg(feature = "unstable-dkim2")]
        "dkim2" => DKIM2_CODES,
        "dmarc" => DMARC_CODES,
        "dns" => DNS_CODES,
        "header" => HEADER_CODES,
        "body" => BODY_CODES,
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::table;
    use crate::trace::page;
    use crate::{
        DocumentLimits, Event, EventKind, Limit, LimitsError, Position, TraceError, Value, Version,
    };

    /// The root event of a trace.
    const ROOT: &str = r#"{"v":[1,0],"msg":"q1","pos":[],"kind":"fact","code":"trace","params":{"level":"full","events":3,"cut_short":false}}"#;

    /// What `Event::parse` gives for `record` with the default limits.
    fn parse(record: &str) -> Result<Event, TraceError> {
        Event::parse(record.as_bytes(), &DocumentLimits::default())
    }

    /// The names and the values of the parameters of `event`.
    fn params(event: &Event) -> Vec<(&str, &Value)> {
        let mut params = Vec::new();
        for param in &event.params {
            params.push((param.name.as_str(), &param.value));
        }
        params
    }

    /// PAR-004: VAL-509.
    #[test]
    fn api_509_limits_are_checked_first() {
        let limits = DocumentLimits {
            document_depth: 65,
            ..DocumentLimits::default()
        };
        let error = Event::parse(ROOT.as_bytes(), &limits).unwrap_err();
        let TraceError::LimitsInvalid(LimitsError::OutOfRange { limit, .. }) = error else {
            panic!("{error:?}");
        };
        assert_eq!(limit, Limit::DocumentDepth);
    }

    /// TRC-007 and RFC 7464 §2.2: VAL-510.
    #[test]
    fn api_510_a_record_with_and_without_its_ends() {
        let event = parse(ROOT).unwrap();
        for (before, after) in [("\x1E", ""), ("", "\n"), ("\x1E", "\n")] {
            assert_eq!(parse(&format!("{before}{ROOT}{after}")), Ok(event.clone()));
        }
        let malformed = Err(TraceError::RecordMalformed { offset: 0 });
        assert_eq!(parse(&ROOT.replace(",\"pos\"", ",\n\"pos\"")), malformed);
        assert_eq!(parse(&format!("\x1E\x1E{ROOT}\n")), malformed);
        assert_eq!(parse(&format!("\x1E{ROOT}\n\n")), malformed);
    }

    /// TRC-007 and PAR-005: VAL-511.
    #[test]
    fn api_511_the_rules_that_sorting_checks() {
        let (offset, major) = (0, 2);
        let error = parse(&ROOT.replace("[1,0]", "[2,0]"));
        assert_eq!(error, Err(TraceError::VersionUnknown { offset, major }));
        assert_eq!(parse("[1,2]"), Err(TraceError::EventMalformed { offset }));
        let nested = format!("{}{}", "[".repeat(17), "]".repeat(17));
        assert_eq!(parse(&nested), Err(TraceError::TooDeep { offset }));
        let position = parse(&ROOT.replace("\"pos\":[]", "\"pos\":[3,0]"));
        assert_eq!(position, Err(TraceError::EventMalformed { offset }));
    }

    /// TRC-003, TRC-011 and the rules of Trace codes: VAL-512.
    #[test]
    fn api_512_members_of_another_shape() {
        for (from, to) in [
            (r#""kind":"fact""#, r#""kind":"note""#),
            (r#""kind":"fact","#, ""),
            (r#""code":"trace","#, ""),
            (r#""code":"trace""#, r#""code":"DKIM.verify""#),
            (r#""code":"trace""#, r#""code":"dkim..verify""#),
            (r#""code":"trace""#, r#""code":"""#),
            (r#""msg":"q1""#, r#""msg":1"#),
            (r#""code":"trace""#, r#""code":"trace","outcome":"Pass""#),
            (r#""code":"trace""#, r#""code":"trace","outcome":1"#),
            (r#""code":"trace""#, r#""code":"trace","cite":"§1""#),
            (r#""code":"trace""#, r#""code":"trace","cite":[1]"#),
            (
                r#"{"level":"full","events":3,"cut_short":false}"#,
                r#"["level"]"#,
            ),
            (r#""events":3"#, r#""events":-3"#),
            (r#""cut_short":false"#, r#""cut_short":"false""#),
            (r#""level":"full""#, r#""level":1"#),
        ] {
            let changed = ROOT.replace(from, to);
            assert_ne!(changed, ROOT, "{from}");
            let error = Err(TraceError::EventMalformed { offset: 0 });
            assert_eq!(parse(&changed), error, "{changed}");
        }
    }

    /// TRC-002, TRC-007 and TRC-014: each member in its field.
    #[test]
    fn step_258_an_event_reads_back() {
        let root = parse(ROOT).unwrap();
        assert_eq!(root.version, Version { major: 1, minor: 0 });
        assert_eq!(root.message_id.as_deref(), Some("q1"));
        assert_eq!(root.position, Position { path: vec![] });
        assert_eq!((root.kind, root.code.as_str()), (EventKind::Fact, "trace"));
        assert_eq!((root.outcome.as_ref(), root.cite.len()), (None, 0));
        let level = Value::Keyword("full".to_owned());
        let expected = [
            ("level", &level),
            ("events", &Value::Count(3)),
            ("cut_short", &Value::Boolean(false)),
        ];
        assert_eq!(params(&root), expected);
        let step = r#"{"v":[1,7],"pos":[3,1],"kind":"caution","code":"dkim2.a_b","outcome":"no_match","note":{},"cite":["RFC 6376 §3.7","RFC 8301 §3.2"]}"#;
        let step = parse(step).unwrap();
        assert_eq!(step.version, Version { major: 1, minor: 7 });
        assert_eq!((step.message_id, step.position.path), (None, vec![3, 1]));
        assert_eq!(step.kind, EventKind::Caution);
        assert_eq!(step.code, "dkim2.a_b");
        assert_eq!(step.outcome.as_deref(), Some("no_match"));
        assert_eq!(step.cite, ["RFC 6376 §3.7", "RFC 8301 §3.2"]);
        assert_eq!(step.params, []);
        let hint = parse(&ROOT.replace("fact", "hint")).unwrap();
        assert_eq!(hint.kind, EventKind::Hint);
    }

    /// TRC-011 and ADR 0034: the table of each area against its entries on the page.
    #[test]
    fn step_059_the_tables_hold_what_the_page_lists() {
        for area in ["trace", "spf", "dkim", "dmarc", "dns", "header", "body"] {
            page::check_table(area, table(area));
        }
        #[cfg(feature = "unstable-dkim2")]
        page::check_table("dkim2", table("dkim2"));
    }

    /// TRC-007 and ADR 0111: a parameter that no table lists keeps its JSON text.
    #[test]
    fn step_261_unlisted_parameters_keep_their_json() {
        let text =
            r#"{"a":null,"b":[true,false,-1.5e3],"c":{"d":"\u0041\"","e":[]},"later":{},"f":"x"}"#;
        let spaced = text.replace(',', " , ").replace(':', " : ");
        let event = r#"{"v":[1,0],"pos":[9],"kind":"fact","code":"arc.seal","params":PARAMS}"#;
        let event = parse(&event.replace("PARAMS", &spaced)).unwrap();
        let mut unknown = Vec::new();
        for text in [
            "null",
            "[true,false,-1.5e3]",
            r#"{"d":"A\"","e":[]}"#,
            "{}",
            r#""x""#,
        ] {
            unknown.push(Value::Unknown(text.as_bytes().to_vec()));
        }
        let mut expected = Vec::new();
        for (name, value) in ["a", "b", "c", "later", "f"].into_iter().zip(&unknown) {
            expected.push((name, value));
        }
        assert_eq!(params(&event), expected);
        let root = parse(&ROOT.replace(r#""events""#, r#""later":7,"events""#)).unwrap();
        let seven = Value::Unknown(b"7".to_vec());
        assert_eq!(
            params(&root)[1..3],
            [("later", &seven), ("events", &Value::Count(3))]
        );
        let later = parse(&ROOT.replace(r#""trace""#, r#""trace.later""#)).unwrap();
        let level = Value::Unknown(b"\"full\"".to_vec());
        assert_eq!(params(&later)[0], ("level", &level));
    }
}
