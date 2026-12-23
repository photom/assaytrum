//! The English renderer of trace events. It reads the English texts that
//! each context gives for its own codes, so it sits in the application layer
//! ([ADR 0112](https://github.com/photom/assaytrum/blob/main/docs/adr/0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md)).

use crate::canonical::codes::BODY_TEXTS;
use crate::dkim::codes::DKIM_TEXTS;
#[cfg(feature = "unstable-dkim2")]
use crate::dkim2::codes::DKIM2_TEXTS;
use crate::dmarc::codes::DMARC_TEXTS;
use crate::dns::codes::DNS_TEXTS;
use crate::header::steps::HEADER_TEXTS;
use crate::spf::SPF_TEXTS;
use crate::trace::codes::Text;
use crate::trace::recorder::TRACE_TEXTS;
use crate::{Event, Value, base64};

impl Event {
    /// The English text of the event, as
    /// [Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#english-texts)
    /// gives it.
    ///
    /// The text is one line. It shows each value that a sender, a DNS
    /// publisher or the caller controls in double quotes, with escapes for
    /// the characters that don't print. A caller that shows the text in
    /// another format, such as HTML, escapes it for that format (TRC-013).
    ///
    /// A code the renderer doesn't know renders as the code, the outcome and
    /// the parameters. An `Event` is valid once parsed, so this method has no
    /// rule to check (STEP-267).
    ///
    /// Requirements: TRC-011, TRC-013.
    pub fn render_english(&self) -> String {
        let mut out = String::new();
        for Text(code, conditions, text) in texts(&self.code) {
            // The first text that applies comes first, and the ones after it start with a space.
            if *code == self.code
                && text.starts_with(' ') != out.is_empty()
                && self.meets(conditions)
            {
                self.fill(text, &mut out);
            }
        }
        if out.is_empty() {
            self.list_params(&mut out);
        }
        out
    }

    /// Whether the event meets each of `conditions`.
    fn meets(&self, conditions: &[(&str, &str)]) -> bool {
        for (name, word) in conditions {
            let held = match (*name, self.param(name)) {
                ("outcome", _) => self.outcome.as_deref() == Some(word),
                (_, Some(Value::Keyword(keyword))) => keyword == word,
                (_, Some(Value::Boolean(value))) => value.to_string() == *word,
                _ => false,
            };
            if !held {
                return false;
            }
        }
        true
    }

    /// The value of the parameter `name`.
    fn param(&self, name: &str) -> Option<&Value> {
        for param in &self.params {
            if param.name == name {
                return Some(&param.value);
            }
        }
        None
    }

    /// Appends `text` with the value of each name in braces, or nothing when the event lacks one.
    fn fill(&self, text: &str, out: &mut String) {
        let start = out.len();
        let mut rest = text;
        while let Some((before, after)) = rest.split_once('{')
            && let Some((name, after)) = after.split_once('}')
        {
            out.push_str(before);
            match (name, &self.outcome, self.param(name)) {
                ("outcome", Some(outcome), _) => out.push_str(outcome),
                (_, _, Some(value)) => write_value(value, out),
                _ => return out.truncate(start),
            }
            rest = after;
        }
        out.push_str(rest);
    }

    /// Appends the code, the outcome and the parameters, for an event with no text.
    fn list_params(&self, out: &mut String) {
        out.push_str(&self.code);
        if let Some(outcome) = &self.outcome {
            out.push_str(": ");
            out.push_str(outcome);
        }
        for (index, param) in self.params.iter().enumerate() {
            out.push_str(if index == 0 { " (" } else { ", " });
            write_printing(param.name.as_bytes(), &[], out);
            out.push(' ');
            write_value(&param.value, out);
        }
        if !self.params.is_empty() {
            out.push(')');
        }
    }
}

/// The texts of the area that `code` names in its first part
/// ([Modules](https://github.com/photom/assaytrum/blob/main/docs/reference/design/modules.md#trace-codes)).
fn texts(code: &str) -> &'static [Text] {
    match code.split('.').next() {
        Some("trace") => TRACE_TEXTS,
        Some("spf") => SPF_TEXTS,
        Some("dkim") => DKIM_TEXTS,
        #[cfg(feature = "unstable-dkim2")]
        Some("dkim2") => DKIM2_TEXTS,
        Some("dmarc") => DMARC_TEXTS,
        Some("header") => HEADER_TEXTS,
        Some("body") => BODY_TEXTS,
        Some("dns") => DNS_TEXTS,
        _ => &[],
    }
}

/// Appends `value` in the form that Trace codes, English texts, gives its type.
fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Count(count) => out.push_str(&count.to_string()),
        Value::Number(text) | Value::Keyword(text) => out.push_str(text),
        Value::Boolean(value) => out.push_str(&value.to_string()),
        Value::Hash(hash) => {
            let mut text = Vec::new();
            base64::encode(hash, &mut text);
            write_printing(&text, JSON_KEEPS, out);
        }
        Value::Address(address) => out.push_str(&address.to_string()),
        Value::Place(place) => {
            out.push_str(&format!("offset {}, line {}", place.offset, place.line));
            if let Some(canonical) = place.canonical {
                out.push_str(&format!(", canonical offset {canonical}"));
            }
        }
        Value::Data(data) => {
            out.push('"');
            write_printing(&data.bytes, &['\''], out);
            out.push('"');
        }
        Value::List(values) if values.is_empty() => out.push_str("none"),
        Value::List(values) => {
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                if let Value::List(_) = value {
                    out.push('[');
                    write_value(value, out);
                    out.push(']');
                } else {
                    write_value(value, out);
                }
            }
        }
        Value::Position(_) | Value::Unknown(_) => {
            let mut json = Vec::new();
            value.write_json(&mut json);
            write_printing(&json, JSON_KEEPS, out);
        }
    }
}

/// The characters that JSON text keeps although Rust escapes them.
const JSON_KEEPS: &[char] = &['\'', '"', '\\'];

/// Appends `bytes`, with an escape for each character that doesn't print, unless `keeps` holds it,
/// and `\x` with two hex digits for each byte outside UTF-8. A combining mark at the start is an
/// escape too.
fn write_printing(bytes: &[u8], keeps: &[char], out: &mut String) {
    for chunk in bytes.utf8_chunks() {
        for part in chunk.valid().split_inclusive(keeps) {
            // The part ends with the character that `keeps` holds, or it has none.
            let text = part.trim_end_matches(keeps);
            out.extend(text.escape_debug());
            out.extend(part.strip_prefix(text));
        }
        for byte in chunk.invalid() {
            out.push_str(&format!("\\x{byte:x}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::texts;
    use crate::trace::page;
    use crate::{DocumentLimits, Event};

    /// The text of an event with the members `members` after its position.
    fn english(members: &str) -> String {
        let record = format!(r#"{{"v":[1,0],"pos":[3],"kind":"fact",{members}}}"#);
        let event = Event::parse(record.as_bytes(), &DocumentLimits::default()).unwrap();
        event.render_english()
    }

    /// TRC-011 and ADR 0112: the texts of each area against the page.
    #[test]
    fn step_268_the_texts_are_those_of_the_page() {
        for area in ["trace", "spf", "dkim", "dmarc", "dns", "header", "body"] {
            page::check_texts(area, texts(area));
        }
        #[cfg(feature = "unstable-dkim2")]
        page::check_texts("dkim2", texts("dkim2"));
    }

    /// TRC-011 and ADR 0112: the first text that applies, then each addition that applies.
    #[test]
    fn step_265_the_texts_that_apply() {
        let root = r#""code":"trace","params":{"level":"full","events":3,"cut_short":CUT}"#;
        let text = "Trace at the full level. Events: 3.";
        assert_eq!(english(&root.replace("CUT", "false")), text);
        let cut = format!("{text} A size limit cut the trace short.");
        assert_eq!(english(&root.replace("CUT", "true")), cut);
        let section = r#""code":"header.section","outcome":"permerror","params":{"input":"whole_message","fields":1,"malformed":0,"limit":"header_field_size"}"#;
        let text = "The header section reached the limit header_field_size.";
        assert_eq!(english(section), text);
    }

    /// TRC-011 and TRC-013: the form of each type, and escapes for what could hide the end of a
    /// value from outside.
    #[test]
    fn step_266_values_in_the_text() {
        let place = r#""code":"body.cut","params":{"place":{"offset":3,"line":2,"canonical":4}}"#;
        let text = "l= cuts the body at offset 3, line 2, canonical offset 4.";
        assert_eq!(english(place), text);
        let raw = r#""code":"header.malformed","params":{"raw":{DATA,"from":["sender"]},"line":7}"#;
        for (data, shown) in [
            (r#""text":"it's é""#, r#""it's é""#),
            (
                r#""text":"a\"\\\n\u001b\u202e""#,
                r#""a\"\\\n\u{1b}\u{202e}""#,
            ),
            (
                r#""text":"\u061c\u200e\u200f\u202a\u202b\u202c\u202d""#,
                r#""\u{61c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}""#,
            ),
            (
                r#""text":"\u2066\u2067\u2068\u2069\u200b\u2028""#,
                r#""\u{2066}\u{2067}\u{2068}\u{2069}\u{200b}\u{2028}""#,
            ),
            (r#""text":"\u0301e\u0301""#, "\"\\u{301}e\u{301}\""),
            (r#""base64url":"Yf_D""#, r#""a\xff\xc3""#),
        ] {
            let text = format!("Line 7 isn't a header field: {shown}");
            assert_eq!(english(&raw.replace("DATA", data)), text);
        }
    }

    /// TRC-007 and TRC-011: an event with no text gives its code, outcome and parameters.
    #[test]
    fn step_267_an_event_with_no_text() {
        let unknown = r#""code":"arc.seal","outcome":"pass","params":{"i":1,"d":"a\u0085\n"}"#;
        assert_eq!(english(unknown), r#"arc.seal: pass (i 1, d "a\u{85}\n")"#);
        assert_eq!(english(r#""code":"arc""#), "arc");
        let name = r#""code":"arc","params":{"a\"\n":true}"#;
        assert_eq!(english(name), r#"arc (a\"\n true)"#);
        let records = r#""code":"dns.txt","params":{"records":[[],[{"text":"x","from":["dns"]},{"text":"","from":["dns"]}]],"limit":"answer_size"}"#;
        let text = r#"dns.txt (records [none], ["x", ""], limit answer_size)"#;
        assert_eq!(english(records), text);
    }
}
