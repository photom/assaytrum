//! The writer of Authentication-Results header fields (RFC 8601 §2.2): the items of each result,
//! the form of each property value, and the lines
//! ([Authentication-Results](https://github.com/photom/assaytrum/blob/main/docs/reference/design/authentication-results.md)).
//! What a sender controls can't end the field or its line (THR-023).

use super::AuthservId;
use super::values::{address, value};
use crate::header::lines::{Lines, width};
use crate::{FieldForm, HeaderFieldOut};

/// The name of the field.
const NAME: &str = "Authentication-Results";

/// The most octets of a property's value, before quoting: those of the longest address, with 64
/// for its local part and 255 for its domain (RFC 5321 §4.5.3.1). Its line stays within the 998
/// octets of RFC 5322 §2.1.1 even when each octet needs a backslash (ADR 0114).
const VALUE_OCTETS: usize = 320;

/// The most characters of a text in a comment, before escaping. Its line stays within 998 octets
/// even when each of them needs a backslash (ADR 0117).
#[cfg(feature = "unstable-dkim2")]
const TEXT_CHARACTERS: usize = 400;

/// The characters that a longer text keeps at its start. `...` and its end fill the rest of
/// `TEXT_CHARACTERS`.
#[cfg(feature = "unstable-dkim2")]
const TEXT_START: usize = 200;

/// One result as the items that a line can end between: the method with its result, the comments,
/// the reason and the properties.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResultItems {
    items: Vec<Vec<u8>>,
}

impl ResultItems {
    /// The result `result` of `method`.
    pub(super) fn new(method: &str, result: &str) -> ResultItems {
        ResultItems {
            items: vec![format!("{method}={result}").into_bytes()],
        }
    }

    /// Adds a comment. `text` is a fixed text with no parenthesis or backslash.
    pub(super) fn comment(&mut self, text: &str) {
        self.items.push(format!("({text})").into_bytes());
    }

    /// Adds a comment with `text`, which can hold what a sender or a DNS publisher wrote. A
    /// character that not every comment can hold shows as `?`: a control character (RFC 5322
    /// §3.2.2), or one outside ASCII (RFC 6532 §3.2). A line can end at each space (ADR 0117).
    #[cfg(feature = "unstable-dkim2")]
    pub(super) fn escaped_comment(&mut self, text: &str) {
        let mut item = String::from("(");
        for character in shortened(text).chars() {
            match character {
                // The other spaces of a run start the next item, so no line holds white space alone.
                ' ' if !item.is_empty() && !item.ends_with(' ') => {
                    self.items.push(core::mem::take(&mut item).into_bytes());
                }
                '(' | ')' | '\\' => {
                    item.push('\\');
                    item.push(character);
                }
                ' '..='~' => item.push(character),
                _ => item.push('?'),
            }
        }
        item.push(')');
        self.items.push(item.into_bytes());
    }

    /// Adds the reason, a fixed phrase with no quote or backslash (AR-002).
    pub(super) fn reason(&mut self, phrase: &'static str) {
        self.items.push(format!("reason=\"{phrase}\"").into_bytes());
    }

    /// Adds the property `name` with a domain or an address as its value. An address is bare,
    /// because an email identity has to use that alternative of `pvalue` (RFC 8601 §2.2).
    pub(super) fn address(&mut self, name: &str, text: &[u8]) {
        let bare = match address(text, 0, 0) {
            // An address reads without the CFWS around its words, so one with CFWS isn't bare.
            Ok((read, _)) => read == text,
            Err(_) => false,
        };
        self.property(name, text, bare);
    }

    /// Adds the property `name` with a word as its value, such as a selector.
    pub(super) fn word(&mut self, name: &str, text: &[u8]) {
        let bare = match value(text, 0) {
            // A quoted-string reads as its text without the quotes, so it isn't bare.
            Ok(Some((read, _))) => read == text,
            Ok(None) | Err(_) => false,
        };
        self.property(name, text, bare);
    }

    /// Adds the property `name` with `text`, as it stands when it is `bare`, and as a
    /// quoted-string otherwise. Leaves out a property over `VALUE_OCTETS`, and one that can't stand
    /// in the field: one that isn't UTF-8 (RFC 6532 §3.2), or one with a control character, which
    /// an address may hold in its local part (RFC 5322 §4.1).
    fn property(&mut self, name: &str, text: &[u8], bare: bool) {
        if text.len() > VALUE_OCTETS || core::str::from_utf8(text).is_err() {
            return;
        }
        let mut item = format!("{name}=").into_bytes();
        if bare && !has_control(text) {
            item.extend_from_slice(text);
        } else if !push_quoted(text, &mut item) {
            return;
        }
        self.items.push(item);
    }
}

/// `text`, with `...` in place of its middle when it is longer than `TEXT_CHARACTERS`. The fixed
/// words of a DKIM2 text stand at both ends.
#[cfg(feature = "unstable-dkim2")]
fn shortened(text: &str) -> String {
    let characters = text.chars().count();
    if characters <= TEXT_CHARACTERS {
        return text.to_owned();
    }
    let mut short = String::new();
    // The end begins where its characters, `...` and the start come to `TEXT_CHARACTERS`.
    let end = characters.saturating_sub(TEXT_CHARACTERS - TEXT_START - "...".len());
    for (index, character) in text.chars().enumerate() {
        if index == TEXT_START {
            short.push_str("...");
        }
        if index < TEXT_START || index >= end {
            short.push(character);
        }
    }
    short
}

/// Whether `text` holds a control character other than a tab.
fn has_control(text: &[u8]) -> bool {
    for octet in text {
        if octet.is_ascii_control() && *octet != b'\t' {
            return true;
        }
    }
    false
}

/// Adds `text`, in UTF-8, to `item` as a quoted-string without the CRLF of its folds, and returns
/// whether one can hold it: no control character but the tab (RFC 5322 §3.2.4 and §4).
fn push_quoted(text: &[u8], item: &mut Vec<u8>) -> bool {
    item.push(b'"');
    let mut rest = text;
    loop {
        rest = match rest {
            [b'\r', b'\n', after @ ..] if matches!(after.first(), Some(b' ' | b'\t')) => after,
            [octet, ..] if octet.is_ascii_control() && *octet != b'\t' => return false,
            [octet, after @ ..] => {
                if matches!(octet, b'"' | b'\\') {
                    item.push(b'\\');
                }
                item.push(*octet);
                after
            }
            [] => break,
        };
    }
    item.push(b'"');
    true
}

/// The field with the authserv-id `id`, `comment` after it, and `results` in order, each on a new
/// line, in `form`. A line ends before an item that would pass 78 characters. With no result, the
/// field says `none`.
pub(super) fn field(
    id: &AuthservId,
    comment: Option<&str>,
    results: &[ResultItems],
    form: FieldForm,
) -> HeaderFieldOut {
    let mut lines = Lines::new(NAME, form);
    lines.push(id.as_bytes());
    if let Some(comment) = comment {
        // The parentheses and the `;`.
        lines.start(width(comment.as_bytes()).saturating_add(3));
        lines.push(format!("({comment})").as_bytes());
    }
    for (index, result) in results.iter().enumerate() {
        lines.push(b";");
        lines.fold();
        let last_result = index + 1 == results.len();
        for (index, item) in result.items.iter().enumerate() {
            if index > 0 {
                let semicolon = index + 1 == result.items.len() && !last_result;
                lines.start(width(item).saturating_add(usize::from(semicolon)));
            }
            lines.push(item);
        }
    }
    if results.is_empty() {
        lines.push(b"; none");
    }
    HeaderFieldOut::new(NAME.to_owned(), lines.into_value())
}

/// `result` as the field writes it, without its line breaks, for the tests of each method.
#[cfg(test)]
pub(super) fn line(result: ResultItems) -> String {
    let id = AuthservId::new(b"id").unwrap();
    let out = field(&id, None, &[result], FieldForm::default());
    let text = String::from_utf8(out.value().to_vec()).unwrap();
    let text = text.strip_prefix(" id;\r\n\t").unwrap();
    text.replace("\r\n\t", " ")
}

#[cfg(test)]
mod tests {
    use super::super::AuthservId;
    use super::super::parser::payload;
    use super::{ResultItems, field};
    use crate::{FieldForm, LeadingSpace, LineBreak};

    /// The property `x.y` with `text` as an address or a word, as the field writes it, or nothing
    /// when it is left out. What the field holds reads back as the value `read`.
    fn written(text: &[u8], is_address: bool, read: &[u8]) -> Option<String> {
        let mut result = ResultItems::new("x", "pass");
        if is_address {
            result.address("x.y", text);
        } else {
            result.word("x.y", text);
        }
        let item = result.items.get(1).cloned();
        let id = AuthservId::new(b"mx.void.test").unwrap();
        let out = field(&id, None, &[result], FieldForm::default());
        let parsed = payload(out.value(), 1).unwrap();
        assert_eq!(parsed.authserv_id, b"mx.void.test");
        let property = parsed.results.first().unwrap().properties.first();
        assert_eq!(property.is_some(), item.is_some());
        if let Some(property) = property {
            assert_eq!(property.value, read);
        }
        Some(String::from_utf8(item?).unwrap())
    }

    /// RFC 8601 §2.2 and §2.7.1, RFC 6376 §3.5, RFC 5322 §3.4.1 and RFC 2045 §5.1.
    #[test]
    fn arh_040_bare_values() {
        let addresses = [
            "void.test",
            "@void.test",
            "\"a b\"@void.test",
            "\"a\tb\"@void.test",
            "ü@例え.test",
        ];
        for text in addresses {
            let item = written(text.as_bytes(), true, text.as_bytes());
            assert_eq!(item, Some(format!("x.y={text}")));
        }
        let words = ["rsa-sha256", "a_b", "void.test."];
        for text in words {
            let item = written(text.as_bytes(), false, text.as_bytes());
            assert_eq!(item, Some(format!("x.y={text}")));
        }
    }

    /// RFC 8601 §2.2, RFC 5322 §3.2.4 and RFC 6532 §3.2.
    #[test]
    fn arh_041_quoted_values() {
        let addresses = [
            ("d_e.void.test", "d_e.void.test"),
            ("void.test.", "void.test."),
            ("a(c)@void.test", "a(c)@void.test"),
            ("a . b@void.test", "a . b@void.test"),
            ("void.test (c", "void.test (c"),
            ("[192.0.2.1]", "[192.0.2.1]"),
            ("test", "test"),
            ("a\"; b=c\\", "a\\\"; b=c\\\\"),
            ("void\r\n\t.test", "void\t.test"),
        ];
        for (text, quoted) in addresses {
            let read = text.replace("\r\n", "");
            let item = written(text.as_bytes(), true, read.as_bytes());
            assert_eq!(item, Some(format!("x.y=\"{quoted}\"")));
        }
        for text in ["", "a/b", "例え", "a b"] {
            let item = written(text.as_bytes(), false, text.as_bytes());
            assert_eq!(item, Some(format!("x.y=\"{text}\"")));
        }
        assert_eq!(
            written(b"\"a\"", false, b"\"a\"").unwrap(),
            r#"x.y="\"a\"""#
        );
    }

    /// THR-023, RFC 5322 §2.1.1 and §4, and RFC 6532 §3.2 and §3.4: a value that can't stand in
    /// the field leaves its property out.
    #[test]
    fn arh_042_values_that_are_left_out() {
        let values: [&[u8]; 12] = [
            b"a\r\nb",
            b"a\nb: c",
            b"a\0",
            b"a\x7F",
            b"a\xFF",
            b"a\xFF@void.test",
            b"a\r\n",
            // Local parts that hold a control character in the obsolete syntax of RFC 5322 §4.1.
            b"\"\\\nb: c\"@void.test",
            b"\"\\\r\"@void.test",
            b"\"\\\0\"@void.test",
            b"\"\x01\"@void.test",
            b"\"\x7F\"@void.test",
        ];
        for text in values {
            assert_eq!(written(text, true, b""), None, "{text:?}");
            assert_eq!(written(text, false, b""), None, "{text:?}");
        }
        // The line of the longest value holds a tab, the name, the value with its quotes and
        // backslashes, and a semicolon.
        let longest = [b'"'; 320];
        let item = written(&longest, false, &longest).unwrap();
        let line = ["\t", item.as_str(), ";"].concat();
        assert!(line.len() <= 998);
        assert_eq!(written(&[b'a'; 321], false, b""), None);
    }

    /// The value of a field in the form of a milter with `comment` after an authserv-id of 40
    /// characters, and one result for each length in `helos`, with a value of that length.
    fn lines(comment: &str, helos: &[usize]) -> String {
        let id = AuthservId::new(&[b'm'; 40]).unwrap();
        let mut results = Vec::new();
        for length in helos {
            let mut result = ResultItems::new("spf", "pass");
            result.comment("a comment");
            result.reason("mechanism matched");
            result.word("smtp.helo", "ü".repeat(*length).as_bytes());
            results.push(result);
        }
        let form = FieldForm {
            folds: LineBreak::Lf,
            leading_space: LeadingSpace::Removed,
        };
        let out = field(&id, Some(comment), &results, form);
        assert_eq!(out.name(), "Authentication-Results");
        String::from_utf8(out.value().to_vec()).unwrap()
    }

    /// RFC 5322 §2.1.1 and §2.2.3, RFC 6532 §3.4 and STR-009: each result starts a line, and a
    /// line ends before an item that would pass 78 characters, counting the `;` after it.
    #[test]
    fn arh_043_lines() {
        let id = "m".repeat(40);
        let result = "\n\tspf=pass (a comment) reason=\"mechanism matched\"";
        let (full, over) = ("ü".repeat(16), "ü".repeat(17));
        let last = "ü".repeat(18);
        let expected = format!(
            "{id} (cccccccccc);{result} smtp.helo=\"{full}\";{result}\n\tsmtp.helo=\"{over}\";\
             {result} smtp.helo=\"{over}\""
        );
        assert_eq!(lines("cccccccccc", &[16, 17, 17]), expected);
        let expected = format!("{id}\n\t(ccccccccccc);{result}\n\tsmtp.helo=\"{last}\"");
        assert_eq!(lines("ccccccccccc", &[18]), expected);
        assert_eq!(lines("c", &[]), format!("{id} (c); none"));
    }
}
