//! The words and values of an Authentication-Results field (RFC 8601 §2.2): keywords, digits,
//! tokens and quoted-strings, property values and the CFWS between them. The `CFWS` and the
//! quoted-strings of that ABNF come from RFC 5322, so the header address parser reads them.
//! Nothing here repairs its input (ADR 0010).

use crate::address::dkim::signing_domain;
use crate::address::envelope::{Octets, PathError};
use crate::address::header::{AddressError, atext, cfws, quoted_string};
use crate::trace::wide;
use crate::{Limit, ParseError};

/// The input that each error names (PAR-001).
const INPUT: &str = "Authentication-Results field";

/// The `tspecials` of RFC 2045 §5.1, which a token can't hold.
const TSPECIALS: &[u8] = b"()<>@,;:\\\"/[]?=";

/// Reads `ptype "." property "="` at `at`, the start of a property, and gives the two names and the
/// offset of its value.
pub(super) fn property_start(
    input: &[u8],
    at: usize,
    depth: usize,
) -> Result<(String, String, usize), ParseError> {
    let (ptype, end) = keyword(input, at, "ptype")?;
    let dot = skip(input, end, depth)?;
    let start = after_sign(input, dot, b'.', "propspec", depth)?;
    let (property, end) = keyword(input, start, "property")?;
    let equals = skip(input, end, depth)?;
    let start = after_sign(input, equals, b'=', "propspec", depth)?;
    Ok((ptype, property, start))
}

/// Reads a `pvalue` at `at`, after its first CFWS, and gives it and the offset after its last.
///
/// The ABNF can read `d=void.test. i=@void.test` in two ways, since the local part of an address
/// may have white space after a dot (RFC 5322 §4.4). The first alternative, a `value`, stands
/// when a property comes after it. Otherwise the alternative that reads further stands, so that an
/// error names the first octet that no alternative allows.
pub(super) fn pvalue(
    input: &[u8],
    at: usize,
    depth: usize,
) -> Result<(Vec<u8>, usize), ParseError> {
    let Some((value, end)) = value(input, at)? else {
        return address(input, at, depth);
    };
    let after = skip(input, end, depth)?;
    if property_start(input, after, depth).is_ok() {
        return Ok((value, after));
    }
    match address(input, at, depth) {
        Ok(found) if found.1 > after => Ok(found),
        Err(error) if error.offset > wide(after) => Err(error),
        _ => Ok((value, after)),
    }
}

/// Reads `[ [ local-part ] "@" ] domain-name` at `at`, and gives it and the offset after the CFWS
/// that follows it.
pub(super) fn address(
    input: &[u8],
    at: usize,
    depth: usize,
) -> Result<(Vec<u8>, usize), ParseError> {
    let (mut address, start) = local_part(input, at, depth)?;
    let mut end = start;
    while let Some(b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | 128..) = input.get(end) {
        end += 1;
    }
    let Some(name) = input.get(start..end) else {
        return Err(broken("pvalue", start));
    };
    // RFC 8601 §1.5.2 allows U-labels where a domain name can stand.
    if let Err(PathError::Syntax(_, offset) | PathError::TooLong(offset)) =
        signing_domain(name, Octets::Utf8)
    {
        return Err(broken("pvalue", start + offset));
    }
    address.extend_from_slice(name);
    Ok((address, skip(input, end, depth)?))
}

/// Reads `[ local-part ] "@"` at `at`, and gives it as written, without the CFWS around its words
/// and the CRLF of each fold, and the offset after it. When no `@` ends the words, it gives
/// nothing and `at`: a domain-name alone can stand there.
fn local_part(input: &[u8], at: usize, depth: usize) -> Result<(Vec<u8>, usize), ParseError> {
    let mut text = Vec::new();
    let mut index = at;
    if input.get(at) != Some(&b'@') {
        loop {
            let end = match input.get(index) {
                Some(b'"') => quoted(input, index)?.1,
                _ => atext(input, index),
            };
            match input.get(index..end) {
                Some(word) if !word.is_empty() => push_word(word, &mut text),
                _ => return Ok((Vec::new(), at)),
            }
            index = skip(input, end, depth)?;
            if input.get(index) != Some(&b'.') {
                break;
            }
            text.push(b'.');
            index = skip(input, index + 1, depth)?;
        }
    }
    if input.get(index) != Some(&b'@') {
        return Ok((Vec::new(), at));
    }
    text.push(b'@');
    Ok((text, index + 1))
}

/// Adds `word`, an atom or a quoted-string, to `text` without the CRLF of its folds. In a
/// quoted-string, any other CR stands in a quoted-pair.
fn push_word(word: &[u8], text: &mut Vec<u8>) {
    let mut rest = word;
    loop {
        rest = match rest {
            [b'\\', octet, after @ ..] => {
                text.extend_from_slice(&[b'\\', *octet]);
                after
            }
            [b'\r', b'\n', after @ ..] => after,
            [octet, after @ ..] => {
                text.push(*octet);
                after
            }
            [] => return,
        };
    }
}

/// Reads a `value` of RFC 2045 §5.1 at `at`, a quoted-string or a token, and gives it without its
/// quotes, and the offset after it. `None` when neither starts there.
pub(super) fn value(input: &[u8], at: usize) -> Result<Option<(Vec<u8>, usize)>, ParseError> {
    if input.get(at) == Some(&b'"') {
        return Ok(Some(quoted(input, at)?));
    }
    let mut token = Vec::new();
    let mut index = at;
    while let Some(octet @ 33..=126) = input.get(index) {
        if TSPECIALS.contains(octet) {
            break;
        }
        token.push(*octet);
        index += 1;
    }
    Ok((index > at).then_some((token, index)))
}

/// Reads a `Keyword` of RFC 5321 §4.1.2 at `at`, letters, digits and hyphens with no hyphen at
/// the end, and gives it and the offset after it. Without one, the error names `rule`.
pub(super) fn keyword(input: &[u8], at: usize, rule: &str) -> Result<(String, usize), ParseError> {
    let mut text = String::new();
    let mut index = at;
    while let Some(octet) = input.get(index) {
        if !(octet.is_ascii_alphanumeric() || *octet == b'-') {
            break;
        }
        text.push(char::from(*octet));
        index += 1;
    }
    if text.is_empty() || text.ends_with('-') {
        return Err(broken(rule, index));
    }
    Ok((text, index))
}

/// Reads `1*DIGIT` at `at`, and gives it and the offset after it. `None` when no digit is there.
pub(super) fn digits(input: &[u8], at: usize) -> Option<(String, usize)> {
    let mut text = String::new();
    let mut index = at;
    while let Some(octet @ b'0'..=b'9') = input.get(index) {
        text.push(char::from(*octet));
        index += 1;
    }
    (index > at).then_some((text, index))
}

/// The offset after `sign` at `at` and the CFWS that follows it. Without it, the error names
/// `rule`.
pub(super) fn after_sign(
    input: &[u8],
    at: usize,
    sign: u8,
    rule: &str,
    depth: usize,
) -> Result<usize, ParseError> {
    if input.get(at) != Some(&sign) {
        return Err(broken(rule, at));
    }
    skip(input, at + 1, depth)
}

/// Reads a quoted-string at `at`, the opening quote, and gives its value and the offset after it.
fn quoted(input: &[u8], at: usize) -> Result<(Vec<u8>, usize), ParseError> {
    let mut value = Vec::new();
    match quoted_string(input, at, &mut value) {
        Ok(end) => Ok((value, end)),
        Err(error) => Err(from_address(error)),
    }
}

/// The offset after the CFWS at `at`, if any.
pub(super) fn skip(input: &[u8], at: usize, depth: usize) -> Result<usize, ParseError> {
    match cfws(input, at, depth) {
        Ok(end) => Ok(end),
        Err(error) => Err(from_address(error)),
    }
}

/// The error of the header address parser as one of this parser.
fn from_address(error: AddressError) -> ParseError {
    match error {
        AddressError::Syntax(rule, at) => broken(rule.name(), at),
        AddressError::CommentDepth(at) => reached("comment", at, Limit::CommentDepth),
        AddressError::MailboxCount(at) => reached("address-list", at, Limit::MailboxCount),
        AddressError::TooLong(at) => reached("addr-spec", at, Limit::AddressSize),
    }
}

/// The error of `rule`, broken at `at`.
pub(super) fn broken(rule: &str, at: usize) -> ParseError {
    ParseError {
        rule: rule.to_owned(),
        offset: wide(at),
        input: INPUT.to_owned(),
        limit: None,
    }
}

/// The error of `limit`, which `rule` reached at `at`.
pub(super) fn reached(rule: &str, at: usize, limit: Limit) -> ParseError {
    ParseError {
        limit: Some(limit),
        ..broken(rule, at)
    }
}

#[cfg(test)]
mod tests {
    use super::{broken, pvalue};
    use crate::ParseError;

    /// The property value that starts `input`, and the offset after it.
    fn read(input: &str) -> Result<(String, usize), ParseError> {
        let (value, end) = pvalue(input.as_bytes(), 0, 16)?;
        Ok((String::from_utf8(value).unwrap(), end))
    }

    /// HDR-009, RFC 8601 §1.5.2 and §2.2, RFC 2045 §5.1, RFC 5322 §3.4.1 and RFC 6531 §3.3: a
    /// pvalue is a value, an address or a domain-name.
    #[test]
    fn arh_033_property_values() {
        let cases = [
            ("@void.test", "@void.test"),
            (r#""a b"@void.test"#, r#""a b"@void.test"#),
            ("\"a\r\n \\\"b\"@void.test", r#""a \"b"@void.test"#),
            ("a (c) . b (d) @void.test", "a.b@void.test"),
            ("a. b@void.test", "a.b@void.test"),
            ("a.(c)b-.c=@void.test", "a.b-.c=@void.test"),
            (r#""a"."b" @void.test"#, r#""a"."b"@void.test"#),
            ("a/b@void.test", "a/b@void.test"),
            ("ü@void.test", "ü@void.test"),
            ("例え.test", "例え.test"),
            ("under_score.void.test", "under_score.void.test"),
            (r#""a;\"b\\""#, r#"a;"b\"#),
            (r#""""#, ""),
        ];
        for (written, value) in cases {
            let gaps = [
                ("", ""),
                ("", ";"),
                ("\t(c)", ""),
                (" (c)\r\n ", "b.c=d"),
                (" ", "-b.c=d"),
            ];
            for (cfws, next) in gaps {
                let end = written.len() + cfws.len();
                let input = format!("{written}{cfws}{next}");
                assert_eq!(read(&input), Ok((value.to_owned(), end)), "{input}");
            }
        }
    }

    /// RFC 8601 §2.2 and RFC 5322 §4.4: where the ABNF can read a pvalue in two ways, the value
    /// that a property can follow stands.
    #[test]
    fn arh_035_a_value_before_a_property() {
        for value in ["void.test. ", "\"void.test.\"", "void.test.(c)"] {
            for name in ["header.i", "header (c) . (d) i"] {
                let field = format!("{value}{name}=@void.test");
                assert_eq!(read(&field), Ok(("void.test.".to_owned(), value.len())));
            }
        }
    }

    /// HDR-010, PAR-001, RFC 8601 §2.2 and RFC 6376 §3.5: an error names the rule that failed and
    /// the first octet that broke it.
    #[test]
    fn arh_034_broken_property_values() {
        let cases = [
            ("", "pvalue", 0),
            (";", "pvalue", 0),
            ("c@test", "pvalue", 6),
            ("c@d_e.test", "pvalue", 3),
            ("c@void.test.", "pvalue", 12),
            ("bücher", "pvalue", 7),
            ("\"a", "quoted-string", 2),
            ("a.\"b@void.test", "quoted-string", 14),
            ("a (b", "comment", 4),
            ("a@void.test (b", "comment", 14),
        ];
        for (input, rule, offset) in cases {
            assert_eq!(read(input), Err(broken(rule, offset)), "{input}");
        }
        // The value stands, and the parser of the field finds the octet that broke it.
        let stops = [
            ("b, c", 1),
            ("2001:db8::1", 4),
            ("b.c_d, e", 5),
            ("\"b\", c", 3),
            ("c.@d.test", 2),
        ];
        for (input, end) in stops {
            assert_eq!(read(input).unwrap().1, end, "{input}");
        }
    }
}
