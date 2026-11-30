//! The header address parser: the addr-spec of RFC 5322 §3.4.1, with comments and folding white
//! space (§3.2.2), quoted strings (§3.2.4), domain literals, the obsolete local part and domain
//! of §4.4, and the UTF-8 of RFC 6532 §3.2 (ADS-010).

#![cfg_attr(not(test), expect(dead_code, reason = "the From field comes later"))]

use super::parts::{DomainName, Host, Literal, LocalPart};

/// The characters of `atext` besides letters and digits (RFC 5322 §3.2.3).
const ATEXT: &[u8] = b"!#$%&'*+-/=?^_`{|}~";

/// A rule of RFC 5322 or RFC 6532 that an address broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// `UTF8-non-ascii` (RFC 6532 §3.1): octets beyond ASCII that aren't UTF-8.
    Utf8,
    /// `comment`: an octet a comment can't hold, or a comment without its `)`.
    Comment,
    /// `quoted-string`: an octet a quoted string can't hold, or one without its closing quote.
    QuotedString,
    /// `local-part`: a word missing before, between or after the dots.
    LocalPart,
    /// `addr-spec`: the `@`, or the end of the address.
    AddrSpec,
    /// `domain`: an atom missing before, between or after the dots.
    Domain,
    /// `domain-literal`: an octet a domain literal can't hold, or one without its `]`.
    DomainLiteral,
}

/// Why an address doesn't parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressError {
    /// The rule that failed, and the offset where it failed (PAR-001).
    Syntax(Rule, usize),
    /// Comments nest deeper than `comment_depth` (HDR-011, SAF-002), with the offset of the `(`
    /// that crosses it.
    CommentDepth(usize),
}

/// An addr-spec: a local part and a domain or domain literal (RFC 5322 §3.4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AddrSpec {
    /// The local part.
    pub(crate) local_part: LocalPart,
    /// The domain or domain literal.
    pub(crate) host: Host,
}

/// Reads all of `input` as an addr-spec with the CFWS around it. `depth` is `comment_depth`.
pub(crate) fn addr_spec(input: &[u8], depth: usize) -> Result<AddrSpec, AddressError> {
    if let Err(error) = std::str::from_utf8(input) {
        return Err(AddressError::Syntax(Rule::Utf8, error.valid_up_to()));
    }
    let (local_part, at) = local_part(input, 0, depth)?;
    if input.get(at) != Some(&b'@') {
        return Err(AddressError::Syntax(Rule::AddrSpec, at));
    }
    let (host, end) = domain(input, at + 1, depth)?;
    if end != input.len() {
        return Err(AddressError::Syntax(Rule::AddrSpec, end));
    }
    Ok(AddrSpec { local_part, host })
}

/// Reads a local-part at `at`, `word *("." word)` with CFWS around each word (§3.4.1, §4.4),
/// and gives it and the offset after the CFWS that follows it.
fn local_part(input: &[u8], at: usize, depth: usize) -> Result<(LocalPart, usize), AddressError> {
    let start = cfws(input, at, depth)?;
    let mut value = Vec::new();
    let mut index = start;
    loop {
        let end = word(input, index, &mut value)?;
        let after = cfws(input, end, depth)?;
        if input.get(after) != Some(&b'.') {
            return Ok((
                LocalPart {
                    written: start..end,
                    value,
                },
                after,
            ));
        }
        value.push(b'.');
        index = cfws(input, after + 1, depth)?;
    }
}

/// Reads a word at `at`, an atom's text or a quoted string, adds its value to `value`, and gives
/// the offset after it.
fn word(input: &[u8], at: usize, value: &mut Vec<u8>) -> Result<usize, AddressError> {
    if input.get(at) == Some(&b'"') {
        return quoted_string(input, at, value);
    }
    let end = atext(input, at);
    match input.get(at..end) {
        Some(text) if !text.is_empty() => {
            value.extend_from_slice(text);
            Ok(end)
        }
        _ => Err(AddressError::Syntax(Rule::LocalPart, at)),
    }
}

/// Reads a domain at `at`: a domain literal, or `atom *("." atom)` with CFWS around each atom
/// (§3.4.1, §4.4). Gives it and the offset after the CFWS that follows it.
fn domain(input: &[u8], at: usize, depth: usize) -> Result<(Host, usize), AddressError> {
    let start = cfws(input, at, depth)?;
    if input.get(start) == Some(&b'[') {
        let end = domain_literal(input, start)?;
        let after = cfws(input, end, depth)?;
        return Ok((Host::Literal(start..end, Literal::Text), after));
    }
    let mut value = Vec::new();
    let mut index = start;
    loop {
        let end = atext(input, index);
        match input.get(index..end) {
            Some(text) if !text.is_empty() => value.extend_from_slice(text),
            _ => return Err(AddressError::Syntax(Rule::Domain, index)),
        }
        let after = cfws(input, end, depth)?;
        if input.get(after) != Some(&b'.') {
            let name = DomainName {
                written: start..end,
                value,
            };
            return Ok((Host::Domain(name), after));
        }
        value.push(b'.');
        index = cfws(input, after + 1, depth)?;
    }
}

/// The offset after the run of atext at `at` (RFC 5322 §3.2.3, RFC 6532 §3.2).
fn atext(input: &[u8], at: usize) -> usize {
    let mut index = at;
    while let Some(octet) = input.get(index) {
        if !(octet.is_ascii_alphanumeric() || ATEXT.contains(octet) || *octet >= 128) {
            break;
        }
        index += 1;
    }
    index
}

/// Reads a quoted string at `at`, the opening quote, adds its value to `value`, and gives the
/// offset after the closing quote. The value leaves out the quotes, the backslash of each quoted
/// pair and the CRLF of each fold (§3.2.4).
fn quoted_string(input: &[u8], at: usize, value: &mut Vec<u8>) -> Result<usize, AddressError> {
    let mut index = at + 1;
    loop {
        match input.get(index) {
            Some(b'"') => return Ok(index + 1),
            Some(b'\\') => {
                index = quoted_pair(input, index, Rule::QuotedString)?;
                if let Some(octet) = input.get(index - 1) {
                    value.push(*octet);
                }
            }
            Some(b'\r') if fold(input, index) => index += 2,
            Some(octet) if text(*octet, b"\"\\") || wsp(*octet) => {
                value.push(*octet);
                index += 1;
            }
            _ => return Err(AddressError::Syntax(Rule::QuotedString, index)),
        }
    }
}

/// Reads a domain literal at `at`, the `[`, and gives the offset after its `]`: dtext, quoted
/// pairs and folding white space (§3.4.1, §4.4).
fn domain_literal(input: &[u8], at: usize) -> Result<usize, AddressError> {
    let mut index = at + 1;
    loop {
        match input.get(index) {
            Some(b']') => return Ok(index + 1),
            Some(b'\\') => index = quoted_pair(input, index, Rule::DomainLiteral)?,
            Some(b'\r') if fold(input, index) => index += 2,
            Some(octet) if text(*octet, b"[]\\") || wsp(*octet) => index += 1,
            _ => return Err(AddressError::Syntax(Rule::DomainLiteral, index)),
        }
    }
}

/// The offset after the CFWS at `at`, if any: white space, folds and comments (§3.2.2).
fn cfws(input: &[u8], at: usize, depth: usize) -> Result<usize, AddressError> {
    let mut index = at;
    loop {
        match input.get(index) {
            Some(b' ' | b'\t') => index += 1,
            Some(b'\r') if fold(input, index) => index += 2,
            Some(b'(') => index = comment(input, index, depth)?,
            _ => return Ok(index),
        }
    }
}

/// Reads a comment at `at`, the `(`, with the comments nested in it, and gives the offset after
/// its `)`. A counter keeps the nesting, so the parser needs no recursion (PAR-005).
fn comment(input: &[u8], at: usize, depth: usize) -> Result<usize, AddressError> {
    let mut level: usize = 0;
    let mut index = at;
    loop {
        match input.get(index) {
            Some(b'(') => {
                level += 1;
                if level > depth {
                    return Err(AddressError::CommentDepth(index));
                }
                index += 1;
            }
            Some(b')') => {
                level = level.saturating_sub(1);
                index += 1;
                if level == 0 {
                    return Ok(index);
                }
            }
            Some(b'\\') => index = quoted_pair(input, index, Rule::Comment)?,
            Some(b'\r') if fold(input, index) => index += 2,
            Some(octet) if text(*octet, b"()\\") || wsp(*octet) => index += 1,
            _ => return Err(AddressError::Syntax(Rule::Comment, index)),
        }
    }
}

/// The offset after the quoted pair at `at`, the backslash: any octet may follow it (§3.2.1,
/// §4.1, RFC 6532 §3.2). With none, the error of `rule` points at the end of the input.
fn quoted_pair(input: &[u8], at: usize, rule: Rule) -> Result<usize, AddressError> {
    if at + 1 < input.len() {
        Ok(at + 2)
    } else {
        Err(AddressError::Syntax(rule, at + 1))
    }
}

/// Whether a fold starts at `at`: CRLF followed by WSP (§3.2.2). The WSP stays in the input.
fn fold(input: &[u8], at: usize) -> bool {
    match input.get(at..at + 3) {
        Some([b'\r', b'\n', next]) => wsp(*next),
        _ => false,
    }
}

/// Whether `octet` is WSP.
fn wsp(octet: u8) -> bool {
    octet == b' ' || octet == b'\t'
}

/// Whether `octet` is ctext, qtext or dtext, the text of a comment, a quoted string or a domain
/// literal: printable ASCII other than `excluded`, obs-NO-WS-CTL (§4.1, §4.4) and octets beyond
/// ASCII (RFC 6532 §3.2).
fn text(octet: u8, excluded: &[u8]) -> bool {
    matches!(octet, 1..=8 | 11 | 12 | 14..=31 | 33..=255) && !excluded.contains(&octet)
}

#[cfg(test)]
mod tests {
    use super::{AddrSpec, AddressError, Rule, addr_spec};
    use crate::address::parts::{DomainName, Host, Literal, LocalPart};
    use std::ops::Range;

    /// The default of `comment_depth`.
    const DEPTH: usize = 16;

    /// The addr-spec that `input` holds.
    fn parse(input: &str) -> AddrSpec {
        addr_spec(input.as_bytes(), DEPTH).unwrap()
    }

    /// A local part written at `written` with `value`.
    fn local(written: Range<usize>, value: &str) -> LocalPart {
        let value = value.as_bytes().to_vec();
        LocalPart { written, value }
    }

    /// A domain written at `written` with `value`.
    fn domain(written: Range<usize>, value: &str) -> Host {
        let value = value.as_bytes().to_vec();
        Host::Domain(DomainName { written, value })
    }

    /// RFC 5322 §3.4.1 and §3.2.4: a dot-atom address and a quoted local part (ADDR-002,
    /// ADDR-004). This is the addr-spec half of those scenarios.
    #[test]
    fn addr_002_004_local_parts() {
        let spec = parse("jdoe@void.test");
        assert_eq!(spec.local_part, local(0..4, "jdoe"));
        assert_eq!(spec.host, domain(5..14, "void.test"));
        let spec = parse(r#""john smith"@void.test"#);
        assert_eq!(spec.local_part, local(0..12, "john smith"));
    }

    /// RFC 5322 §3.2.2 and §4.4: comments, and comments and white space around the dots
    /// (ADDR-003, ADDR-009, ADDR-017). This is the addr-spec half of those scenarios.
    #[test]
    fn addr_003_009_017_comments_and_obsolete_forms() {
        let spec = parse("pete(his account)@silly.test(his host)");
        assert_eq!(spec.local_part, local(0..4, "pete"));
        assert_eq!(spec.host, domain(18..28, "silly.test"));
        assert_eq!(parse("jdoe@void  . test").host, domain(5..17, "void.test"));
        let spec = parse("john (x) . smith@void.test");
        assert_eq!(spec.local_part, local(0..16, "john.smith"));
    }

    /// RFC 6532 §3.2 and RFC 5322 §3.4.1: a UTF-8 local part and a domain literal (ADDR-012,
    /// ADDR-020). This is the addr-spec half of those scenarios.
    #[test]
    fn addr_012_020_utf8_and_domain_literal() {
        assert_eq!(parse("用户@void.test").local_part, local(0..6, "用户"));
        let literal = Host::Literal(2..13, Literal::Text);
        assert_eq!(parse("a@[192.0.2.1]").host, literal);
    }

    /// HDR-011 and SAF-002: comments nested to `comment_depth`, then one level deeper
    /// (ADDR-014).
    #[test]
    fn addr_014_comment_depth() {
        let at_limit = format!("{}{}a@void.test", "(".repeat(DEPTH), ")".repeat(DEPTH));
        assert_eq!(
            parse(&at_limit).local_part,
            local(2 * DEPTH..2 * DEPTH + 1, "a")
        );
        let past = format!(
            "{}{}a@void.test",
            "(".repeat(DEPTH + 1),
            ")".repeat(DEPTH + 1)
        );
        let error = AddressError::CommentDepth(DEPTH);
        assert_eq!(addr_spec(past.as_bytes(), DEPTH), Err(error));
    }

    /// RFC 5322 §3.2.2, §3.2.4 and §4.4: a fold and a comment after the domain, quoted pairs
    /// and a fold in a quoted string, and a quoted pair in a domain literal (ADDR-018).
    #[test]
    fn addr_018_folds_and_quoted_pairs() {
        assert_eq!(
            parse("a@void.test\r\n (c)").host,
            domain(2..11, "void.test")
        );
        assert_eq!(parse(r#""a\"b"@void.test"#).local_part, local(0..6, "a\"b"));
        assert_eq!(
            parse("\"a\r\n b\"@void.test").local_part,
            local(0..7, "a b")
        );
        let literal = Host::Literal(2..8, Literal::Text);
        assert_eq!(parse(r"a@[a\]b]").host, literal);
    }

    /// RFC 5322 §3.4.1 and RFC 6532 §3.2: addresses that don't parse (ADDR-019).
    #[test]
    fn addr_019_errors() {
        let cases: [(&[u8], AddressError); 14] = [
            (b"@void.test", AddressError::Syntax(Rule::LocalPart, 0)),
            (b"a.@void.test", AddressError::Syntax(Rule::LocalPart, 2)),
            (b"a@", AddressError::Syntax(Rule::Domain, 2)),
            (b"a@void.", AddressError::Syntax(Rule::Domain, 7)),
            (b"ab", AddressError::Syntax(Rule::AddrSpec, 2)),
            (b"a@void.test x", AddressError::Syntax(Rule::AddrSpec, 12)),
            (
                b"\"a@void.test",
                AddressError::Syntax(Rule::QuotedString, 12),
            ),
            (b"a(b@void.test", AddressError::Syntax(Rule::Comment, 13)),
            (
                b"a@[192.0.2.1",
                AddressError::Syntax(Rule::DomainLiteral, 12),
            ),
            (b"a@void.test\n", AddressError::Syntax(Rule::AddrSpec, 11)),
            (b"\xFF@void.test", AddressError::Syntax(Rule::Utf8, 0)),
            (b"\"a\\", AddressError::Syntax(Rule::QuotedString, 3)),
            (b"a@[\\", AddressError::Syntax(Rule::DomainLiteral, 4)),
            (b"(\\", AddressError::Syntax(Rule::Comment, 2)),
        ];
        for (input, error) in cases {
            assert_eq!(addr_spec(input, DEPTH), Err(error), "{input:?}");
        }
    }
}
