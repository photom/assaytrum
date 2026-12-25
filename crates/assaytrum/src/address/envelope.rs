//! The envelope address parser: MAIL FROM as a Reverse-path and RCPT TO as a Forward-path
//! (RFC 5321 §4.1.1.2, §4.1.1.3 and §4.1.2), with address literals (§4.1.3, ADS-005) and the
//! UTF-8 that RFC 6531 §3.3 adds to atoms, quoted strings and domain labels (ADS-020, ADS-021),
//! and the HELO or EHLO name (§4.1.1.1, ADS-022).

use super::parts::{DomainName, Host, Literal, LocalPart};
use crate::ip::{Grammar, IpError, IpRule, ipv4, ipv6};
use std::ops::Range;

/// The characters of `atext` besides letters and digits (RFC 5322 §3.2.3).
const ATEXT: &[u8] = b"!#$%&'*+-/=?^_`{|}~";

/// Whether a local part and the labels of a Domain may hold octets beyond ASCII.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Octets {
    /// ASCII only: a HELO name holds A-labels (RFC 8616 §4), and so do the DKIM tags of a
    /// message without internationalized header fields (RFC 6376 §3.5). An octet beyond ASCII
    /// breaks the rule where it stands, also right after the last label it would extend.
    Ascii,
    /// Octets beyond ASCII, which RFC 6531 §3.3 allows in a path, and RFC 8616 §5 in the DKIM
    /// tags of a message with internationalized header fields.
    Utf8,
}

/// A rule of RFC 5321 §4.1.1.1, §4.1.2 and §4.1.3 that a path or a HELO name broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// `Path`: the angle brackets, the source route and the end of the path.
    Path,
    /// `Mailbox`: the `@` between the local part and the domain.
    Mailbox,
    /// `Dot-string`: an atom of the local part.
    DotString,
    /// `Quoted-string`: a quoted local part.
    QuotedString,
    /// `Domain`: a label of a domain name.
    Domain,
    /// `address-literal` and `General-address-literal`: the brackets, the Standardized-tag and
    /// the dcontent octets of an address literal.
    AddressLiteral,
    /// The IPv4 or IPv6 text inside an address literal, with the rule of the text forms it broke.
    Ip(IpRule),
    /// `ehlo` and `helo`: the end of a HELO or EHLO name after its Domain or address literal.
    Ehlo,
}

/// Why a path doesn't parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathError {
    /// The rule that failed, and the offset where it failed (PAR-001).
    Syntax(Rule, usize),
    /// The path is longer than the limit `address_size` (ADS-007, SAF-002), or the HELO name
    /// longer than `helo_size`, with the offset of the first octet past it, which is the limit.
    TooLong(usize),
}

/// A mailbox of a path (RFC 5321 §4.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mailbox {
    /// The local part.
    pub(crate) local_part: LocalPart,
    /// The domain or address literal.
    pub(crate) host: Host,
}

/// A MAIL FROM value (RFC 5321 §4.1.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReversePath {
    /// The null path `<>`.
    Null,
    /// A path with a mailbox.
    Mailbox(Mailbox),
}

/// A MAIL FROM value whose local part doesn't parse, but whose domain does. SPF checks that domain
/// (ADR 0139).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BrokenPath {
    /// The octets of the local part: those before the last `@`, after the `<` and a source route.
    pub(crate) local_part: Range<usize>,
    /// The domain or address literal, between the last `@` and the final `>`.
    pub(crate) host: Host,
    /// The first rule that the value broke, and the offset where it broke it.
    pub(crate) broke: (Rule, usize),
}

/// An RCPT TO value (RFC 5321 §4.1.1.3).
#[cfg_attr(
    not(any(test, feature = "unstable-dkim2")),
    expect(dead_code, reason = "only DKIM2 reads RCPT TO")
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ForwardPath {
    /// `<Postmaster>`, in any case, with no domain.
    Postmaster,
    /// A path with a mailbox.
    Mailbox(Mailbox),
}

/// Reads `input`, a MAIL FROM value without its Mail-parameters, as a Reverse-path. `limit` is
/// `address_size`.
pub(crate) fn reverse_path(input: &[u8], limit: usize) -> Result<ReversePath, PathError> {
    check_text(input, limit)?;
    if input == b"<>" {
        return Ok(ReversePath::Null);
    }
    Ok(ReversePath::Mailbox(path(input)?))
}

/// Reads the domain of `input`, a MAIL FROM value for which [`reverse_path`] gave `error`: what
/// follows the last `@`, up to the `>` that ends the value (ADR 0139). When it can't be read, the
/// error names why, or is `error` itself for a value over the limit or without an `@`.
pub(crate) fn broken_path(input: &[u8], error: PathError) -> Result<BrokenPath, PathError> {
    let PathError::Syntax(rule, offset) = error else {
        return Err(error);
    };
    let first = expect(input, 0, b'<', Rule::Path)?;
    let mut last = None;
    for (index, octet) in input.iter().enumerate() {
        if *octet == b'@' {
            last = Some(index);
        }
    }
    let Some(at) = last else {
        return Err(error);
    };
    if let Some(after) = input.get(at..)
        && let Err(error) = std::str::from_utf8(after)
    {
        return Err(PathError::Syntax(Rule::Path, at + error.valid_up_to()));
    }
    let (host, end) = host(input, at + 1, Octets::Utf8)?;
    let end = expect(input, end, b'>', Rule::Path)?;
    if end != input.len() {
        return Err(PathError::Syntax(Rule::Path, end));
    }
    // ADR 0139: a source route that doesn't parse can't be told from the local part.
    let start = match source_route(input, first) {
        Ok(after) => after,
        Err(_) => first,
    };
    Ok(BrokenPath {
        local_part: start..at,
        host,
        broke: (rule, offset),
    })
}

/// Reads `input`, an RCPT TO value without its Rcpt-parameters, as a Forward-path. `limit` is
/// `address_size`.
#[cfg_attr(
    not(any(test, feature = "unstable-dkim2")),
    expect(dead_code, reason = "only DKIM2 reads RCPT TO")
)]
pub(crate) fn forward_path(input: &[u8], limit: usize) -> Result<ForwardPath, PathError> {
    check_text(input, limit)?;
    if input.eq_ignore_ascii_case(b"<Postmaster>") {
        return Ok(ForwardPath::Postmaster);
    }
    Ok(ForwardPath::Mailbox(path(input)?))
}

/// Reads `input`, the name a client sends with HELO or EHLO, as a Domain or an address literal
/// (RFC 5321 §4.1.1.1, ADS-022). The `helo` rule allows only a Domain, but a milter passes the
/// name without saying which command carried it, so both forms are read. The labels of the
/// Domain are ASCII, because RFC 8616 §4 requires A-labels in a HELO name. Text after the name
/// is an error (PAR-001): RFC 5321 asks servers to be prepared for the text that RFC 2821 let a
/// client add after a literal, and an error is how this parser handles it. The lookup form
/// decodes and checks `xn--` labels and holds labels to 63 octets and the name to 255, before
/// any DNS question. `limit` is `helo_size`.
pub(crate) fn helo(input: &[u8], limit: usize) -> Result<Host, PathError> {
    if input.len() > limit {
        return Err(PathError::TooLong(limit));
    }
    let (host, end) = host(input, 0, Octets::Ascii)?;
    if end != input.len() {
        return Err(PathError::Syntax(Rule::Ehlo, end));
    }
    Ok(host)
}

/// Checks `input` against `address_size`, and that it is UTF-8, which RFC 6531 §3.3 requires of
/// the octets beyond ASCII.
fn check_text(input: &[u8], limit: usize) -> Result<(), PathError> {
    if input.len() > limit {
        return Err(PathError::TooLong(limit));
    }
    match std::str::from_utf8(input) {
        Ok(_) => Ok(()),
        Err(error) => Err(PathError::Syntax(Rule::Path, error.valid_up_to())),
    }
}

/// Reads a Path: `<`, a source route that is read and dropped, a Mailbox, then `>` at the end.
fn path(input: &[u8]) -> Result<Mailbox, PathError> {
    let at = expect(input, 0, b'<', Rule::Path)?;
    let at = source_route(input, at)?;
    let (local_part, after) = local_part(input, at, Octets::Utf8)?;
    let at = expect(input, after, b'@', Rule::Mailbox)?;
    let (host, end) = host(input, at, Octets::Utf8)?;
    let end = expect(input, end, b'>', Rule::Path)?;
    if end != input.len() {
        return Err(PathError::Syntax(Rule::Path, end));
    }
    Ok(Mailbox { local_part, host })
}

/// Reads the source route at `at`, if there is one, and gives the offset after it. A-d-l:
/// At-domain *( "," At-domain ) ":", which RFC 5321 §4.1.2 says to ignore.
fn source_route(input: &[u8], at: usize) -> Result<usize, PathError> {
    if input.get(at) != Some(&b'@') {
        return Ok(at);
    }
    let mut index = at;
    loop {
        index = expect(input, index, b'@', Rule::Path)?;
        index = domain(input, index, Octets::Utf8)?.written.end;
        if input.get(index) != Some(&b',') {
            return expect(input, index, b':', Rule::Path);
        }
        index += 1;
    }
}

/// Reads a Local-part at `at`, a Dot-string or a Quoted-string, and gives it and the offset after
/// it. With `Octets::Ascii` an octet beyond ASCII breaks the rule where it stands.
pub(super) fn local_part(
    input: &[u8],
    at: usize,
    octets: Octets,
) -> Result<(LocalPart, usize), PathError> {
    let utf8 = octets == Octets::Utf8;
    let mut value = Vec::new();
    let mut index = at;
    if input.get(at) == Some(&b'"') {
        index += 1;
        loop {
            match input.get(index) {
                Some(b'"') => break,
                Some(b'\\') => match input.get(index + 1) {
                    Some(quoted) if (32..=126).contains(quoted) => {
                        value.push(*quoted);
                        index += 2;
                    }
                    _ => return Err(PathError::Syntax(Rule::QuotedString, index)),
                },
                Some(octet) if (utf8 && *octet >= 128) || (32..=126).contains(octet) => {
                    value.push(*octet);
                    index += 1;
                }
                _ => return Err(PathError::Syntax(Rule::QuotedString, index)),
            }
        }
        let written = at..index + 1;
        return Ok((LocalPart { written, value }, index + 1));
    }
    // Dot-string = Atom *("." Atom): no empty atom, so no leading, trailing or double dot.
    loop {
        let start = index;
        while let Some(octet) = input.get(index) {
            if !utf8 && *octet >= 128 {
                return Err(PathError::Syntax(Rule::DotString, index));
            }
            if !(octet.is_ascii_alphanumeric() || ATEXT.contains(octet) || *octet >= 128) {
                break;
            }
            index += 1;
        }
        if index == start {
            return Err(PathError::Syntax(Rule::DotString, index));
        }
        if input.get(index) != Some(&b'.') {
            break;
        }
        index += 1;
    }
    if let Some(atoms) = input.get(at..index) {
        value.extend_from_slice(atoms);
    }
    Ok((
        LocalPart {
            written: at..index,
            value,
        },
        index,
    ))
}

/// Reads a Domain or an address literal at `at`, and gives it and the offset after it.
fn host(input: &[u8], at: usize, octets: Octets) -> Result<(Host, usize), PathError> {
    if input.get(at) == Some(&b'[') {
        let (written, literal) = address_literal(input, at)?;
        let end = written.end;
        return Ok((Host::Literal(written, literal), end));
    }
    let name = domain(input, at, octets)?;
    let end = name.written.end;
    Ok((Host::Domain(name), end))
}

/// Reads a Domain at `at` and gives it: labels of letters, digits and inner hyphens, and
/// with `Octets::Utf8` octets beyond ASCII, which RFC 6531 §3.3 allows as U-labels and the lookup
/// form checks.
pub(super) fn domain(input: &[u8], at: usize, octets: Octets) -> Result<DomainName, PathError> {
    let mut value = Vec::new();
    let mut index = at;
    loop {
        let start = index;
        while let Some(octet) = input.get(index) {
            if octets == Octets::Ascii && *octet >= 128 {
                return Err(PathError::Syntax(Rule::Domain, index));
            }
            if !(octet.is_ascii_alphanumeric() || *octet == b'-' || *octet >= 128) {
                break;
            }
            index += 1;
        }
        let Some(label) = input.get(start..index) else {
            return Err(PathError::Syntax(Rule::Domain, start));
        };
        // sub-domain = Let-dig [Ldh-str] (RFC 5321 §4.1.2): no hyphen at either end. With
        // `Octets::Utf8` a label may be a U-label, which can't begin or end with one either
        // (RFC 5891 §4.2.3.1).
        let hyphen_end = label.first() == Some(&b'-') || label.last() == Some(&b'-');
        if label.is_empty() || hyphen_end {
            return Err(PathError::Syntax(Rule::Domain, start));
        }
        value.extend_from_slice(label);
        if input.get(index) != Some(&b'.') {
            let written = at..index;
            return Ok(DomainName { written, value });
        }
        value.push(b'.');
        index += 1;
    }
}

/// Reads an address-literal at `at`, the `[`, and gives its range and address: an IPv4 address,
/// `IPv6:` and an IPv6 address, or a General-address-literal (RFC 5321 §4.1.3). dcontent
/// excludes `]`, so the first `]` closes the literal.
fn address_literal(input: &[u8], at: usize) -> Result<(Range<usize>, Literal), PathError> {
    let start = at + 1;
    let mut end = start;
    while let Some(octet) = input.get(end) {
        if *octet == b']' {
            break;
        }
        end += 1;
    }
    let (Some(content), Some(b']')) = (input.get(start..end), input.get(end)) else {
        return Err(PathError::Syntax(Rule::AddressLiteral, end));
    };
    let written = at..end + 1;
    let Some((tag, rest)) = split_at_colon(content) else {
        return match ipv4(content, Grammar::Smtp) {
            Ok(address) => Ok((written, Literal::V4(address))),
            Err(error) => Err(ip_error(error, start)),
        };
    };
    // ABNF strings match without regard to case (RFC 5234 §2.3), so `ipv6:` is the tag too. The
    // tag "identifies the address syntax" (§4.1.3), so the text after `IPv6:` is read as IPv6-addr
    // and a wrong address there isn't taken for a General-address-literal.
    if !tag.eq_ignore_ascii_case(b"IPv6") {
        general(tag, rest, start)?;
        return Ok((written, Literal::General));
    }
    match ipv6(rest, Grammar::Smtp) {
        Ok(address) => Ok((written, Literal::V6(address))),
        Err(error) => Err(ip_error(error, start + tag.len() + 1)),
    }
}

/// The text before and after the first colon of `content`, if it has one.
fn split_at_colon(content: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut index = 0;
    while let Some(octet) = content.get(index) {
        if *octet == b':' {
            return Some((content.get(..index)?, content.get(index + 1..)?));
        }
        index += 1;
    }
    None
}

/// Checks a General-address-literal whose content starts at offset `start`: the
/// Standardized-tag, an Ldh-str, which ends with a letter or digit, then a colon and one or more
/// dcontent octets, %d33-90 or %d94-126 (RFC 5321 §4.1.2, §4.1.3).
fn general(tag: &[u8], rest: &[u8], start: usize) -> Result<(), PathError> {
    for (index, octet) in tag.iter().enumerate() {
        if !(octet.is_ascii_alphanumeric() || *octet == b'-') {
            return Err(PathError::Syntax(Rule::AddressLiteral, start + index));
        }
    }
    match tag.last() {
        None => return Err(PathError::Syntax(Rule::AddressLiteral, start)),
        Some(b'-') => {
            let hyphen = start + tag.len() - 1;
            return Err(PathError::Syntax(Rule::AddressLiteral, hyphen));
        }
        Some(_) => {}
    }
    let content = start + tag.len() + 1;
    if rest.is_empty() {
        return Err(PathError::Syntax(Rule::AddressLiteral, content));
    }
    for (index, octet) in rest.iter().enumerate() {
        if !((33..=90).contains(octet) || (94..=126).contains(octet)) {
            return Err(PathError::Syntax(Rule::AddressLiteral, content + index));
        }
    }
    Ok(())
}

/// The error of the IPv4 or IPv6 text that starts at offset `start` of the path.
fn ip_error(error: IpError, start: usize) -> PathError {
    PathError::Syntax(Rule::Ip(error.rule), start + error.at)
}

/// The offset after the octet `wanted` at `at`, or an error of `rule` there.
fn expect(input: &[u8], at: usize, wanted: u8, rule: Rule) -> Result<usize, PathError> {
    if input.get(at) == Some(&wanted) {
        Ok(at + 1)
    } else {
        Err(PathError::Syntax(rule, at))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BrokenPath, ForwardPath, PathError, ReversePath, Rule, broken_path, forward_path, helo,
        reverse_path,
    };
    use crate::address::parts::{DomainName, Host, Literal};
    use crate::idna::lookup::lookup_form;
    use crate::ip::IpRule;
    use std::ops::Range;

    /// The default of `address_size`.
    const LIMIT: usize = 1024;

    /// The default of `helo_size`.
    const HELO_LIMIT: usize = 1024;

    /// The host of a domain name written at `written` in `input`.
    fn domain_host(input: &[u8], written: Range<usize>) -> Host {
        let value = input.get(written.clone()).unwrap().to_vec();
        Host::Domain(DomainName { written, value })
    }

    /// `helo` with the default of `helo_size`.
    fn helo_default(input: &[u8]) -> Result<Host, PathError> {
        helo(input, HELO_LIMIT)
    }

    /// The local part value and the host of the reverse-path `input`.
    fn mailbox(input: &str) -> (Vec<u8>, Host) {
        match reverse_path(input.as_bytes(), LIMIT) {
            Ok(ReversePath::Mailbox(mailbox)) => (mailbox.local_part.value, mailbox.host),
            other => panic!("{input}: {other:?}"),
        }
    }

    /// The domain of the reverse-path `input`, as written.
    fn domain(input: &str) -> &str {
        match mailbox(input).1 {
            Host::Domain(name) => input.get(name.written).unwrap(),
            host => panic!("{input}: {host:?}"),
        }
    }

    /// RFC 5321 §4.1.2 and §4.1.1.2: the null path, a mailbox and a source route (PATH-001 to
    /// PATH-003).
    #[test]
    fn path_001_to_003_reverse_paths() {
        assert_eq!(reverse_path(b"<>", LIMIT), Ok(ReversePath::Null));
        assert_eq!(mailbox("<a@void.test>").0, b"a");
        assert_eq!(domain("<a@void.test>"), "void.test");
        assert_eq!(mailbox("<@relay.test:a@void.test>").0, b"a");
        assert_eq!(domain("<@relay.test,@two.test:a@void.test>"), "void.test");
        let value = b"void.test".to_vec();
        let host = Host::Domain(DomainName {
            written: 25..34,
            value,
        });
        assert_eq!(mailbox("<@relay.test,@two.test:a@void.test>").1, host);
    }

    /// RFC 5321 §4.1.2 and §4.1.3, and RFC 6531 §3.3 (PATH-004 to PATH-008).
    #[test]
    fn path_004_to_008_local_parts_and_hosts() {
        let input = r#"<"Joe\,Smith"@void.test>"#;
        assert_eq!(mailbox(input).0, b"Joe,Smith");
        let v4 = Literal::V4("192.0.2.1".parse().unwrap());
        assert_eq!(mailbox("<a@[192.0.2.1]>").1, Host::Literal(3..14, v4));
        let v6 = Literal::V6("2001:db8::1".parse().unwrap());
        let host = Host::Literal(3..21, v6);
        assert_eq!(mailbox("<a@[IPv6:2001:db8::1]>").1, host);
        assert_eq!(mailbox("<用户@void.test>").0, "用户".as_bytes());
        let value = "例え.test".as_bytes().to_vec();
        let host = Host::Domain(DomainName {
            written: 3..14,
            value,
        });
        assert_eq!(mailbox("<a@例え.test>").1, host);
        let written = domain("<a@例え.test>");
        assert_eq!(written, "例え.test");
        assert_eq!(lookup_form(written).unwrap(), "xn--r8jz45g.test");
    }

    /// RFC 5321 §4.1.2 and §4.1.1.2: paths that don't parse (PATH-009 to PATH-011).
    #[test]
    fn path_009_to_011_errors() {
        let cases: [(&str, PathError); 3] = [
            ("<a@my_host.test>", PathError::Syntax(Rule::Path, 5)),
            ("<a@void.test", PathError::Syntax(Rule::Path, 12)),
            ("<a@void.test> SIZE=1000", PathError::Syntax(Rule::Path, 13)),
        ];
        for (input, error) in cases {
            assert_eq!(reverse_path(input.as_bytes(), LIMIT), Err(error), "{input}");
        }
    }

    /// RFC 5321 §4.1.1.3: the postmaster recipient in any case (PATH-012).
    #[test]
    fn path_012_postmaster() {
        for input in [&b"<Postmaster>"[..], b"<POSTMASTER>"] {
            assert_eq!(forward_path(input, LIMIT), Ok(ForwardPath::Postmaster));
        }
    }

    /// RFC 5321 §4.5.3.1 and SAF-002: a local part past the minimum size, and a path past the
    /// limit (PATH-013, PATH-014).
    #[test]
    fn path_013_014_sizes() {
        let long = format!("<{}@void.test>", "a".repeat(65));
        assert_eq!(mailbox(&long).0.len(), 65);
        let limit = long.len() - 1;
        assert_eq!(
            reverse_path(long.as_bytes(), limit),
            Err(PathError::TooLong(limit))
        );
    }

    /// RFC 5321 §4.1.2, RFC 6531 §3.3 and RFC 5891 §4.2.3.1: local parts and domains that don't
    /// parse (PATH-015).
    #[test]
    fn path_015_malformed_local_parts_and_domains() {
        let cases: [(&[u8], PathError); 9] = [
            (b"<.a@void.test>", PathError::Syntax(Rule::DotString, 1)),
            (b"<a..b@void.test>", PathError::Syntax(Rule::DotString, 3)),
            (b"<a.@void.test>", PathError::Syntax(Rule::DotString, 3)),
            (
                b"<\"a@void.test>",
                PathError::Syntax(Rule::QuotedString, 14),
            ),
            (b"<a@-x.test>", PathError::Syntax(Rule::Domain, 3)),
            (b"<a@x-.test>", PathError::Syntax(Rule::Domain, 3)),
            ("<a@-ü.test>".as_bytes(), PathError::Syntax(Rule::Domain, 3)),
            ("<a@ü-.test>".as_bytes(), PathError::Syntax(Rule::Domain, 3)),
            (b"<\xFF@void.test>", PathError::Syntax(Rule::Path, 1)),
        ];
        for (input, error) in cases {
            assert_eq!(reverse_path(input, LIMIT), Err(error), "{input:?}");
        }
    }

    /// What `broken_path` reads in `input`, a value that `reverse_path` refuses.
    fn broken(input: &[u8]) -> Result<BrokenPath, PathError> {
        broken_path(input, reverse_path(input, LIMIT).unwrap_err())
    }

    /// RFC 7208 §4.3 and ADR 0139: the domain of a MAIL FROM whose local part doesn't parse is
    /// what follows the last `@` (PATH-026).
    #[test]
    fn path_026_a_broken_local_part_leaves_the_domain() {
        let cases: [(&[u8], &[u8], Rule, usize); 7] = [
            (b"<a..b@void.test>", b"a..b", Rule::DotString, 3),
            (b"<@void.test>", b"", Rule::Path, 11),
            (b"<a@b@void.test>", b"a@b", Rule::Path, 4),
            (b"<\"a@void.test>", b"\"a", Rule::QuotedString, 14),
            (b"<\xFF@void.test>", b"\xFF", Rule::Path, 1),
            (
                b"<@relay.test:b..c@void.test>",
                b"b..c",
                Rule::DotString,
                15,
            ),
            (
                b"<@relay..test:b@void.test>",
                b"@relay..test:b",
                Rule::Domain,
                8,
            ),
        ];
        for (input, local_part, rule, offset) in cases {
            let path = broken(input).unwrap();
            assert_eq!(input.get(path.local_part.clone()), Some(local_part));
            assert_eq!(path.broke, (rule, offset), "{input:?}");
            let at = path.local_part.end;
            assert_eq!(path.host, domain_host(input, at + 1..at + 10));
        }
    }

    /// RFC 7208 §4.3 and ADR 0139: a MAIL FROM whose domain or end can't be read (PATH-027).
    #[test]
    fn path_027_a_broken_path_without_a_domain() {
        let long = [b"<".as_slice(), &[b'a'; LIMIT], b"@void.test>"].concat();
        let cases: [(&[u8], PathError); 9] = [
            (b"<a..b@void..test>", PathError::Syntax(Rule::Domain, 11)),
            (b"<a..b@void.test", PathError::Syntax(Rule::Path, 15)),
            (
                b"<a..b@void.test> SIZE=1",
                PathError::Syntax(Rule::Path, 16),
            ),
            (b"a..b@void.test>", PathError::Syntax(Rule::Path, 0)),
            (b"<a..b>", PathError::Syntax(Rule::DotString, 3)),
            (b"<ab>", PathError::Syntax(Rule::Mailbox, 3)),
            (b"<@void.test:b>", PathError::Syntax(Rule::Path, 11)),
            (b"<a..b@void\xFF.test>", PathError::Syntax(Rule::Path, 10)),
            (&long, PathError::TooLong(LIMIT)),
        ];
        for (input, error) in cases {
            assert_eq!(broken(input), Err(error), "{input:?}");
        }
    }

    /// RFC 5321 §4.1.3 and RFC 5234 §2.3: the tag `IPv6` in any case, and a general address
    /// literal (PATH-016).
    #[test]
    fn path_016_tags() {
        let v6 = Literal::V6("2001:db8::1".parse().unwrap());
        let host = Host::Literal(3..21, v6);
        assert_eq!(mailbox("<a@[ipv6:2001:db8::1]>").1, host);
        let general = Host::Literal(3..16, Literal::General);
        assert_eq!(mailbox("<a@[x-new:a.b=c]>").1, general);
    }

    /// RFC 5321 §4.1.2 and §4.1.3: address literals that don't parse (PATH-017).
    #[test]
    fn path_017_malformed_address_literals() {
        let cases: [(&[u8], PathError); 10] = [
            (
                b"<a@[192.0.2.256]>",
                PathError::Syntax(Rule::Ip(IpRule::Number), 12),
            ),
            (
                b"<a@[IPv6:2001:db8::1::2]>",
                PathError::Syntax(Rule::Ip(IpRule::Ipv6), 20),
            ),
            (b"<a@[]>", PathError::Syntax(Rule::Ip(IpRule::Ipv4), 4)),
            (
                b"<a@[192.0.2.1>",
                PathError::Syntax(Rule::AddressLiteral, 14),
            ),
            (b"<a@[x_y:abc]>", PathError::Syntax(Rule::AddressLiteral, 5)),
            (b"<a@[x-:abc]>", PathError::Syntax(Rule::AddressLiteral, 5)),
            (b"<a@[:abc]>", PathError::Syntax(Rule::AddressLiteral, 4)),
            (b"<a@[x:]>", PathError::Syntax(Rule::AddressLiteral, 6)),
            (b"<a@[x:a\\b]>", PathError::Syntax(Rule::AddressLiteral, 7)),
            (b"<a@[192.0.2.1]x>", PathError::Syntax(Rule::Path, 14)),
        ];
        for (input, error) in cases {
            assert_eq!(reverse_path(input, LIMIT), Err(error), "{input:?}");
        }
    }

    /// RFC 5321 §4.1.1.1 and RFC 8616 §4: HELO names that parse as a Domain or an address
    /// literal, and a name with U-labels, which doesn't (PATH-020, PATH-022, PATH-023). This is the
    /// parsing half of those scenarios; the SPF half comes with the SPF check.
    #[test]
    fn path_020_022_023_helo_names() {
        let host = domain_host(b"mail.void.test", 0..14);
        assert_eq!(helo_default(b"mail.void.test"), Ok(host));
        let v4 = Literal::V4("192.0.2.1".parse().unwrap());
        assert_eq!(helo_default(b"[192.0.2.1]"), Ok(Host::Literal(0..11, v4)));
        let error = PathError::Syntax(Rule::Domain, 0);
        assert_eq!(helo_default("例え.test".as_bytes()), Err(error));
    }

    /// RFC 5321 §4.1.1.1 and RFC 8616 §4: an A-label HELO name, and HELO names that don't parse
    /// (PATH-024).
    #[test]
    fn path_024_helo_names_and_errors() {
        let host = domain_host(b"xn--r8jz45g.test", 0..16);
        assert_eq!(helo_default(b"xn--r8jz45g.test"), Ok(host));
        let cases: [(&[u8], PathError); 7] = [
            (b"mail.void.test client", PathError::Syntax(Rule::Ehlo, 14)),
            (b"[192.0.2.1] client", PathError::Syntax(Rule::Ehlo, 11)),
            (b"mail..void.test", PathError::Syntax(Rule::Domain, 5)),
            (
                "mail.vöid.test".as_bytes(),
                PathError::Syntax(Rule::Domain, 6),
            ),
            (b"", PathError::Syntax(Rule::Domain, 0)),
            (
                "mail.void.testé".as_bytes(),
                PathError::Syntax(Rule::Domain, 14),
            ),
            ("[192.0.2.1]é".as_bytes(), PathError::Syntax(Rule::Ehlo, 11)),
        ];
        for (input, error) in cases {
            assert_eq!(helo_default(input), Err(error), "{input:?}");
        }
    }

    /// RFC 5321 §4.5.3.1.2 and SAF-002: a HELO name at `helo_size` and one octet past it
    /// (PATH-025).
    #[test]
    fn path_025_helo_size() {
        let at_limit = format!("[x:{}]", "a".repeat(HELO_LIMIT - 4));
        let general = Host::Literal(0..HELO_LIMIT, Literal::General);
        assert_eq!(helo_default(at_limit.as_bytes()), Ok(general));
        let past = format!("[x:{}]", "a".repeat(HELO_LIMIT - 3));
        let error = PathError::TooLong(HELO_LIMIT);
        assert_eq!(helo_default(past.as_bytes()), Err(error));
    }
}
