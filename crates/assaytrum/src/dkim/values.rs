//! The values of a DKIM-Signature field (RFC 6376 §3.5). After the tag list parses, each tag
//! that RFC 6376 defines decodes under its own rule, in the order of the field, and the first
//! value that breaks its rule makes the whole field a syntax error (RFC 6376 §6.1.1, HDR-007).
//! Every value decodes before any field check runs, so a syntax error wins over a missing tag
//! or a wrong version.

#![cfg_attr(not(test), expect(dead_code, reason = "the field checks come later"))]

use core::ops::Range;

use crate::address::dkim::{Identity, identity, selector, signing_domain};
use crate::address::envelope::{Octets, PathError, Rule};
use crate::address::parts::DomainName;
use crate::base64;
use crate::tags::canon::{Algorithm, CanonError, Canonicalization, canonicalization};
use crate::tags::fields::{FieldsError, copies, names};
use crate::tags::number::{Digits, Number, decimal};
use crate::tags::qp::{QpError, decode};
use crate::tags::{Grammar, TagList};

/// The values of the tags that RFC 6376 defines, decoded. A tag the field leaves out is `None`,
/// and the field checks decide what that means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Values {
    /// `v=`, the digits as written, as a range of the field.
    pub(crate) version: Option<Range<usize>>,
    /// `a=`, a `sig-a-tag-alg` as written, as a range of the field.
    pub(crate) algorithm: Option<Range<usize>>,
    /// `b=`, the signature.
    pub(crate) signature: Option<Vec<u8>>,
    /// `bh=`, the body hash.
    pub(crate) body_hash: Option<Encoded>,
    /// `c=`, which RFC 6376 §3.5 makes `simple/simple` when the field leaves it out.
    pub(crate) canonicalization: Canon,
    /// `d=`, whose ranges count from the start of its value.
    pub(crate) domain: Option<DomainName>,
    /// `h=`, the field names as ranges of the field.
    pub(crate) headers: Option<Vec<Range<usize>>>,
    /// `i=` after dkim-quoted-printable decoding, and the address read from it, whose ranges
    /// count from the start of the decoded octets.
    pub(crate) identity: Option<(Vec<u8>, Identity)>,
    /// `l=`.
    pub(crate) length: Option<Decimal>,
    /// `s=`, whose ranges count from the start of its value.
    pub(crate) selector: Option<DomainName>,
    /// `t=`.
    pub(crate) timestamp: Option<Decimal>,
    /// `x=`.
    pub(crate) expiration: Option<Decimal>,
}

/// A base64 value with its range in the field, which the trace shows as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Encoded {
    /// The value as written, folds included, as a range of the field.
    pub(crate) written: Range<usize>,
    /// The decoded octets.
    pub(crate) octets: Vec<u8>,
}

/// A decimal value with the range of its digits in the field, which the trace shows as written
/// (HDR-013).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decimal {
    /// The digits, as a range of the field.
    pub(crate) written: Range<usize>,
    /// The value.
    pub(crate) value: Number,
}

/// The `c=` algorithms, or the name assaytrum doesn't know, which is no syntax error: RFC 6376
/// §3.4 has the verifier ignore the signature (ADR 0068).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Canon {
    /// Both names are `simple` or `relaxed`.
    Known(Canonicalization),
    /// The first name that is neither, compared as written (ADR 0067), as a range of the field.
    Unrecognized(Range<usize>),
}

/// The first value that broke its rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ValueError {
    /// The tag's name.
    pub(crate) tag: &'static str,
    /// The rule it broke.
    pub(crate) rule: ValueRule,
    /// The offset in the field of the first octet that broke it. For an address error in `i=`,
    /// which the decoded octets show, the start of the value.
    pub(crate) offset: usize,
}

/// A rule of RFC 6376 §2 and §3.5, or of the RFCs it takes them from, that a value broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ValueRule {
    /// `1*DIGIT` of `v=`, `1*76DIGIT` of `l=`, or `1*12DIGIT` of `t=` and `x=`, where more
    /// digits count as infinite (HDR-013).
    Digits,
    /// `sig-a-tag-alg`.
    AlgorithmName,
    /// `base64string`, with its padding (ADR 0066).
    Base64String,
    /// `sig-c-tag`.
    CanonicalizationName,
    /// A rule of RFC 5321 §4.1.2 in `d=`, `s=` or the decoded `i=`.
    Address(Rule),
    /// `hdr-name`.
    HeaderName,
    /// `sig-h-tag`: a name that neither a colon nor the end follows.
    HeaderSeparator,
    /// `sig-z-tag-copy`: a copy whose name no colon follows.
    CopyColon,
    /// `hex-octet`.
    HexOctet,
    /// `dkim-quoted-printable`.
    QuotedPrintable,
    /// `sig-q-tag-method`.
    QueryMethod,
}

/// Decodes the values of `field`, the value of a DKIM-Signature field whose tag list `list`
/// is, under `grammar`, which says whether the message has internationalized header fields.
pub(crate) fn decode_values(
    field: &[u8],
    list: &TagList,
    grammar: Grammar,
) -> Result<Values, ValueError> {
    let mut values = unread();
    for tag in list.tags() {
        let (Some(name), Some(value)) = (field.get(tag.name.clone()), field.get(tag.value.clone()))
        else {
            continue;
        };
        let Some(defined) = defined(name) else {
            // RFC 6376 §3.2: a tag the check doesn't know is ignored.
            continue;
        };
        let start = tag.value.start;
        if let Err(fault) = decode_tag(&mut values, defined, value, start, grammar) {
            return Err(ValueError {
                tag: defined,
                rule: fault.rule,
                offset: start + fault.at,
            });
        }
    }
    Ok(values)
}

/// `d=` decoded on its own, or `None` when it breaks its rule: the domain that a result shows
/// whatever other value breaks its rule (RFC 8601 §2.7.1).
pub(crate) fn decode_domain(value: &[u8], grammar: Grammar) -> Option<DomainName> {
    let mut values = unread();
    match decode_tag(&mut values, "d", value, 0, grammar) {
        Ok(()) => values.domain,
        Err(_) => None,
    }
}

/// `i=` after dkim-quoted-printable decoding, decoded on its own, or `None` when it breaks its
/// rule: the identity that a result shows whatever other value breaks its rule (RFC 8601
/// §2.7.1).
pub(crate) fn decode_identity(value: &[u8], grammar: Grammar) -> Option<Vec<u8>> {
    let mut values = unread();
    if decode_tag(&mut values, "i", value, 0, grammar).is_err() {
        return None;
    }
    let (decoded, _) = values.identity?;
    Some(decoded)
}

/// The values of a field with no tag read: `c=` is `simple/simple`, as RFC 6376 §3.5 makes it
/// when the field leaves it out.
fn unread() -> Values {
    Values {
        version: None,
        algorithm: None,
        signature: None,
        body_hash: None,
        canonicalization: Canon::Known(Canonicalization {
            header: Algorithm::Simple,
            body: Algorithm::Simple,
        }),
        domain: None,
        headers: None,
        identity: None,
        length: None,
        selector: None,
        timestamp: None,
        expiration: None,
    }
}

/// The tags that RFC 6376 §3.5 defines for a DKIM-Signature field.
const DEFINED: [&str; 14] = [
    "v", "a", "b", "bh", "c", "d", "h", "i", "l", "q", "s", "t", "x", "z",
];

/// A rule that a value broke, and the offset in the value where it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fault {
    /// The rule.
    rule: ValueRule,
    /// The offset in the value.
    at: usize,
}

/// The name of a tag that RFC 6376 defines, if `name` is one, compared as written (RFC 6376
/// §3.2).
fn defined(name: &[u8]) -> Option<&'static str> {
    for known in DEFINED {
        if known.as_bytes() == name {
            return Some(known);
        }
    }
    None
}

/// Decodes `value`, the value of the tag `name`, which starts at `start` in the field, into
/// `values`.
fn decode_tag(
    values: &mut Values,
    name: &str,
    value: &[u8],
    start: usize,
    grammar: Grammar,
) -> Result<(), Fault> {
    let octets = match grammar {
        Grammar::DkimUtf8 => Octets::Utf8,
        Grammar::Dkim | Grammar::Dkim2 => Octets::Ascii,
    };
    let range = start..start + value.len();
    match name {
        "v" => {
            number(value, Digits::DkimVersion)?;
            values.version = Some(range);
        }
        "a" => {
            algorithm_name(value)?;
            values.algorithm = Some(range);
        }
        "b" => values.signature = Some(base64_value(value)?),
        "bh" => {
            let octets = base64_value(value)?;
            values.body_hash = Some(Encoded {
                written: range,
                octets,
            });
        }
        "c" => values.canonicalization = canon(value, start)?,
        "d" => values.domain = Some(address(signing_domain(value, octets))?),
        "h" => values.headers = Some(header_names(value, start)?),
        "i" => {
            let decoded = qp(decode(value, grammar))?;
            match identity(&decoded, octets) {
                Ok(read) => values.identity = Some((decoded, read)),
                Err(error) => return Err(identity_fault(error)),
            }
        }
        "l" => values.length = Some(written_number(value, start, Digits::DkimLength)?),
        "q" => query_methods(value, grammar)?,
        "s" => values.selector = Some(address(selector(value, octets))?),
        "t" => values.timestamp = Some(written_number(value, start, Digits::DkimTime)?),
        "x" => values.expiration = Some(written_number(value, start, Digits::DkimTime)?),
        "z" => {
            if let Err(error) = copies(value, grammar) {
                return Err(fields_fault(error));
            }
        }
        // `defined` gives no other name.
        _ => {}
    }
    Ok(())
}

/// Reads a decimal value under `digits`, which starts at `start` in the field.
fn written_number(value: &[u8], start: usize, digits: Digits) -> Result<Decimal, Fault> {
    Ok(Decimal {
        written: start..start + value.len(),
        value: number(value, digits)?,
    })
}

/// Reads a decimal value under `digits`.
fn number(value: &[u8], digits: Digits) -> Result<Number, Fault> {
    match decimal(value, digits) {
        Ok(number) => Ok(number),
        Err(error) => Err(Fault {
            rule: ValueRule::Digits,
            at: error.0,
        }),
    }
}

/// Checks `sig-a-tag-alg = sig-a-tag-k "-" sig-a-tag-h`, where each part is
/// `ALPHA *(ALPHA / DIGIT)` (RFC 6376 §3.5, RFC 8463 §4). Which names assaytrum knows is the
/// algorithm check's question (ADR 0067).
fn algorithm_name(value: &[u8]) -> Result<(), Fault> {
    let hyphen = alphanumeric_word(value, 0)?;
    if value.get(hyphen) != Some(&b'-') {
        return Err(Fault {
            rule: ValueRule::AlgorithmName,
            at: hyphen,
        });
    }
    let end = alphanumeric_word(value, hyphen + 1)?;
    if end != value.len() {
        return Err(Fault {
            rule: ValueRule::AlgorithmName,
            at: end,
        });
    }
    Ok(())
}

/// Reads `ALPHA *(ALPHA / DIGIT)` at `at`, and gives the offset after it.
fn alphanumeric_word(value: &[u8], at: usize) -> Result<usize, Fault> {
    match value.get(at) {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => {
            return Err(Fault {
                rule: ValueRule::AlgorithmName,
                at,
            });
        }
    }
    let mut end = at + 1;
    while let Some(octet) = value.get(end) {
        if !octet.is_ascii_alphanumeric() {
            break;
        }
        end += 1;
    }
    Ok(end)
}

/// Decodes a base64string (HDR-007, ADR 0066).
fn base64_value(value: &[u8]) -> Result<Vec<u8>, Fault> {
    let at = match base64::decode(value) {
        Ok(octets) => return Ok(octets),
        Err(
            base64::Base64Error::Syntax(at)
            | base64::Base64Error::Padding(at)
            | base64::Base64Error::PadBits(at),
        ) => at,
    };
    Err(Fault {
        rule: ValueRule::Base64String,
        at,
    })
}

/// Decodes `c=`, whose value starts at `start` in the field.
fn canon(value: &[u8], start: usize) -> Result<Canon, Fault> {
    match canonicalization(Some(value)) {
        Ok(known) => Ok(Canon::Known(known)),
        Err(CanonError::Unrecognized(name)) => {
            Ok(Canon::Unrecognized(start + name.start..start + name.end))
        }
        Err(CanonError::Syntax(at)) => Err(Fault {
            rule: ValueRule::CanonicalizationName,
            at,
        }),
    }
}

/// Takes the name that an address reader gave, or its fault.
fn address(read: Result<DomainName, PathError>) -> Result<DomainName, Fault> {
    match read {
        Ok(name) => Ok(name),
        Err(error) => Err(path_fault(error)),
    }
}

/// The fault of an address reader. The DKIM readers check no length, so `TooLong` doesn't
/// occur, and it would name the `Path` rule.
fn path_fault(error: PathError) -> Fault {
    match error {
        PathError::Syntax(rule, at) => Fault {
            rule: ValueRule::Address(rule),
            at,
        },
        PathError::TooLong(at) => Fault {
            rule: ValueRule::Address(Rule::Path),
            at,
        },
    }
}

/// The fault of `i=`, whose decoded octets broke the address rules. The offset is the start
/// of the value, since the decoded octets don't map back to the field.
fn identity_fault(error: PathError) -> Fault {
    Fault {
        at: 0,
        ..path_fault(error)
    }
}

/// Decodes `h=` into ranges of the field, whose value starts at `start`.
fn header_names(value: &[u8], start: usize) -> Result<Vec<Range<usize>>, Fault> {
    let read = match names(value) {
        Ok(read) => read,
        Err(error) => return Err(fields_fault(error)),
    };
    let mut ranges = Vec::new();
    for name in read {
        ranges.push(start + name.start..start + name.end);
    }
    Ok(ranges)
}

/// The fault of an `h=` or `z=` value.
fn fields_fault(error: FieldsError) -> Fault {
    match error {
        FieldsError::Name(at) => Fault {
            rule: ValueRule::HeaderName,
            at,
        },
        FieldsError::Separator(at) => Fault {
            rule: ValueRule::HeaderSeparator,
            at,
        },
        FieldsError::Colon(at) => Fault {
            rule: ValueRule::CopyColon,
            at,
        },
        FieldsError::Value(error) => qp_fault(error),
    }
}

/// Takes the octets that the dkim-quoted-printable decoder gave, or its fault.
fn qp(decoded: Result<Vec<u8>, QpError>) -> Result<Vec<u8>, Fault> {
    match decoded {
        Ok(octets) => Ok(octets),
        Err(error) => Err(qp_fault(error)),
    }
}

/// The fault of a dkim-quoted-printable value.
fn qp_fault(error: QpError) -> Fault {
    match error {
        QpError::HexOctet(at) => Fault {
            rule: ValueRule::HexOctet,
            at,
        },
        QpError::Char(at) => Fault {
            rule: ValueRule::QuotedPrintable,
            at,
        },
    }
}

/// Checks `q=`: `sig-q-tag-method *([FWS] ":" [FWS] sig-q-tag-method)`, where a method is a
/// hyphenated-word with an optional `/` and qp-hdr-value (RFC 6376 §3.5). A colon ends a
/// method, so the value after `/` runs to the next colon.
fn query_methods(value: &[u8], grammar: Grammar) -> Result<(), Fault> {
    let mut at = 0;
    loop {
        at = match hyphenated_word(value, at) {
            Ok(end) => end,
            Err(at) => {
                return Err(Fault {
                    rule: ValueRule::QueryMethod,
                    at,
                });
            }
        };
        if value.get(at) == Some(&b'/') {
            at = method_args(value, at + 1, grammar)?;
        }
        at = fws(value, at);
        if at == value.len() {
            return Ok(());
        }
        if value.get(at) != Some(&b':') {
            return Err(Fault {
                rule: ValueRule::QueryMethod,
                at,
            });
        }
        at = fws(value, at + 1);
    }
}

/// Decodes the qp-hdr-value of a method, which starts at `args` and runs to the next colon or
/// the end, and gives the offset after it. A qp-hdr-value writes `|` encoded (RFC 6376 §2.11),
/// so a raw `|` breaks dkim-quoted-printable.
fn method_args(value: &[u8], args: usize, grammar: Grammar) -> Result<usize, Fault> {
    let mut end = args;
    while let Some(octet) = value.get(end) {
        if *octet == b':' {
            break;
        }
        if *octet == b'|' {
            return Err(Fault {
                rule: ValueRule::QuotedPrintable,
                at: end,
            });
        }
        end += 1;
    }
    let Some(text) = value.get(args..end) else {
        return Ok(end);
    };
    if let Err(error) = decode(text, grammar) {
        let fault = qp_fault(error);
        return Err(Fault {
            at: args + fault.at,
            ..fault
        });
    }
    Ok(end)
}

/// Reads `hyphenated-word = ALPHA [ *(ALPHA / DIGIT / "-") (ALPHA / DIGIT) ]` at `at`, and gives
/// the offset after it, or the offset where the rule breaks: a hyphen at the end breaks it where
/// the hyphens start (RFC 6376 §2.10).
pub(super) fn hyphenated_word(value: &[u8], at: usize) -> Result<usize, usize> {
    match value.get(at) {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return Err(at),
    }
    let mut end = at + 1;
    while let Some(octet) = value.get(end) {
        if !(octet.is_ascii_alphanumeric() || *octet == b'-') {
            break;
        }
        end += 1;
    }
    let mut last = end;
    while last > at + 1 && value.get(last - 1) == Some(&b'-') {
        last -= 1;
    }
    if last != end {
        return Err(last);
    }
    Ok(end)
}

/// The offset after any FWS at `at`: `[*WSP CRLF] 1*WSP`, or none (RFC 6376 §2.8).
pub(super) fn fws(value: &[u8], at: usize) -> usize {
    let mut end = wsp(value, at);
    if value.get(end) == Some(&b'\r')
        && value.get(end + 1) == Some(&b'\n')
        && matches!(value.get(end + 2), Some(b' ' | b'\t'))
    {
        end = wsp(value, end + 2);
    }
    end
}

/// The offset after any WSP at `at`.
fn wsp(value: &[u8], at: usize) -> usize {
    let mut end = at;
    while matches!(value.get(end), Some(b' ' | b'\t')) {
        end += 1;
    }
    end
}

#[cfg(test)]
mod tests {
    use super::{Canon, ValueError, ValueRule, Values, decode_values};
    use crate::address::envelope::Rule;
    use crate::tags::canon::Algorithm;
    use crate::tags::number::Number;
    use crate::tags::{Grammar, TagList};

    /// The tags every row needs, before the tag it varies.
    const BASE: &str = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The tags of `BASE` other than `name`.
    fn without(name: &str) -> String {
        let mut kept = Vec::new();
        for tag in BASE.split("; ") {
            if !tag.starts_with(&format!("{name}=")) {
                kept.push(tag);
            }
        }
        kept.join("; ")
    }

    /// The values of `field` in a message without internationalized header fields.
    fn values(field: &str) -> Result<Values, ValueError> {
        values_in(field, Grammar::Dkim)
    }

    /// The values of `field` under `grammar`.
    fn values_in(field: &str, grammar: Grammar) -> Result<Values, ValueError> {
        let list = TagList::parse(field.as_bytes(), grammar).unwrap();
        decode_values(field.as_bytes(), &list, grammar)
    }

    /// Checks that `tag`, put first and then last among the other tags of `BASE`, breaks
    /// `rule` at `offset` from the start of its own text.
    fn breaks(tag: &str, name: &'static str, rule: ValueRule, offset: usize) {
        let rest = without(name);
        let field = format!("{tag}; {rest}");
        let error = values(&field).unwrap_err();
        let expected = ValueError {
            tag: name,
            rule,
            offset,
        };
        assert_eq!(error, expected, "{field}");
        let field = format!("{rest}; {tag}");
        let error = values(&field).unwrap_err();
        let expected = ValueError {
            offset: offset + rest.len() + 2,
            ..expected
        };
        assert_eq!(error, expected, "{field}");
    }

    /// RFC 6376 §3.5: each value decodes, and an optional tag left out is `None`.
    #[test]
    fn values_decode() {
        let field = format!("{BASE}; c=relaxed; l=12; t=1; x=2");
        let decoded = values(&field).unwrap();
        assert_eq!(decoded.version, Some(2..3));
        assert_eq!(field.get(decoded.algorithm.unwrap()), Some("rsa-sha256"));
        assert_eq!(decoded.signature.unwrap(), b"abc");
        assert_eq!(decoded.body_hash.unwrap().octets, b"abc");
        let Canon::Known(canon) = decoded.canonicalization else {
            panic!("{field}");
        };
        assert_eq!(canon.header, Algorithm::Relaxed);
        assert_eq!(canon.body, Algorithm::Simple);
        let length = decoded.length.unwrap();
        assert_eq!(length.value, Number::Finite(12));
        assert_eq!(field.get(length.written), Some("12"));
        assert_eq!(decoded.timestamp.unwrap().value, Number::Finite(1));
        assert_eq!(decoded.expiration.unwrap().value, Number::Finite(2));
        let bare = values(BASE).unwrap();
        assert_eq!(bare.length, None);
        assert_eq!(bare.timestamp, None);
        let Canon::Known(canon) = bare.canonicalization else {
            panic!("{BASE}");
        };
        assert_eq!(canon.header, Algorithm::Simple);
        assert_eq!(canon.body, Algorithm::Simple);
    }

    /// RFC 6376 §3.5, §6.1.1, HDR-007, HDR-013: a value that breaks its rule gives the tag, the
    /// rule and the offset in the field (VER-008).
    #[test]
    fn ver_008_values_that_break_their_rule() {
        let long = "9".repeat(77);
        let cases: [(&str, &str, ValueRule, usize); 7] = [
            ("v=abc", "v", ValueRule::Digits, 2),
            ("a=rsa", "a", ValueRule::AlgorithmName, 5),
            ("bh=YQ", "bh", ValueRule::Base64String, 5),
            ("c=relaxed/", "c", ValueRule::CanonicalizationName, 10),
            (&format!("l={long}"), "l", ValueRule::Digits, 78),
            ("t=12a", "t", ValueRule::Digits, 4),
            ("x=", "x", ValueRule::Digits, 2),
        ];
        for (tag, name, rule, offset) in cases {
            breaks(tag, name, rule, offset);
        }
    }

    /// RFC 6376 §3.5, §6.1.1, HDR-007, ADS-008, ADS-013: `d=`, `s=`, `h=`, `i=`, `q=` and `z=`
    /// decode under their rules too. An address error in `i=` points at the start of the value,
    /// since its decoded octets don't map back to the field (VER-011, DOM-017, ADDR-046).
    #[test]
    fn ver_011_address_and_field_values() {
        let cases: [(&str, &str, ValueRule, usize); 10] = [
            ("d=foo_bar.test", "d", ValueRule::Address(Rule::Domain), 5),
            ("h=from::to", "h", ValueRule::HeaderName, 7),
            ("i=a=3d@void.test", "i", ValueRule::HexOctet, 5),
            (
                "i=a(c)@void.test",
                "i",
                ValueRule::Address(Rule::Mailbox),
                2,
            ),
            ("q=dns/txt:", "q", ValueRule::QueryMethod, 10),
            ("q=dns-/txt", "q", ValueRule::QueryMethod, 5),
            ("q=x-new/a|b", "q", ValueRule::QuotedPrintable, 9),
            ("q=dns \r\n \r\n :x-a", "q", ValueRule::QueryMethod, 9),
            ("s=sel.", "s", ValueRule::Address(Rule::Domain), 6),
            ("z=From", "z", ValueRule::CopyColon, 6),
        ];
        for (tag, name, rule, offset) in cases {
            breaks(tag, name, rule, offset);
        }
        let field = format!("{BASE}; i=a=3Db@void.test; q=x-new/a=3Ab:dns/txt; z=To:a=7Cb");
        let decoded = values(&field).unwrap();
        assert_eq!(decoded.domain.unwrap().value, b"void.test");
        assert_eq!(decoded.selector.unwrap().value, b"sel");
        let headers = decoded.headers.unwrap();
        assert_eq!(field.get(headers.first().unwrap().clone()), Some("from"));
        let (octets, address) = decoded.identity.unwrap();
        assert_eq!(octets, b"a=b@void.test");
        assert_eq!(address.local_part.unwrap().value, b"a=b");
        assert_eq!(values(BASE).unwrap().identity, None);
    }

    /// RFC 6376 §6.1.1: a `d=` that breaks its rule wins over a missing `bh=` (VER-012).
    #[test]
    fn ver_012_address_error_wins() {
        let field = "v=1; a=rsa-sha256; d=foo_bar.test; s=sel; h=from; b=YWJj";
        let error = values(field).unwrap_err();
        assert_eq!(error.tag, "d");
    }

    /// RFC 6376 §6.1.1: values decode in the order of the field, before any check, so the first
    /// value that breaks its rule wins, also over a missing tag or a wrong version (VER-009).
    #[test]
    fn ver_009_first_value_wins() {
        let field = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; t=1a; b=YWJj";
        let error = values(field).unwrap_err();
        assert_eq!(error.tag, "t");
        let field = "v=2; b=!; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj";
        let error = values(field).unwrap_err();
        assert_eq!(error.tag, "b");
        let field = "v=x; b=!; a=rsa-sha256";
        let error = values(field).unwrap_err();
        assert_eq!(error.tag, "v");
    }

    /// RFC 6376 §3.4, §3.5, ADR 0067, ADR 0068: keywords that match their rule but name nothing
    /// assaytrum knows are no syntax error, and an unknown tag decodes under no rule (VER-010,
    /// VER-007).
    #[test]
    fn ver_010_keywords_are_no_syntax_errors() {
        for algorithm in ["Rsa-sha256", "rsa-sha512", "ed25519-sha256"] {
            let field = format!("a={algorithm}; v=1; zz=*%");
            assert!(values(&field).is_ok(), "{field}");
        }
        let decoded = values("c=simple/x-new").unwrap();
        assert_eq!(decoded.canonicalization, Canon::Unrecognized(9..14));
    }

    /// RFC 8616 §5, HDR-006: `d=`, `s=` and `i=` may hold U-labels in a message with
    /// internationalized header fields, and not in others: a raw `ü` breaks the tag list, and an
    /// encoded one the local part (ADDR-047, and the reading of `d=` in DOM-016).
    #[test]
    fn addr_047_values_beyond_ascii() {
        let field = "d=例え.test; s=セレクタ; i=ü@例え.test";
        let decoded = values_in(field, Grammar::DkimUtf8).unwrap();
        assert_eq!(decoded.domain.unwrap().value, "例え.test".as_bytes());
        let (octets, _) = decoded.identity.unwrap();
        assert_eq!(octets, "ü@例え.test".as_bytes());
        let error = values("i==C3=BC@void.test").unwrap_err();
        assert_eq!(error.rule, ValueRule::Address(Rule::DotString));
        assert!(TagList::parse("i=ü@void.test".as_bytes(), Grammar::Dkim).is_err());
    }
}
