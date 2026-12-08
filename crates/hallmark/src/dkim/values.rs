//! The values of a DKIM-Signature field (RFC 6376 §3.5). After the tag list parses, each tag
//! in `DEFINED` decodes under its own rule, in the order of the field, and the first value that
//! breaks its rule makes the whole field a syntax error (RFC 6376 §6.1.1, HDR-007).
//! Every value decodes before any field check runs, so a syntax error wins over a missing tag
//! or a wrong version.

#![cfg_attr(not(test), expect(dead_code, reason = "the field checks come later"))]

use core::ops::Range;

use crate::base64;
use crate::tags::TagList;
use crate::tags::canon::{Algorithm, CanonError, Canonicalization, canonicalization};
use crate::tags::number::{Digits, Number, decimal};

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
    pub(crate) body_hash: Option<Vec<u8>>,
    /// `c=`, which RFC 6376 §3.5 makes `simple/simple` when the field leaves it out.
    pub(crate) canonicalization: Canon,
    /// `l=`.
    pub(crate) length: Option<Number>,
    /// `t=`.
    pub(crate) timestamp: Option<Number>,
    /// `x=`.
    pub(crate) expiration: Option<Number>,
}

/// The `c=` algorithms, or the name hallmark doesn't know, which is no syntax error: RFC 6376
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
    /// The offset in the field of the first octet that broke it.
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
}

/// Decodes the values of `field`, the value of a DKIM-Signature field whose tag list `list`
/// is.
pub(crate) fn decode_values(field: &[u8], list: &TagList) -> Result<Values, ValueError> {
    let mut values = Values {
        version: None,
        algorithm: None,
        signature: None,
        body_hash: None,
        canonicalization: Canon::Known(Canonicalization {
            header: Algorithm::Simple,
            body: Algorithm::Simple,
        }),
        length: None,
        timestamp: None,
        expiration: None,
    };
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
        if let Err(fault) = decode_tag(&mut values, defined, value, start) {
            return Err(ValueError {
                tag: defined,
                rule: fault.rule,
                offset: start + fault.at,
            });
        }
    }
    Ok(values)
}

/// The tags of RFC 6376 §3.5 that decode here: those whose values need no address, field name
/// or dkim-quoted-printable reader.
const DEFINED: [&str; 8] = ["v", "a", "b", "bh", "c", "l", "t", "x"];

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
fn decode_tag(values: &mut Values, name: &str, value: &[u8], start: usize) -> Result<(), Fault> {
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
        "bh" => values.body_hash = Some(base64_value(value)?),
        "c" => values.canonicalization = canon(value, start)?,
        "l" => values.length = Some(number(value, Digits::DkimLength)?),
        "t" => values.timestamp = Some(number(value, Digits::DkimTime)?),
        "x" => values.expiration = Some(number(value, Digits::DkimTime)?),
        // `defined` gives no other name.
        _ => {}
    }
    Ok(())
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
/// `ALPHA *(ALPHA / DIGIT)` (RFC 6376 §3.5, RFC 8463 §4). Which names hallmark knows is the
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

#[cfg(test)]
mod tests {
    use super::{Canon, ValueError, ValueRule, Values, decode_values};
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

    /// The values of `field`.
    fn values(field: &str) -> Result<Values, ValueError> {
        let list = TagList::parse(field.as_bytes(), Grammar::Dkim).unwrap();
        decode_values(field.as_bytes(), &list)
    }

    /// RFC 6376 §3.5: each value decodes, and an optional tag left out is `None`.
    #[test]
    fn values_decode() {
        let field = format!("{BASE}; c=relaxed; l=12; t=1; x=2");
        let decoded = values(&field).unwrap();
        assert_eq!(decoded.version, Some(2..3));
        assert_eq!(field.get(decoded.algorithm.unwrap()), Some("rsa-sha256"));
        assert_eq!(decoded.signature.unwrap(), b"abc");
        assert_eq!(decoded.body_hash.unwrap(), b"abc");
        let Canon::Known(canon) = decoded.canonicalization else {
            panic!("{field}");
        };
        assert_eq!(canon.header, Algorithm::Relaxed);
        assert_eq!(canon.body, Algorithm::Simple);
        assert_eq!(decoded.length, Some(Number::Finite(12)));
        assert_eq!(decoded.timestamp, Some(Number::Finite(1)));
        assert_eq!(decoded.expiration, Some(Number::Finite(2)));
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
    /// hallmark knows are no syntax error, and an unknown tag decodes under no rule (VER-010,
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
}
