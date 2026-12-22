//! The DKIM tag values that hold domain names and addresses: `d=`, `s=` and the decoded `i=`
//! (RFC 6376 §3.5, ADS-008, ADS-013), and the DKIM2 `d=` (draft-09 §10.8). They follow the
//! grammar of RFC 5321 §4.1.2 that the envelope parser reads. Octets beyond ASCII are allowed
//! only in a message with internationalized header fields, as U-labels and in the local part
//! of `i=` (RFC 8616 §5).

#![cfg_attr(not(test), expect(dead_code, reason = "DKIM comes later"))]

use super::envelope::{Octets, PathError, Rule, domain, local_part};
use super::parts::{DomainName, LocalPart};
use std::ops::Range;

/// The decoded value of a DKIM `i=` tag: an address whose local part may be omitted
/// (RFC 6376 §3.5, ADS-013).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Identity {
    /// The local part, or `None` when the value starts with `@`.
    pub(crate) local_part: Option<LocalPart>,
    /// The domain.
    pub(crate) domain: DomainName,
}

/// Reads `input`, a `d=` value, as a domain-name: two or more labels and no final dot
/// (RFC 6376 §3.5).
pub(crate) fn signing_domain(input: &[u8], octets: Octets) -> Result<DomainName, PathError> {
    name_to_end(input, 0, octets, 2)
}

/// Reads `input`, a DKIM2 `d=` or `nd=` value, as the RFC 5321 Domain that draft-09 §2.13
/// imports: one or more labels. A field holds it in ASCII (draft-09 §8), and a signing caller may
/// give U-labels, which signing writes as A-labels (draft-09 §18).
#[cfg(feature = "unstable-dkim2")]
pub(crate) fn dkim2_domain(input: &[u8], octets: Octets) -> Result<DomainName, PathError> {
    name_to_end(input, 0, octets, 1)
}

/// Reads `input`, an `s=` value, as a selector: one or more labels (RFC 6376 §3.1).
pub(crate) fn selector(input: &[u8], octets: Octets) -> Result<DomainName, PathError> {
    name_to_end(input, 0, octets, 1)
}

/// Reads `input`, an `i=` value after dkim-quoted-printable decoding, as
/// `[ Local-part ] "@" domain-name` (RFC 6376 §3.5). With `Octets::Utf8` each part must be
/// UTF-8, which `=XX` octets need not decode to (RFC 3629 §4), and an error names the rule of the
/// part at the first octet that isn't.
pub(crate) fn identity(input: &[u8], octets: Octets) -> Result<Identity, PathError> {
    let (local_part, at) = match input.first() {
        Some(b'@') => (None, 0),
        Some(first) => {
            let rule = match first {
                b'"' => Rule::QuotedString,
                _ => Rule::DotString,
            };
            let (part, after) = local_part(input, 0, octets)?;
            check_utf8(input, part.written.clone(), octets, rule)?;
            (Some(part), after)
        }
        None => return Err(PathError::Syntax(Rule::DotString, 0)),
    };
    if input.get(at) != Some(&b'@') {
        return Err(PathError::Syntax(Rule::Mailbox, at));
    }
    let domain = name_to_end(input, at + 1, octets, 2)?;
    Ok(Identity { local_part, domain })
}

/// Reads a Domain at `at` that ends where `input` ends and has at least `fewest` labels. A name
/// that stops early, or has too few labels, breaks the `Domain` rule where it ends, and with
/// `Octets::Utf8` one that isn't UTF-8 breaks it at the first octet that isn't.
fn name_to_end(
    input: &[u8],
    at: usize,
    octets: Octets,
    fewest: usize,
) -> Result<DomainName, PathError> {
    let name = domain(input, at, octets)?;
    let end = name.written.end;
    if end != input.len() {
        return Err(PathError::Syntax(Rule::Domain, end));
    }
    let mut labels = 1;
    for octet in &name.value {
        if *octet == b'.' {
            labels += 1;
        }
    }
    if labels < fewest {
        return Err(PathError::Syntax(Rule::Domain, end));
    }
    check_utf8(input, name.written.clone(), octets, Rule::Domain)?;
    Ok(name)
}

/// With `Octets::Utf8`, checks that the octets of `input` at `range` are UTF-8 (RFC 3629 §4), and
/// names `rule` at the first that isn't. `Octets::Ascii` has let no octet beyond ASCII through.
fn check_utf8(
    input: &[u8],
    range: Range<usize>,
    octets: Octets,
    rule: Rule,
) -> Result<(), PathError> {
    let start = range.start;
    let Some(part) = input.get(range) else {
        return Ok(());
    };
    if octets == Octets::Ascii {
        return Ok(());
    }
    match std::str::from_utf8(part) {
        Ok(_) => Ok(()),
        Err(error) => Err(PathError::Syntax(rule, start + error.valid_up_to())),
    }
}

#[cfg(test)]
mod tests {
    use super::{Identity, identity, selector, signing_domain};
    use crate::address::envelope::{Octets, PathError, Rule};

    /// The local part value and the domain value of the `i=` value `input`.
    fn read(input: &str, octets: Octets) -> (Option<Vec<u8>>, Vec<u8>) {
        let Identity { local_part, domain } = identity(input.as_bytes(), octets).unwrap();
        let value = match local_part {
            Some(part) => Some(part.value),
            None => None,
        };
        (value, domain.value)
    }

    /// RFC 6376 §3.5, ADS-013: an `i=` value without a local part is read with its domain
    /// (ADDR-040), and a quoted local part loses its quotes (ADDR-048).
    #[test]
    fn addr_040_048_identity() {
        let (local, domain) = read("@void.test", Octets::Ascii);
        assert_eq!(local, None);
        assert_eq!(domain, b"void.test");
        let (local, domain) = read("\"a b\"@void.test", Octets::Ascii);
        assert_eq!(local.unwrap(), b"a b");
        assert_eq!(domain, b"void.test");
        let parsed = identity(b"user@sub.void.test", Octets::Ascii).unwrap();
        assert_eq!(parsed.local_part.unwrap().written, 0..4);
        assert_eq!(parsed.domain.written, 5..18);
    }

    /// RFC 6376 §2.9, §3.5: the RFC 5321 local part of `i=` can't hold a comment (ADDR-046),
    /// and the domain is a domain-name of two labels or more.
    #[test]
    fn addr_046_identity_errors() {
        let cases: [(&[u8], Rule, usize); 4] = [
            (b"a(c)@void.test", Rule::Mailbox, 1),
            (b"a@test", Rule::Domain, 6),
            (b"void.test", Rule::Mailbox, 9),
            (b"a@void.test x", Rule::Domain, 11),
        ];
        for (input, rule, offset) in cases {
            let error = identity(input, Octets::Ascii).unwrap_err();
            assert_eq!(error, PathError::Syntax(rule, offset), "{input:?}");
        }
    }

    /// RFC 6376 §3.5, RFC 8616 §5, RFC 6532 §3.2: a local part beyond ASCII is an error with
    /// ASCII values and a value with UTF-8 values (ADDR-047). Octets that
    /// aren't UTF-8, which `=XX` can decode to, break the rule of the part that holds them.
    #[test]
    fn addr_047_identity_beyond_ascii() {
        let input = "ü@void.test".as_bytes();
        let error = identity(input, Octets::Ascii).unwrap_err();
        assert_eq!(error, PathError::Syntax(Rule::DotString, 0));
        let error = identity("aü@void.test".as_bytes(), Octets::Ascii).unwrap_err();
        assert_eq!(error, PathError::Syntax(Rule::DotString, 1));
        let (local, _) = read("ü@void.test", Octets::Utf8);
        assert_eq!(local.unwrap(), "ü".as_bytes());
        let (_, domain) = read("@例え.test", Octets::Utf8);
        assert_eq!(domain, "例え.test".as_bytes());
        let cases: [(&[u8], Rule, usize); 3] = [
            (b"a\xC3@void.test", Rule::DotString, 1),
            (b"\"a\xC3\"@void.test", Rule::QuotedString, 2),
            (b"@a\xFF.test", Rule::Domain, 2),
        ];
        for (input, rule, offset) in cases {
            let error = identity(input, Octets::Utf8).unwrap_err();
            assert_eq!(error, PathError::Syntax(rule, offset), "{input:?}");
        }
        let error = signing_domain(b"\xFF.test", Octets::Utf8).unwrap_err();
        assert_eq!(error, PathError::Syntax(Rule::Domain, 0));
    }

    /// RFC 6376 §3.5, ADS-008: a `d=` label holds only letters, digits and hyphens (DOM-017),
    /// and a U-label only in a message with internationalized header fields (DOM-016).
    #[test]
    fn dom_016_017_signing_domain() {
        let error = signing_domain(b"foo_bar.test", Octets::Ascii).unwrap_err();
        assert_eq!(error, PathError::Syntax(Rule::Domain, 3));
        let input = "例え.test".as_bytes();
        let error = signing_domain(input, Octets::Ascii).unwrap_err();
        assert_eq!(error, PathError::Syntax(Rule::Domain, 0));
        let name = signing_domain(input, Octets::Utf8).unwrap();
        assert_eq!(name.value, input);
        assert_eq!(name.written, 0..input.len());
    }

    /// RFC 6376 §3.5, §3.1: the domain-name of `d=` has two labels or more and no final dot,
    /// and a selector may have one label (DOM-057).
    #[test]
    fn dom_057_label_counts() {
        let error = signing_domain(b"test", Octets::Ascii).unwrap_err();
        assert_eq!(error, PathError::Syntax(Rule::Domain, 4));
        let error = signing_domain(b"void.test.", Octets::Ascii).unwrap_err();
        assert_eq!(error, PathError::Syntax(Rule::Domain, 10));
        assert_eq!(selector(b"sel", Octets::Ascii).unwrap().value, b"sel");
        assert_eq!(selector(b"a.sel", Octets::Ascii).unwrap().value, b"a.sel");
        let error = selector(b"sel.", Octets::Ascii).unwrap_err();
        assert_eq!(error, PathError::Syntax(Rule::Domain, 4));
        let error = selector(b"", Octets::Ascii).unwrap_err();
        assert_eq!(error, PathError::Syntax(Rule::Domain, 0));
    }
}
